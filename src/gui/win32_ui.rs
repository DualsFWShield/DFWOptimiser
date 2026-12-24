//! Interface native Win32 (GDI double-buffered + DWM dark mode + System Tray + 5 onglets + tooltips).
//!
//! Zéro WebView2, zéro Electron, zéro surcoût VRAM.

use crate::analyzer::{self, AnalyzedApp, AppStopStatus, FilterMode, SortMode};
use crate::config::ResourceCategory;
use crate::disk_cleaner;
use crate::gui::controller::{DiskEntryView, GuiController, UiSnapshot, WorkerCommand};
use crate::gui::icon;
use crate::gui::GuiOptions;
use crate::memory_cleaner::MemoryArea;
use crate::network::{DnsPreset, NetworkRoutingMode};
use crate::optimizer;
use crate::safety;
use crate::win_utils::to_wide_null;
use std::ffi::c_void;
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, COLORREF, ERROR_ALREADY_EXISTS, HWND, LPARAM, LRESULT, POINT, RECT,
    WPARAM,
};
use windows_sys::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_USE_IMMERSIVE_DARK_MODE};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, CreateFontW, CreatePen,
    CreateSolidBrush, DeleteDC, DeleteObject, DrawTextW, EndPaint, FillRect, InvalidateRect,
    RoundRect, ScreenToClient, SelectObject, SetBkColor, SetBkMode, SetTextColor,
    CLEARTYPE_QUALITY, DT_CALCRECT, DT_CENTER, DT_END_ELLIPSIS, DT_LEFT, DT_NOPREFIX, DT_RIGHT,
    DT_SINGLELINE, DT_VCENTER, DT_WORDBREAK, FW_BOLD, FW_NORMAL, FW_SEMIBOLD, HBRUSH, HDC, HFONT,
    PAINTSTRUCT, PS_SOLID, SRCCOPY, TRANSPARENT,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::HiDpi::{
    AdjustWindowRectExForDpi, GetDpiForSystem, GetDpiForWindow, SetProcessDpiAwarenessContext,
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    RegisterHotKey, TrackMouseEvent, UnregisterHotKey, MOD_CONTROL, MOD_NOREPEAT, MOD_SHIFT,
    TME_LEAVE, TRACKMOUSEEVENT,
};
use windows_sys::Win32::UI::Shell::{
    ShellExecuteW, Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO,
    NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon, DestroyMenu,
    DestroyWindow, DispatchMessageW, FindWindowW, GetClientRect, GetCursorPos, GetMessageW,
    GetSystemMetrics, GetWindowLongPtrW, KillTimer, LoadCursorW, LoadImageW, MoveWindow,
    PostMessageW, PostQuitMessage, RegisterClassExW, RegisterWindowMessageW, SendMessageW,
    SetCursor, SetForegroundWindow, SetTimer, SetWindowLongPtrW, SetWindowPos, SetWindowTextW,
    ShowWindow, SystemParametersInfoW, TrackPopupMenu, TranslateMessage, CW_USEDEFAULT,
    ES_AUTOVSCROLL, ES_MULTILINE, ES_READONLY, GWLP_USERDATA, HICON, ICON_BIG, ICON_SMALL,
    IDC_ARROW, IDC_HAND, IMAGE_ICON, LR_DEFAULTCOLOR, MF_CHECKED, MF_SEPARATOR, MF_STRING,
    MINMAXINFO, MSG, SM_CXICON, SM_CXSMICON, SM_CYICON, SM_CYSMICON, SPI_GETWORKAREA, SW_HIDE,
    SW_RESTORE, SW_SHOW, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RIGHTBUTTON, WM_APP, WM_CLOSE,
    WM_COMMAND, WM_CTLCOLORSTATIC, WM_DESTROY, WM_DPICHANGED, WM_ENDSESSION, WM_ERASEBKGND,
    WM_GETMINMAXINFO, WM_HOTKEY, WM_LBUTTONDBLCLK, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MBUTTONUP,
    WM_MOUSEMOVE, WM_MOUSEWHEEL, WM_NULL, WM_PAINT, WM_QUERYENDSESSION, WM_RBUTTONUP,
    WM_SETCURSOR, WM_SETICON, WM_SIZE, WM_TIMER, WNDCLASSEXW, WS_CHILD, WS_EX_APPWINDOW,
    WS_OVERLAPPEDWINDOW, WS_VISIBLE, WS_VSCROLL,
};

const WINDOW_CLASS: &str = "DFWOptimizerGuiClass";
const SINGLE_INSTANCE_MUTEX: &str = "Local\\dfw-optimizer-gui-instance";

const WM_APP_STATE_UPDATED: u32 = WM_APP + 1;
const WM_APP_TRAY: u32 = WM_APP + 2;
const WM_MOUSELEAVE: u32 = 0x02A3;

const TRAY_ICON_ID: u32 = 1;
const MENU_OPEN: usize = 1001;
const MENU_ACTIVATE: usize = 1002;
const MENU_RESTORE: usize = 1003;
const MENU_CLEAN_RAM: usize = 1007;
const MENU_WATCH: usize = 1004;
const MENU_CONFIG: usize = 1005;
const MENU_QUIT: usize = 1006;

const HOTKEY_CLEAN_RAM_ID: i32 = 1;
const VK_M: u32 = 0x4D;
const TOOLTIP_TIMER_ID: usize = 42;
const TOOLTIP_DELAY_MS: u32 = 750;

const EM_SETSEL: u32 = 0x00B1;
const EM_SCROLLCARET: u32 = 0x00B7;
const WM_SETFONT: u32 = 0x0030;

/// GDI utilise l'ordre `0x00BBGGRR`.
const fn rgb(r: u8, g: u8, b: u8) -> COLORREF {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}

// Palette sombre Windows 11
const COL_BG: COLORREF = rgb(20, 22, 26); // #14161A
const COL_CARD: COLORREF = rgb(28, 32, 38); // #1C2026
const COL_CARD_INNER: COLORREF = rgb(15, 17, 21); // #0F1115
const COL_BORDER: COLORREF = rgb(42, 48, 59); // #2A303B
const COL_BORDER_BLOCKED: COLORREF = rgb(146, 64, 14);
const COL_TEXT: COLORREF = rgb(243, 244, 246); // #F3F4F6
const COL_TEXT_MUTED: COLORREF = rgb(156, 163, 175); // #9CA3AF
const COL_TEXT_LOG: COLORREF = rgb(209, 213, 219); // #D1D5DB
const COL_GREEN: COLORREF = rgb(34, 197, 94); // #22C55E
const COL_GREEN_BG: COLORREF = rgb(20, 56, 36);
const COL_BLUE: COLORREF = rgb(59, 130, 246); // #3B82F6
const COL_BLUE_BG: COLORREF = rgb(23, 46, 82);
const COL_AMBER: COLORREF = rgb(245, 158, 11); // #F59E0B
const COL_AMBER_BG: COLORREF = rgb(66, 45, 12);
const COL_RED: COLORREF = rgb(239, 68, 68); // #EF4444
const COL_RED_BG: COLORREF = rgb(68, 24, 24);
const COL_SLATE: COLORREF = rgb(75, 85, 99);
const COL_BTN: COLORREF = rgb(39, 45, 55);
const COL_BTN_HOVER: COLORREF = rgb(55, 64, 78);

fn scale(px: i32, dpi: u32) -> i32 {
    ((px as i64 * dpi as i64) / 96) as i32
}

fn rect_contains(r: &RECT, x: i32, y: i32) -> bool {
    x >= r.left && x < r.right && y >= r.top && y < r.bottom
}

fn make_font(dpi: u32, pt_height: i32, weight: u32, family: &str) -> HFONT {
    let wide = to_wide_null(family);
    let height = -scale(pt_height, dpi);
    unsafe {
        CreateFontW(
            height,
            0,
            0,
            0,
            weight as i32,
            0,
            0,
            0,
            1, // DEFAULT_CHARSET
            0,
            0,
            CLEARTYPE_QUALITY as u32,
            0,
            wide.as_ptr(),
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Analyzer,
    KillList,
    MemoryCleaner,
    DiskCleaner,
    Network,
    Whitelist,
    Services,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DiskFilter {
    All,
    Selected,
    WithResults,
    Windows,
    Browsers,
    Apps,
}

#[derive(Clone, PartialEq, Eq)]
enum HitTarget {
    ToggleWatch,
    Activate,
    Restore,
    CleanMemoryNow,
    DryRun,
    OpenConfig,
    ReloadConfig,
    RelaunchAdmin,
    SelectTab(Tab),
    SetFilter(FilterMode),
    SetSort(SortMode),
    ResortNow,
    ToggleKillByName {
        name: String,
        category: ResourceCategory,
    },
    AddWhitelist(String),
    RemoveWhitelist(String),
    ProcessToggle(usize),
    ForceKillToggle(usize),
    RelaunchToggle(usize),
    AutoRelaunchToggle,
    SetAllRelaunch(bool),
    RemoveKillProcess(usize),
    ToggleMemoryArea(MemoryArea),
    ToggleCleanOnGameStart,
    ToggleCleanWhileGaming,
    CycleAutoCleanInterval,
    CycleAutoCleanBelowPercent,
    ToggleMemoryHotkey,
    ToggleMemoryNotifications,
    ToggleProtectGamesInCleaner,
    RemoveMemoryExclusion(String),
    DiskScan,
    DiskClean,
    DiskCancel,
    DiskSetFilter(DiskFilter),
    DiskToggleEntry(String),
    DiskDefaults,
    DiskClearAll,
    NetAnalyze,
    NetApply,
    NetRestore,
    NetSetRoute(NetworkRoutingMode),
    NetSetDns(DnsPreset),
    NetToggleOnGameStart,
    NetToggleNagle,
    NetToggleThrottling,
    NetToggleQos,
    NetToggleNicPower,
    NetToggleLso,
    NetToggleWlanAutoconfig,
    NetToggleMtu,
    NetToggleRelay,
    ServiceToggle(usize),
    PowerPlanToggle,
}

struct HitRegion {
    rect: RECT,
    target: HitTarget,
}

struct TooltipRegion {
    rect: RECT,
    key: String,
    title: String,
    body: String,
}

struct AppState {
    hwnd: HWND,
    log_edit: HWND,
    controller: GuiController,
    config_path: PathBuf,
    dpi: u32,
    msg_taskbar_created: u32,
    font_title: HFONT,
    font_ui: HFONT,
    font_ui_bold: HFONT,
    font_small: HFONT,
    font_small_bold: HFONT,
    font_metric: HFONT,
    font_log: HFONT,
    brush_log: HBRUSH,
    icon_idle_big: HICON,
    icon_idle_small: HICON,
    icon_active_big: HICON,
    icon_active_small: HICON,
    tray_active_state: bool,
    hotkey_registered: bool,
    last_seen_notification_seq: u64,
    active_tab: Tab,
    filter_mode: FilterMode,
    disk_filter: DiskFilter,
    sort_mode: SortMode,
    pinned_order: Vec<String>,
    last_displayed_apps: Vec<AnalyzedApp>,
    pending_resort: bool,
    hover_in_list: bool,
    hit_regions: Vec<HitRegion>,
    tooltip_regions: Vec<TooltipRegion>,
    hover_target: Option<HitTarget>,
    hover_tooltip_key: Option<String>,
    tooltip_visible: bool,
    tooltip_anchor: POINT,
    tracking_mouse_leave: bool,
    list_rect: RECT,
    tab_scroll: [i32; 7],
    last_log_text: String,
    exiting: bool,
}

impl AppState {
    fn tab_index(tab: Tab) -> usize {
        match tab {
            Tab::Analyzer => 0,
            Tab::KillList => 1,
            Tab::MemoryCleaner => 2,
            Tab::DiskCleaner => 3,
            Tab::Network => 4,
            Tab::Whitelist => 5,
            Tab::Services => 6,
        }
    }

    fn add_tooltip(
        &mut self,
        rect: RECT,
        key: impl Into<String>,
        title: impl Into<String>,
        body: impl Into<String>,
    ) {
        self.tooltip_regions.push(TooltipRegion {
            rect,
            key: key.into(),
            title: title.into(),
            body: body.into(),
        });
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

    fn show_tray_notification(&self, title: &str, body: &str) {
        let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = self.hwnd;
        nid.uID = TRAY_ICON_ID;
        nid.uFlags = NIF_INFO;
        nid.dwInfoFlags = NIIF_INFO;
        let title_wide = to_wide_null(title);
        let t_len = (nid.szInfoTitle.len() - 1).min(title_wide.len());
        nid.szInfoTitle[..t_len].copy_from_slice(&title_wide[..t_len]);
        let body_wide = to_wide_null(body);
        let b_len = (nid.szInfo.len() - 1).min(body_wide.len());
        nid.szInfo[..b_len].copy_from_slice(&body_wide[..b_len]);
        unsafe {
            Shell_NotifyIconW(NIM_MODIFY, &nid);
        }
    }

    fn recreate_fonts(&mut self, dpi: u32) {
        self.dpi = dpi;
        for f in [
            self.font_title,
            self.font_ui,
            self.font_ui_bold,
            self.font_small,
            self.font_small_bold,
            self.font_metric,
            self.font_log,
        ] {
            if !f.is_null() {
                unsafe { DeleteObject(f) };
            }
        }
        self.font_title = make_font(dpi, 20, FW_BOLD, "Segoe UI");
        self.font_ui = make_font(dpi, 12, FW_NORMAL, "Segoe UI");
        self.font_ui_bold = make_font(dpi, 12, FW_SEMIBOLD, "Segoe UI");
        self.font_small = make_font(dpi, 11, FW_NORMAL, "Segoe UI");
        self.font_small_bold = make_font(dpi, 11, FW_SEMIBOLD, "Segoe UI");
        self.font_metric = make_font(dpi, 17, FW_BOLD, "Segoe UI");
        self.font_log = make_font(dpi, 11, FW_NORMAL, "Consolas");
        if !self.log_edit.is_null() {
            unsafe {
                SendMessageW(self.log_edit, WM_SETFONT, self.font_log as WPARAM, 1);
            }
        }
    }

    fn apply_window_icons(&self, active: bool) {
        let big = if active {
            self.icon_active_big
        } else {
            self.icon_idle_big
        };
        let small = if active {
            self.icon_active_small
        } else {
            self.icon_idle_small
        };
        unsafe {
            if !big.is_null() {
                SendMessageW(self.hwnd, WM_SETICON, ICON_BIG as WPARAM, big as LPARAM);
            }
            if !small.is_null() {
                SendMessageW(self.hwnd, WM_SETICON, ICON_SMALL as WPARAM, small as LPARAM);
            }
        }
    }

    fn update_tray(&mut self, active: bool, watching: bool, detected_game: &str) {
        let icon = if active {
            self.icon_active_small
        } else {
            self.icon_idle_small
        };
        let status = if active {
            "Mode Jeu ACTIF"
        } else if watching {
            "Surveillance active"
        } else {
            "En pause"
        };
        let tip = format!("DFWOptimizer — {status} ({detected_game})");
        let tip_wide = to_wide_null(&tip);
        let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = self.hwnd;
        nid.uID = TRAY_ICON_ID;
        nid.uFlags = NIF_ICON | NIF_TIP;
        nid.hIcon = icon;
        let max_len = (nid.szTip.len() - 1).min(tip_wide.len());
        nid.szTip[..max_len].copy_from_slice(&tip_wide[..max_len]);
        unsafe {
            if Shell_NotifyIconW(NIM_MODIFY, &nid) == 0 {
                // Si l'icône avait disparu (ex. redémarrage Explorer), la recréer
                nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
                nid.uCallbackMessage = WM_APP_TRAY;
                Shell_NotifyIconW(NIM_ADD, &nid);
            }
        }
        if self.tray_active_state != active {
            self.tray_active_state = active;
            self.apply_window_icons(active);
        }
    }

    fn add_tray_icon(&self) {
        let icon = if self.tray_active_state {
            self.icon_active_small
        } else {
            self.icon_idle_small
        };
        let tip_wide = to_wide_null("DFWOptimizer — Surveillance passive");
        let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = self.hwnd;
        nid.uID = TRAY_ICON_ID;
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = WM_APP_TRAY;
        nid.hIcon = icon;
        let max_len = (nid.szTip.len() - 1).min(tip_wide.len());
        nid.szTip[..max_len].copy_from_slice(&tip_wide[..max_len]);
        unsafe {
            Shell_NotifyIconW(NIM_ADD, &nid);
        }
    }

    fn remove_tray_icon(&self) {
        let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = self.hwnd;
        nid.uID = TRAY_ICON_ID;
        unsafe {
            Shell_NotifyIconW(NIM_DELETE, &nid);
        }
    }

    fn sync_logs(&mut self, snap: &UiSnapshot) {
        let text = snap.formatted_logs_crlf();
        if text != self.last_log_text && !self.log_edit.is_null() {
            let wide = to_wide_null(&text);
            unsafe {
                SetWindowTextW(self.log_edit, wide.as_ptr());
                let len = wide.len().saturating_sub(1);
                SendMessageW(self.log_edit, EM_SETSEL, len, len as LPARAM);
                SendMessageW(self.log_edit, EM_SCROLLCARET, 0, 0);
            }
            self.last_log_text = text;
        }
    }

    fn layout_log_control(&self, client_w: i32, client_h: i32) {
        if self.log_edit.is_null() {
            return;
        }
        let m = scale(16, self.dpi);
        let log_h = scale(116, self.dpi).max(80);
        let pad = scale(10, self.dpi);
        let header_h = scale(24, self.dpi);
        let card_top = client_h - m - log_h;
        unsafe {
            MoveWindow(
                self.log_edit,
                m + pad,
                card_top + header_h,
                (client_w - 2 * m - 2 * pad).max(100),
                (log_h - header_h - pad).max(40),
                1,
            );
        }
    }

    fn draw_rounded_box(hdc: HDC, r: RECT, fill: COLORREF, border: COLORREF, radius: i32) {
        unsafe {
            let brush = CreateSolidBrush(fill);
            let pen = CreatePen(PS_SOLID, 1, border);
            let old_brush = SelectObject(hdc, brush);
            let old_pen = SelectObject(hdc, pen);
            RoundRect(hdc, r.left, r.top, r.right, r.bottom, radius, radius);
            SelectObject(hdc, old_brush);
            SelectObject(hdc, old_pen);
            DeleteObject(brush);
            DeleteObject(pen);
        }
    }

    fn draw_text_in(hdc: HDC, text: &str, mut r: RECT, color: COLORREF, font: HFONT, flags: u32) {
        let wide = to_wide_null(text);
        unsafe {
            let old_font = SelectObject(hdc, font);
            SetBkMode(hdc, TRANSPARENT as i32);
            SetTextColor(hdc, color);
            DrawTextW(
                hdc,
                wide.as_ptr(),
                (wide.len().saturating_sub(1)) as i32,
                &mut r,
                flags | DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS | DT_NOPREFIX,
            );
            SelectObject(hdc, old_font);
        }
    }

    fn draw_toggle_switch(hdc: HDC, x: i32, y: i32, dpi: u32, enabled: bool) -> RECT {
        let w = scale(36, dpi);
        let h = scale(18, dpi);
        let r = RECT {
            left: x,
            top: y,
            right: x + w,
            bottom: y + h,
        };
        let bg = if enabled { COL_GREEN } else { COL_SLATE };
        Self::draw_rounded_box(hdc, r, bg, bg, h);
        let knob_pad = scale(3, dpi);
        let knob_d = h - 2 * knob_pad;
        let knob_left = if enabled {
            r.right - knob_pad - knob_d
        } else {
            r.left + knob_pad
        };
        let knob = RECT {
            left: knob_left,
            top: r.top + knob_pad,
            right: knob_left + knob_d,
            bottom: r.top + knob_pad + knob_d,
        };
        Self::draw_rounded_box(hdc, knob, COL_TEXT, COL_TEXT, knob_d);
        r
    }

    fn draw_pill_button(
        &mut self,
        hdc: HDC,
        r: RECT,
        label: &str,
        target: HitTarget,
        bg: COLORREF,
        border: COLORREF,
        text_color: COLORREF,
        font: HFONT,
    ) {
        let fill = if self.hover_target.as_ref() == Some(&target) {
            COL_BTN_HOVER
        } else {
            bg
        };
        Self::draw_rounded_box(hdc, r, fill, border, scale(6, self.dpi));
        Self::draw_text_in(hdc, label, r, text_color, font, DT_CENTER);
        self.hit_regions.push(HitRegion { rect: r, target });
    }

    fn draw_scrollbar(&self, hdc: HDC, area: RECT, total_items: usize, visible_rows: i32, scroll: i32) {
        if total_items as i32 <= visible_rows || visible_rows <= 0 {
            return;
        }
        let dpi = self.dpi;
        let track_w = scale(5, dpi);
        let track = RECT {
            left: area.right - track_w - scale(2, dpi),
            top: area.top + scale(2, dpi),
            right: area.right - scale(2, dpi),
            bottom: area.bottom - scale(2, dpi),
        };
        Self::draw_rounded_box(hdc, track, COL_CARD_INNER, COL_CARD_INNER, track_w);
        let track_h = (track.bottom - track.top).max(1);
        let max_scroll = (total_items as i32 - visible_rows).max(1);
        let thumb_h = ((track_h as f32 * visible_rows as f32) / total_items as f32)
            .max(scale(22, dpi) as f32) as i32;
        let usable = (track_h - thumb_h).max(0);
        let thumb_top = track.top + ((usable as f32 * scroll as f32) / max_scroll as f32) as i32;
        let thumb = RECT {
            left: track.left,
            top: thumb_top,
            right: track.right,
            bottom: (thumb_top + thumb_h).min(track.bottom),
        };
        Self::draw_rounded_box(hdc, thumb, COL_SLATE, COL_SLATE, track_w);
    }

    fn paint(&mut self, hdc: HDC, client_w: i32, client_h: i32) {
        let snap = self.controller.snapshot();
        self.sync_logs(&snap);
        self.hit_regions.clear();
        self.tooltip_regions.clear();
        let dpi = self.dpi;
        let m = scale(16, dpi);
        let gap = scale(10, dpi);
        let radius = scale(10, dpi);

        // Fond global
        unsafe {
            let bg_brush = CreateSolidBrush(COL_BG);
            let full = RECT {
                left: 0,
                top: 0,
                right: client_w,
                bottom: client_h,
            };
            FillRect(hdc, &full, bg_brush);
            DeleteObject(bg_brush);
        }

        // 1. Header
        let header_top = scale(12, dpi);
        let header_h = scale(48, dpi);
        Self::draw_text_in(
            hdc,
            "DFWOptimizer",
            RECT {
                left: m,
                top: header_top,
                right: m + scale(210, dpi),
                bottom: header_top + scale(26, dpi),
            },
            COL_TEXT,
            self.font_title,
            DT_LEFT,
        );
        Self::draw_text_in(
            hdc,
            &format!("Détection : {}", snap.detected_game),
            RECT {
                left: m,
                top: header_top + scale(26, dpi),
                right: client_w - m - scale(320, dpi),
                bottom: header_top + header_h,
            },
            COL_TEXT_MUTED,
            self.font_small,
            DT_LEFT,
        );

        let elev_w = scale(120, dpi);
        let badge_h = scale(26, dpi);
        let elev_r = RECT {
            left: client_w - m - elev_w,
            top: header_top + scale(9, dpi),
            right: client_w - m,
            bottom: header_top + scale(9, dpi) + badge_h,
        };
        let (elev_text, elev_fg, elev_bg) = if snap.elevated {
            ("Admin ✓", COL_GREEN, COL_GREEN_BG)
        } else {
            ("Non-Admin ⚠", COL_AMBER, COL_AMBER_BG)
        };
        Self::draw_rounded_box(hdc, elev_r, elev_bg, elev_fg, badge_h);
        Self::draw_text_in(hdc, elev_text, elev_r, elev_fg, self.font_small_bold, DT_CENTER);
        self.add_tooltip(
            elev_r,
            "badge_elev",
            if snap.elevated { "Privilèges Administrateur" } else { "Mode Non-Administrateur" },
            if snap.elevated {
                "Requis pour le nettoyeur RAM noyau, l'arrêt temporaire des services et le plan d'alimentation."
            } else {
                "Cliquez sur « Relancer en Admin » pour activer le nettoyeur RAM, les services et le plan Performances élevées."
            },
        );

        let pill_w = scale(172, dpi);
        let pill_r = RECT {
            left: elev_r.left - scale(10, dpi) - pill_w,
            top: elev_r.top,
            right: elev_r.left - scale(10, dpi),
            bottom: elev_r.bottom,
        };
        let (pill_text, pill_fg, pill_bg) = if snap.active {
            ("●  Mode Jeu ACTIF", COL_GREEN, COL_GREEN_BG)
        } else if snap.watching {
            ("●  Surveillance active", COL_BLUE, COL_BLUE_BG)
        } else {
            ("○  En pause", COL_TEXT_MUTED, COL_BTN)
        };
        Self::draw_rounded_box(hdc, pill_r, pill_bg, pill_fg, badge_h);
        Self::draw_text_in(hdc, pill_text, pill_r, pill_fg, self.font_small_bold, DT_CENTER);
        self.add_tooltip(
            pill_r,
            "badge_status",
            "État de DFWOptimizer",
            "Vert : mode jeu appliqué. Bleu : détection passive Steam + watch_processes active. Gris : surveillance en pause.",
        );

        // 2. Cartes de télémétrie (RAM, CPU, VRAM)
        let cards_top = header_top + header_h + scale(8, dpi);
        let cards_h = scale(82, dpi);
        let card_w = (client_w - 2 * m - 2 * gap) / 3;

        let ram_ratio = if snap.metrics.ram_total_mb > 0 {
            snap.metrics.ram_used_mb as f32 / snap.metrics.ram_total_mb as f32
        } else {
            0.0
        };
        let ram_sub = match snap.ram_freed_mb() {
            Some(freed) if freed > 0 => {
                format!(
                    "{} Mo libres  •  +{freed} Mo libérés",
                    snap.metrics.ram_free_mb
                )
            }
            _ => format!("{} Mo libres", snap.metrics.ram_free_mb),
        };
        let ram_val = if snap.metrics.ram_total_mb > 0 {
            format!(
                "{} / {} Mo ({}%)",
                snap.metrics.ram_used_mb, snap.metrics.ram_total_mb, snap.metrics.ram_load_percent
            )
        } else {
            "N/A".to_string()
        };
        let ram_card_r = RECT {
            left: m,
            top: cards_top,
            right: m + card_w,
            bottom: cards_top + cards_h,
        };
        self.draw_metric_card(
            hdc,
            ram_card_r,
            "RAM UTILISÉE",
            &ram_val,
            &ram_sub,
            ram_ratio,
            COL_BLUE,
            radius,
        );
        self.add_tooltip(
            ram_card_r,
            "card_ram",
            "Mémoire physique & virtuelle",
            format!(
                "Physique : {} Mo libres sur {} Mo ({}% utilisée).\nVirtuelle (pagefile) : {} / {} Mo utilisés ({} Mo libres).",
                snap.metrics.ram_free_mb,
                snap.metrics.ram_total_mb,
                snap.metrics.ram_load_percent,
                snap.metrics.virtual_used_mb,
                snap.metrics.virtual_total_mb,
                snap.metrics.virtual_free_mb
            ),
        );

        let cpu_val = format!("{:.1} %", snap.metrics.cpu_percent);
        let cpu_sub = format!("État debounce : {}", snap.debounce_state);
        let cpu_card_r = RECT {
            left: m + card_w + gap,
            top: cards_top,
            right: m + 2 * card_w + gap,
            bottom: cards_top + cards_h,
        };
        self.draw_metric_card(
            hdc,
            cpu_card_r,
            "CPU GLOBAL",
            &cpu_val,
            &cpu_sub,
            (snap.metrics.cpu_percent / 100.0) as f32,
            if snap.metrics.cpu_percent > 80.0 {
                COL_AMBER
            } else {
                COL_GREEN
            },
            radius,
        );
        self.add_tooltip(
            cpu_card_r,
            "card_cpu",
            "Processeur & machine à états",
            format!(
                "Charge CPU totale mesurée passivement (GetSystemTimes).\nÉtat anti-rebond : {} (évite les bascules sur un pic bref).",
                snap.debounce_state
            ),
        );

        let vram_val = snap
            .metrics
            .vram_used_mb
            .map(|v| format!("{v} Mo"))
            .unwrap_or_else(|| "N/A".to_string());
        let vram_sub = format!("Source : {}", snap.metrics.vram_source);
        let vram_card_r = RECT {
            left: m + 2 * (card_w + gap),
            top: cards_top,
            right: client_w - m,
            bottom: cards_top + cards_h,
        };
        self.draw_metric_card(
            hdc,
            vram_card_r,
            "VRAM DÉDIÉE",
            &vram_val,
            &vram_sub,
            0.0,
            COL_BLUE,
            radius,
        );
        self.add_tooltip(
            vram_card_r,
            "card_vram",
            "Mémoire vidéo GPU",
            "VRAM dédiée utilisée lue passivement via les compteurs Windows PDH (repli nvidia-smi).",
        );

        // 3. Barre de boutons d'action (adaptative)
        let btn_top = cards_top + cards_h + scale(10, dpi);
        let btn_h = scale(32, dpi);
        let btn_gap = scale(8, dpi);
        let mut bx = m;
        let clean_btn_lbl = if snap.memory_clean_in_progress {
            "Nettoyage..."
        } else {
            "Nettoyer RAM"
        };
        let mut buttons: Vec<(&str, HitTarget, COLORREF, COLORREF, i32, &str, &str)> = vec![
            (
                if snap.watching {
                    "Surveillance : ON"
                } else {
                    "Surveillance : OFF"
                },
                HitTarget::ToggleWatch,
                if snap.watching { COL_BLUE_BG } else { COL_BTN },
                if snap.watching { COL_BLUE } else { COL_BORDER },
                130,
                "Surveillance automatique",
                "Détecte passivement les jeux Steam et watch_processes. Active puis restaure automatiquement l'état du PC.",
            ),
            (
                "Activer",
                HitTarget::Activate,
                COL_GREEN_BG,
                COL_GREEN,
                74,
                "Activer le mode jeu",
                "Ferme proprement les apps armées, arrête les services cochés, bascule le plan d'alimentation et nettoie la RAM.",
            ),
            (
                "Restaurer",
                HitTarget::Restore,
                COL_BTN,
                COL_BORDER,
                82,
                "Restaurer l'état précédent",
                "Relance les services arrêtés, rétablit le plan d'alimentation d'origine et réouvre les apps autorisées depuis state.json.",
            ),
            (
                clean_btn_lbl,
                HitTarget::CleanMemoryNow,
                COL_BLUE_BG,
                COL_BLUE,
                108,
                "Nettoyer la RAM maintenant",
                "Exécute immédiatement le nettoyage sur les zones mémoire cochées dans l'onglet « Nettoyeur RAM ». Raccourci global : Ctrl+Shift+M.",
            ),
            (
                "Dry-Run",
                HitTarget::DryRun,
                COL_BTN,
                COL_BORDER,
                72,
                "Simulation sans risque",
                "Affiche dans le journal les apps, services, zones RAM et plan d'alimentation qui seraient touchés, sans rien modifier.",
            ),
            (
                "config.json",
                HitTarget::OpenConfig,
                COL_BTN,
                COL_BORDER,
                90,
                "Ouvrir la configuration",
                "Ouvre le fichier config.json dans votre éditeur par défaut pour inspecter ou éditer tous les paramètres.",
            ),
            (
                "Recharger",
                HitTarget::ReloadConfig,
                COL_BTN,
                COL_BORDER,
                84,
                "Recharger config.json",
                "Relit config.json depuis le disque et met immédiatement à jour la liste d'apps, la whitelist et les options mémoire.",
            ),
        ];
        if !snap.elevated {
            buttons.push((
                "Relancer en Admin",
                HitTarget::RelaunchAdmin,
                COL_AMBER_BG,
                COL_AMBER,
                128,
                "Relancer en Administrateur",
                "Redémarre DFWOptimizer avec élévation UAC pour activer le nettoyeur RAM, les services Windows et le plan d'alimentation.",
            ));
        }
        for (idx, (label, target, bg, border, width_px, tip_title, tip_body)) in
            buttons.into_iter().enumerate()
        {
            let bw = scale(width_px, dpi);
            let r = RECT {
                left: bx,
                top: btn_top,
                right: (bx + bw).min(client_w - m),
                bottom: btn_top + btn_h,
            };
            if r.right > r.left + scale(20, dpi) {
                self.draw_pill_button(hdc, r, label, target, bg, border, COL_TEXT, self.font_ui_bold);
                self.add_tooltip(r, format!("top_btn_{idx}"), tip_title, tip_body);
            }
            bx += bw + btn_gap;
        }

        // 4. Carte centrale à 5 onglets
        let log_h = scale(116, dpi).max(80);
        let tab_bar_top = btn_top + btn_h + scale(10, dpi);
        let tab_h = scale(30, dpi);
        let panel_top = tab_bar_top + tab_h + scale(6, dpi);
        let panel_bottom = client_h - m - log_h - scale(10, dpi);
        let panel_r = RECT {
            left: m,
            top: panel_top,
            right: client_w - m,
            bottom: panel_bottom,
        };

        let tabs = [
            (
                Tab::Analyzer,
                "Analyse apps".to_string(),
                112,
                "Analyse temps réel",
                "Inspecte passivement (zéro OpenProcess) la RAM, le CPU et le GPU/VRAM par application avec ordre figé.",
            ),
            (
                Tab::KillList,
                format!("Apps à fermer ({})", snap.config.kill_processes.len()),
                134,
                "Applications à fermer",
                "Gère les applis fermées pendant un jeu, le mode Doux/Force et la relance automatique individuelle ou globale.",
            ),
            (
                Tab::MemoryCleaner,
                "Nettoyeur RAM".to_string(),
                114,
                "Nettoyeur RAM natif (Rust)",
                "Portage 100% Rust de Windows Memory Cleaner : 8 zones API Windows, nettoyage auto et raccourci Ctrl+Shift+M.",
            ),
            (
                Tab::DiskCleaner,
                "Nettoyeur Disque".to_string(),
                124,
                "Nettoyeur Disque (Winapp2)",
                "Portage 100% Rust de FluentCleaner : scan/nettoyage Winapp2.ini + COM Windows Disk Cleanup (Storage).",
            ),
            (
                Tab::Network,
                "Réseau & Ping".to_string(),
                116,
                "Réseau & Ping (Rust)",
                "Portage 100% Rust d'AetherRoute V7 et NGXSMK : ICMP natif, DNS, Nagle, MMCSS, QoS DSCP 46, Split Route et relais TLS.",
            ),
            (
                Tab::Whitelist,
                format!("Whitelist ({})", snap.config.whitelist_processes.len()),
                104,
                "Liste blanche personnelle",
                "Applications explicitement protégées contre la fermeture et contre le nettoyage du Working Set.",
            ),
            (
                Tab::Services,
                "Services & Alim.".to_string(),
                120,
                "Services & alimentation",
                "Services Windows arrêtés temporairement (StartType intact) et bascule vers Performances élevées.",
            ),
        ];
        let mut tx = m;
        for (tab, label, w_px, tip_title, tip_body) in tabs {
            let tw = scale(w_px, dpi);
            let r = RECT {
                left: tx,
                top: tab_bar_top,
                right: tx + tw,
                bottom: tab_bar_top + tab_h,
            };
            let is_active = self.active_tab == tab;
            self.draw_pill_button(
                hdc,
                r,
                &label,
                HitTarget::SelectTab(tab),
                if is_active { COL_BLUE_BG } else { COL_CARD },
                if is_active { COL_BLUE } else { COL_BORDER },
                if is_active { COL_TEXT } else { COL_TEXT_MUTED },
                self.font_ui_bold,
            );
            self.add_tooltip(r, format!("tab_{}", Self::tab_index(tab)), tip_title, tip_body);
            tx += tw + scale(6, dpi);
        }

        Self::draw_rounded_box(hdc, panel_r, COL_CARD, COL_BORDER, radius);

        match self.active_tab {
            Tab::Analyzer => self.paint_analyzer_tab(hdc, &snap, panel_r),
            Tab::KillList => self.paint_kill_list_tab(hdc, &snap, panel_r),
            Tab::MemoryCleaner => self.paint_memory_cleaner_tab(hdc, &snap, panel_r),
            Tab::DiskCleaner => self.paint_disk_cleaner_tab(hdc, &snap, panel_r),
            Tab::Network => self.paint_network_tab(hdc, &snap, panel_r),
            Tab::Whitelist => self.paint_whitelist_tab(hdc, &snap, panel_r),
            Tab::Services => self.paint_services_tab(hdc, &snap, panel_r),
        }

        // 5. Cadre du journal d'activité (EDIT enfant)
        let log_card = RECT {
            left: m,
            top: client_h - m - log_h,
            right: client_w - m,
            bottom: client_h - m,
        };
        Self::draw_rounded_box(hdc, log_card, COL_CARD_INNER, COL_BORDER, radius);
        Self::draw_text_in(
            hdc,
            "Journal d'activité",
            RECT {
                left: log_card.left + scale(12, dpi),
                top: log_card.top + scale(2, dpi),
                right: log_card.right - scale(12, dpi),
                bottom: log_card.top + scale(24, dpi),
            },
            COL_TEXT_MUTED,
            self.font_small_bold,
            DT_LEFT,
        );

        // 6. Info-bulle au survol (rendue en dernier au-dessus de tout)
        self.paint_active_tooltip(hdc, client_w, client_h);
    }

    fn paint_analyzer_tab(&mut self, hdc: HDC, snap: &UiSnapshot, panel: RECT) {
        let dpi = self.dpi;
        let pad = scale(12, dpi);
        let toolbar_y = panel.top + scale(8, dpi);
        let ctrl_h = scale(24, dpi);

        // Filtres (3 modes)
        let mut x = panel.left + pad;
        for (mode, label, w_px, tip) in [
            (
                FilterMode::NonEssential,
                "Non essentielles",
                112,
                "Affiche les applications utilisateur susceptibles d'être fermées, les règles Kill et la whitelist.",
            ),
            (
                FilterMode::ArmedOnly,
                "Kill ON",
                64,
                "Affiche uniquement les applications actuellement armées pour être fermées au lancement d'un jeu.",
            ),
            (
                FilterMode::All,
                "Toutes",
                58,
                "Affiche tous les processus actifs du système, y compris les processus Windows protégés.",
            ),
        ] {
            let active = self.filter_mode == mode;
            let r = RECT {
                left: x,
                top: toolbar_y,
                right: x + scale(w_px, dpi),
                bottom: toolbar_y + ctrl_h,
            };
            self.draw_pill_button(
                hdc,
                r,
                label,
                HitTarget::SetFilter(mode),
                if active { COL_BLUE_BG } else { COL_CARD_INNER },
                if active { COL_BLUE } else { COL_BORDER },
                if active { COL_TEXT } else { COL_TEXT_MUTED },
                self.font_small_bold,
            );
            self.add_tooltip(r, format!("filter_{label}"), format!("Filtre : {label}"), tip);
            x += scale(w_px + 5, dpi);
        }

        // Tri (clic réordonne une fois puis fige l'ordre)
        x += scale(8, dpi);
        Self::draw_text_in(
            hdc,
            "Tri :",
            RECT {
                left: x,
                top: toolbar_y,
                right: x + scale(26, dpi),
                bottom: toolbar_y + ctrl_h,
            },
            COL_TEXT_MUTED,
            self.font_small,
            DT_LEFT,
        );
        x += scale(26, dpi);
        for (mode, label, w_px, tip) in [
            (SortMode::Impact, "Impact", 54, "Trie par score combiné RAM + VRAM + CPU + GPU puis fige l'ordre."),
            (SortMode::Ram, "RAM", 42, "Trie par mémoire RAM utilisée décroissante puis fige l'ordre."),
            (SortMode::Cpu, "CPU", 40, "Trie par utilisation CPU décroissante puis fige l'ordre."),
            (SortMode::Gpu, "GPU", 40, "Trie par VRAM / charge GPU décroissante puis fige l'ordre."),
            (SortMode::Name, "Nom", 42, "Trie par nom alphabétique."),
        ] {
            let active = self.sort_mode == mode;
            let r = RECT {
                left: x,
                top: toolbar_y,
                right: x + scale(w_px, dpi),
                bottom: toolbar_y + ctrl_h,
            };
            self.draw_pill_button(
                hdc,
                r,
                label,
                HitTarget::SetSort(mode),
                if active { COL_GREEN_BG } else { COL_CARD_INNER },
                if active { COL_GREEN } else { COL_BORDER },
                if active { COL_TEXT } else { COL_TEXT_MUTED },
                self.font_small_bold,
            );
            self.add_tooltip(r, format!("sort_{label}"), format!("Trier par {label}"), tip);
            x += scale(w_px + 4, dpi);
        }

        // Bouton explicite Réordonner (à droite)
        let resort_w = scale(86, dpi);
        let resort_r = RECT {
            left: panel.right - pad - resort_w,
            top: toolbar_y,
            right: panel.right - pad,
            bottom: toolbar_y + ctrl_h,
        };
        self.draw_pill_button(
            hdc,
            resort_r,
            "Réordonner",
            HitTarget::ResortNow,
            COL_BTN,
            COL_BORDER,
            COL_TEXT,
            self.font_small_bold,
        );
        self.add_tooltip(
            resort_r,
            "resort_now",
            "Réordonner la liste",
            "Applique immédiatement le tri actif et retire les applications qui ne tournent plus.",
        );

        let stoppable_count = snap.analyzed_apps.iter().filter(|a| a.stoppable).count();
        if resort_r.left > x + scale(90, dpi) {
            Self::draw_text_in(
                hdc,
                &format!("{stoppable_count} non ess. • ordre figé"),
                RECT {
                    left: x + scale(6, dpi),
                    top: toolbar_y,
                    right: resort_r.left - scale(8, dpi),
                    bottom: toolbar_y + ctrl_h,
                },
                COL_TEXT_MUTED,
                self.font_small,
                DT_RIGHT,
            );
        }

        // En-tête de tableau
        let col_hdr_top = toolbar_y + ctrl_h + scale(8, dpi);
        let col_hdr_h = scale(20, dpi);
        let inner_left = panel.left + pad;
        let inner_right = panel.right - pad - scale(8, dpi);
        let actions_w = scale(156, dpi);
        let status_w = scale(104, dpi);
        let gpu_w = scale(108, dpi);
        let cpu_w = scale(58, dpi);
        let ram_w = scale(72, dpi);
        let col_actions = inner_right - actions_w;
        let col_status = col_actions - status_w;
        let col_gpu = col_status - gpu_w;
        let col_cpu = col_gpu - cpu_w;
        let col_ram = col_cpu - ram_w;

        for (label, l, r, align) in [
            ("Application (nom lisible • rôle • processus)", inner_left + scale(6, dpi), col_ram, DT_LEFT),
            ("RAM", col_ram, col_cpu, DT_RIGHT),
            ("CPU", col_cpu, col_gpu, DT_RIGHT),
            ("GPU / VRAM", col_gpu, col_status, DT_RIGHT),
            ("Statut", col_status, col_actions, DT_CENTER),
            ("Actions", col_actions, inner_right, DT_CENTER),
        ] {
            Self::draw_text_in(
                hdc,
                label,
                RECT {
                    left: l,
                    top: col_hdr_top,
                    right: r - scale(4, dpi),
                    bottom: col_hdr_top + col_hdr_h,
                },
                COL_TEXT_MUTED,
                self.font_small_bold,
                align,
            );
        }

        // Ordre figé : les lignes ne sautent jamais pendant la sélection !
        let force_resort = self.pending_resort;
        self.pending_resort = false;
        let items = analyzer::apply_stable_order(
            &mut self.pinned_order,
            &snap.analyzed_apps,
            self.filter_mode,
            self.sort_mode,
            force_resort,
            self.hover_in_list,
            &self.last_displayed_apps,
        );
        self.last_displayed_apps = items.clone();

        self.list_rect = RECT {
            left: inner_left,
            top: col_hdr_top + col_hdr_h + scale(2, dpi),
            right: panel.right - pad,
            bottom: panel.bottom - scale(8, dpi),
        };
        let row_h = scale(38, dpi);
        let visible_rows = ((self.list_rect.bottom - self.list_rect.top) / row_h).max(1);
        let max_scroll = (items.len() as i32 - visible_rows).max(0);
        let scroll = self.tab_scroll[0].clamp(0, max_scroll);
        self.tab_scroll[0] = scroll;

        if items.is_empty() {
            let empty_msg = match self.filter_mode {
                FilterMode::ArmedOnly => "Aucune application armée (Kill ON) pour le moment.",
                _ => "Collecte des compteurs RAM / CPU / GPU en cours...",
            };
            Self::draw_text_in(
                hdc,
                empty_msg,
                self.list_rect,
                COL_TEXT_MUTED,
                self.font_ui,
                DT_CENTER,
            );
            return;
        }

        for (offset, idx) in (scroll as usize..items.len()).enumerate() {
            let ry = self.list_rect.top + offset as i32 * row_h;
            if ry + row_h > self.list_rect.bottom + scale(2, dpi) {
                break;
            }
            let app = &items[idx];
            let row_r = RECT {
                left: inner_left,
                top: ry + scale(2, dpi),
                right: inner_right,
                bottom: ry + row_h - scale(2, dpi),
            };
            let is_protected = matches!(app.status, AppStopStatus::Protected(_));
            Self::draw_rounded_box(
                hdc,
                row_r,
                COL_CARD_INNER,
                if is_protected { COL_BORDER_BLOCKED } else { COL_BORDER },
                scale(5, dpi),
            );
            let row_tip_body = match app.status {
                AppStopStatus::Protected(reason) => format!(
                    "Processus : {} ({} instance(s))\nProtégé : {reason}.",
                    app.name, app.instance_count
                ),
                AppStopStatus::KillEnabled => format!(
                    "Processus : {} ({} instance(s))\nArmée : sera fermée automatiquement pendant un jeu.",
                    app.name, app.instance_count
                ),
                AppStopStatus::Whitelisted => format!(
                    "Processus : {} ({} instance(s))\nProtégée par votre whitelist (fermeture et nettoyage Working Set ignorés).",
                    app.name, app.instance_count
                ),
                _ => format!(
                    "Processus : {} ({} instance(s))\nRôle : {}. RAM {} Mo · CPU {:.1}% · VRAM {} Mo.",
                    app.name, app.instance_count, app.app_role, app.ram_mb, app.cpu_percent, app.vram_mb
                ),
            };
            self.add_tooltip(
                row_r,
                format!("an_row_{}", app.normalized_name),
                app.display_name.clone(),
                row_tip_body,
            );

            // Identification lisible sur 2 lignes : Nom convivial + (Rôle · process.exe (N))
            let mid_y = row_r.top + (row_r.bottom - row_r.top) / 2;
            let title_text = if app.instance_count > 1 {
                format!("{}  ({})", app.display_name, app.instance_count)
            } else {
                app.display_name.clone()
            };
            let subtitle_text = match &app.window_title {
                Some(t) if !t.eq_ignore_ascii_case(&app.display_name) => {
                    format!("{}  ·  {}  ·  {t}", app.app_role, app.name)
                }
                _ => format!("{}  ·  {}", app.app_role, app.name),
            };
            Self::draw_text_in(
                hdc,
                &title_text,
                RECT {
                    left: inner_left + scale(8, dpi),
                    top: row_r.top + scale(2, dpi),
                    right: col_ram - scale(4, dpi),
                    bottom: mid_y + scale(1, dpi),
                },
                COL_TEXT,
                self.font_ui_bold,
                DT_LEFT,
            );
            Self::draw_text_in(
                hdc,
                &subtitle_text,
                RECT {
                    left: inner_left + scale(8, dpi),
                    top: mid_y - scale(1, dpi),
                    right: col_ram - scale(4, dpi),
                    bottom: row_r.bottom - scale(2, dpi),
                },
                COL_TEXT_MUTED,
                self.font_small,
                DT_LEFT,
            );

            Self::draw_text_in(
                hdc,
                &format!("{} Mo", app.ram_mb),
                RECT {
                    left: col_ram,
                    top: row_r.top,
                    right: col_cpu - scale(6, dpi),
                    bottom: row_r.bottom,
                },
                COL_TEXT,
                self.font_small,
                DT_RIGHT,
            );
            Self::draw_text_in(
                hdc,
                &format!("{:.1}%", app.cpu_percent),
                RECT {
                    left: col_cpu,
                    top: row_r.top,
                    right: col_gpu - scale(6, dpi),
                    bottom: row_r.bottom,
                },
                if app.cpu_percent >= 5.0 { COL_AMBER } else { COL_TEXT_MUTED },
                self.font_small,
                DT_RIGHT,
            );
            let gpu_str = if app.vram_mb > 0 || app.gpu_percent >= 0.1 {
                format!("{:.0}% / {} Mo", app.gpu_percent, app.vram_mb)
            } else {
                "-".to_string()
            };
            Self::draw_text_in(
                hdc,
                &gpu_str,
                RECT {
                    left: col_gpu,
                    top: row_r.top,
                    right: col_status - scale(6, dpi),
                    bottom: row_r.bottom,
                },
                if app.vram_mb >= 40 || app.gpu_percent >= 2.0 {
                    COL_BLUE
                } else {
                    COL_TEXT_MUTED
                },
                self.font_small,
                DT_RIGHT,
            );

            let (st_fg, st_bg) = match app.status {
                AppStopStatus::KillEnabled => (COL_GREEN, COL_GREEN_BG),
                AppStopStatus::KillDisabled => (COL_TEXT_MUTED, COL_BTN),
                AppStopStatus::Whitelisted => (COL_BLUE, COL_BLUE_BG),
                AppStopStatus::StoppableCandidate => (COL_AMBER, COL_AMBER_BG),
                AppStopStatus::Protected(_) => (COL_RED, COL_RED_BG),
                AppStopStatus::BackgroundOther => (COL_TEXT_MUTED, COL_CARD),
            };
            let st_r = RECT {
                left: col_status + scale(5, dpi),
                top: row_r.top + scale(6, dpi),
                right: col_actions - scale(5, dpi),
                bottom: row_r.bottom - scale(6, dpi),
            };
            Self::draw_rounded_box(hdc, st_r, st_bg, st_fg, scale(5, dpi));
            Self::draw_text_in(
                hdc,
                app.status.short_label(),
                st_r,
                st_fg,
                self.font_small_bold,
                DT_CENTER,
            );

            // Boutons d'action par ligne
            if !is_protected {
                let btn_y1 = row_r.top + scale(6, dpi);
                let btn_y2 = row_r.bottom - scale(6, dpi);
                let wl_is_on = matches!(app.status, AppStopStatus::Whitelisted);
                if wl_is_on {
                    let r_rm = RECT {
                        left: col_actions + scale(5, dpi),
                        top: btn_y1,
                        right: inner_right - scale(5, dpi),
                        bottom: btn_y2,
                    };
                    self.draw_pill_button(
                        hdc,
                        r_rm,
                        "Retirer WL",
                        HitTarget::RemoveWhitelist(app.name.clone()),
                        COL_BLUE_BG,
                        COL_BLUE,
                        COL_TEXT,
                        self.font_small_bold,
                    );
                    self.add_tooltip(
                        r_rm,
                        format!("an_rmwl_{}", app.normalized_name),
                        "Retirer de la whitelist",
                        "Autorise à nouveau cette application à être ajoutée à la liste de fermeture ou nettoyée.",
                    );
                } else {
                    let kill_is_on = matches!(app.status, AppStopStatus::KillEnabled);
                    let r_kill = RECT {
                        left: col_actions + scale(5, dpi),
                        top: btn_y1,
                        right: col_actions + scale(76, dpi),
                        bottom: btn_y2,
                    };
                    self.draw_pill_button(
                        hdc,
                        r_kill,
                        if kill_is_on { "Kill ON" } else { "+ Kill" },
                        HitTarget::ToggleKillByName {
                            name: app.name.clone(),
                            category: app.suggested_category,
                        },
                        if kill_is_on { COL_GREEN_BG } else { COL_BTN },
                        if kill_is_on { COL_GREEN } else { COL_BORDER },
                        COL_TEXT,
                        self.font_small_bold,
                    );
                    self.add_tooltip(
                        r_kill,
                        format!("an_kill_{}", app.normalized_name),
                        if kill_is_on { "Désactiver la fermeture" } else { "Fermer pendant le jeu" },
                        "Ajoute ou active cette application dans « Apps à fermer ». Les applis tray connues (Spotify, Discord…) utilisent le mode Force par défaut.",
                    );
                    let r_wl = RECT {
                        left: col_actions + scale(82, dpi),
                        top: btn_y1,
                        right: inner_right - scale(5, dpi),
                        bottom: btn_y2,
                    };
                    self.draw_pill_button(
                        hdc,
                        r_wl,
                        "+ WL",
                        HitTarget::AddWhitelist(app.name.clone()),
                        COL_BTN,
                        COL_BLUE,
                        COL_BLUE,
                        self.font_small_bold,
                    );
                    self.add_tooltip(
                        r_wl,
                        format!("an_wl_{}", app.normalized_name),
                        "Protéger (Whitelist)",
                        "Empêche la fermeture de cette application ET la protège du nettoyage Working Set.",
                    );
                }
            }
        }

        self.draw_scrollbar(hdc, self.list_rect, items.len(), visible_rows, scroll);
    }

    fn paint_kill_list_tab(&mut self, hdc: HDC, snap: &UiSnapshot, panel: RECT) {
        let dpi = self.dpi;
        let pad = scale(12, dpi);
        let hdr_y = panel.top + scale(8, dpi);
        let hdr_h = scale(28, dpi);

        // Compteur des apps bureau éligibles et armées pour la relance
        let eligible_rules: Vec<&crate::config::ProcessRule> = snap
            .config
            .kill_processes
            .iter()
            .filter(|r| {
                !safety::is_os_auto_respawn_helper(&r.name)
                    && !safety::is_non_relaunchable_console_or_helper(&r.name)
            })
            .collect();
        let eligible_count = eligible_rules.len();
        let armed_count = eligible_rules.iter().filter(|r| r.relaunch_on_exit).count();

        // Interrupteur global de relance automatique à la fin du jeu
        let auto_r = RECT {
            left: panel.left + pad,
            top: hdr_y,
            right: panel.left + pad + scale(286, dpi),
            bottom: hdr_y + hdr_h,
        };
        let auto_fill = if self.hover_target == Some(HitTarget::AutoRelaunchToggle) {
            COL_BTN
        } else {
            COL_CARD_INNER
        };
        Self::draw_rounded_box(
            hdc,
            auto_r,
            auto_fill,
            if snap.config.relaunch_all_closed_apps {
                COL_GREEN
            } else {
                COL_BORDER
            },
            scale(6, dpi),
        );
        let auto_sw = Self::draw_toggle_switch(
            hdc,
            auto_r.left + scale(8, dpi),
            auto_r.top + (hdr_h - scale(18, dpi)) / 2,
            dpi,
            snap.config.relaunch_all_closed_apps,
        );
        Self::draw_text_in(
            hdc,
            &format!("Relancer auto à la fin ({armed_count}/{eligible_count})"),
            RECT {
                left: auto_sw.right + scale(10, dpi),
                top: auto_r.top,
                right: auto_r.right - scale(8, dpi),
                bottom: auto_r.bottom,
            },
            COL_TEXT,
            self.font_small_bold,
            DT_LEFT,
        );
        self.hit_regions.push(HitRegion {
            rect: auto_r,
            target: HitTarget::AutoRelaunchToggle,
        });
        self.add_tooltip(
            auto_r,
            "kl_master_relaunch",
            "Interrupteur global de relance",
            "Si désactivé, AUCUNE application fermée ne sera relancée à la fin du jeu. Si activé, les applications marquées « Relance ✓ » seront relancées (en mode non-Admin normal, compatible Store/MSIX et Squirrel).",
        );

        let all_on_r = RECT {
            left: auto_r.right + scale(8, dpi),
            top: hdr_y + scale(1, dpi),
            right: auto_r.right + scale(88, dpi),
            bottom: hdr_y + hdr_h - scale(1, dpi),
        };
        self.draw_pill_button(
            hdc,
            all_on_r,
            "Toutes ✓",
            HitTarget::SetAllRelaunch(true),
            COL_GREEN_BG,
            COL_GREEN,
            COL_GREEN,
            self.font_small_bold,
        );
        self.add_tooltip(
            all_on_r,
            "kl_all_relaunch_on",
            "Activer la relance sur toutes les apps",
            "Active la relance automatique sur 100 % des applications de bureau (exclut consoles/helpers comme python.exe, Widgets, launchers).",
        );

        Self::draw_text_in(
            hdc,
            "ON/OFF • Doux/Force • Relance • Whitelist",
            RECT {
                left: all_on_r.right + scale(10, dpi),
                top: hdr_y,
                right: panel.right - pad,
                bottom: hdr_y + hdr_h,
            },
            COL_TEXT_MUTED,
            self.font_small,
            DT_RIGHT,
        );

        let inner_left = panel.left + pad;
        let inner_right = panel.right - pad - scale(8, dpi);
        self.list_rect = RECT {
            left: inner_left,
            top: hdr_y + hdr_h + scale(6, dpi),
            right: panel.right - pad,
            bottom: panel.bottom - scale(8, dpi),
        };
        let row_h = scale(36, dpi);
        let visible_rows = ((self.list_rect.bottom - self.list_rect.top) / row_h).max(1);
        let total = snap.config.kill_processes.len();
        let max_scroll = (total as i32 - visible_rows).max(0);
        let scroll = self.tab_scroll[1].clamp(0, max_scroll);
        self.tab_scroll[1] = scroll;

        for (offset, idx) in (scroll as usize..total).enumerate() {
            let ry = self.list_rect.top + offset as i32 * row_h;
            if ry + row_h > self.list_rect.bottom + scale(2, dpi) {
                break;
            }
            let rule = &snap.config.kill_processes[idx];
            let denied = safety::is_process_denied(&rule.name);
            let whitelisted =
                safety::is_whitelisted_process(&rule.name, &snap.config.whitelist_processes);
            let row_r = RECT {
                left: inner_left,
                top: ry + scale(2, dpi),
                right: inner_right,
                bottom: ry + row_h - scale(2, dpi),
            };
            Self::draw_rounded_box(
                hdc,
                row_r,
                COL_CARD_INNER,
                if denied {
                    COL_BORDER_BLOCKED
                } else if whitelisted {
                    COL_BLUE
                } else {
                    COL_BORDER
                },
                scale(6, dpi),
            );

            let sw = Self::draw_toggle_switch(
                hdc,
                row_r.left + scale(8, dpi),
                row_r.top + (row_r.bottom - row_r.top - scale(18, dpi)) / 2,
                dpi,
                rule.enabled && !denied && !whitelisted,
            );
            if !denied && !whitelisted {
                let sw_hit = RECT {
                    left: row_r.left,
                    top: row_r.top,
                    right: sw.right + scale(12, dpi),
                    bottom: row_r.bottom,
                };
                self.hit_regions.push(HitRegion {
                    rect: sw_hit,
                    target: HitTarget::ProcessToggle(idx),
                });
                self.add_tooltip(
                    sw_hit,
                    format!("kl_sw_{idx}"),
                    format!("Activer/désactiver {}", rule.name),
                    if rule.note.is_empty() {
                        "Active ou désactive la fermeture automatique de cette application pendant un jeu.".to_string()
                    } else {
                        rule.note.clone()
                    },
                );
            }

            let norm = safety::normalize_process_name(&rule.name);
            let friendly_label = match safety::friendly_app_info(&rule.name) {
                Some((fname, _)) => format!("{fname}  ({})", rule.name),
                None => rule.name.clone(),
            };
            let live_badge = snap
                .analyzed_apps
                .iter()
                .find(|a| a.normalized_name == norm)
                .map(|a| {
                    if a.vram_mb > 0 {
                        format!("{} Mo RAM • {} Mo VRAM", a.ram_mb, a.vram_mb)
                    } else {
                        format!("{} Mo RAM", a.ram_mb)
                    }
                })
                .unwrap_or_else(|| "inactif".to_string());

            let right_controls_x = row_r.right - scale(286, dpi);
            Self::draw_text_in(
                hdc,
                &friendly_label,
                RECT {
                    left: sw.right + scale(10, dpi),
                    top: row_r.top,
                    right: right_controls_x - scale(140, dpi),
                    bottom: row_r.bottom,
                },
                COL_TEXT,
                self.font_ui_bold,
                DT_LEFT,
            );
            Self::draw_text_in(
                hdc,
                &live_badge,
                RECT {
                    left: right_controls_x - scale(140, dpi),
                    top: row_r.top,
                    right: right_controls_x - scale(8, dpi),
                    bottom: row_r.bottom,
                },
                if denied {
                    COL_AMBER
                } else if whitelisted {
                    COL_BLUE
                } else {
                    COL_TEXT_MUTED
                },
                self.font_small,
                DT_RIGHT,
            );

            self.add_tooltip(
                row_r,
                format!("kl_row_{idx}"),
                friendly_label.clone(),
                if rule.note.is_empty() {
                    format!("Règle de fermeture pour {} ({live_badge}).", rule.name)
                } else {
                    format!("{}\nÉtat actuel : {live_badge}", rule.note)
                },
            );

            // Badges / boutons à droite : Cat, Doux/Force, Relance, WL, Suppr
            let y1 = row_r.top + scale(4, dpi);
            let y2 = row_r.bottom - scale(4, dpi);
            let cat_r = RECT {
                left: right_controls_x,
                top: y1,
                right: right_controls_x + scale(42, dpi),
                bottom: y2,
            };
            Self::draw_rounded_box(hdc, cat_r, COL_CARD, COL_BORDER, scale(5, dpi));
            Self::draw_text_in(
                hdc,
                &rule.category.to_string().to_ascii_uppercase(),
                cat_r,
                COL_TEXT_MUTED,
                self.font_small_bold,
                DT_CENTER,
            );

            let fk_r = RECT {
                left: cat_r.right + scale(5, dpi),
                top: y1,
                right: cat_r.right + scale(58, dpi),
                bottom: y2,
            };
            self.draw_pill_button(
                hdc,
                fk_r,
                if rule.force_kill { "Force" } else { "Doux" },
                HitTarget::ForceKillToggle(idx),
                if rule.force_kill { COL_AMBER_BG } else { COL_BTN },
                if rule.force_kill { COL_AMBER } else { COL_BORDER },
                COL_TEXT,
                self.font_small_bold,
            );
            self.add_tooltip(
                fk_r,
                format!("kl_fk_{idx}"),
                if rule.force_kill { "Mode Force" } else { "Mode Doux" },
                if rule.force_kill {
                    "Envoie WM_CLOSE puis ferme tous les processus du groupe s'ils résistent (recommandé pour Spotify, Discord, Widgets)."
                } else {
                    "Envoie WM_CLOSE aux fenêtres visibles. Les apps qui se réduisent en tray (sans fenêtre visible) sont aussi fermées proprement ; les fenêtres actives restent ouvertes."
                },
            );

            let non_relaunchable = safety::is_non_relaunchable_console_or_helper(&rule.name);
            let will_relaunch = !non_relaunchable && optimizer::should_relaunch_rule(rule, &snap.config);
            let global_on = snap.config.relaunch_all_closed_apps;
            let rel_r = RECT {
                left: fk_r.right + scale(5, dpi),
                top: y1,
                right: fk_r.right + scale(72, dpi),
                bottom: y2,
            };
            if non_relaunchable {
                Self::draw_rounded_box(hdc, rel_r, COL_CARD, COL_BORDER, scale(5, dpi));
                Self::draw_text_in(
                    hdc,
                    "CLI/Helper",
                    rel_r,
                    COL_TEXT_MUTED,
                    self.font_small_bold,
                    DT_CENTER,
                );
                self.add_tooltip(
                    rel_r,
                    format!("kl_rel_{idx}"),
                    "Non relancé automatiquement",
                    "Exécutable console ou helper interne (ex. python.exe, lanceur intermédiaire, widget OS). La relance automatique est bloquée pour éviter une fenêtre console vide.",
                );
            } else {
                self.draw_pill_button(
                    hdc,
                    rel_r,
                    if will_relaunch {
                        "Relance ✓"
                    } else if rule.relaunch_on_exit && !global_on {
                        "Relance (OFF)"
                    } else {
                        "Relance"
                    },
                    HitTarget::RelaunchToggle(idx),
                    if will_relaunch { COL_GREEN_BG } else { COL_BTN },
                    if will_relaunch {
                        COL_GREEN
                    } else if rule.relaunch_on_exit && !global_on {
                        COL_AMBER
                    } else {
                        COL_BORDER
                    },
                    if will_relaunch {
                        COL_GREEN
                    } else if rule.relaunch_on_exit && !global_on {
                        COL_AMBER
                    } else {
                        COL_TEXT_MUTED
                    },
                    self.font_small_bold,
                );
                self.add_tooltip(
                    rel_r,
                    format!("kl_rel_{idx}"),
                    "Relance à la fermeture du jeu",
                    if !global_on {
                        "Attention : l'interrupteur global « Relancer auto » en haut est DÉSACTIVÉ, donc aucune app ne sera relancée tant qu'il est OFF."
                    } else if will_relaunch {
                        "Cette app sera relancée automatiquement (en mode normal non-Admin, compatible MSIX/Store et Squirrel) si elle a été fermée."
                    } else {
                        "Ne sera pas relancée à la fermeture du jeu."
                    },
                );
            }

            let wl_r = RECT {
                left: rel_r.right + scale(5, dpi),
                top: y1,
                right: rel_r.right + scale(54, dpi),
                bottom: y2,
            };
            if whitelisted {
                self.draw_pill_button(
                    hdc,
                    wl_r,
                    "WL ✓",
                    HitTarget::RemoveWhitelist(rule.name.clone()),
                    COL_BLUE_BG,
                    COL_BLUE,
                    COL_TEXT,
                    self.font_small_bold,
                );
                self.add_tooltip(
                    wl_r,
                    format!("kl_wl_{idx}"),
                    "En whitelist",
                    "Protégée contre la fermeture et le nettoyage Working Set. Cliquez pour retirer de la whitelist.",
                );
            } else {
                self.draw_pill_button(
                    hdc,
                    wl_r,
                    "+ WL",
                    HitTarget::AddWhitelist(rule.name.clone()),
                    COL_BTN,
                    COL_BLUE,
                    COL_BLUE,
                    self.font_small_bold,
                );
                self.add_tooltip(
                    wl_r,
                    format!("kl_wl_{idx}"),
                    "Protéger (Whitelist)",
                    "Ajoute à la whitelist personnelle et désactive la règle de fermeture.",
                );
            }

            let del_r = RECT {
                left: wl_r.right + scale(5, dpi),
                top: y1,
                right: row_r.right - scale(5, dpi),
                bottom: y2,
            };
            self.draw_pill_button(
                hdc,
                del_r,
                "✕",
                HitTarget::RemoveKillProcess(idx),
                COL_RED_BG,
                COL_RED,
                COL_TEXT,
                self.font_small_bold,
            );
            self.add_tooltip(
                del_r,
                format!("kl_del_{idx}"),
                "Supprimer la règle",
                "Retire définitivement cette application de la liste kill_processes dans config.json.",
            );
        }

        self.draw_scrollbar(hdc, self.list_rect, total, visible_rows, scroll);
    }

    fn paint_memory_cleaner_tab(&mut self, hdc: HDC, snap: &UiSnapshot, panel: RECT) {
        let dpi = self.dpi;
        let pad = scale(12, dpi);
        let gap = scale(10, dpi);
        let mc = &snap.config.memory_cleaner;

        // Bandeau supérieur : résumé RAM physique / virtuelle + dernier gain + bouton Nettoyer
        let top_h = scale(52, dpi);
        let top_r = RECT {
            left: panel.left + pad,
            top: panel.top + scale(10, dpi),
            right: panel.right - pad,
            bottom: panel.top + scale(10, dpi) + top_h,
        };
        Self::draw_rounded_box(hdc, top_r, COL_CARD_INNER, COL_BORDER, scale(8, dpi));

        let btn_w = scale(206, dpi);
        let btn_r = RECT {
            left: top_r.right - scale(10, dpi) - btn_w,
            top: top_r.top + scale(10, dpi),
            right: top_r.right - scale(10, dpi),
            bottom: top_r.bottom - scale(10, dpi),
        };
        let btn_lbl = if snap.memory_clean_in_progress {
            "Nettoyage en cours..."
        } else {
            "Nettoyer la RAM maintenant"
        };
        self.draw_pill_button(
            hdc,
            btn_r,
            btn_lbl,
            HitTarget::CleanMemoryNow,
            if snap.elevated { COL_GREEN_BG } else { COL_AMBER_BG },
            if snap.elevated { COL_GREEN } else { COL_AMBER },
            COL_TEXT,
            self.font_ui_bold,
        );
        self.add_tooltip(
            btn_r,
            "mc_run_now",
            "Lancer un nettoyage mémoire",
            if snap.elevated {
                "Nettoie immédiatement les zones cochées à gauche dans l'ordre optimal (pages modifiées avant Standby List). Raccourci : Ctrl+Shift+M."
            } else {
                "Privilèges administrateur requis ! Cliquez d'abord sur « Relancer en Admin » en haut."
            },
        );

        let phys_line = format!(
            "RAM physique : {} Mo libres / {} Mo ({}% chargée)   •   Virtuelle : {} Mo libres / {} Mo",
            snap.metrics.ram_free_mb,
            snap.metrics.ram_total_mb,
            snap.metrics.ram_load_percent,
            snap.metrics.virtual_free_mb,
            snap.metrics.virtual_total_mb
        );
        let last_line = match &snap.last_memory_clean {
            Some(rep) => format!("Dernier nettoyage : {}", rep.format_compact_summary()),
            None if !snap.elevated => {
                "Mode Non-Admin : relancez en administrateur pour activer le nettoyage noyau Windows.".to_string()
            }
            None => "Prêt (portage natif 100 % Rust de WinMemoryCleaner — raccourci Ctrl+Shift+M).".to_string(),
        };
        Self::draw_text_in(
            hdc,
            &phys_line,
            RECT {
                left: top_r.left + scale(12, dpi),
                top: top_r.top + scale(6, dpi),
                right: btn_r.left - scale(12, dpi),
                bottom: top_r.top + scale(26, dpi),
            },
            COL_TEXT,
            self.font_ui_bold,
            DT_LEFT,
        );
        Self::draw_text_in(
            hdc,
            &last_line,
            RECT {
                left: top_r.left + scale(12, dpi),
                top: top_r.top + scale(26, dpi),
                right: btn_r.left - scale(12, dpi),
                bottom: top_r.bottom - scale(6, dpi),
            },
            if snap.last_memory_clean.is_some() {
                COL_GREEN
            } else if !snap.elevated {
                COL_AMBER
            } else {
                COL_TEXT_MUTED
            },
            self.font_small,
            DT_LEFT,
        );

        // Corps 2 colonnes : gauche = 8 zones mémoire, droite = Automatisation & Exclusions
        let body_top = top_r.bottom + scale(10, dpi);
        let body_bottom = panel.bottom - scale(10, dpi);
        let inner_w = panel.right - panel.left - 2 * pad;
        let left_w = (inner_w * 52) / 100;
        let left_r = RECT {
            left: panel.left + pad,
            top: body_top,
            right: panel.left + pad + left_w,
            bottom: body_bottom,
        };
        let right_r = RECT {
            left: left_r.right + gap,
            top: body_top,
            right: panel.right - pad,
            bottom: body_bottom,
        };

        Self::draw_text_in(
            hdc,
            "Zones mémoire à nettoyer (survolez pour détails)",
            RECT {
                left: left_r.left + scale(4, dpi),
                top: left_r.top,
                right: left_r.right,
                bottom: left_r.top + scale(20, dpi),
            },
            COL_TEXT_MUTED,
            self.font_small_bold,
            DT_LEFT,
        );
        self.list_rect = RECT {
            left: left_r.left,
            top: left_r.top + scale(22, dpi),
            right: panel.right - pad,
            bottom: body_bottom,
        };

        let area_row_h = ((left_r.bottom - (left_r.top + scale(22, dpi))) / 8)
            .clamp(scale(26, dpi), scale(38, dpi));
        let mut ay = left_r.top + scale(22, dpi);
        for area in MemoryArea::ALL {
            let enabled = mc.areas.is_enabled(*area);
            let target = HitTarget::ToggleMemoryArea(*area);
            let row_r = RECT {
                left: left_r.left,
                top: ay + scale(1, dpi),
                right: left_r.right,
                bottom: ay + area_row_h - scale(2, dpi),
            };
            if row_r.bottom > body_bottom + scale(2, dpi) {
                break;
            }
            let fill = if self.hover_target.as_ref() == Some(&target) {
                COL_BTN
            } else {
                COL_CARD_INNER
            };
            let border = if enabled { COL_BLUE } else { COL_BORDER };
            Self::draw_rounded_box(hdc, row_r, fill, border, scale(6, dpi));
            let sw = Self::draw_toggle_switch(
                hdc,
                row_r.left + scale(8, dpi),
                row_r.top + (row_r.bottom - row_r.top - scale(18, dpi)) / 2,
                dpi,
                enabled,
            );
            Self::draw_text_in(
                hdc,
                area.label_fr(),
                RECT {
                    left: sw.right + scale(10, dpi),
                    top: row_r.top,
                    right: row_r.right - scale(8, dpi),
                    bottom: row_r.bottom,
                },
                if enabled { COL_TEXT } else { COL_TEXT_MUTED },
                self.font_small_bold,
                DT_LEFT,
            );
            self.hit_regions.push(HitRegion {
                rect: row_r,
                target,
            });
            self.add_tooltip(
                row_r,
                format!("mc_area_{}", area.cli_key()),
                area.label_fr(),
                area.description_fr(),
            );
            ay += area_row_h;
        }

        // Colonne droite : Automatisation & options
        Self::draw_text_in(
            hdc,
            "Automatisation & options",
            RECT {
                left: right_r.left + scale(4, dpi),
                top: right_r.top,
                right: right_r.right,
                bottom: right_r.top + scale(20, dpi),
            },
            COL_TEXT_MUTED,
            self.font_small_bold,
            DT_LEFT,
        );

        let opt_h = scale(26, dpi);
        let mut oy = right_r.top + scale(22, dpi);
        let toggles: [(bool, &str, HitTarget, &str, &str); 5] = [
            (
                mc.clean_on_game_start,
                "Nettoyer au lancement d'un jeu",
                HitTarget::ToggleCleanOnGameStart,
                "Nettoyage auto au lancement d'un jeu",
                "Purge automatiquement les zones RAM cochées à chaque lancement ou changement de jeu détecté (Steam, jeux PC connus, watch_processes, plein écran Direct3D).",
            ),
            (
                mc.clean_while_gaming,
                "Anti-stutter en jeu (Standby < 20%)",
                HitTarget::ToggleCleanWhileGaming,
                "Anti-stutter RAM pendant le jeu",
                "Pendant une partie, si la RAM libre passe sous 20 %, purge uniquement la Standby List / cache noyau (zéro OpenProcess, cooldown 3 min) sans toucher au jeu ni aux anti-cheats.",
            ),
            (
                mc.enable_hotkey,
                "Raccourci global Ctrl+Shift+M",
                HitTarget::ToggleMemoryHotkey,
                "Raccourci global",
                "Permet de lancer un nettoyage mémoire instantané depuis n'importe quelle application ou jeu (Ctrl+Shift+M).",
            ),
            (
                mc.show_notifications,
                "Notifications système après nettoyage",
                HitTarget::ToggleMemoryNotifications,
                "Notifications Windows",
                "Affiche une bulle discrète dans la zone de notification indiquant la quantité de RAM libérée.",
            ),
            (
                mc.protect_games_and_whitelist,
                "Protéger jeux & Whitelist (Working Set)",
                HitTarget::ToggleProtectGamesInCleaner,
                "Protection Working Set",
                "Exclut automatiquement les jeux détectés, les descendants de launchers, watch_processes, la whitelist et la denylist (anti-cheats, pilotes GPU, Defender).",
            ),
        ];

        for (idx, (enabled, label, target, tip_title, tip_body)) in toggles.into_iter().enumerate() {
            let row_r = RECT {
                left: right_r.left,
                top: oy + scale(1, dpi),
                right: right_r.right,
                bottom: oy + opt_h - scale(2, dpi),
            };
            let fill = if self.hover_target.as_ref() == Some(&target) {
                COL_BTN
            } else {
                COL_CARD_INNER
            };
            Self::draw_rounded_box(hdc, row_r, fill, COL_BORDER, scale(6, dpi));
            let sw = Self::draw_toggle_switch(
                hdc,
                row_r.left + scale(8, dpi),
                row_r.top + (row_r.bottom - row_r.top - scale(18, dpi)) / 2,
                dpi,
                enabled,
            );
            Self::draw_text_in(
                hdc,
                label,
                RECT {
                    left: sw.right + scale(10, dpi),
                    top: row_r.top,
                    right: row_r.right - scale(8, dpi),
                    bottom: row_r.bottom,
                },
                COL_TEXT,
                self.font_small,
                DT_LEFT,
            );
            self.hit_regions.push(HitRegion {
                rect: row_r,
                target,
            });
            self.add_tooltip(row_r, format!("mc_opt_{idx}"), tip_title, tip_body);
            oy += opt_h;
        }

        // Boutons cycliques (intervalle périodique + seuil RAM libre faible)
        let cycle_h = scale(28, dpi);
        let cycle_y = oy + scale(4, dpi);
        let half_w = (right_r.right - right_r.left - scale(6, dpi)) / 2;
        let interval_lbl = match mc.auto_clean_interval_mins {
            0 => "Période : OFF".to_string(),
            m if m >= 60 && m % 60 == 0 => format!("Période : {} h", m / 60),
            m => format!("Période : {m} min"),
        };
        let int_r = RECT {
            left: right_r.left,
            top: cycle_y,
            right: right_r.left + half_w,
            bottom: cycle_y + cycle_h,
        };
        self.draw_pill_button(
            hdc,
            int_r,
            &interval_lbl,
            HitTarget::CycleAutoCleanInterval,
            if mc.auto_clean_interval_mins > 0 { COL_BLUE_BG } else { COL_CARD_INNER },
            if mc.auto_clean_interval_mins > 0 { COL_BLUE } else { COL_BORDER },
            COL_TEXT,
            self.font_small_bold,
        );
        self.add_tooltip(
            int_r,
            "mc_interval",
            "Nettoyage périodique",
            "Cliquez pour faire défiler : OFF → 15 min → 30 min → 1 h → 2 h → 4 h (droits Admin requis).",
        );

        let thresh_lbl = if mc.auto_clean_below_free_percent == 0 {
            "Seuil libre : OFF".to_string()
        } else {
            format!("Si libre < {}%", mc.auto_clean_below_free_percent)
        };
        let thr_r = RECT {
            left: int_r.right + scale(6, dpi),
            top: cycle_y,
            right: right_r.right,
            bottom: cycle_y + cycle_h,
        };
        self.draw_pill_button(
            hdc,
            thr_r,
            &thresh_lbl,
            HitTarget::CycleAutoCleanBelowPercent,
            if mc.auto_clean_below_free_percent > 0 { COL_AMBER_BG } else { COL_CARD_INNER },
            if mc.auto_clean_below_free_percent > 0 { COL_AMBER } else { COL_BORDER },
            COL_TEXT,
            self.font_small_bold,
        );
        self.add_tooltip(
            thr_r,
            "mc_threshold",
            "Nettoyage sur seuil RAM libre",
            format!(
                "Cliquez pour faire défiler : OFF → 10% → 15% → 20% → 25% → 30%. Cooldown anti-boucle : {} min.",
                mc.low_memory_cooldown_mins
            ),
        );

        // Exclusions personnalisées du Working Set
        let ex_top = thr_r.bottom + scale(8, dpi);
        Self::draw_text_in(
            hdc,
            &format!("Exclusions Working Set ({})", mc.excluded_processes.len()),
            RECT {
                left: right_r.left + scale(4, dpi),
                top: ex_top,
                right: right_r.right,
                bottom: ex_top + scale(18, dpi),
            },
            COL_TEXT_MUTED,
            self.font_small_bold,
            DT_LEFT,
        );

        let ex_box = RECT {
            left: right_r.left,
            top: ex_top + scale(20, dpi),
            right: right_r.right,
            bottom: body_bottom,
        };
        Self::draw_rounded_box(hdc, ex_box, COL_CARD_INNER, COL_BORDER, scale(6, dpi));
        if mc.excluded_processes.is_empty() {
            Self::draw_text_in(
                hdc,
                "Aucune exclusion perso (jeux & Whitelist déjà protégés)",
                ex_box,
                COL_TEXT_MUTED,
                self.font_small,
                DT_CENTER,
            );
        } else {
            let ex_row_h = scale(24, dpi);
            let mut ey = ex_box.top + scale(4, dpi);
            for ex_name in &mc.excluded_processes {
                if ey + ex_row_h > ex_box.bottom {
                    break;
                }
                let er = RECT {
                    left: ex_box.left + scale(8, dpi),
                    top: ey,
                    right: ex_box.right - scale(36, dpi),
                    bottom: ey + ex_row_h - scale(2, dpi),
                };
                Self::draw_text_in(hdc, ex_name, er, COL_TEXT, self.font_small, DT_LEFT);
                let rm_r = RECT {
                    left: ex_box.right - scale(32, dpi),
                    top: ey + scale(1, dpi),
                    right: ex_box.right - scale(6, dpi),
                    bottom: ey + ex_row_h - scale(3, dpi),
                };
                self.draw_pill_button(
                    hdc,
                    rm_r,
                    "✕",
                    HitTarget::RemoveMemoryExclusion(ex_name.clone()),
                    COL_RED_BG,
                    COL_RED,
                    COL_TEXT,
                    self.font_small_bold,
                );
                self.add_tooltip(
                    rm_r,
                    format!("mc_rmex_{ex_name}"),
                    "Retirer l'exclusion",
                    format!("Autorise à nouveau le nettoyage du Working Set pour {ex_name}."),
                );
                ey += ex_row_h;
            }
        }
    }

    fn paint_disk_cleaner_tab(&mut self, hdc: HDC, snap: &UiSnapshot, panel: RECT) {
        let dpi = self.dpi;
        let pad = scale(12, dpi);

        // Bandeau supérieur : résumé base, statut et boutons Analyser / Nettoyer / Annuler
        let top_h = scale(52, dpi);
        let top_r = RECT {
            left: panel.left + pad,
            top: panel.top + scale(10, dpi),
            right: panel.right - pad,
            bottom: panel.top + scale(10, dpi) + top_h,
        };
        Self::draw_rounded_box(hdc, top_r, COL_CARD_INNER, COL_BORDER, scale(8, dpi));

        let btn_y1 = top_r.top + scale(10, dpi);
        let btn_y2 = top_r.bottom - scale(10, dpi);
        let mut right_x = top_r.right - scale(10, dpi);
        if snap.disk_busy {
            let cancel_w = scale(100, dpi);
            let cancel_r = RECT {
                left: right_x - cancel_w,
                top: btn_y1,
                right: right_x,
                bottom: btn_y2,
            };
            self.draw_pill_button(
                hdc,
                cancel_r,
                "Annuler",
                HitTarget::DiskCancel,
                COL_RED_BG,
                COL_RED,
                COL_TEXT,
                self.font_ui_bold,
            );
            self.add_tooltip(
                cancel_r,
                "dc_cancel",
                "Annuler l'opération",
                "Interrompt proprement l'analyse ou le nettoyage disque en cours.",
            );
            right_x = cancel_r.left - scale(8, dpi);
        } else {
            let clean_w = scale(96, dpi);
            let clean_r = RECT {
                left: right_x - clean_w,
                top: btn_y1,
                right: right_x,
                bottom: btn_y2,
            };
            self.draw_pill_button(
                hdc,
                clean_r,
                "Nettoyer",
                HitTarget::DiskClean,
                COL_GREEN_BG,
                COL_GREEN,
                COL_TEXT,
                self.font_ui_bold,
            );
            self.add_tooltip(
                clean_r,
                "dc_clean",
                "Nettoyer les éléments sélectionnés",
                "Supprime les fichiers, clés registre et caches Disk Cleanup cochés. Les fichiers verrouillés et chrome-extension_ sont ignorés.",
            );
            let scan_w = scale(96, dpi);
            let scan_r = RECT {
                left: clean_r.left - scale(8, dpi) - scan_w,
                top: btn_y1,
                right: clean_r.left - scale(8, dpi),
                bottom: btn_y2,
            };
            self.draw_pill_button(
                hdc,
                scan_r,
                "Analyser",
                HitTarget::DiskScan,
                COL_BLUE_BG,
                COL_BLUE,
                COL_TEXT,
                self.font_ui_bold,
            );
            self.add_tooltip(
                scan_r,
                "dc_scan",
                "Analyser l'espace récupérable",
                "Analyse en lecture seule les règles cochées (fichiers, clés registre et handlers COM Windows) sans rien supprimer.",
            );
            right_x = scan_r.left - scale(10, dpi);
        }

        let title_line = if snap.disk_reclaimable_bytes > 0 {
            format!(
                "Récupérable (sélection) : {}   •   {}",
                disk_cleaner::format_bytes(snap.disk_reclaimable_bytes),
                if snap.disk_source_summary.is_empty() {
                    "FluentCleaner (Rust)"
                } else {
                    &snap.disk_source_summary
                }
            )
        } else if !snap.disk_source_summary.is_empty() {
            format!("Base : {}", snap.disk_source_summary)
        } else {
            "Nettoyeur Disque — Winapp2.ini & Windows Storage (COM)".to_string()
        };
        Self::draw_text_in(
            hdc,
            &title_line,
            RECT {
                left: top_r.left + scale(12, dpi),
                top: top_r.top + scale(6, dpi),
                right: right_x,
                bottom: top_r.top + scale(26, dpi),
            },
            COL_TEXT,
            self.font_ui_bold,
            DT_LEFT,
        );
        Self::draw_text_in(
            hdc,
            &snap.disk_status,
            RECT {
                left: top_r.left + scale(12, dpi),
                top: top_r.top + scale(26, dpi),
                right: right_x,
                bottom: top_r.bottom - scale(6, dpi),
            },
            if snap.disk_busy {
                COL_BLUE
            } else if snap.disk_reclaimable_bytes > 0 || snap.disk_last_freed_bytes.is_some() {
                COL_GREEN
            } else {
                COL_TEXT_MUTED
            },
            self.font_small,
            DT_LEFT,
        );

        // Barre de filtres + boutons rapides
        let bar_y = top_r.bottom + scale(8, dpi);
        let bar_h = scale(24, dpi);
        let mut fx = panel.left + pad;
        for (filter, label, w_px) in [
            (DiskFilter::All, "Toutes", 56),
            (DiskFilter::Selected, "Cochées", 66),
            (DiskFilter::WithResults, "Avec résultats", 96),
            (DiskFilter::Windows, "Windows", 68),
            (DiskFilter::Browsers, "Navigateurs", 84),
            (DiskFilter::Apps, "Apps", 48),
        ] {
            let active = self.disk_filter == filter;
            let r = RECT {
                left: fx,
                top: bar_y,
                right: fx + scale(w_px, dpi),
                bottom: bar_y + bar_h,
            };
            self.draw_pill_button(
                hdc,
                r,
                label,
                HitTarget::DiskSetFilter(filter),
                if active { COL_BLUE_BG } else { COL_CARD_INNER },
                if active { COL_BLUE } else { COL_BORDER },
                if active { COL_TEXT } else { COL_TEXT_MUTED },
                self.font_small_bold,
            );
            fx += scale(w_px + 5, dpi);
        }

        let clr_w = scale(90, dpi);
        let clr_r = RECT {
            left: panel.right - pad - clr_w,
            top: bar_y,
            right: panel.right - pad,
            bottom: bar_y + bar_h,
        };
        self.draw_pill_button(
            hdc,
            clr_r,
            "Tout décocher",
            HitTarget::DiskClearAll,
            COL_BTN,
            COL_BORDER,
            COL_TEXT,
            self.font_small_bold,
        );
        self.add_tooltip(
            clr_r,
            "dc_clear_all",
            "Tout décocher",
            "Désélectionne toutes les règles disque affichées.",
        );

        let def_w = scale(88, dpi);
        let def_r = RECT {
            left: clr_r.left - scale(6, dpi) - def_w,
            top: bar_y,
            right: clr_r.left - scale(6, dpi),
            bottom: bar_y + bar_h,
        };
        self.draw_pill_button(
            hdc,
            def_r,
            "Défauts sûrs",
            HitTarget::DiskDefaults,
            COL_BTN,
            COL_BORDER,
            COL_TEXT,
            self.font_small_bold,
        );
        self.add_tooltip(
            def_r,
            "dc_defaults",
            "Réinitialiser aux défauts sûrs",
            "Coche uniquement les déchets sans risque (temp, logs, crashs, caches web). Les shaders, cookies, historiques, registre, installeurs et caches dev restent décochés.",
        );

        // Filtrage de la liste
        let is_browser_cat = |cat: &str| {
            let l = cat.to_ascii_lowercase();
            l.contains("chrome")
                || l.contains("edge")
                || l.contains("firefox")
                || l.contains("brave")
                || l.contains("opera")
                || l.contains("vivaldi")
                || l.contains("arc")
                || l.contains("safari")
        };
        let is_win_cat = |cat: &str| {
            let l = cat.to_ascii_lowercase();
            l == "windows" || l.contains("storage (by windows)")
        };

        let items: Vec<&DiskEntryView> = snap
            .disk_entries
            .iter()
            .filter(|e| match self.disk_filter {
                DiskFilter::All => true,
                DiskFilter::Selected => e.selected,
                DiskFilter::WithResults => e.scanned && (e.bytes > 0 || e.file_count + e.reg_count > 0),
                DiskFilter::Windows => is_win_cat(&e.category),
                DiskFilter::Browsers => is_browser_cat(&e.category),
                DiskFilter::Apps => !is_win_cat(&e.category) && !is_browser_cat(&e.category),
            })
            .collect();

        let inner_left = panel.left + pad;
        let inner_right = panel.right - pad - scale(8, dpi);
        self.list_rect = RECT {
            left: inner_left,
            top: bar_y + bar_h + scale(8, dpi),
            right: panel.right - pad,
            bottom: panel.bottom - scale(8, dpi),
        };

        if items.is_empty() {
            let empty_msg = if snap.disk_busy {
                "Chargement / analyse en cours..."
            } else if !snap.disk_loaded {
                "Cliquez sur « Analyser » pour charger et scanner les règles."
            } else {
                "Aucune règle ne correspond à ce filtre."
            };
            Self::draw_text_in(
                hdc,
                empty_msg,
                self.list_rect,
                COL_TEXT_MUTED,
                self.font_ui,
                DT_CENTER,
            );
            return;
        }

        let row_h = scale(44, dpi);
        let visible_rows = ((self.list_rect.bottom - self.list_rect.top) / row_h).max(1);
        let max_scroll = (items.len() as i32 - visible_rows).max(0);
        let scroll = self.tab_scroll[3].clamp(0, max_scroll);
        self.tab_scroll[3] = scroll;

        for (offset, idx) in (scroll as usize..items.len()).enumerate() {
            let ry = self.list_rect.top + offset as i32 * row_h;
            if ry + row_h > self.list_rect.bottom + scale(2, dpi) {
                break;
            }
            let e = items[idx];
            let row_r = RECT {
                left: inner_left,
                top: ry + scale(2, dpi),
                right: inner_right,
                bottom: ry + row_h - scale(2, dpi),
            };
            let target = HitTarget::DiskToggleEntry(e.name.clone());
            let fill = if self.hover_target.as_ref() == Some(&target) {
                COL_BTN
            } else {
                COL_CARD_INNER
            };
            let border = if e.selected {
                if !e.safe_default { COL_AMBER } else { COL_BLUE }
            } else {
                COL_BORDER
            };
            Self::draw_rounded_box(hdc, row_r, fill, border, scale(5, dpi));

            let row_mid_y = (row_r.top + row_r.bottom) / 2;
            let sw = Self::draw_toggle_switch(
                hdc,
                row_r.left + scale(8, dpi),
                row_mid_y - scale(9, dpi),
                dpi,
                e.selected,
            );

            let cat_w = scale(124, dpi);
            let cat_h = scale(22, dpi);
            let cat_r = RECT {
                left: sw.right + scale(8, dpi),
                top: row_mid_y - cat_h / 2,
                right: sw.right + scale(8, dpi) + cat_w,
                bottom: row_mid_y + cat_h / 2,
            };
            Self::draw_rounded_box(
                hdc,
                cat_r,
                if e.is_volume_cache { COL_BLUE_BG } else { COL_CARD },
                if e.is_volume_cache { COL_BLUE } else { COL_BORDER },
                scale(4, dpi),
            );
            Self::draw_text_in(
                hdc,
                &e.category,
                cat_r,
                if e.is_volume_cache { COL_TEXT } else { COL_TEXT_MUTED },
                self.font_small,
                DT_CENTER,
            );

            let risky_checked = !e.safe_default && e.selected;
            let name_display = if e.warning.is_some() || risky_checked {
                format!("⚠  {}", e.name)
            } else {
                e.name.clone()
            };
            let name_color = if e.warning.is_some() || risky_checked {
                COL_AMBER
            } else if e.selected {
                COL_TEXT
            } else {
                COL_TEXT_MUTED
            };
            let size_w = scale(152, dpi);
            let text_left = cat_r.right + scale(10, dpi);
            let text_right = row_r.right - size_w - scale(8, dpi);
            Self::draw_text_in(
                hdc,
                &name_display,
                RECT {
                    left: text_left,
                    top: row_r.top + scale(2, dpi),
                    right: text_right,
                    bottom: row_mid_y + scale(1, dpi),
                },
                name_color,
                self.font_small_bold,
                DT_LEFT,
            );
            Self::draw_text_in(
                hdc,
                &format!("Nettoie : {}", e.summary_fr),
                RECT {
                    left: text_left,
                    top: row_mid_y - scale(1, dpi),
                    right: text_right,
                    bottom: row_r.bottom - scale(2, dpi),
                },
                if e.warning.is_some() {
                    COL_AMBER
                } else {
                    COL_TEXT_MUTED
                },
                self.font_small,
                DT_LEFT,
            );

            let right_label = if e.scanned {
                if e.bytes > 0 {
                    format!(
                        "{} ({} élém.)",
                        disk_cleaner::format_bytes(e.bytes),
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
            Self::draw_text_in(
                hdc,
                &right_label,
                RECT {
                    left: row_r.right - size_w - scale(4, dpi),
                    top: row_r.top,
                    right: row_r.right - scale(10, dpi),
                    bottom: row_r.bottom,
                },
                if e.scanned && e.bytes > 0 {
                    COL_GREEN
                } else {
                    COL_TEXT_MUTED
                },
                self.font_small,
                DT_RIGHT,
            );

            self.hit_regions.push(HitRegion {
                rect: row_r,
                target,
            });
            let mut tip_body = format!("Nettoie : {}", e.summary_fr);
            if let Some(ref reason) = e.caution_reason {
                tip_body.push_str(&format!("\n⚠ Précaution : {reason}"));
            }
            if let Some(ref w) = e.warning {
                tip_body.push_str(&format!("\n⚠ Winapp2 : {w}"));
            }
            if !e.target_preview.is_empty() {
                tip_body.push_str("\nCibles :");
                for preview in &e.target_preview {
                    tip_body.push_str(&format!("\n  • {preview}"));
                }
            }
            if e.scanned {
                tip_body.push_str(&format!(
                    "\nAnalyse : {} ({} fich., {} rég.)",
                    disk_cleaner::format_bytes(e.bytes),
                    e.file_count,
                    e.reg_count
                ));
            }
            tip_body.push_str(&format!(
                "\nCatégorie : {} · Source : {}{}",
                e.category,
                e.source_label,
                if e.is_volume_cache {
                    " (handler COM Windows)"
                } else {
                    ""
                }
            ));
            self.add_tooltip(row_r, format!("dc_row_{idx}"), e.name.clone(), tip_body);
        }

        self.draw_scrollbar(hdc, self.list_rect, items.len(), visible_rows, scroll);
    }

    fn paint_network_tab(&mut self, hdc: HDC, snap: &UiSnapshot, panel: RECT) {
        let dpi = self.dpi;
        let pad = scale(12, dpi);
        let gap = scale(10, dpi);
        let net = &snap.config.network;

        // Bandeau supérieur : statut + boutons Analyser / Optimiser / Restaurer
        let top_h = scale(52, dpi);
        let top_r = RECT {
            left: panel.left + pad,
            top: panel.top + scale(10, dpi),
            right: panel.right - pad,
            bottom: panel.top + scale(10, dpi) + top_h,
        };
        Self::draw_rounded_box(hdc, top_r, COL_CARD_INNER, COL_BORDER, scale(8, dpi));

        let btn_y1 = top_r.top + scale(10, dpi);
        let btn_y2 = top_r.bottom - scale(10, dpi);
        let res_w = scale(122, dpi);
        let res_r = RECT {
            left: top_r.right - scale(10, dpi) - res_w,
            top: btn_y1,
            right: top_r.right - scale(10, dpi),
            bottom: btn_y2,
        };
        self.draw_pill_button(
            hdc,
            res_r,
            "Restaurer réseau",
            HitTarget::NetRestore,
            COL_BTN,
            if snap.net_active { COL_AMBER } else { COL_BORDER },
            COL_TEXT,
            self.font_small_bold,
        );
        self.add_tooltip(
            res_r,
            "net_restore",
            "Restaurer le réseau",
            "Arrête le sniffer UDP / relais TLS et restaure DNS, routes IPv4, métriques, QoS, Nagle, MMCSS, MTU, LSO et WLAN autoconfig depuis state.json.",
        );

        let opt_w = scale(96, dpi);
        let opt_r = RECT {
            left: res_r.left - scale(6, dpi) - opt_w,
            top: btn_y1,
            right: res_r.left - scale(6, dpi),
            bottom: btn_y2,
        };
        self.draw_pill_button(
            hdc,
            opt_r,
            if snap.net_busy { "..." } else { "Optimiser" },
            HitTarget::NetApply,
            if snap.elevated { COL_GREEN_BG } else { COL_AMBER_BG },
            if snap.elevated { COL_GREEN } else { COL_AMBER },
            COL_TEXT,
            self.font_ui_bold,
        );
        self.add_tooltip(
            opt_r,
            "net_apply",
            "Appliquer les optimisations réseau",
            if snap.elevated {
                "Applique immédiatement les options cochées à gauche avec sauvegarde atomique dans state.json."
            } else {
                "Droits administrateur requis ! Cliquez d'abord sur « Relancer en Admin » en haut."
            },
        );

        let ana_w = scale(92, dpi);
        let ana_r = RECT {
            left: opt_r.left - scale(6, dpi) - ana_w,
            top: btn_y1,
            right: opt_r.left - scale(6, dpi),
            bottom: btn_y2,
        };
        self.draw_pill_button(
            hdc,
            ana_r,
            if snap.net_busy { "En cours" } else { "Analyser" },
            HitTarget::NetAnalyze,
            COL_BLUE_BG,
            COL_BLUE,
            COL_TEXT,
            self.font_ui_bold,
        );
        self.add_tooltip(
            ana_r,
            "net_analyze",
            "Analyse réseau native (ICMP Win32)",
            "Compare Wi-Fi vs Eth/USB, teste 4 DNS (Cloudflare, Google, Quad9, OpenDNS), pingue les serveurs de jeu (LoL, Riot Direct, CS2) et détecte le Path MTU sans modification système.",
        );

        let title_str = match &snap.net_analysis {
            Some(rep) => format!(
                "Qualité réseau : {}/100 ({})   •   {}",
                rep.quality_score,
                rep.quality_label_fr,
                if snap.net_active { "Optimisations ACTIVES" } else { "Prêt" }
            ),
            None if snap.net_active => "Optimisations réseau ACTIVES (state.json)".to_string(),
            None => "Réseau & Ping — AetherRoute V7 & NGXSMK (100 % Rust)".to_string(),
        };
        Self::draw_text_in(
            hdc,
            &title_str,
            RECT {
                left: top_r.left + scale(12, dpi),
                top: top_r.top + scale(6, dpi),
                right: ana_r.left - scale(10, dpi),
                bottom: top_r.top + scale(26, dpi),
            },
            COL_TEXT,
            self.font_ui_bold,
            DT_LEFT,
        );
        Self::draw_text_in(
            hdc,
            &snap.net_status,
            RECT {
                left: top_r.left + scale(12, dpi),
                top: top_r.top + scale(26, dpi),
                right: ana_r.left - scale(10, dpi),
                bottom: top_r.bottom - scale(6, dpi),
            },
            if snap.net_busy {
                COL_BLUE
            } else if snap.net_active {
                COL_GREEN
            } else {
                COL_TEXT_MUTED
            },
            self.font_small,
            DT_LEFT,
        );

        let body_top = top_r.bottom + scale(10, dpi);
        let body_bottom = panel.bottom - scale(10, dpi);
        let inner_w = panel.right - panel.left - 2 * pad;
        let left_w = (inner_w * 52) / 100;
        let left_r = RECT {
            left: panel.left + pad,
            top: body_top,
            right: panel.left + pad + left_w,
            bottom: body_bottom,
        };
        let right_r = RECT {
            left: left_r.right + gap,
            top: body_top,
            right: panel.right - pad,
            bottom: body_bottom,
        };
        self.list_rect = RECT {
            left: left_r.left,
            top: body_top,
            right: right_r.right,
            bottom: body_bottom,
        };

        // Colonne gauche : routage + DNS + 9 switches compacts
        let row_h = scale(26, dpi);
        let mut ly = left_r.top;
        Self::draw_text_in(
            hdc,
            "Routage :",
            RECT {
                left: left_r.left + scale(2, dpi),
                top: ly,
                right: left_r.left + scale(62, dpi),
                bottom: ly + row_h,
            },
            COL_TEXT_MUTED,
            self.font_small_bold,
            DT_LEFT,
        );
        let mut rx = left_r.left + scale(64, dpi);
        let route_btn_w = ((left_r.right - rx - scale(12, dpi)) / 4).max(scale(56, dpi));
        for &mode in NetworkRoutingMode::ALL {
            let active = net.routing_mode == mode;
            let r = RECT {
                left: rx,
                top: ly + scale(1, dpi),
                right: rx + route_btn_w,
                bottom: ly + row_h - scale(1, dpi),
            };
            self.draw_pill_button(
                hdc,
                r,
                mode.label_fr(),
                HitTarget::NetSetRoute(mode),
                if active { COL_BLUE_BG } else { COL_CARD_INNER },
                if active { COL_BLUE } else { COL_BORDER },
                if active { COL_TEXT } else { COL_TEXT_MUTED },
                self.font_small_bold,
            );
            rx += route_btn_w + scale(4, dpi);
        }
        ly += row_h + scale(4, dpi);

        Self::draw_text_in(
            hdc,
            "DNS :",
            RECT {
                left: left_r.left + scale(2, dpi),
                top: ly,
                right: left_r.left + scale(62, dpi),
                bottom: ly + row_h,
            },
            COL_TEXT_MUTED,
            self.font_small_bold,
            DT_LEFT,
        );
        let mut dx = left_r.left + scale(64, dpi);
        let dns_btn_w = ((left_r.right - dx - scale(16, dpi)) / 5).max(scale(48, dpi));
        for &preset in DnsPreset::ALL {
            let active = net.dns_preset == preset;
            let r = RECT {
                left: dx,
                top: ly + scale(1, dpi),
                right: dx + dns_btn_w,
                bottom: ly + row_h - scale(1, dpi),
            };
            self.draw_pill_button(
                hdc,
                r,
                preset.label_fr(),
                HitTarget::NetSetDns(preset),
                if active { COL_GREEN_BG } else { COL_CARD_INNER },
                if active { COL_GREEN } else { COL_BORDER },
                if active { COL_TEXT } else { COL_TEXT_MUTED },
                self.font_small_bold,
            );
            dx += dns_btn_w + scale(4, dpi);
        }
        ly += row_h + scale(6, dpi);

        let toggles: [(bool, &str, HitTarget, &str, &str); 9] = [
            (
                net.optimize_on_game_start,
                "Appliquer auto au lancement d'un jeu",
                HitTarget::NetToggleOnGameStart,
                "Optimisation réseau automatique",
                "Applique ces réglages réseau à chaque lancement de jeu et restaure tout automatiquement à la fermeture.",
            ),
            (
                net.disable_nagle,
                "Désactiver Nagle (TcpAckFrequency / TCPNoDelay)",
                HitTarget::NetToggleNagle,
                "Algorithme de Nagle",
                "Envoie les petits paquets TCP immédiatement sans mise en tampon (réduit la latence sur certains jeux TCP).",
            ),
            (
                net.disable_network_throttling,
                "MMCSS sans bridage réseau (SystemResponsiveness)",
                HitTarget::NetToggleThrottling,
                "Bridage réseau multimédia Windows",
                "Passe NetworkThrottlingIndex à 0xFFFFFFFF et SystemResponsiveness à 10 pour éviter la limitation réseau pendant l'audio/jeu.",
            ),
            (
                net.qos_dscp_games,
                "QoS DSCP 46 pour les jeux UDP",
                HitTarget::NetToggleQos,
                "Priorisation QoS DSCP 46",
                "Marque les paquets UDP de Valorant, CS2, LoL et watch_processes en priorité EF (DSCP 46) via la stratégie QoS Windows.",
            ),
            (
                net.disable_nic_power_saving,
                "Couper économie d'énergie des cartes réseau",
                HitTarget::NetToggleNicPower,
                "Économie d'énergie NIC",
                "Empêche Windows de mettre en veille la carte Ethernet/Wi-Fi pendant la session.",
            ),
            (
                net.disable_lso_ipv4,
                "Désactiver LSO IPv4 (Large Send Offload)",
                HitTarget::NetToggleLso,
                "Large Send Offload IPv4",
                "Peut réduire les micro-latences / pics sur certaines cartes Ethernet ou Wi-Fi (restauré automatiquement).",
            ),
            (
                net.disable_wlan_autoconfig,
                "Couper scan Wi-Fi en arrière-plan (anti-pics ping)",
                HitTarget::NetToggleWlanAutoconfig,
                "WLAN AutoConfig",
                "Suspend la recherche périodique de réseaux Wi-Fi qui cause des pics de latence toutes les 60 s.",
            ),
            (
                net.optimize_mtu,
                "Ajuster MTU optimal automatiquement",
                HitTarget::NetToggleMtu,
                "Optimisation Path MTU",
                "Découvre le MTU sans fragmentation via ICMP DF puis l'applique temporairement (store=active).",
            ),
            (
                net.relay.enabled,
                if net.relay.protected_key_hex.is_empty() {
                    "Relais DNS/TLS Wi-Fi (non configuré — CLI --set-relay)"
                } else {
                    "Relais transparent DNS/TLS Wi-Fi (AetherRoute)"
                },
                HitTarget::NetToggleRelay,
                "Relais transparent Render + Cloudflare",
                "En mode Wi-Fi, redirige le DNS localement (127.0.0.1:53) et transporte uniquement les ports TCP 80/443/5223 des domaines configurés via WSS. L'UDP jeu/voix reste direct. Configurez via --set-relay.",
            ),
        ];

        let avail_h = (body_bottom - ly).max(scale(140, dpi));
        let sw_row_h = (avail_h / 9).clamp(scale(22, dpi), scale(31, dpi));
        for (idx, (enabled, label, target, tip_title, tip_body)) in toggles.into_iter().enumerate() {
            let row_r = RECT {
                left: left_r.left,
                top: ly + scale(1, dpi),
                right: left_r.right,
                bottom: ly + sw_row_h - scale(2, dpi),
            };
            if row_r.bottom > body_bottom + scale(2, dpi) {
                break;
            }
            let fill = if self.hover_target.as_ref() == Some(&target) {
                COL_BTN
            } else {
                COL_CARD_INNER
            };
            Self::draw_rounded_box(
                hdc,
                row_r,
                fill,
                if enabled { COL_BLUE } else { COL_BORDER },
                scale(5, dpi),
            );
            let sw = Self::draw_toggle_switch(
                hdc,
                row_r.left + scale(8, dpi),
                row_r.top + (row_r.bottom - row_r.top - scale(18, dpi)) / 2,
                dpi,
                enabled,
            );
            Self::draw_text_in(
                hdc,
                label,
                RECT {
                    left: sw.right + scale(10, dpi),
                    top: row_r.top,
                    right: row_r.right - scale(8, dpi),
                    bottom: row_r.bottom,
                },
                if enabled { COL_TEXT } else { COL_TEXT_MUTED },
                self.font_small,
                DT_LEFT,
            );
            self.hit_regions.push(HitRegion {
                rect: row_r,
                target,
            });
            self.add_tooltip(row_r, format!("net_opt_{idx}"), tip_title, tip_body);
            ly += sw_row_h;
        }

        // Colonne droite : cartes Wi-Fi / Eth + tableau DNS & serveurs de jeu
        let mut ry = right_r.top;
        let card_h = scale(58, dpi);
        let half_w = (right_r.right - right_r.left - scale(6, dpi)) / 2;
        let draw_link_card = |hdc: HDC, r: RECT, title: &str, sub: &str, stats: Option<&crate::network::PingStats>| {
            Self::draw_rounded_box(hdc, r, COL_CARD_INNER, COL_BORDER, scale(6, dpi));
            Self::draw_text_in(
                hdc,
                title,
                RECT {
                    left: r.left + scale(10, dpi),
                    top: r.top + scale(6, dpi),
                    right: r.right - scale(10, dpi),
                    bottom: r.top + scale(22, dpi),
                },
                COL_TEXT,
                self.font_small_bold,
                DT_LEFT,
            );
            Self::draw_text_in(
                hdc,
                sub,
                RECT {
                    left: r.left + scale(10, dpi),
                    top: r.top + scale(21, dpi),
                    right: r.right - scale(10, dpi),
                    bottom: r.top + scale(36, dpi),
                },
                COL_TEXT_MUTED,
                self.font_small,
                DT_LEFT,
            );
            let (val, col) = match stats {
                Some(s) if s.received > 0 => (
                    format!("{:.0} ms  ·  {:.0}% perte  (j {:.0})", s.avg_ms, s.loss_percent, s.jitter_ms),
                    if s.loss_percent == 0.0 && s.avg_ms <= 50.0 {
                        COL_GREEN
                    } else if s.loss_percent <= 5.0 {
                        COL_AMBER
                    } else {
                        COL_RED
                    },
                ),
                Some(_) => ("Timeout / hors ligne".to_string(), COL_RED),
                None => ("Non testé".to_string(), COL_TEXT_MUTED),
            };
            Self::draw_text_in(
                hdc,
                &val,
                RECT {
                    left: r.left + scale(10, dpi),
                    top: r.top + scale(36, dpi),
                    right: r.right - scale(10, dpi),
                    bottom: r.bottom - scale(4, dpi),
                },
                col,
                self.font_small_bold,
                DT_LEFT,
            );
        };

        let (w_sub, w_stats, e_sub, e_stats, mtu_label) = match &snap.net_analysis {
            Some(rep) => (
                rep.links.wifi_label.as_str(),
                rep.links.wifi_stats.as_ref(),
                rep.links.eth_label.as_str(),
                rep.links.eth_stats.as_ref(),
                rep.discovered_mtu
                    .map(|m| format!("MTU découvert : {m} o"))
                    .unwrap_or_else(|| "MTU : non mesuré".to_string()),
            ),
            None => (
                "En attente d'analyse",
                None,
                "En attente d'analyse",
                None,
                "MTU : non mesuré".to_string(),
            ),
        };
        draw_link_card(
            hdc,
            RECT {
                left: right_r.left,
                top: ry,
                right: right_r.left + half_w,
                bottom: ry + card_h,
            },
            "Wi-Fi",
            w_sub,
            w_stats,
        );
        draw_link_card(
            hdc,
            RECT {
                left: right_r.left + half_w + scale(6, dpi),
                top: ry,
                right: right_r.right,
                bottom: ry + card_h,
            },
            "Ethernet / USB",
            e_sub,
            e_stats,
        );
        ry += card_h + scale(6, dpi);

        Self::draw_text_in(
            hdc,
            &format!("Latences DNS & serveurs de jeu   •   {mtu_label}"),
            RECT {
                left: right_r.left + scale(2, dpi),
                top: ry,
                right: right_r.right,
                bottom: ry + scale(18, dpi),
            },
            COL_TEXT_MUTED,
            self.font_small_bold,
            DT_LEFT,
        );
        ry += scale(20, dpi);

        let table_r = RECT {
            left: right_r.left,
            top: ry,
            right: right_r.right,
            bottom: body_bottom,
        };
        Self::draw_rounded_box(hdc, table_r, COL_CARD_INNER, COL_BORDER, scale(6, dpi));

        if let Some(ref rep) = snap.net_analysis {
            let mut entries: Vec<&crate::network::PingStats> = Vec::new();
            entries.extend(rep.dns_results.iter());
            entries.extend(rep.game_servers.iter());
            let row_cnt = entries.len().max(1) as i32;
            let tr_h = ((table_r.bottom - table_r.top - scale(8, dpi)) / row_cnt)
                .clamp(scale(18, dpi), scale(26, dpi));
            let mut ty = table_r.top + scale(4, dpi);
            for s in entries {
                if ty + tr_h > table_r.bottom {
                    break;
                }
                let (val, col) = if s.received > 0 {
                    (
                        format!("{:.1} ms ({:.0}%)", s.avg_ms, s.loss_percent),
                        if s.avg_ms <= 35.0 && s.loss_percent == 0.0 {
                            COL_GREEN
                        } else if s.avg_ms <= 75.0 && s.loss_percent <= 5.0 {
                            COL_AMBER
                        } else {
                            COL_RED
                        },
                    )
                } else {
                    ("timeout / filtré".to_string(), COL_TEXT_MUTED)
                };
                Self::draw_text_in(
                    hdc,
                    &format!("{}  ({})", s.label, s.target),
                    RECT {
                        left: table_r.left + scale(10, dpi),
                        top: ty,
                        right: table_r.right - scale(122, dpi),
                        bottom: ty + tr_h,
                    },
                    COL_TEXT,
                    self.font_small,
                    DT_LEFT,
                );
                Self::draw_text_in(
                    hdc,
                    &val,
                    RECT {
                        left: table_r.right - scale(120, dpi),
                        top: ty,
                        right: table_r.right - scale(10, dpi),
                        bottom: ty + tr_h,
                    },
                    col,
                    self.font_small_bold,
                    DT_RIGHT,
                );
                ty += tr_h;
            }
        } else {
            Self::draw_text_in(
                hdc,
                "Cliquez sur « Analyser » pour mesurer\nvos liens, DNS, serveurs de jeu et MTU.",
                table_r,
                COL_TEXT_MUTED,
                self.font_small,
                DT_CENTER,
            );
        }
    }

    fn paint_whitelist_tab(&mut self, hdc: HDC, snap: &UiSnapshot, panel: RECT) {
        let dpi = self.dpi;
        let pad = scale(12, dpi);
        let banner_h = scale(42, dpi);
        let banner = RECT {
            left: panel.left + pad,
            top: panel.top + scale(10, dpi),
            right: panel.right - pad,
            bottom: panel.top + scale(10, dpi) + banner_h,
        };
        Self::draw_rounded_box(hdc, banner, COL_BLUE_BG, COL_BLUE, scale(6, dpi));
        Self::draw_text_in(
            hdc,
            "Protégés automatiquement : Windows, Defender, pilotes GPU, Steam/Riot/Vanguard/EAC/BattlEye. Ajoutez vos applis via « + WL » dans l'onglet Analyse.",
            RECT {
                left: banner.left + scale(12, dpi),
                top: banner.top,
                right: banner.right - scale(12, dpi),
                bottom: banner.bottom,
            },
            COL_TEXT,
            self.font_small,
            DT_LEFT,
        );

        let inner_left = panel.left + pad;
        let inner_right = panel.right - pad - scale(8, dpi);
        self.list_rect = RECT {
            left: inner_left,
            top: banner.bottom + scale(10, dpi),
            right: panel.right - pad,
            bottom: panel.bottom - scale(8, dpi),
        };
        let total = snap.config.whitelist_processes.len();
        if total == 0 {
            Self::draw_text_in(
                hdc,
                "Aucune application dans votre whitelist personnelle pour le moment.",
                self.list_rect,
                COL_TEXT_MUTED,
                self.font_ui,
                DT_CENTER,
            );
            return;
        }

        let row_h = scale(34, dpi);
        let visible_rows = ((self.list_rect.bottom - self.list_rect.top) / row_h).max(1);
        let max_scroll = (total as i32 - visible_rows).max(0);
        let scroll = self.tab_scroll[5].clamp(0, max_scroll);
        self.tab_scroll[5] = scroll;

        for (offset, idx) in (scroll as usize..total).enumerate() {
            let ry = self.list_rect.top + offset as i32 * row_h;
            if ry + row_h > self.list_rect.bottom + scale(2, dpi) {
                break;
            }
            let name = &snap.config.whitelist_processes[idx];
            let row_r = RECT {
                left: inner_left,
                top: ry + scale(2, dpi),
                right: inner_right,
                bottom: ry + row_h - scale(2, dpi),
            };
            Self::draw_rounded_box(hdc, row_r, COL_CARD_INNER, COL_BLUE, scale(6, dpi));
            Self::draw_text_in(
                hdc,
                &format!("🛡  {name}"),
                RECT {
                    left: row_r.left + scale(12, dpi),
                    top: row_r.top,
                    right: row_r.right - scale(120, dpi),
                    bottom: row_r.bottom,
                },
                COL_TEXT,
                self.font_ui_bold,
                DT_LEFT,
            );
            let rm_r = RECT {
                left: row_r.right - scale(96, dpi),
                top: row_r.top + scale(4, dpi),
                right: row_r.right - scale(8, dpi),
                bottom: row_r.bottom - scale(4, dpi),
            };
            self.draw_pill_button(
                hdc,
                rm_r,
                "Retirer",
                HitTarget::RemoveWhitelist(name.clone()),
                COL_BTN,
                COL_BORDER,
                COL_TEXT,
                self.font_small_bold,
            );
            self.add_tooltip(
                rm_r,
                format!("wl_rm_{name}"),
                "Retirer de la whitelist",
                format!("Retire {name} de votre whitelist personnelle."),
            );
        }

        self.draw_scrollbar(hdc, self.list_rect, total, visible_rows, scroll);
    }

    fn paint_services_tab(&mut self, hdc: HDC, snap: &UiSnapshot, panel: RECT) {
        let dpi = self.dpi;
        let pad = scale(12, dpi);
        Self::draw_text_in(
            hdc,
            "Services Windows non essentiels arrêtés temporairement (StartType jamais modifié) et plan d'alimentation.",
            RECT {
                left: panel.left + pad,
                top: panel.top + scale(6, dpi),
                right: panel.right - pad,
                bottom: panel.top + scale(32, dpi),
            },
            COL_TEXT_MUTED,
            self.font_small,
            DT_LEFT,
        );

        let inner_left = panel.left + pad;
        let inner_right = panel.right - pad - scale(8, dpi);
        self.list_rect = RECT {
            left: inner_left,
            top: panel.top + scale(34, dpi),
            right: panel.right - pad,
            bottom: panel.bottom - scale(8, dpi),
        };
        let row_h = scale(38, dpi);
        let visible_rows = ((self.list_rect.bottom - self.list_rect.top) / row_h).max(1);
        let total = snap.config.stop_services.len() + 1;
        let max_scroll = (total as i32 - visible_rows).max(0);
        let scroll = self.tab_scroll[6].clamp(0, max_scroll);
        self.tab_scroll[6] = scroll;

        for (offset, item_idx) in (scroll as usize..total).enumerate() {
            let ry = self.list_rect.top + offset as i32 * row_h;
            if ry + row_h > self.list_rect.bottom + scale(2, dpi) {
                break;
            }
            let row_r = RECT {
                left: inner_left,
                top: ry + scale(2, dpi),
                right: inner_right,
                bottom: ry + row_h - scale(2, dpi),
            };
            if item_idx == 0 {
                let target = HitTarget::PowerPlanToggle;
                let fill = if self.hover_target.as_ref() == Some(&target) {
                    COL_BTN
                } else {
                    COL_CARD_INNER
                };
                Self::draw_rounded_box(hdc, row_r, fill, COL_BLUE, scale(6, dpi));
                let sw = Self::draw_toggle_switch(
                    hdc,
                    row_r.left + scale(10, dpi),
                    row_r.top + (row_r.bottom - row_r.top - scale(18, dpi)) / 2,
                    dpi,
                    snap.config.manage_power_plan,
                );
                Self::draw_text_in(
                    hdc,
                    "Plan d'alimentation Performances élevées",
                    RECT {
                        left: sw.right + scale(12, dpi),
                        top: row_r.top,
                        right: row_r.right - scale(90, dpi),
                        bottom: row_r.bottom,
                    },
                    COL_TEXT,
                    self.font_ui_bold,
                    DT_LEFT,
                );
                Self::draw_text_in(
                    hdc,
                    "POWER",
                    RECT {
                        left: row_r.right - scale(80, dpi),
                        top: row_r.top,
                        right: row_r.right - scale(10, dpi),
                        bottom: row_r.bottom,
                    },
                    COL_BLUE,
                    self.font_small_bold,
                    DT_RIGHT,
                );
                self.hit_regions.push(HitRegion {
                    rect: row_r,
                    target,
                });
                self.add_tooltip(
                    row_r,
                    "svc_power_plan",
                    "Plan d'alimentation Performances élevées",
                    format!(
                        "Bascule temporairement vers le GUID {} pendant le jeu puis restaure automatiquement votre plan d'origine.",
                        snap.config.game_power_plan_guid
                    ),
                );
            } else {
                let svc_idx = item_idx - 1;
                let rule = &snap.config.stop_services[svc_idx];
                let denied = safety::is_service_denied(&rule.name);
                let target = HitTarget::ServiceToggle(svc_idx);
                let fill = if self.hover_target.as_ref() == Some(&target) && !denied {
                    COL_BTN
                } else {
                    COL_CARD_INNER
                };
                Self::draw_rounded_box(
                    hdc,
                    row_r,
                    fill,
                    if denied { COL_BORDER_BLOCKED } else { COL_BORDER },
                    scale(6, dpi),
                );
                let sw = Self::draw_toggle_switch(
                    hdc,
                    row_r.left + scale(10, dpi),
                    row_r.top + (row_r.bottom - row_r.top - scale(18, dpi)) / 2,
                    dpi,
                    rule.enabled && !denied,
                );
                let label = if rule.note.is_empty() {
                    rule.name.clone()
                } else {
                    format!("{} — {}", rule.name, rule.note)
                };
                Self::draw_text_in(
                    hdc,
                    &label,
                    RECT {
                        left: sw.right + scale(12, dpi),
                        top: row_r.top,
                        right: row_r.right - scale(80, dpi),
                        bottom: row_r.bottom,
                    },
                    COL_TEXT,
                    self.font_ui,
                    DT_LEFT,
                );
                Self::draw_text_in(
                    hdc,
                    if denied { "BLOQUÉ" } else { "SVC" },
                    RECT {
                        left: row_r.right - scale(76, dpi),
                        top: row_r.top,
                        right: row_r.right - scale(10, dpi),
                        bottom: row_r.bottom,
                    },
                    if denied { COL_AMBER } else { COL_TEXT_MUTED },
                    self.font_small_bold,
                    DT_RIGHT,
                );
                if !denied {
                    self.hit_regions.push(HitRegion {
                        rect: row_r,
                        target,
                    });
                }
                self.add_tooltip(
                    row_r,
                    format!("svc_row_{svc_idx}"),
                    format!("Service : {}", rule.name),
                    if denied {
                        "Service essentiel Windows/sécurité/anti-cheat : bloqué par la denylist intégrée.".to_string()
                    } else if rule.note.is_empty() {
                        "Arrêté temporairement pendant le jeu puis relancé automatiquement. Le StartType n'est jamais modifié.".to_string()
                    } else {
                        format!("{}\n(StartType jamais modifié ; relancé à la fin du jeu.)", rule.note)
                    },
                );
            }
        }

        self.draw_scrollbar(hdc, self.list_rect, total, visible_rows, scroll);
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_metric_card(
        &self,
        hdc: HDC,
        r: RECT,
        label: &str,
        value: &str,
        subtitle: &str,
        ratio: f32,
        accent: COLORREF,
        radius: i32,
    ) {
        let dpi = self.dpi;
        Self::draw_rounded_box(hdc, r, COL_CARD, COL_BORDER, radius);
        let pad = scale(12, dpi);
        Self::draw_text_in(
            hdc,
            label,
            RECT {
                left: r.left + pad,
                top: r.top + scale(8, dpi),
                right: r.right - pad,
                bottom: r.top + scale(24, dpi),
            },
            COL_TEXT_MUTED,
            self.font_small_bold,
            DT_LEFT,
        );
        Self::draw_text_in(
            hdc,
            value,
            RECT {
                left: r.left + pad,
                top: r.top + scale(24, dpi),
                right: r.right - pad,
                bottom: r.top + scale(50, dpi),
            },
            COL_TEXT,
            self.font_metric,
            DT_LEFT,
        );
        let bar_h = scale(5, dpi);
        let bar_bg = RECT {
            left: r.left + pad,
            top: r.top + scale(54, dpi),
            right: r.right - pad,
            bottom: r.top + scale(54, dpi) + bar_h,
        };
        Self::draw_rounded_box(hdc, bar_bg, COL_BORDER, COL_BORDER, bar_h);
        let clamped = ratio.clamp(0.0, 1.0);
        if clamped > 0.01 {
            let fill_w = ((bar_bg.right - bar_bg.left) as f32 * clamped) as i32;
            let bar_fg = RECT {
                left: bar_bg.left,
                top: bar_bg.top,
                right: (bar_bg.left + fill_w).min(bar_bg.right),
                bottom: bar_bg.bottom,
            };
            Self::draw_rounded_box(hdc, bar_fg, accent, accent, bar_h);
        }
        Self::draw_text_in(
            hdc,
            subtitle,
            RECT {
                left: r.left + pad,
                top: r.top + scale(61, dpi),
                right: r.right - pad,
                bottom: r.bottom - scale(5, dpi),
            },
            COL_TEXT_MUTED,
            self.font_small,
            DT_LEFT,
        );
    }

    fn paint_active_tooltip(&self, hdc: HDC, client_w: i32, client_h: i32) {
        if !self.tooltip_visible {
            return;
        }
        let Some(ref key) = self.hover_tooltip_key else {
            return;
        };
        let Some(region) = self.tooltip_regions.iter().rev().find(|tr| &tr.key == key) else {
            return;
        };

        let dpi = self.dpi;
        let pad_x = scale(10, dpi);
        let pad_y = scale(8, dpi);
        let max_text_w = scale(430, dpi);
        let gap = scale(4, dpi);

        let title_wide = to_wide_null(&region.title);
        let body_wide = to_wide_null(&region.body);

        let mut title_rc = RECT {
            left: 0,
            top: 0,
            right: max_text_w,
            bottom: 0,
        };
        let mut body_rc = RECT {
            left: 0,
            top: 0,
            right: max_text_w,
            bottom: 0,
        };
        unsafe {
            SetBkMode(hdc, TRANSPARENT as i32);
            let old_font = SelectObject(hdc, self.font_small_bold);
            DrawTextW(
                hdc,
                title_wide.as_ptr(),
                title_wide.len().saturating_sub(1) as i32,
                &mut title_rc,
                DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX,
            );
            SelectObject(hdc, self.font_small);
            DrawTextW(
                hdc,
                body_wide.as_ptr(),
                body_wide.len().saturating_sub(1) as i32,
                &mut body_rc,
                DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX,
            );
            SelectObject(hdc, old_font);
        }

        let content_w = (title_rc.right - title_rc.left)
            .max(body_rc.right - body_rc.left)
            .max(scale(140, dpi))
            .min(max_text_w);
        let title_h = (title_rc.bottom - title_rc.top).max(scale(14, dpi));
        let body_h = (body_rc.bottom - body_rc.top).max(scale(14, dpi));
        let box_w = content_w + 2 * pad_x;
        let box_h = pad_y + title_h + gap + body_h + pad_y;

        let margin = scale(8, dpi);
        let offset = scale(14, dpi);
        let mut x = self.tooltip_anchor.x + offset;
        let mut y = self.tooltip_anchor.y + offset + scale(4, dpi);
        if x + box_w > client_w - margin {
            x = (client_w - margin - box_w).max(margin);
        }
        if y + box_h > client_h - margin {
            y = (self.tooltip_anchor.y - box_h - scale(10, dpi)).max(margin);
        }

        let shadow_r = RECT {
            left: x + scale(2, dpi),
            top: y + scale(3, dpi),
            right: x + box_w + scale(2, dpi),
            bottom: y + box_h + scale(3, dpi),
        };
        Self::draw_rounded_box(hdc, shadow_r, rgb(8, 10, 14), rgb(8, 10, 14), scale(8, dpi));

        let box_r = RECT {
            left: x,
            top: y,
            right: x + box_w,
            bottom: y + box_h,
        };
        Self::draw_rounded_box(hdc, box_r, rgb(22, 27, 36), COL_BLUE, scale(8, dpi));

        let mut draw_title_r = RECT {
            left: x + pad_x,
            top: y + pad_y,
            right: x + pad_x + content_w,
            bottom: y + pad_y + title_h + scale(2, dpi),
        };
        let mut draw_body_r = RECT {
            left: x + pad_x,
            top: y + pad_y + title_h + gap,
            right: x + pad_x + content_w,
            bottom: y + box_h - pad_y + scale(2, dpi),
        };
        unsafe {
            SetBkMode(hdc, TRANSPARENT as i32);
            let old_font = SelectObject(hdc, self.font_small_bold);
            SetTextColor(hdc, COL_TEXT);
            DrawTextW(
                hdc,
                title_wide.as_ptr(),
                title_wide.len().saturating_sub(1) as i32,
                &mut draw_title_r,
                DT_LEFT | DT_WORDBREAK | DT_NOPREFIX,
            );
            SelectObject(hdc, self.font_small);
            SetTextColor(hdc, COL_TEXT_LOG);
            DrawTextW(
                hdc,
                body_wide.as_ptr(),
                body_wide.len().saturating_sub(1) as i32,
                &mut draw_body_r,
                DT_LEFT | DT_WORDBREAK | DT_NOPREFIX,
            );
            SelectObject(hdc, old_font);
        }
    }

    fn handle_click(&mut self, target: HitTarget) {
        match target {
            HitTarget::ToggleWatch => {
                let next = !self.controller.snapshot().watching;
                self.controller.send(WorkerCommand::SetWatching(next));
            }
            HitTarget::Activate => self.controller.send(WorkerCommand::ActivateNow),
            HitTarget::Restore => self.controller.send(WorkerCommand::RestoreNow),
            HitTarget::CleanMemoryNow => {
                self.controller
                    .send(WorkerCommand::CleanMemoryNow("manuel (GUI)".to_string()));
            }
            HitTarget::DryRun => self.controller.send(WorkerCommand::RunDryRun),
            HitTarget::OpenConfig => open_config_file(self.hwnd, &self.config_path),
            HitTarget::ReloadConfig => self.controller.send(WorkerCommand::ReloadConfig),
            HitTarget::RelaunchAdmin => {
                if relaunch_elevated(self.hwnd) {
                    self.exiting = true;
                    unsafe { DestroyWindow(self.hwnd) };
                }
            }
            HitTarget::SelectTab(tab) => {
                self.active_tab = tab;
                if tab == Tab::DiskCleaner {
                    let snap = self.controller.snapshot();
                    if !snap.disk_loaded && !snap.disk_busy {
                        self.controller.send(WorkerCommand::LoadDiskEntries);
                    }
                }
                unsafe { InvalidateRect(self.hwnd, null(), 0) };
            }
            HitTarget::SetFilter(mode) => {
                self.filter_mode = mode;
                self.pending_resort = true;
                self.tab_scroll[0] = 0;
                unsafe { InvalidateRect(self.hwnd, null(), 0) };
            }
            HitTarget::SetSort(mode) => {
                self.sort_mode = mode;
                self.pending_resort = true;
                self.tab_scroll[0] = 0;
                unsafe { InvalidateRect(self.hwnd, null(), 0) };
            }
            HitTarget::ResortNow => {
                self.pending_resort = true;
                self.tab_scroll[0] = 0;
                unsafe { InvalidateRect(self.hwnd, null(), 0) };
            }
            HitTarget::ToggleKillByName { name, category } => {
                self.controller
                    .send(WorkerCommand::ToggleKillByName { name, category });
            }
            HitTarget::AddWhitelist(name) => {
                self.controller.send(WorkerCommand::AddToWhitelist { name });
            }
            HitTarget::RemoveWhitelist(name) => {
                self.controller
                    .send(WorkerCommand::RemoveFromWhitelist { name });
            }
            HitTarget::ProcessToggle(idx) => {
                self.controller.send(WorkerCommand::ToggleProcess(idx));
            }
            HitTarget::ForceKillToggle(idx) => {
                self.controller.send(WorkerCommand::ToggleForceKill(idx));
            }
            HitTarget::RelaunchToggle(idx) => {
                self.controller.send(WorkerCommand::ToggleRelaunch(idx));
            }
            HitTarget::AutoRelaunchToggle => {
                self.controller.send(WorkerCommand::ToggleAutoRelaunchAll);
            }
            HitTarget::SetAllRelaunch(enable) => {
                self.controller.send(WorkerCommand::SetAllRelaunch(enable));
            }
            HitTarget::RemoveKillProcess(idx) => {
                self.controller.send(WorkerCommand::RemoveKillProcess(idx));
            }
            HitTarget::ToggleMemoryArea(area) => {
                self.controller.send(WorkerCommand::ToggleMemoryArea(area));
            }
            HitTarget::ToggleCleanOnGameStart => {
                self.controller.send(WorkerCommand::ToggleCleanOnGameStart);
            }
            HitTarget::ToggleCleanWhileGaming => {
                self.controller.send(WorkerCommand::ToggleCleanWhileGaming);
            }
            HitTarget::CycleAutoCleanInterval => {
                self.controller.send(WorkerCommand::CycleAutoCleanInterval);
            }
            HitTarget::CycleAutoCleanBelowPercent => {
                self.controller
                    .send(WorkerCommand::CycleAutoCleanBelowPercent);
            }
            HitTarget::ToggleMemoryHotkey => {
                self.controller.send(WorkerCommand::ToggleMemoryHotkey);
            }
            HitTarget::ToggleMemoryNotifications => {
                self.controller
                    .send(WorkerCommand::ToggleMemoryNotifications);
            }
            HitTarget::ToggleProtectGamesInCleaner => {
                self.controller
                    .send(WorkerCommand::ToggleProtectGamesInCleaner);
            }
            HitTarget::RemoveMemoryExclusion(name) => {
                self.controller
                    .send(WorkerCommand::RemoveMemoryExclusion(name));
            }
            HitTarget::DiskScan => {
                self.controller.send(WorkerCommand::ScanDiskNow);
            }
            HitTarget::DiskClean => {
                self.controller.send(WorkerCommand::CleanDiskNow);
            }
            HitTarget::DiskCancel => {
                self.controller.send(WorkerCommand::CancelDiskOp);
            }
            HitTarget::DiskSetFilter(f) => {
                self.disk_filter = f;
                self.tab_scroll[3] = 0;
                unsafe { InvalidateRect(self.hwnd, null(), 0) };
            }
            HitTarget::DiskToggleEntry(name) => {
                self.controller.send(WorkerCommand::ToggleDiskEntry(name));
            }
            HitTarget::DiskDefaults => {
                self.controller.send(WorkerCommand::SelectSafeDiskDefaults);
            }
            HitTarget::DiskClearAll => {
                self.controller.send(WorkerCommand::DeselectAllDiskEntries);
            }
            HitTarget::NetAnalyze => {
                self.controller.send(WorkerCommand::AnalyzeNetworkNow);
            }
            HitTarget::NetApply => {
                self.controller.send(WorkerCommand::ApplyNetworkNow);
            }
            HitTarget::NetRestore => {
                self.controller.send(WorkerCommand::RestoreNetworkNow);
            }
            HitTarget::NetSetRoute(mode) => {
                self.controller
                    .send(WorkerCommand::SetNetworkRoutingMode(mode));
            }
            HitTarget::NetSetDns(preset) => {
                self.controller
                    .send(WorkerCommand::SetNetworkDnsPreset(preset));
            }
            HitTarget::NetToggleOnGameStart => {
                self.controller.send(WorkerCommand::ToggleNetworkOnGameStart);
            }
            HitTarget::NetToggleNagle => {
                self.controller.send(WorkerCommand::ToggleNetworkNagle);
            }
            HitTarget::NetToggleThrottling => {
                self.controller.send(WorkerCommand::ToggleNetworkThrottling);
            }
            HitTarget::NetToggleQos => {
                self.controller.send(WorkerCommand::ToggleNetworkQos);
            }
            HitTarget::NetToggleNicPower => {
                self.controller.send(WorkerCommand::ToggleNetworkNicPower);
            }
            HitTarget::NetToggleLso => {
                self.controller.send(WorkerCommand::ToggleNetworkLso);
            }
            HitTarget::NetToggleWlanAutoconfig => {
                self.controller
                    .send(WorkerCommand::ToggleNetworkWlanAutoconfig);
            }
            HitTarget::NetToggleMtu => {
                self.controller.send(WorkerCommand::ToggleNetworkMtu);
            }
            HitTarget::NetToggleRelay => {
                self.controller.send(WorkerCommand::ToggleNetworkRelay);
            }
            HitTarget::ServiceToggle(idx) => {
                self.controller.send(WorkerCommand::ToggleService(idx));
            }
            HitTarget::PowerPlanToggle => {
                self.controller.send(WorkerCommand::TogglePowerPlan);
            }
        }
    }

    fn show_tray_menu(&mut self) {
        let snap = self.controller.snapshot();
        unsafe {
            let menu = CreatePopupMenu();
            if menu.is_null() {
                return;
            }
            let open_lbl = to_wide_null("Ouvrir DFWOptimizer");
            let act_lbl = to_wide_null("Activer maintenant");
            let res_lbl = to_wide_null("Restaurer");
            let clean_lbl = to_wide_null("Nettoyer la RAM maintenant");
            let watch_lbl = to_wide_null("Surveillance auto");
            let cfg_lbl = to_wide_null("Ouvrir config.json");
            let quit_lbl = to_wide_null("Quitter (et restaurer)");

            AppendMenuW(menu, MF_STRING, MENU_OPEN, open_lbl.as_ptr());
            AppendMenuW(menu, MF_SEPARATOR, 0, null());
            AppendMenuW(menu, MF_STRING, MENU_ACTIVATE, act_lbl.as_ptr());
            AppendMenuW(menu, MF_STRING, MENU_RESTORE, res_lbl.as_ptr());
            AppendMenuW(menu, MF_STRING, MENU_CLEAN_RAM, clean_lbl.as_ptr());
            let watch_flags = if snap.watching {
                MF_STRING | MF_CHECKED
            } else {
                MF_STRING
            };
            AppendMenuW(menu, watch_flags, MENU_WATCH, watch_lbl.as_ptr());
            AppendMenuW(menu, MF_SEPARATOR, 0, null());
            AppendMenuW(menu, MF_STRING, MENU_CONFIG, cfg_lbl.as_ptr());
            AppendMenuW(menu, MF_SEPARATOR, 0, null());
            AppendMenuW(menu, MF_STRING, MENU_QUIT, quit_lbl.as_ptr());

            let mut pt = POINT { x: 0, y: 0 };
            GetCursorPos(&mut pt);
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
}

impl Drop for AppState {
    fn drop(&mut self) {
        if self.hotkey_registered {
            unsafe { UnregisterHotKey(self.hwnd, HOTKEY_CLEAN_RAM_ID) };
            self.hotkey_registered = false;
        }
        unsafe { KillTimer(self.hwnd, TOOLTIP_TIMER_ID) };
        self.remove_tray_icon();
        for f in [
            self.font_title,
            self.font_ui,
            self.font_ui_bold,
            self.font_small,
            self.font_small_bold,
            self.font_metric,
            self.font_log,
        ] {
            if !f.is_null() {
                unsafe { DeleteObject(f) };
            }
        }
        if !self.brush_log.is_null() {
            unsafe { DeleteObject(self.brush_log) };
        }
        for ic in [
            self.icon_idle_big,
            self.icon_idle_small,
            self.icon_active_big,
            self.icon_active_small,
        ] {
            if !ic.is_null() {
                unsafe { DestroyIcon(ic) };
            }
        }
    }
}

fn load_app_icon(hinstance: *mut c_void, size: i32, accent_rgb: (u8, u8, u8)) -> HICON {
    let icon = icon::create_hicon(size, accent_rgb);
    if !icon.is_null() {
        return icon;
    }
    // Repli sur l'icône embarquée dans les ressources PE (ID 1)
    unsafe {
        LoadImageW(
            hinstance,
            1usize as *const u16,
            IMAGE_ICON,
            size,
            size,
            LR_DEFAULTCOLOR,
        ) as HICON
    }
}

fn open_config_file(hwnd: HWND, path: &PathBuf) {
    let op = to_wide_null("open");
    let file = to_wide_null(&path.display().to_string());
    unsafe {
        ShellExecuteW(hwnd, op.as_ptr(), file.as_ptr(), null(), null(), SW_SHOW);
    }
}

fn relaunch_elevated(hwnd: HWND) -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let op = to_wide_null("runas");
    let file = to_wide_null(&exe.display().to_string());
    let res = unsafe { ShellExecuteW(hwnd, op.as_ptr(), file.as_ptr(), null(), null(), SW_SHOW) };
    (res as isize) > 32
}

unsafe fn state_ptr<'a>(hwnd: HWND) -> Option<&'a mut AppState> {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
    if ptr.is_null() {
        None
    } else {
        Some(&mut *ptr)
    }
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if let Some(state) = state_ptr(hwnd) {
        if state.msg_taskbar_created != 0 && msg == state.msg_taskbar_created {
            state.add_tray_icon();
            return 0;
        }
    }

    match msg {
        WM_ERASEBKGND => 1,
        WM_GETMINMAXINFO => {
            if let Some(mmi) = (lparam as *mut MINMAXINFO).as_mut() {
                let dpi = GetDpiForWindow(hwnd).max(96);
                mmi.ptMinTrackSize.x = scale(940, dpi);
                mmi.ptMinTrackSize.y = scale(640, dpi);
            }
            0
        }
        WM_DPICHANGED => {
            let new_dpi = (wparam & 0xFFFF) as u32;
            if let Some(state) = state_ptr(hwnd) {
                state.recreate_fonts(new_dpi.max(96));
                if let Some(suggested) = (lparam as *const RECT).as_ref() {
                    SetWindowPos(
                        hwnd,
                        null_mut(),
                        suggested.left,
                        suggested.top,
                        suggested.right - suggested.left,
                        suggested.bottom - suggested.top,
                        0x0014, // SWP_NOACTIVATE | SWP_NOZORDER
                    );
                }
                InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_SIZE => {
            if let Some(state) = state_ptr(hwnd) {
                let mut rc: RECT = std::mem::zeroed();
                GetClientRect(hwnd, &mut rc);
                state.layout_log_control(rc.right - rc.left, rc.bottom - rc.top);
                InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_CTLCOLORSTATIC => {
            if let Some(state) = state_ptr(hwnd) {
                let hdc = wparam as HDC;
                SetTextColor(hdc, COL_TEXT_LOG);
                SetBkColor(hdc, COL_CARD_INNER);
                return state.brush_log as LRESULT;
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_PAINT => {
            let mut ps: PAINTSTRUCT = std::mem::zeroed();
            let hdc = BeginPaint(hwnd, &mut ps);
            let mut rc: RECT = std::mem::zeroed();
            GetClientRect(hwnd, &mut rc);
            let w = (rc.right - rc.left).max(1);
            let h = (rc.bottom - rc.top).max(1);
            if let Some(state) = state_ptr(hwnd) {
                let mem_dc = CreateCompatibleDC(hdc);
                let mem_bmp = CreateCompatibleBitmap(hdc, w, h);
                let old_bmp = SelectObject(mem_dc, mem_bmp);
                state.paint(mem_dc, w, h);
                BitBlt(hdc, 0, 0, w, h, mem_dc, 0, 0, SRCCOPY);
                SelectObject(mem_dc, old_bmp);
                DeleteObject(mem_bmp);
                DeleteDC(mem_dc);
            }
            EndPaint(hwnd, &ps);
            0
        }
        WM_MOUSEMOVE => {
            if let Some(state) = state_ptr(hwnd) {
                if !state.tracking_mouse_leave {
                    let mut tme = TRACKMOUSEEVENT {
                        cbSize: std::mem::size_of::<TRACKMOUSEEVENT>() as u32,
                        dwFlags: TME_LEAVE,
                        hwndTrack: hwnd,
                        dwHoverTime: 0,
                    };
                    TrackMouseEvent(&mut tme);
                    state.tracking_mouse_leave = true;
                }
                let x = (lparam & 0xFFFF) as i16 as i32;
                let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
                state.hover_in_list = rect_contains(&state.list_rect, x, y);
                let next_hover = state
                    .hit_regions
                    .iter()
                    .find(|hr| rect_contains(&hr.rect, x, y))
                    .map(|hr| hr.target.clone());
                let mut need_redraw = false;
                if next_hover != state.hover_target {
                    state.hover_target = next_hover;
                    need_redraw = true;
                }

                let next_tip_key = state
                    .tooltip_regions
                    .iter()
                    .rev()
                    .find(|tr| rect_contains(&tr.rect, x, y))
                    .map(|tr| tr.key.clone());
                if next_tip_key != state.hover_tooltip_key {
                    KillTimer(hwnd, TOOLTIP_TIMER_ID);
                    if state.tooltip_visible {
                        state.tooltip_visible = false;
                        need_redraw = true;
                    }
                    state.hover_tooltip_key = next_tip_key;
                    state.tooltip_anchor = POINT { x, y };
                    if state.hover_tooltip_key.is_some() {
                        SetTimer(hwnd, TOOLTIP_TIMER_ID, TOOLTIP_DELAY_MS, None);
                    }
                } else if !state.tooltip_visible {
                    state.tooltip_anchor = POINT { x, y };
                }

                if need_redraw {
                    InvalidateRect(hwnd, null(), 0);
                }
            }
            0
        }
        WM_MOUSELEAVE => {
            if let Some(state) = state_ptr(hwnd) {
                state.tracking_mouse_leave = false;
                state.hover_in_list = false;
                KillTimer(hwnd, TOOLTIP_TIMER_ID);
                let mut redraw = false;
                if state.hover_target.is_some() {
                    state.hover_target = None;
                    redraw = true;
                }
                if state.tooltip_visible || state.hover_tooltip_key.is_some() {
                    state.tooltip_visible = false;
                    state.hover_tooltip_key = None;
                    redraw = true;
                }
                if redraw {
                    InvalidateRect(hwnd, null(), 0);
                }
            }
            0
        }
        WM_TIMER => {
            if wparam == TOOLTIP_TIMER_ID {
                KillTimer(hwnd, TOOLTIP_TIMER_ID);
                if let Some(state) = state_ptr(hwnd) {
                    if state.hover_tooltip_key.is_some() {
                        state.tooltip_visible = true;
                        InvalidateRect(hwnd, null(), 0);
                    }
                }
            }
            0
        }
        WM_HOTKEY => {
            if wparam as i32 == HOTKEY_CLEAN_RAM_ID {
                if let Some(state) = state_ptr(hwnd) {
                    state.controller.send(WorkerCommand::CleanMemoryNow(
                        "raccourci Ctrl+Shift+M".to_string(),
                    ));
                }
            }
            0
        }
        WM_SETCURSOR => {
            if let Some(state) = state_ptr(hwnd) {
                if state.hover_target.is_some() {
                    SetCursor(LoadCursorW(null_mut(), IDC_HAND));
                    return 1;
                }
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_LBUTTONDOWN => {
            if let Some(state) = state_ptr(hwnd) {
                KillTimer(hwnd, TOOLTIP_TIMER_ID);
                state.tooltip_visible = false;
                let x = (lparam & 0xFFFF) as i16 as i32;
                let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
                if let Some(target) = state
                    .hit_regions
                    .iter()
                    .find(|hr| rect_contains(&hr.rect, x, y))
                    .map(|hr| hr.target.clone())
                {
                    state.handle_click(target);
                }
            }
            0
        }
        WM_MOUSEWHEEL => {
            if let Some(state) = state_ptr(hwnd) {
                KillTimer(hwnd, TOOLTIP_TIMER_ID);
                state.tooltip_visible = false;
                let delta = ((wparam >> 16) & 0xFFFF) as i16 as i32;
                let step = if delta > 0 { -2 } else { 2 };
                let mut pt = POINT {
                    x: (lparam & 0xFFFF) as i16 as i32,
                    y: ((lparam >> 16) & 0xFFFF) as i16 as i32,
                };
                ScreenToClient(hwnd, &mut pt);
                if rect_contains(&state.list_rect, pt.x, pt.y) {
                    let idx = AppState::tab_index(state.active_tab);
                    state.tab_scroll[idx] = (state.tab_scroll[idx] + step).max(0);
                    InvalidateRect(hwnd, null(), 0);
                }
            }
            0
        }
        WM_APP_STATE_UPDATED => {
            if let Some(state) = state_ptr(hwnd) {
                let snap = state.controller.snapshot();
                state.update_tray(snap.active, snap.watching, &snap.detected_game);
                state.sync_hotkey(snap.config.memory_cleaner.enable_hotkey);
                if snap.notification_seq > state.last_seen_notification_seq {
                    state.last_seen_notification_seq = snap.notification_seq;
                    if let Some((ref title, ref body)) = snap.last_notification {
                        state.show_tray_notification(title, body);
                    }
                }
                state.sync_logs(&snap);
                InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_APP_TRAY => {
            let event = (lparam & 0xFFFF) as u32;
            if event == WM_LBUTTONUP || event == WM_LBUTTONDBLCLK {
                ShowWindow(hwnd, SW_RESTORE);
                SetForegroundWindow(hwnd);
                InvalidateRect(hwnd, null(), 0);
            } else if event == WM_MBUTTONUP {
                if let Some(state) = state_ptr(hwnd) {
                    state.controller.send(WorkerCommand::CleanMemoryNow(
                        "clic molette tray".to_string(),
                    ));
                }
            } else if event == WM_RBUTTONUP {
                if let Some(state) = state_ptr(hwnd) {
                    state.show_tray_menu();
                }
            }
            0
        }
        WM_COMMAND => {
            if let Some(state) = state_ptr(hwnd) {
                match wparam & 0xFFFF {
                    MENU_OPEN => {
                        ShowWindow(hwnd, SW_RESTORE);
                        SetForegroundWindow(hwnd);
                        InvalidateRect(hwnd, null(), 0);
                    }
                    MENU_ACTIVATE => state.controller.send(WorkerCommand::ActivateNow),
                    MENU_RESTORE => state.controller.send(WorkerCommand::RestoreNow),
                    MENU_CLEAN_RAM => state.controller.send(WorkerCommand::CleanMemoryNow(
                        "menu tray".to_string(),
                    )),
                    MENU_WATCH => {
                        let next = !state.controller.snapshot().watching;
                        state.controller.send(WorkerCommand::SetWatching(next));
                    }
                    MENU_CONFIG => open_config_file(hwnd, &state.config_path),
                    MENU_QUIT => {
                        state.exiting = true;
                        DestroyWindow(hwnd);
                    }
                    _ => {}
                }
            }
            0
        }
        WM_CLOSE => {
            if let Some(state) = state_ptr(hwnd) {
                if state.exiting {
                    DestroyWindow(hwnd);
                } else {
                    ShowWindow(hwnd, SW_HIDE);
                }
            } else {
                DestroyWindow(hwnd);
            }
            0
        }
        WM_QUERYENDSESSION => 1,
        WM_ENDSESSION => {
            if wparam != 0 {
                if let Some(state) = state_ptr(hwnd) {
                    state.controller.shutdown();
                }
            }
            0
        }
        WM_DESTROY => {
            let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
            if !ptr.is_null() {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                let mut boxed = Box::from_raw(ptr);
                boxed.controller.shutdown();
                drop(boxed);
            }
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

pub fn run(opts: GuiOptions) -> Result<(), String> {
    unsafe {
        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

        // Single-instance guard
        let mutex_name = to_wide_null(SINGLE_INSTANCE_MUTEX);
        let mutex = CreateMutexW(null(), 0, mutex_name.as_ptr());
        if GetLastError() == ERROR_ALREADY_EXISTS {
            let cls = to_wide_null(WINDOW_CLASS);
            let existing = FindWindowW(cls.as_ptr(), null());
            if !existing.is_null() {
                ShowWindow(existing, SW_RESTORE);
                SetForegroundWindow(existing);
            }
            if !mutex.is_null() {
                CloseHandle(mutex);
            }
            return Ok(());
        }

        let hinstance = GetModuleHandleW(null());
        let class_name = to_wide_null(WINDOW_CLASS);
        let title = to_wide_null("DFWOptimizer");
        let big_size = GetSystemMetrics(SM_CXICON)
            .max(GetSystemMetrics(SM_CYICON))
            .max(32);
        let small_size = GetSystemMetrics(SM_CXSMICON)
            .max(GetSystemMetrics(SM_CYSMICON))
            .max(16);

        let icon_idle_big = load_app_icon(hinstance, big_size, (59, 130, 246));
        let icon_idle_small = load_app_icon(hinstance, small_size, (59, 130, 246));
        let icon_active_big = load_app_icon(hinstance, big_size, (34, 197, 94));
        let icon_active_small = load_app_icon(hinstance, small_size, (34, 197, 94));

        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: 0,
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: icon_idle_big,
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            hbrBackground: null_mut(),
            lpszMenuName: null(),
            lpszClassName: class_name.as_ptr(),
            hIconSm: icon_idle_small,
        };
        RegisterClassExW(&wc);

        let init_dpi = GetDpiForSystem().max(96);
        let mut wr = RECT {
            left: 0,
            top: 0,
            right: scale(1080, init_dpi),
            bottom: scale(760, init_dpi),
        };
        AdjustWindowRectExForDpi(&mut wr, WS_OVERLAPPEDWINDOW, 0, WS_EX_APPWINDOW, init_dpi);
        let mut win_w = wr.right - wr.left;
        let mut win_h = wr.bottom - wr.top;

        let mut work: RECT = std::mem::zeroed();
        let (win_x, win_y) = if SystemParametersInfoW(
            SPI_GETWORKAREA,
            0,
            (&mut work as *mut RECT).cast::<c_void>(),
            0,
        ) != 0
        {
            let max_w = ((work.right - work.left) as f32 * 0.92) as i32;
            let max_h = ((work.bottom - work.top) as f32 * 0.92) as i32;
            win_w = win_w.min(max_w);
            win_h = win_h.min(max_h);
            (
                work.left + ((work.right - work.left) - win_w) / 2,
                work.top + ((work.bottom - work.top) - win_h) / 2,
            )
        } else {
            (CW_USEDEFAULT, CW_USEDEFAULT)
        };

        let hwnd = CreateWindowExW(
            WS_EX_APPWINDOW,
            class_name.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPEDWINDOW,
            win_x,
            win_y,
            win_w,
            win_h,
            null_mut(),
            null_mut(),
            hinstance,
            null(),
        );
        if hwnd.is_null() {
            if !mutex.is_null() {
                CloseHandle(mutex);
            }
            return Err("Impossible de créer la fenêtre Win32 DFWOptimizer.".to_string());
        }

        let dark: i32 = 1;
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
            (&dark as *const i32).cast::<c_void>(),
            std::mem::size_of::<i32>() as u32,
        );

        let edit_class = to_wide_null("EDIT");
        let empty = to_wide_null("");
        let log_edit = CreateWindowExW(
            0,
            edit_class.as_ptr(),
            empty.as_ptr(),
            WS_CHILD | WS_VISIBLE | WS_VSCROLL | (ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY) as u32,
            0,
            0,
            100,
            100,
            hwnd,
            null_mut(),
            hinstance,
            null(),
        );

        let dpi = GetDpiForWindow(hwnd).max(96);
        let msg_taskbar_created = RegisterWindowMessageW(to_wide_null("TaskbarCreated").as_ptr());
        let config_path = opts.config_path.clone();
        let hwnd_send = hwnd as usize;
        let controller = GuiController::spawn(
            opts.clone(),
            Box::new(move || {
                PostMessageW(hwnd_send as HWND, WM_APP_STATE_UPDATED, 0, 0);
            }),
        );

        let initial_hotkey_enabled = controller.snapshot().config.memory_cleaner.enable_hotkey;
        let mut app_state = Box::new(AppState {
            hwnd,
            log_edit,
            controller,
            config_path,
            dpi,
            msg_taskbar_created,
            font_title: null_mut(),
            font_ui: null_mut(),
            font_ui_bold: null_mut(),
            font_small: null_mut(),
            font_small_bold: null_mut(),
            font_metric: null_mut(),
            font_log: null_mut(),
            brush_log: CreateSolidBrush(COL_CARD_INNER),
            icon_idle_big,
            icon_idle_small,
            icon_active_big,
            icon_active_small,
            tray_active_state: false,
            hotkey_registered: false,
            last_seen_notification_seq: 0,
            active_tab: Tab::Analyzer,
            filter_mode: FilterMode::NonEssential,
            disk_filter: DiskFilter::All,
            sort_mode: SortMode::Impact,
            pinned_order: Vec::new(),
            last_displayed_apps: Vec::new(),
            pending_resort: true,
            hover_in_list: false,
            hit_regions: Vec::new(),
            tooltip_regions: Vec::new(),
            hover_target: None,
            hover_tooltip_key: None,
            tooltip_visible: false,
            tooltip_anchor: POINT { x: 0, y: 0 },
            tracking_mouse_leave: false,
            list_rect: std::mem::zeroed(),
            tab_scroll: [0; 7],
            last_log_text: String::new(),
            exiting: false,
        });
        app_state.apply_window_icons(false);
        app_state.recreate_fonts(dpi);
        app_state.add_tray_icon();
        app_state.sync_hotkey(initial_hotkey_enabled);

        let mut crc: RECT = std::mem::zeroed();
        GetClientRect(hwnd, &mut crc);
        app_state.layout_log_control(crc.right - crc.left, crc.bottom - crc.top);

        let raw_ptr = Box::into_raw(app_state);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, raw_ptr as isize);

        if !opts.start_minimized {
            ShowWindow(hwnd, SW_SHOW);
        }

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        if !mutex.is_null() {
            CloseHandle(mutex);
        }
        Ok(())
    }
}
