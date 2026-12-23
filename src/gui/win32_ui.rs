//! Interface native Win32 (GDI double-buffered + DWM dark mode + System Tray + 4 onglets).
//!
//! Zéro WebView2, zéro Electron, zéro surcoût VRAM.

use crate::analyzer::{self, AnalyzedApp, AppStopStatus, FilterMode, SortMode};
use crate::config::ResourceCategory;
use crate::gui::controller::{GuiController, UiSnapshot, WorkerCommand};
use crate::gui::icon;
use crate::gui::GuiOptions;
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
    CLEARTYPE_QUALITY, DT_CENTER, DT_END_ELLIPSIS, DT_LEFT, DT_NOPREFIX, DT_RIGHT, DT_SINGLELINE,
    DT_VCENTER, FW_BOLD, FW_NORMAL, FW_SEMIBOLD, HBRUSH, HDC, HFONT, PAINTSTRUCT, PS_SOLID,
    SRCCOPY, TRANSPARENT,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::HiDpi::{
    AdjustWindowRectExForDpi, GetDpiForSystem, GetDpiForWindow, SetProcessDpiAwarenessContext,
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows_sys::Win32::UI::Shell::{
    ShellExecuteW, Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE,
    NIM_MODIFY, NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon, DestroyMenu,
    DestroyWindow, DispatchMessageW, FindWindowW, GetClientRect, GetCursorPos, GetMessageW,
    GetSystemMetrics, GetWindowLongPtrW, LoadCursorW, LoadImageW, MoveWindow, PostMessageW,
    PostQuitMessage, RegisterClassExW, RegisterWindowMessageW, SendMessageW, SetCursor,
    SetForegroundWindow, SetWindowLongPtrW, SetWindowPos, SetWindowTextW, ShowWindow,
    SystemParametersInfoW, TrackPopupMenu, TranslateMessage, CW_USEDEFAULT, ES_AUTOVSCROLL,
    ES_MULTILINE, ES_READONLY, GWLP_USERDATA, HICON, ICON_BIG, ICON_SMALL, IDC_ARROW, IDC_HAND,
    IMAGE_ICON, LR_DEFAULTCOLOR, MF_CHECKED, MF_SEPARATOR, MF_STRING, MINMAXINFO, MSG, SM_CXICON,
    SM_CXSMICON, SM_CYICON, SM_CYSMICON, SPI_GETWORKAREA, SW_HIDE, SW_RESTORE, SW_SHOW,
    TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RIGHTBUTTON, WM_APP, WM_CLOSE, WM_COMMAND,
    WM_CTLCOLORSTATIC, WM_DESTROY, WM_DPICHANGED, WM_ENDSESSION, WM_ERASEBKGND, WM_GETMINMAXINFO,
    WM_LBUTTONDBLCLK, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEMOVE, WM_MOUSEWHEEL, WM_NULL, WM_PAINT,
    WM_QUERYENDSESSION, WM_RBUTTONUP, WM_SETCURSOR, WM_SETICON, WM_SIZE, WNDCLASSEXW, WS_CHILD,
    WS_EX_APPWINDOW, WS_OVERLAPPEDWINDOW, WS_VISIBLE, WS_VSCROLL,
};

const WINDOW_CLASS: &str = "GamemodeRsGuiClass";
const SINGLE_INSTANCE_MUTEX: &str = "Local\\gamemode-rs-gui-instance";

const WM_APP_STATE_UPDATED: u32 = WM_APP + 1;
const WM_APP_TRAY: u32 = WM_APP + 2;

const TRAY_ICON_ID: u32 = 1;
const MENU_OPEN: usize = 1001;
const MENU_ACTIVATE: usize = 1002;
const MENU_RESTORE: usize = 1003;
const MENU_WATCH: usize = 1004;
const MENU_CONFIG: usize = 1005;
const MENU_QUIT: usize = 1006;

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
    Whitelist,
    Services,
}

#[derive(Clone, PartialEq, Eq)]
enum HitTarget {
    ToggleWatch,
    Activate,
    Restore,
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
    RemoveKillProcess(usize),
    ServiceToggle(usize),
    PowerPlanToggle,
}

struct HitRegion {
    rect: RECT,
    target: HitTarget,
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
    active_tab: Tab,
    filter_mode: FilterMode,
    sort_mode: SortMode,
    pinned_order: Vec<String>,
    last_displayed_apps: Vec<AnalyzedApp>,
    pending_resort: bool,
    hover_in_list: bool,
    hit_regions: Vec<HitRegion>,
    hover_target: Option<HitTarget>,
    list_rect: RECT,
    tab_scroll: [i32; 4],
    last_log_text: String,
    exiting: bool,
}

impl AppState {
    fn tab_index(tab: Tab) -> usize {
        match tab {
            Tab::Analyzer => 0,
            Tab::KillList => 1,
            Tab::Whitelist => 2,
            Tab::Services => 3,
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
        let tip = format!("gamemode-rs — {status} ({detected_game})");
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
        let tip_wide = to_wide_null("gamemode-rs — Surveillance passive");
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
            "gamemode-rs",
            RECT {
                left: m,
                top: header_top,
                right: m + scale(180, dpi),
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
                "{} / {} Mo",
                snap.metrics.ram_used_mb, snap.metrics.ram_total_mb
            )
        } else {
            "N/A".to_string()
        };
        self.draw_metric_card(
            hdc,
            RECT {
                left: m,
                top: cards_top,
                right: m + card_w,
                bottom: cards_top + cards_h,
            },
            "RAM UTILISÉE",
            &ram_val,
            &ram_sub,
            ram_ratio,
            COL_BLUE,
            radius,
        );

        let cpu_val = format!("{:.1} %", snap.metrics.cpu_percent);
        let cpu_sub = format!("État debounce : {}", snap.debounce_state);
        self.draw_metric_card(
            hdc,
            RECT {
                left: m + card_w + gap,
                top: cards_top,
                right: m + 2 * card_w + gap,
                bottom: cards_top + cards_h,
            },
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

        let vram_val = snap
            .metrics
            .vram_used_mb
            .map(|v| format!("{v} Mo"))
            .unwrap_or_else(|| "N/A".to_string());
        let vram_sub = format!("Source : {}", snap.metrics.vram_source);
        self.draw_metric_card(
            hdc,
            RECT {
                left: m + 2 * (card_w + gap),
                top: cards_top,
                right: client_w - m,
                bottom: cards_top + cards_h,
            },
            "VRAM DÉDIÉE",
            &vram_val,
            &vram_sub,
            0.0,
            COL_BLUE,
            radius,
        );

        // 3. Barre de boutons d'action (adaptative)
        let btn_top = cards_top + cards_h + scale(10, dpi);
        let btn_h = scale(32, dpi);
        let btn_gap = scale(8, dpi);
        let mut bx = m;
        let mut buttons: Vec<(&str, HitTarget, COLORREF, COLORREF, i32)> = vec![
            (
                if snap.watching {
                    "Surveillance : ON"
                } else {
                    "Surveillance : OFF"
                },
                HitTarget::ToggleWatch,
                if snap.watching { COL_BLUE_BG } else { COL_BTN },
                if snap.watching { COL_BLUE } else { COL_BORDER },
                132,
            ),
            ("Activer", HitTarget::Activate, COL_GREEN_BG, COL_GREEN, 80),
            ("Restaurer", HitTarget::Restore, COL_BTN, COL_BORDER, 86),
            ("Dry-Run", HitTarget::DryRun, COL_BTN, COL_BORDER, 78),
            ("config.json", HitTarget::OpenConfig, COL_BTN, COL_BORDER, 96),
            ("Recharger", HitTarget::ReloadConfig, COL_BTN, COL_BORDER, 88),
        ];
        if !snap.elevated {
            buttons.push((
                "Relancer en Admin",
                HitTarget::RelaunchAdmin,
                COL_AMBER_BG,
                COL_AMBER,
                132,
            ));
        }
        for (label, target, bg, border, width_px) in buttons {
            let bw = scale(width_px, dpi);
            let r = RECT {
                left: bx,
                top: btn_top,
                right: (bx + bw).min(client_w - m),
                bottom: btn_top + btn_h,
            };
            if r.right > r.left + scale(20, dpi) {
                self.draw_pill_button(hdc, r, label, target, bg, border, COL_TEXT, self.font_ui_bold);
            }
            bx += bw + btn_gap;
        }

        // 4. Carte centrale à 4 onglets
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
            (Tab::Analyzer, "Analyse temps réel".to_string(), 148),
            (
                Tab::KillList,
                format!("Apps à fermer ({})", snap.config.kill_processes.len()),
                148,
            ),
            (
                Tab::Whitelist,
                format!("Whitelist ({})", snap.config.whitelist_processes.len()),
                120,
            ),
            (Tab::Services, "Services & Alimentation".to_string(), 168),
        ];
        let mut tx = m;
        for (tab, label, w_px) in tabs {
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
            tx += tw + scale(6, dpi);
        }

        Self::draw_rounded_box(hdc, panel_r, COL_CARD, COL_BORDER, radius);

        match self.active_tab {
            Tab::Analyzer => self.paint_analyzer_tab(hdc, &snap, panel_r),
            Tab::KillList => self.paint_kill_list_tab(hdc, &snap, panel_r),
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
    }

    fn paint_analyzer_tab(&mut self, hdc: HDC, snap: &UiSnapshot, panel: RECT) {
        let dpi = self.dpi;
        let pad = scale(12, dpi);
        let toolbar_y = panel.top + scale(8, dpi);
        let ctrl_h = scale(24, dpi);

        // Filtres (3 modes)
        let mut x = panel.left + pad;
        for (mode, label, w_px) in [
            (FilterMode::NonEssential, "Non essentielles", 112),
            (FilterMode::ArmedOnly, "Kill ON", 64),
            (FilterMode::All, "Toutes", 58),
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
        for (mode, label, w_px) in [
            (SortMode::Impact, "Impact", 54),
            (SortMode::Ram, "RAM", 42),
            (SortMode::Cpu, "CPU", 40),
            (SortMode::Gpu, "GPU", 40),
            (SortMode::Name, "Nom", 42),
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

        // Interrupteur global de relance automatique à la fin du jeu
        let auto_r = RECT {
            left: panel.left + pad,
            top: hdr_y,
            right: panel.left + pad + scale(310, dpi),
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
            "Relancer auto les apps fermées à la fin",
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

        Self::draw_text_in(
            hdc,
            "ON/OFF • Doux/Force • Relance • Whitelist",
            RECT {
                left: auto_r.right + scale(10, dpi),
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
                self.hit_regions.push(HitRegion {
                    rect: RECT {
                        left: row_r.left,
                        top: row_r.top,
                        right: sw.right + scale(12, dpi),
                        bottom: row_r.bottom,
                    },
                    target: HitTarget::ProcessToggle(idx),
                });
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

            let will_relaunch = optimizer::should_relaunch_rule(rule, &snap.config);
            let rel_r = RECT {
                left: fk_r.right + scale(5, dpi),
                top: y1,
                right: fk_r.right + scale(72, dpi),
                bottom: y2,
            };
            self.draw_pill_button(
                hdc,
                rel_r,
                if will_relaunch { "Relance ✓" } else { "Relance" },
                HitTarget::RelaunchToggle(idx),
                if will_relaunch { COL_GREEN_BG } else { COL_BTN },
                if will_relaunch { COL_GREEN } else { COL_BORDER },
                if will_relaunch { COL_GREEN } else { COL_TEXT_MUTED },
                self.font_small_bold,
            );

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
        }

        self.draw_scrollbar(hdc, self.list_rect, total, visible_rows, scroll);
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
        let scroll = self.tab_scroll[2].clamp(0, max_scroll);
        self.tab_scroll[2] = scroll;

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
        let scroll = self.tab_scroll[3].clamp(0, max_scroll);
        self.tab_scroll[3] = scroll;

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

    fn handle_click(&mut self, target: HitTarget) {
        match target {
            HitTarget::ToggleWatch => {
                let next = !self.controller.snapshot().watching;
                self.controller.send(WorkerCommand::SetWatching(next));
            }
            HitTarget::Activate => self.controller.send(WorkerCommand::ActivateNow),
            HitTarget::Restore => self.controller.send(WorkerCommand::RestoreNow),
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
            HitTarget::RemoveKillProcess(idx) => {
                self.controller.send(WorkerCommand::RemoveKillProcess(idx));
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
            let open_lbl = to_wide_null("Ouvrir gamemode-rs");
            let act_lbl = to_wide_null("Activer maintenant");
            let res_lbl = to_wide_null("Restaurer");
            let watch_lbl = to_wide_null("Surveillance auto");
            let cfg_lbl = to_wide_null("Ouvrir config.json");
            let quit_lbl = to_wide_null("Quitter (et restaurer)");

            AppendMenuW(menu, MF_STRING, MENU_OPEN, open_lbl.as_ptr());
            AppendMenuW(menu, MF_SEPARATOR, 0, null());
            AppendMenuW(menu, MF_STRING, MENU_ACTIVATE, act_lbl.as_ptr());
            AppendMenuW(menu, MF_STRING, MENU_RESTORE, res_lbl.as_ptr());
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
                mmi.ptMinTrackSize.x = scale(860, dpi);
                mmi.ptMinTrackSize.y = scale(620, dpi);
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
                let x = (lparam & 0xFFFF) as i16 as i32;
                let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
                state.hover_in_list = rect_contains(&state.list_rect, x, y);
                let next_hover = state
                    .hit_regions
                    .iter()
                    .find(|hr| rect_contains(&hr.rect, x, y))
                    .map(|hr| hr.target.clone());
                if next_hover != state.hover_target {
                    state.hover_target = next_hover;
                    InvalidateRect(hwnd, null(), 0);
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
        let title = to_wide_null("gamemode-rs");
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
            right: scale(1040, init_dpi),
            bottom: scale(740, init_dpi),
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
            return Err("Impossible de créer la fenêtre Win32 gamemode-gui.".to_string());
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
            active_tab: Tab::Analyzer,
            filter_mode: FilterMode::NonEssential,
            sort_mode: SortMode::Impact,
            pinned_order: Vec::new(),
            last_displayed_apps: Vec::new(),
            pending_resort: true,
            hover_in_list: false,
            hit_regions: Vec::new(),
            hover_target: None,
            list_rect: std::mem::zeroed(),
            tab_scroll: [0; 4],
            last_log_text: String::new(),
            exiting: false,
        });
        app_state.apply_window_icons(false);
        app_state.recreate_fonts(dpi);
        app_state.add_tray_icon();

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
