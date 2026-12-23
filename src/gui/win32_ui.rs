//! Interface native Win32 (GDI double-buffered + DWM dark mode + System Tray).
//!
//! Zéro WebView2, zéro Electron, zéro surcoût VRAM.

use crate::gui::controller::{GuiController, UiSnapshot, WorkerCommand};
use crate::gui::GuiOptions;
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
    BeginPaint, BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, CreateDIBSection, CreateFontW,
    CreatePen, CreateSolidBrush, DeleteDC, DeleteObject, DrawTextW, EndPaint, FillRect,
    InvalidateRect, RoundRect, SelectObject, SetBkColor, SetBkMode, SetTextColor, BITMAPINFO,
    BITMAPINFOHEADER, BI_RGB, CLEARTYPE_QUALITY, DIB_RGB_COLORS, DT_CENTER, DT_END_ELLIPSIS,
    DT_LEFT, DT_RIGHT, DT_SINGLELINE, DT_VCENTER, FW_BOLD, FW_NORMAL, FW_SEMIBOLD, HBRUSH, HDC,
    HFONT, PAINTSTRUCT, PS_SOLID, SRCCOPY, TRANSPARENT,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::HiDpi::{
    GetDpiForWindow, SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows_sys::Win32::UI::Shell::{
    ShellExecuteW, Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE,
    NIM_MODIFY, NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateIconIndirect, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
    DestroyIcon, DestroyMenu, DestroyWindow, DispatchMessageW, FindWindowW, GetClientRect,
    GetCursorPos, GetMessageW, GetSystemMetrics, GetWindowLongPtrW, LoadCursorW, MoveWindow,
    PostMessageW, PostQuitMessage, RegisterClassW, SendMessageW, SetCursor, SetForegroundWindow,
    SetWindowLongPtrW, SetWindowTextW, ShowWindow, TrackPopupMenu, TranslateMessage,
    CW_USEDEFAULT, ES_AUTOVSCROLL, ES_MULTILINE, ES_READONLY, GWLP_USERDATA, HICON, ICONINFO,
    IDC_ARROW, IDC_HAND, MF_CHECKED, MF_SEPARATOR, MF_STRING, MINMAXINFO, MSG, SM_CXSCREEN,
    SM_CYSCREEN, SW_HIDE, SW_RESTORE, SW_SHOW, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RIGHTBUTTON,
    WM_APP, WM_CLOSE, WM_COMMAND, WM_CTLCOLORSTATIC, WM_DESTROY, WM_ENDSESSION, WM_ERASEBKGND,
    WM_GETMINMAXINFO, WM_LBUTTONDBLCLK, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEMOVE, WM_MOUSEWHEEL,
    WM_NULL, WM_PAINT, WM_QUERYENDSESSION, WM_RBUTTONUP, WM_SETCURSOR, WM_SIZE, WNDCLASSW,
    WS_CHILD, WS_EX_APPWINDOW, WS_OVERLAPPEDWINDOW, WS_VISIBLE, WS_VSCROLL,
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

/// Crée une icône ARGB 32x32 en mémoire (bouclier minimaliste bleu ou vert).
fn create_shield_icon(accent_rgb: (u8, u8, u8)) -> HICON {
    const SIZE: i32 = 32;
    let mut bits_ptr: *mut c_void = null_mut();
    let bmi = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: SIZE,
            biHeight: -SIZE, // top-down
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            biSizeImage: 0,
            biXPelsPerMeter: 0,
            biYPelsPerMeter: 0,
            biClrUsed: 0,
            biClrImportant: 0,
        },
        bmiColors: [unsafe { std::mem::zeroed() }],
    };

    unsafe {
        let color_bmp = CreateDIBSection(null_mut(), &bmi, DIB_RGB_COLORS, &mut bits_ptr, null_mut(), 0);
        if color_bmp.is_null() || bits_ptr.is_null() {
            return null_mut();
        }
        let pixels = std::slice::from_raw_parts_mut(bits_ptr as *mut u32, (SIZE * SIZE) as usize);
        let (ar, ag, ab) = accent_rgb;
        for y in 0..SIZE {
            for x in 0..SIZE {
                let nx = (x as f32 - 15.5).abs() / 12.0;
                let in_shield = if y >= 3 && y <= 15 {
                    nx <= 1.0
                } else if y > 15 && y <= 28 {
                    let t = (y - 15) as f32 / 13.0;
                    nx <= (1.0 - t * 0.92)
                } else {
                    false
                };
                let idx = (y * SIZE + x) as usize;
                if in_shield {
                    let border = if y <= 5 || (y <= 15 && nx > 0.84) {
                        true
                    } else if y > 15 {
                        let t = (y - 15) as f32 / 13.0;
                        nx > (1.0 - t * 0.92) - 0.16 || y >= 27
                    } else {
                        false
                    };
                    let (r, g, b) = if border {
                        (
                            ar.saturating_add(30),
                            ag.saturating_add(30),
                            ab.saturating_add(30),
                        )
                    } else {
                        // Petite éclair/barre claire au centre
                        let bar = (y >= 10 && y <= 20 && (x >= 14 && x <= 17))
                            || (y >= 13 && y <= 16 && (x >= 10 && x <= 21));
                        if bar {
                            (245, 248, 250)
                        } else {
                            (ar, ag, ab)
                        }
                    };
                    pixels[idx] = 0xFF00_0000 | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32);
                } else {
                    pixels[idx] = 0;
                }
            }
        }

        let mask_bmp = CreateCompatibleBitmap(null_mut(), SIZE, SIZE);
        let icon_info = ICONINFO {
            fIcon: 1,
            xHotspot: 0,
            yHotspot: 0,
            hbmMask: mask_bmp,
            hbmColor: color_bmp,
        };
        let icon = CreateIconIndirect(&icon_info);
        DeleteObject(color_bmp);
        if !mask_bmp.is_null() {
            DeleteObject(mask_bmp);
        }
        icon
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HitTarget {
    ToggleWatch,
    Activate,
    Restore,
    DryRun,
    OpenConfig,
    ReloadConfig,
    RelaunchAdmin,
    ProcessToggle(usize),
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
    font_title: HFONT,
    font_ui: HFONT,
    font_ui_bold: HFONT,
    font_small: HFONT,
    font_metric: HFONT,
    font_log: HFONT,
    brush_log: HBRUSH,
    icon_idle: HICON,
    icon_active: HICON,
    tray_active_state: bool,
    hit_regions: Vec<HitRegion>,
    hover_target: Option<HitTarget>,
    left_list_rect: RECT,
    right_list_rect: RECT,
    left_scroll: i32,
    right_scroll: i32,
    last_log_text: String,
    exiting: bool,
}

impl AppState {
    fn recreate_fonts(&mut self, dpi: u32) {
        self.dpi = dpi;
        for f in [
            self.font_title,
            self.font_ui,
            self.font_ui_bold,
            self.font_small,
            self.font_metric,
            self.font_log,
        ] {
            if !f.is_null() {
                unsafe { DeleteObject(f) };
            }
        }
        self.font_title = make_font(dpi, 20, FW_BOLD, "Segoe UI");
        self.font_ui = make_font(dpi, 13, FW_NORMAL, "Segoe UI");
        self.font_ui_bold = make_font(dpi, 13, FW_SEMIBOLD, "Segoe UI");
        self.font_small = make_font(dpi, 11, FW_NORMAL, "Segoe UI");
        self.font_metric = make_font(dpi, 21, FW_BOLD, "Segoe UI");
        self.font_log = make_font(dpi, 12, FW_NORMAL, "Consolas");
        if !self.log_edit.is_null() {
            unsafe {
                SendMessageW(self.log_edit, WM_SETFONT, self.font_log as WPARAM, 1);
            }
        }
    }

    fn update_tray(&mut self, active: bool, watching: bool, detected_game: &str) {
        let icon = if active {
            self.icon_active
        } else {
            self.icon_idle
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
            Shell_NotifyIconW(NIM_MODIFY, &nid);
        }
        self.tray_active_state = active;
    }

    fn add_tray_icon(&self) {
        let tip_wide = to_wide_null("gamemode-rs — Surveillance passive");
        let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = self.hwnd;
        nid.uID = TRAY_ICON_ID;
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = WM_APP_TRAY;
        nid.hIcon = self.icon_idle;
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
        let m = scale(18, self.dpi);
        let log_h = scale(140, self.dpi).max(90);
        let pad = scale(10, self.dpi);
        let header_h = scale(26, self.dpi);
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
                flags | DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS,
            );
            SelectObject(hdc, old_font);
        }
    }

    fn draw_toggle_switch(hdc: HDC, x: i32, y: i32, dpi: u32, enabled: bool) -> RECT {
        let w = scale(38, dpi);
        let h = scale(20, dpi);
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

    fn paint(&mut self, hdc: HDC, client_w: i32, client_h: i32) {
        let snap = self.controller.snapshot();
        self.sync_logs(&snap);
        self.hit_regions.clear();
        let dpi = self.dpi;
        let m = scale(18, dpi);
        let gap = scale(12, dpi);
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
        let header_top = m;
        let header_h = scale(52, dpi);
        Self::draw_text_in(
            hdc,
            "gamemode-rs",
            RECT {
                left: m,
                top: header_top,
                right: m + scale(180, dpi),
                bottom: header_top + scale(28, dpi),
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
                top: header_top + scale(28, dpi),
                right: client_w - m - scale(320, dpi),
                bottom: header_top + header_h,
            },
            COL_TEXT_MUTED,
            self.font_small,
            DT_LEFT,
        );

        // Badge élévation
        let elev_w = scale(124, dpi);
        let elev_h = scale(26, dpi);
        let elev_r = RECT {
            left: client_w - m - elev_w,
            top: header_top + scale(10, dpi),
            right: client_w - m,
            bottom: header_top + scale(10, dpi) + elev_h,
        };
        let (elev_text, elev_fg, elev_bg) = if snap.elevated {
            ("Admin ✓", COL_GREEN, COL_GREEN_BG)
        } else {
            ("Non-Admin ⚠", COL_AMBER, COL_AMBER_BG)
        };
        Self::draw_rounded_box(hdc, elev_r, elev_bg, elev_fg, elev_h);
        Self::draw_text_in(hdc, elev_text, elev_r, elev_fg, self.font_small, DT_CENTER);

        // Pill statut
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
        Self::draw_rounded_box(hdc, pill_r, pill_bg, pill_fg, elev_h);
        Self::draw_text_in(hdc, pill_text, pill_r, pill_fg, self.font_small, DT_CENTER);

        // 2. Cartes de télémétrie (RAM, CPU, VRAM)
        let cards_top = header_top + header_h + scale(10, dpi);
        let cards_h = scale(92, dpi);
        let card_w = (client_w - 2 * m - 2 * gap) / 3;

        let ram_ratio = if snap.metrics.ram_total_mb > 0 {
            snap.metrics.ram_used_mb as f32 / snap.metrics.ram_total_mb as f32
        } else {
            0.0
        };
        let ram_sub = match snap.ram_freed_mb() {
            Some(freed) if freed > 0 => {
                format!(
                    "{} Mo libres  •  {freed} Mo libérés",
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
            if snap.metrics.vram_used_mb.is_some() {
                0.0
            } else {
                0.0
            },
            COL_BLUE,
            radius,
        );

        // 3. Barre de boutons d'action
        let btn_top = cards_top + cards_h + scale(12, dpi);
        let btn_h = scale(34, dpi);
        let btn_gap = scale(8, dpi);
        let mut bx = m;
        let buttons: Vec<(&str, HitTarget, COLORREF, COLORREF)> = {
            let mut list = vec![
                (
                    if snap.watching {
                        "Surveillance : ON"
                    } else {
                        "Surveillance : OFF"
                    },
                    HitTarget::ToggleWatch,
                    if snap.watching { COL_BLUE_BG } else { COL_BTN },
                    if snap.watching { COL_BLUE } else { COL_BORDER },
                ),
                ("Activer", HitTarget::Activate, COL_GREEN_BG, COL_GREEN),
                ("Restaurer", HitTarget::Restore, COL_BTN, COL_BORDER),
                ("Dry-Run", HitTarget::DryRun, COL_BTN, COL_BORDER),
                ("config.json", HitTarget::OpenConfig, COL_BTN, COL_BORDER),
                ("Recharger", HitTarget::ReloadConfig, COL_BTN, COL_BORDER),
            ];
            if !snap.elevated {
                list.push((
                    "Relancer en Admin",
                    HitTarget::RelaunchAdmin,
                    COL_AMBER_BG,
                    COL_AMBER,
                ));
            }
            list
        };
        for (label, target, bg, border) in buttons {
            let bw = scale(
                match target {
                    HitTarget::ToggleWatch => 138,
                    HitTarget::RelaunchAdmin => 138,
                    HitTarget::OpenConfig => 104,
                    HitTarget::ReloadConfig => 96,
                    _ => 88,
                },
                dpi,
            );
            let r = RECT {
                left: bx,
                top: btn_top,
                right: bx + bw,
                bottom: btn_top + btn_h,
            };
            let fill = if self.hover_target == Some(target) {
                COL_BTN_HOVER
            } else {
                bg
            };
            Self::draw_rounded_box(hdc, r, fill, border, scale(7, dpi));
            Self::draw_text_in(hdc, label, r, COL_TEXT, self.font_ui_bold, DT_CENTER);
            self.hit_regions.push(HitRegion { rect: r, target });
            bx += bw + btn_gap;
        }

        // 4. Deux panneaux côte à côte : Applications et Services/Alimentation
        let log_h = scale(140, dpi).max(90);
        let panels_top = btn_top + btn_h + scale(12, dpi);
        let panels_bottom = client_h - m - log_h - scale(12, dpi);
        let panel_w = (client_w - 2 * m - gap) / 2;

        let left_panel = RECT {
            left: m,
            top: panels_top,
            right: m + panel_w,
            bottom: panels_bottom,
        };
        let right_panel = RECT {
            left: m + panel_w + gap,
            top: panels_top,
            right: client_w - m,
            bottom: panels_bottom,
        };

        let header_row_h = scale(32, dpi);
        let row_h = scale(32, dpi);

        // Panneau gauche : Applications
        Self::draw_rounded_box(hdc, left_panel, COL_CARD, COL_BORDER, radius);
        Self::draw_text_in(
            hdc,
            "Applications à fermer (config.json)",
            RECT {
                left: left_panel.left + scale(12, dpi),
                top: left_panel.top,
                right: left_panel.right - scale(12, dpi),
                bottom: left_panel.top + header_row_h,
            },
            COL_TEXT,
            self.font_ui_bold,
            DT_LEFT,
        );
        self.left_list_rect = RECT {
            left: left_panel.left + scale(8, dpi),
            top: left_panel.top + header_row_h,
            right: left_panel.right - scale(8, dpi),
            bottom: left_panel.bottom - scale(8, dpi),
        };
        let visible_rows = ((self.left_list_rect.bottom - self.left_list_rect.top) / row_h).max(1);
        let max_left_scroll = (snap.config.kill_processes.len() as i32 - visible_rows).max(0);
        self.left_scroll = self.left_scroll.clamp(0, max_left_scroll);

        for (offset, idx) in (self.left_scroll as usize..snap.config.kill_processes.len()).enumerate()
        {
            let ry = self.left_list_rect.top + offset as i32 * row_h;
            if ry + row_h > self.left_list_rect.bottom + scale(2, dpi) {
                break;
            }
            let rule = &snap.config.kill_processes[idx];
            let denied = safety::is_process_denied(&rule.name);
            let row_r = RECT {
                left: self.left_list_rect.left,
                top: ry + scale(2, dpi),
                right: self.left_list_rect.right,
                bottom: ry + row_h - scale(2, dpi),
            };
            let target = HitTarget::ProcessToggle(idx);
            let row_fill = if self.hover_target == Some(target) {
                COL_BTN
            } else {
                COL_CARD_INNER
            };
            let row_border = if denied {
                COL_BORDER_BLOCKED
            } else {
                COL_BORDER
            };
            Self::draw_rounded_box(hdc, row_r, row_fill, row_border, scale(6, dpi));

            let sw_rect = Self::draw_toggle_switch(
                hdc,
                row_r.left + scale(8, dpi),
                row_r.top + (row_r.bottom - row_r.top - scale(20, dpi)) / 2,
                dpi,
                rule.enabled && !denied,
            );
            let tag = if denied {
                "BLOQUÉ".to_string()
            } else {
                format!("[{}]", rule.category.to_string().to_ascii_uppercase())
            };
            let tag_color = if denied { COL_AMBER } else { COL_TEXT_MUTED };
            Self::draw_text_in(
                hdc,
                &rule.name,
                RECT {
                    left: sw_rect.right + scale(10, dpi),
                    top: row_r.top,
                    right: row_r.right - scale(68, dpi),
                    bottom: row_r.bottom,
                },
                COL_TEXT,
                self.font_ui,
                DT_LEFT,
            );
            Self::draw_text_in(
                hdc,
                &tag,
                RECT {
                    left: row_r.right - scale(68, dpi),
                    top: row_r.top,
                    right: row_r.right - scale(8, dpi),
                    bottom: row_r.bottom,
                },
                tag_color,
                self.font_small,
                DT_RIGHT,
            );
            if !denied {
                self.hit_regions.push(HitRegion {
                    rect: row_r,
                    target,
                });
            }
        }

        // Panneau droit : Services + Plan d'alimentation
        Self::draw_rounded_box(hdc, right_panel, COL_CARD, COL_BORDER, radius);
        Self::draw_text_in(
            hdc,
            "Services Windows & Alimentation",
            RECT {
                left: right_panel.left + scale(12, dpi),
                top: right_panel.top,
                right: right_panel.right - scale(12, dpi),
                bottom: right_panel.top + header_row_h,
            },
            COL_TEXT,
            self.font_ui_bold,
            DT_LEFT,
        );
        self.right_list_rect = RECT {
            left: right_panel.left + scale(8, dpi),
            top: right_panel.top + header_row_h,
            right: right_panel.right - scale(8, dpi),
            bottom: right_panel.bottom - scale(8, dpi),
        };
        let total_right_items = snap.config.stop_services.len() + 1;
        let max_right_scroll = (total_right_items as i32 - visible_rows).max(0);
        self.right_scroll = self.right_scroll.clamp(0, max_right_scroll);

        for (offset, item_idx) in (self.right_scroll as usize..total_right_items).enumerate() {
            let ry = self.right_list_rect.top + offset as i32 * row_h;
            if ry + row_h > self.right_list_rect.bottom + scale(2, dpi) {
                break;
            }
            let row_r = RECT {
                left: self.right_list_rect.left,
                top: ry + scale(2, dpi),
                right: self.right_list_rect.right,
                bottom: ry + row_h - scale(2, dpi),
            };
            if item_idx == 0 {
                let target = HitTarget::PowerPlanToggle;
                let row_fill = if self.hover_target == Some(target) {
                    COL_BTN
                } else {
                    COL_CARD_INNER
                };
                Self::draw_rounded_box(hdc, row_r, row_fill, COL_BLUE, scale(6, dpi));
                let sw_rect = Self::draw_toggle_switch(
                    hdc,
                    row_r.left + scale(8, dpi),
                    row_r.top + (row_r.bottom - row_r.top - scale(20, dpi)) / 2,
                    dpi,
                    snap.config.manage_power_plan,
                );
                Self::draw_text_in(
                    hdc,
                    "Plan Performances élevées",
                    RECT {
                        left: sw_rect.right + scale(10, dpi),
                        top: row_r.top,
                        right: row_r.right - scale(68, dpi),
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
                        left: row_r.right - scale(68, dpi),
                        top: row_r.top,
                        right: row_r.right - scale(8, dpi),
                        bottom: row_r.bottom,
                    },
                    COL_BLUE,
                    self.font_small,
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
                let row_fill = if self.hover_target == Some(target) {
                    COL_BTN
                } else {
                    COL_CARD_INNER
                };
                let row_border = if denied {
                    COL_BORDER_BLOCKED
                } else {
                    COL_BORDER
                };
                Self::draw_rounded_box(hdc, row_r, row_fill, row_border, scale(6, dpi));
                let sw_rect = Self::draw_toggle_switch(
                    hdc,
                    row_r.left + scale(8, dpi),
                    row_r.top + (row_r.bottom - row_r.top - scale(20, dpi)) / 2,
                    dpi,
                    rule.enabled && !denied,
                );
                Self::draw_text_in(
                    hdc,
                    &rule.name,
                    RECT {
                        left: sw_rect.right + scale(10, dpi),
                        top: row_r.top,
                        right: row_r.right - scale(68, dpi),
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
                        left: row_r.right - scale(68, dpi),
                        top: row_r.top,
                        right: row_r.right - scale(8, dpi),
                        bottom: row_r.bottom,
                    },
                    if denied { COL_AMBER } else { COL_TEXT_MUTED },
                    self.font_small,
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

        // 5. Cadre du journal d'activité (le texte est affiché par le contrôle EDIT enfant)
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
                bottom: log_card.top + scale(26, dpi),
            },
            COL_TEXT_MUTED,
            self.font_small,
            DT_LEFT,
        );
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
        let pad = scale(14, dpi);
        Self::draw_text_in(
            hdc,
            label,
            RECT {
                left: r.left + pad,
                top: r.top + scale(10, dpi),
                right: r.right - pad,
                bottom: r.top + scale(26, dpi),
            },
            COL_TEXT_MUTED,
            self.font_small,
            DT_LEFT,
        );
        Self::draw_text_in(
            hdc,
            value,
            RECT {
                left: r.left + pad,
                top: r.top + scale(26, dpi),
                right: r.right - pad,
                bottom: r.top + scale(56, dpi),
            },
            COL_TEXT,
            self.font_metric,
            DT_LEFT,
        );
        let bar_h = scale(5, dpi);
        let bar_bg = RECT {
            left: r.left + pad,
            top: r.top + scale(60, dpi),
            right: r.right - pad,
            bottom: r.top + scale(60, dpi) + bar_h,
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
                top: r.top + scale(68, dpi),
                right: r.right - pad,
                bottom: r.bottom - scale(6, dpi),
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
            HitTarget::ProcessToggle(idx) => {
                self.controller.send(WorkerCommand::ToggleProcess(idx));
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
        if !self.icon_idle.is_null() {
            unsafe { DestroyIcon(self.icon_idle) };
        }
        if !self.icon_active.is_null() {
            unsafe { DestroyIcon(self.icon_active) };
        }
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
    match msg {
        WM_ERASEBKGND => 1,
        WM_GETMINMAXINFO => {
            if let Some(mmi) = (lparam as *mut MINMAXINFO).as_mut() {
                let dpi = GetDpiForWindow(hwnd).max(96);
                mmi.ptMinTrackSize.x = scale(740, dpi);
                mmi.ptMinTrackSize.y = scale(560, dpi);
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
                let next_hover = state
                    .hit_regions
                    .iter()
                    .find(|hr| rect_contains(&hr.rect, x, y))
                    .map(|hr| hr.target);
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
        WM_LBUTTONDOWN | WM_LBUTTONUP => {
            if msg == WM_LBUTTONDOWN {
                if let Some(state) = state_ptr(hwnd) {
                    let x = (lparam & 0xFFFF) as i16 as i32;
                    let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
                    if let Some(target) = state
                        .hit_regions
                        .iter()
                        .find(|hr| rect_contains(&hr.rect, x, y))
                        .map(|hr| hr.target)
                    {
                        state.handle_click(target);
                    }
                }
            }
            0
        }
        WM_MOUSEWHEEL => {
            if let Some(state) = state_ptr(hwnd) {
                let delta = ((wparam >> 16) & 0xFFFF) as i16 as i32;
                let step = if delta > 0 { -1 } else { 1 };
                let mut pt = POINT {
                    x: (lparam & 0xFFFF) as i16 as i32,
                    y: ((lparam >> 16) & 0xFFFF) as i16 as i32,
                };
                // Convertit en coordonnées client approximatives via GetCursorPos + MapWindowPoints simplifié
                GetCursorPos(&mut pt);
                let mut wrc: RECT = std::mem::zeroed();
                let mut crc: RECT = std::mem::zeroed();
                windows_sys::Win32::UI::WindowsAndMessaging::GetWindowRect(hwnd, &mut wrc);
                GetClientRect(hwnd, &mut crc);
                let border_x = ((wrc.right - wrc.left) - (crc.right - crc.left)) / 2;
                let title_y = (wrc.bottom - wrc.top) - (crc.bottom - crc.top) - border_x;
                let cx = pt.x - wrc.left - border_x;
                let cy = pt.y - wrc.top - title_y;
                if rect_contains(&state.left_list_rect, cx, cy) {
                    state.left_scroll = (state.left_scroll + step).max(0);
                    InvalidateRect(hwnd, null(), 0);
                } else if rect_contains(&state.right_list_rect, cx, cy) {
                    state.right_scroll = (state.right_scroll + step).max(0);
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
        // DPI Per-Monitor v2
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
        let icon_idle = create_shield_icon((59, 130, 246));
        let icon_active = create_shield_icon((34, 197, 94));

        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: icon_idle,
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            hbrBackground: null_mut(),
            lpszMenuName: null(),
            lpszClassName: class_name.as_ptr(),
        };
        RegisterClassW(&wc);

        let screen_w = GetSystemMetrics(SM_CXSCREEN);
        let screen_h = GetSystemMetrics(SM_CYSCREEN);
        let win_w = 900;
        let win_h = 680;
        let win_x = if screen_w > win_w {
            (screen_w - win_w) / 2
        } else {
            CW_USEDEFAULT
        };
        let win_y = if screen_h > win_h {
            (screen_h - win_h) / 2
        } else {
            CW_USEDEFAULT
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

        // Barre de titre sombre Windows 11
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
            font_title: null_mut(),
            font_ui: null_mut(),
            font_ui_bold: null_mut(),
            font_small: null_mut(),
            font_metric: null_mut(),
            font_log: null_mut(),
            brush_log: CreateSolidBrush(COL_CARD_INNER),
            icon_idle,
            icon_active,
            tray_active_state: false,
            hit_regions: Vec::new(),
            hover_target: None,
            left_list_rect: std::mem::zeroed(),
            right_list_rect: std::mem::zeroed(),
            left_scroll: 0,
            right_scroll: 0,
            last_log_text: String::new(),
            exiting: false,
        });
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
