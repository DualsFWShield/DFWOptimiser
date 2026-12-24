//! Hôte Win32 natif pour `peak-rust` :
//! - Fenêtre DPI-aware Per-Monitor V2 + DWM Dark/Light Mode dynamique
//! - Blit mémoire 32 bits (`CreateDIBSection` top-down) uniquement quand l'image change
//! - Timer d'animation coupé dès le repos (0 % CPU en veille ou réduit dans le tray)
//! - Pont complet clavier / souris / molette / curseur / presse-papiers Windows
//! - System Tray (`Shell_NotifyIconW` avec nouvelles icônes veille/actif), instance unique,
//!   raccourci global `Ctrl+Shift+M`, réduction dans le tray et restauration atomique à la sortie.

use crate::gui::controller::{GuiController, WorkerCommand};
use crate::gui::icon;
use crate::gui::peak_ui::{dfw_theme, PeakApp, UiAction};
use crate::gui::GuiOptions;
use crate::win_utils::to_wide_null;
use peak_rust::geom::vec2;
use peak_rust::input::{Event as PeakEvent, Key as PeakKey};
use peak_rust::{CursorIcon, Runtime};
use std::ffi::c_void;
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::time::Instant;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE, HWND, LPARAM, LRESULT, POINT, RECT,
    WPARAM,
};
use windows_sys::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_USE_IMMERSIVE_DARK_MODE};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, BitBlt, CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, EndPaint,
    InvalidateRect, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HBITMAP,
    HDC, PAINTSTRUCT, SRCCOPY,
};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, OpenClipboard, SetClipboardData,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::HiDpi::{
    AdjustWindowRectExForDpi, GetDpiForSystem, GetDpiForWindow, GetSystemMetricsForDpi,
    SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetKeyState, RegisterHotKey, ReleaseCapture, SetCapture, TrackMouseEvent, UnregisterHotKey,
    MOD_CONTROL, MOD_NOREPEAT, MOD_SHIFT, TME_LEAVE, TRACKMOUSEEVENT, VK_BACK, VK_CONTROL,
    VK_DELETE, VK_DOWN, VK_END, VK_ESCAPE, VK_HOME, VK_LEFT, VK_MENU, VK_RETURN, VK_RIGHT,
    VK_SHIFT, VK_SPACE, VK_TAB, VK_UP,
};
use windows_sys::Win32::UI::Shell::{
    SetCurrentProcessExplicitAppUserModelID, ShellExecuteW, Shell_NotifyIconW, NIF_ICON, NIF_INFO,
    NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon, DestroyMenu,
    DestroyWindow, DispatchMessageW, FindWindowW, GetClientRect, GetCursorPos, GetMessageW,
    GetWindowLongPtrW, IsIconic, IsWindowVisible, KillTimer, LoadCursorW, LoadImageW, PostMessageW,
    PostQuitMessage, RegisterClassExW, RegisterWindowMessageW, SendMessageW, SetClassLongPtrW,
    SetCursor, SetForegroundWindow, SetTimer, SetWindowLongPtrW, SetWindowPos, ShowWindow,
    SystemParametersInfoW, TrackPopupMenu, TranslateMessage, CW_USEDEFAULT, GCLP_HICON,
    GCLP_HICONSM, GWLP_USERDATA, HICON, ICON_BIG, ICON_SMALL, IDC_ARROW, IDC_HAND, IDC_IBEAM,
    IMAGE_ICON, LR_DEFAULTCOLOR, MF_CHECKED, MF_SEPARATOR, MF_STRING, MINMAXINFO, MSG, SM_CXICON,
    SM_CXSMICON, SM_CYICON, SM_CYSMICON, SPI_GETWORKAREA, SW_HIDE, SW_RESTORE, SW_SHOW,
    TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RIGHTBUTTON, WM_APP, WM_CAPTURECHANGED, WM_CHAR, WM_CLOSE,
    WM_COMMAND, WM_DESTROY, WM_DPICHANGED, WM_ENDSESSION, WM_ERASEBKGND, WM_GETMINMAXINFO,
    WM_HOTKEY, WM_KEYDOWN, WM_KILLFOCUS, WM_LBUTTONDBLCLK, WM_LBUTTONDOWN, WM_LBUTTONUP,
    WM_MBUTTONUP, WM_MOUSEMOVE, WM_MOUSEWHEEL, WM_NULL, WM_PAINT, WM_QUERYENDSESSION, WM_RBUTTONUP,
    WM_SETCURSOR, WM_SETICON, WM_SIZE, WM_TIMER, WNDCLASSEXW, WS_EX_APPWINDOW, WS_OVERLAPPEDWINDOW,
};

const WINDOW_CLASS: &str = "DFWOptimizerGuiClass";
const APP_USER_MODEL_ID: &str = "DualsFWShield.DFWOptimizer.2";
const SINGLE_INSTANCE_MUTEX: &str = "Local\\dfw-optimizer-gui-instance";

const WM_APP_STATE_UPDATED: u32 = WM_APP + 1;
const WM_APP_TRAY: u32 = WM_APP + 2;
const WM_MOUSELEAVE: u32 = 0x02A3;
const HTCLIENT: isize = 1;
const CF_UNICODETEXT: u32 = 13;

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
const ANIM_TIMER_ID: usize = 101;
const ANIM_INTERVAL_MS: u32 = 16;

fn scale_px(px: i32, dpi: u32) -> i32 {
    ((px as i64 * dpi as i64) / 96) as i32
}

fn is_key_down(vk: u16) -> bool {
    unsafe { (GetKeyState(vk as i32) as u16 & 0x8000) != 0 }
}

struct DibSurface {
    dc: HDC,
    bitmap: HBITMAP,
    old_bitmap: *mut c_void,
    bits: *mut u8,
    width: usize,
    height: usize,
}

impl DibSurface {
    fn new() -> Self {
        Self {
            dc: null_mut(),
            bitmap: null_mut(),
            old_bitmap: null_mut(),
            bits: null_mut(),
            width: 0,
            height: 0,
        }
    }

    unsafe fn ensure(&mut self, ref_dc: HDC, width: usize, height: usize) -> bool {
        if width == 0 || height == 0 {
            return false;
        }
        if self.width == width && self.height == height && !self.dc.is_null() && !self.bits.is_null()
        {
            return true;
        }
        self.destroy();

        let dc = CreateCompatibleDC(ref_dc);
        if dc.is_null() {
            return false;
        }

        let mut bmi: BITMAPINFO = std::mem::zeroed();
        bmi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
        bmi.bmiHeader.biWidth = width as i32;
        bmi.bmiHeader.biHeight = -(height as i32); // top-down
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;

        let mut bits: *mut c_void = null_mut();
        let bitmap = CreateDIBSection(dc, &bmi, DIB_RGB_COLORS, &mut bits, null_mut(), 0);
        if bitmap.is_null() || bits.is_null() {
            DeleteDC(dc);
            return false;
        }
        let old = SelectObject(dc, bitmap);
        self.dc = dc;
        self.bitmap = bitmap;
        self.old_bitmap = old;
        self.bits = bits.cast::<u8>();
        self.width = width;
        self.height = height;
        true
    }

    unsafe fn copy_rgba(&mut self, src_w: usize, src_h: usize, rgba: &[u8]) {
        if self.bits.is_null() || src_w == 0 || src_h == 0 {
            return;
        }
        let copy_w = self.width.min(src_w);
        let copy_h = self.height.min(src_h);
        for y in 0..copy_h {
            let src_row = &rgba[y * src_w * 4..y * src_w * 4 + copy_w * 4];
            let dst_row =
                std::slice::from_raw_parts_mut(self.bits.add(y * self.width * 4), copy_w * 4);
            for (src, dst) in src_row.chunks_exact(4).zip(dst_row.chunks_exact_mut(4)) {
                dst[0] = src[2]; // B
                dst[1] = src[1]; // G
                dst[2] = src[0]; // R
                dst[3] = 255;
            }
        }
    }

    unsafe fn destroy(&mut self) {
        if !self.dc.is_null() {
            if !self.old_bitmap.is_null() {
                SelectObject(self.dc, self.old_bitmap);
            }
            if !self.bitmap.is_null() {
                DeleteObject(self.bitmap);
            }
            DeleteDC(self.dc);
        }
        self.dc = null_mut();
        self.bitmap = null_mut();
        self.old_bitmap = null_mut();
        self.bits = null_mut();
        self.width = 0;
        self.height = 0;
    }
}

impl Drop for DibSurface {
    fn drop(&mut self) {
        unsafe { self.destroy() };
    }
}

struct HostState {
    hwnd: HWND,
    controller: GuiController,
    config_path: PathBuf,
    dpi: u32,
    msg_taskbar_created: u32,
    icon_idle_big: HICON,
    icon_idle_small: HICON,
    icon_active_big: HICON,
    icon_active_small: HICON,
    tray_active_state: bool,
    hotkey_registered: bool,
    last_seen_notification_seq: u64,
    tracking_mouse_leave: bool,
    high_surrogate: Option<u16>,
    runtime: Runtime,
    app: PeakApp,
    surface: DibSurface,
    surface_exposed: bool,
    last_frame: Instant,
    animating: bool,
    timer_armed: bool,
    cursor: CursorIcon,
    exiting: bool,
}

impl HostState {
    fn set_timer_state(&mut self, want: bool) {
        let can_animate = want && unsafe { IsWindowVisible(self.hwnd) != 0 && IsIconic(self.hwnd) == 0 };
        if can_animate && !self.timer_armed {
            unsafe { SetTimer(self.hwnd, ANIM_TIMER_ID, ANIM_INTERVAL_MS, None) };
            self.timer_armed = true;
        } else if !can_animate && self.timer_armed {
            unsafe { KillTimer(self.hwnd, ANIM_TIMER_ID) };
            self.timer_armed = false;
        }
    }

    fn apply_dwm_theme(&self, dark: bool) {
        let val: i32 = if dark { 1 } else { 0 };
        unsafe {
            DwmSetWindowAttribute(
                self.hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
                (&val as *const i32).cast::<c_void>(),
                std::mem::size_of::<i32>() as u32,
            );
        }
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
                SetClassLongPtrW(self.hwnd, GCLP_HICON, big as isize);
                SendMessageW(self.hwnd, WM_SETICON, ICON_BIG as WPARAM, big as LPARAM);
            }
            if !small.is_null() {
                SetClassLongPtrW(self.hwnd, GCLP_HICONSM, small as isize);
                SendMessageW(self.hwnd, WM_SETICON, ICON_SMALL as WPARAM, small as LPARAM);
                // ICON_SMALL2 (2) garantit l'icône la plus nette sur barre des tâches Windows 11
                SendMessageW(self.hwnd, WM_SETICON, 2, small as LPARAM);
            }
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

    fn remove_tray_icon(&self) {
        let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = self.hwnd;
        nid.uID = TRAY_ICON_ID;
        unsafe {
            Shell_NotifyIconW(NIM_DELETE, &nid);
        }
    }

    fn send_event(&mut self, event: PeakEvent) {
        self.runtime.event(event);
        unsafe { InvalidateRect(self.hwnd, null(), 0) };
    }

    fn paint_frame(&mut self, hdc: HDC, client_w: i32, client_h: i32) {
        let w = client_w.max(1) as usize;
        let h = client_h.max(1) as usize;
        let scale = (self.dpi.max(96) as f32) / 96.0;
        let now = Instant::now();
        let dt = if self.animating {
            (now - self.last_frame).as_secs_f32()
        } else {
            1.0 / 60.0
        };
        self.last_frame = now;

        let snap = self.controller.snapshot();
        let mut actions = Vec::new();
        let output = self
            .runtime
            .frame(w as f32 / scale, h as f32 / scale, scale, dt, |ui| {
                actions = self.app.build(ui, &snap);
            });

        self.animating = output.animating;
        self.cursor = output.cursor;
        if let Some(text) = output.copied {
            set_clipboard_text(self.hwnd, &text);
        }

        self.dispatch_actions(actions);

        unsafe {
            if self.surface.ensure(hdc, w, h) {
                if output.redrawn || self.surface_exposed {
                    let canvas = self.runtime.canvas();
                    self.surface
                        .copy_rgba(canvas.width(), canvas.height(), canvas.pixels());
                    self.surface_exposed = false;
                }
                BitBlt(
                    hdc,
                    0,
                    0,
                    client_w,
                    client_h,
                    self.surface.dc,
                    0,
                    0,
                    SRCCOPY,
                );
            }
        }
        self.set_timer_state(self.animating);
    }

    fn dispatch_actions(&mut self, actions: Vec<UiAction>) {
        for action in actions {
            match action {
                UiAction::Command(cmd) => self.controller.send(cmd),
                UiAction::OpenConfig => open_config_file(self.hwnd, &self.config_path),
                UiAction::RelaunchAdmin => {
                    if relaunch_elevated(self.hwnd) {
                        self.exiting = true;
                        unsafe { DestroyWindow(self.hwnd) };
                    }
                }
                UiAction::ThemeChanged(dark) => {
                    self.apply_dwm_theme(dark);
                }
            }
        }
    }

    fn handle_keydown(&mut self, vk: u32) {
        let ctrl = is_key_down(VK_CONTROL);
        let shift = is_key_down(VK_SHIFT);
        let alt = is_key_down(VK_MENU);

        if ctrl && !alt {
            match vk {
                0x41 => {
                    self.send_event(PeakEvent::Key(PeakKey::SelectAll));
                    return;
                }
                0x43 => {
                    self.send_event(PeakEvent::Key(PeakKey::Copy));
                    return;
                }
                0x58 => {
                    self.send_event(PeakEvent::Key(PeakKey::Cut));
                    return;
                }
                0x56 => {
                    if let Some(text) = get_clipboard_text(self.hwnd) {
                        self.send_event(PeakEvent::Paste(text));
                    }
                    return;
                }
                _ => {}
            }
        }

        let word = ctrl || alt;
        let key = match vk as u16 {
            VK_LEFT if shift => Some(PeakKey::SelectLeft),
            VK_RIGHT if shift => Some(PeakKey::SelectRight),
            VK_HOME if shift => Some(PeakKey::SelectHome),
            VK_END if shift => Some(PeakKey::SelectEnd),
            VK_LEFT if word => Some(PeakKey::WordLeft),
            VK_RIGHT if word => Some(PeakKey::WordRight),
            VK_BACK if word => Some(PeakKey::DeleteWordBack),
            VK_DELETE if word => Some(PeakKey::DeleteWordForward),
            VK_RETURN if shift => Some(PeakKey::NewLine),
            VK_RETURN => Some(PeakKey::Enter),
            VK_BACK => Some(PeakKey::Backspace),
            VK_DELETE => Some(PeakKey::Delete),
            VK_LEFT => Some(PeakKey::Left),
            VK_RIGHT => Some(PeakKey::Right),
            VK_UP => Some(PeakKey::Up),
            VK_DOWN => Some(PeakKey::Down),
            VK_HOME => Some(PeakKey::Home),
            VK_END => Some(PeakKey::End),
            VK_TAB if shift => Some(PeakKey::BackTab),
            VK_TAB => Some(PeakKey::Tab),
            VK_ESCAPE => Some(PeakKey::Escape),
            VK_SPACE => Some(PeakKey::Space),
            _ => None,
        };
        if let Some(k) = key {
            self.send_event(PeakEvent::Key(k));
        }
    }

    fn handle_char(&mut self, code_unit: u16) {
        if is_key_down(VK_CONTROL) && !is_key_down(VK_MENU) {
            return;
        }
        if (0xD800..=0xDBFF).contains(&code_unit) {
            self.high_surrogate = Some(code_unit);
            return;
        }
        let ch = if (0xDC00..=0xDFFF).contains(&code_unit) {
            if let Some(hi) = self.high_surrogate.take() {
                char::decode_utf16([hi, code_unit]).next().and_then(Result::ok)
            } else {
                None
            }
        } else {
            self.high_surrogate = None;
            char::from_u32(u32::from(code_unit))
        };
        if let Some(c) = ch {
            if !c.is_control() {
                self.send_event(PeakEvent::Text(c.to_string()));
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

    fn show_and_focus(&mut self) {
        self.surface_exposed = true;
        self.apply_window_icons(self.tray_active_state);
        unsafe {
            ShowWindow(self.hwnd, SW_RESTORE);
            SetForegroundWindow(self.hwnd);
            InvalidateRect(self.hwnd, null(), 0);
        }
    }
}

impl Drop for HostState {
    fn drop(&mut self) {
        if self.timer_armed {
            unsafe { KillTimer(self.hwnd, ANIM_TIMER_ID) };
            self.timer_armed = false;
        }
        if self.hotkey_registered {
            unsafe { UnregisterHotKey(self.hwnd, HOTKEY_CLEAN_RAM_ID) };
            self.hotkey_registered = false;
        }
        self.remove_tray_icon();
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

fn load_app_icon(hinstance: *mut c_void, size: i32, active: bool) -> HICON {
    let h = icon::create_hicon(size, active);
    if !h.is_null() {
        return h;
    }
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

fn get_clipboard_text(hwnd: HWND) -> Option<String> {
    unsafe {
        if OpenClipboard(hwnd) == 0 {
            return None;
        }
        let handle = GetClipboardData(CF_UNICODETEXT);
        let result = if !handle.is_null() {
            let ptr = GlobalLock(handle) as *const u16;
            if !ptr.is_null() {
                let mut len = 0usize;
                while *ptr.add(len) != 0 {
                    len += 1;
                }
                let slice = std::slice::from_raw_parts(ptr, len);
                let s = String::from_utf16_lossy(slice).replace("\r\n", "\n");
                GlobalUnlock(handle);
                Some(s)
            } else {
                None
            }
        } else {
            None
        };
        CloseClipboard();
        result
    }
}

fn set_clipboard_text(hwnd: HWND, text: &str) {
    let wide = to_wide_null(text);
    let byte_len = wide.len() * std::mem::size_of::<u16>();
    unsafe {
        if OpenClipboard(hwnd) == 0 {
            return;
        }
        EmptyClipboard();
        let mem = GlobalAlloc(GMEM_MOVEABLE, byte_len);
        if !mem.is_null() {
            let dst = GlobalLock(mem) as *mut u16;
            if !dst.is_null() {
                std::ptr::copy_nonoverlapping(wide.as_ptr(), dst, wide.len());
                GlobalUnlock(mem);
                let _ = SetClipboardData(CF_UNICODETEXT, mem as HANDLE);
            }
        }
        CloseClipboard();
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

unsafe fn state_ptr<'a>(hwnd: HWND) -> Option<&'a mut HostState> {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut HostState;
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
                mmi.ptMinTrackSize.x = scale_px(960, dpi);
                mmi.ptMinTrackSize.y = scale_px(660, dpi);
            }
            0
        }
        WM_DPICHANGED => {
            let new_dpi = (wparam & 0xFFFF) as u32;
            if let Some(state) = state_ptr(hwnd) {
                state.dpi = new_dpi.max(96);
                state.surface_exposed = true;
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
                state.surface_exposed = true;
                if IsIconic(hwnd) != 0 {
                    state.set_timer_state(false);
                } else {
                    InvalidateRect(hwnd, null(), 0);
                }
            }
            0
        }
        WM_PAINT => {
            let mut ps: PAINTSTRUCT = std::mem::zeroed();
            let hdc = BeginPaint(hwnd, &mut ps);
            let mut rc: RECT = std::mem::zeroed();
            GetClientRect(hwnd, &mut rc);
            let w = rc.right - rc.left;
            let h = rc.bottom - rc.top;
            if let Some(state) = state_ptr(hwnd) {
                if w > 0 && h > 0 && IsIconic(hwnd) == 0 {
                    state.paint_frame(hdc, w, h);
                }
            }
            EndPaint(hwnd, &ps);
            0
        }
        WM_TIMER => {
            if wparam == ANIM_TIMER_ID {
                if let Some(state) = state_ptr(hwnd) {
                    if state.animating && IsWindowVisible(hwnd) != 0 && IsIconic(hwnd) == 0 {
                        InvalidateRect(hwnd, null(), 0);
                    } else {
                        state.set_timer_state(false);
                    }
                }
            }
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
                let scale = (state.dpi.max(96) as f32) / 96.0;
                let x = (lparam & 0xFFFF) as i16 as f32 / scale;
                let y = ((lparam >> 16) & 0xFFFF) as i16 as f32 / scale;
                state.send_event(PeakEvent::PointerMoved(vec2(x, y)));
            }
            0
        }
        WM_MOUSELEAVE => {
            if let Some(state) = state_ptr(hwnd) {
                state.tracking_mouse_leave = false;
                state.send_event(PeakEvent::PointerLeft);
            }
            0
        }
        WM_LBUTTONDOWN => {
            if let Some(state) = state_ptr(hwnd) {
                let scale = (state.dpi.max(96) as f32) / 96.0;
                let x = (lparam & 0xFFFF) as i16 as f32 / scale;
                let y = ((lparam >> 16) & 0xFFFF) as i16 as f32 / scale;
                SetCapture(hwnd);
                state.send_event(PeakEvent::PointerMoved(vec2(x, y)));
                state.send_event(PeakEvent::PointerDown);
            }
            0
        }
        WM_LBUTTONUP => {
            if let Some(state) = state_ptr(hwnd) {
                let scale = (state.dpi.max(96) as f32) / 96.0;
                let x = (lparam & 0xFFFF) as i16 as f32 / scale;
                let y = ((lparam >> 16) & 0xFFFF) as i16 as f32 / scale;
                state.send_event(PeakEvent::PointerMoved(vec2(x, y)));
                state.send_event(PeakEvent::PointerUp);
                ReleaseCapture();
            }
            0
        }
        WM_CAPTURECHANGED | WM_KILLFOCUS => {
            if let Some(state) = state_ptr(hwnd) {
                state.send_event(PeakEvent::PointerCancel);
            }
            0
        }
        WM_MOUSEWHEEL => {
            if let Some(state) = state_ptr(hwnd) {
                let delta = ((wparam >> 16) & 0xFFFF) as i16 as f32;
                let scroll = -(delta / 120.0) * 48.0;
                state.send_event(PeakEvent::Scroll(scroll));
            }
            0
        }
        WM_KEYDOWN => {
            if let Some(state) = state_ptr(hwnd) {
                state.handle_keydown(wparam as u32);
            }
            0
        }
        WM_CHAR => {
            if let Some(state) = state_ptr(hwnd) {
                state.handle_char(wparam as u16);
            }
            0
        }
        WM_SETCURSOR => {
            if (lparam & 0xFFFF) as isize == HTCLIENT {
                if let Some(state) = state_ptr(hwnd) {
                    let id = match state.cursor {
                        CursorIcon::Default => IDC_ARROW,
                        CursorIcon::Pointer => IDC_HAND,
                        CursorIcon::Text => IDC_IBEAM,
                    };
                    SetCursor(LoadCursorW(null_mut(), id));
                    return 1;
                }
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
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
        WM_APP_STATE_UPDATED => {
            if let Some(state) = state_ptr(hwnd) {
                let snap = state.controller.snapshot();
                state.update_tray(snap.active, snap.watching, &snap.detected_game);
                state.sync_hotkey(snap.config.memory_cleaner.enable_hotkey);
                if snap.notification_seq > state.last_seen_notification_seq {
                    state.last_seen_notification_seq = snap.notification_seq;
                    if let Some((ref title, ref body)) = snap.last_notification {
                        if IsWindowVisible(hwnd) == 0 || IsIconic(hwnd) != 0 {
                            state.show_tray_notification(title, body);
                        }
                    }
                }
                if IsWindowVisible(hwnd) != 0 && IsIconic(hwnd) == 0 {
                    InvalidateRect(hwnd, null(), 0);
                }
            }
            0
        }
        WM_APP_TRAY => {
            let event = (lparam & 0xFFFF) as u32;
            if event == WM_LBUTTONUP || event == WM_LBUTTONDBLCLK {
                if let Some(state) = state_ptr(hwnd) {
                    state.show_and_focus();
                }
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
                    MENU_OPEN => state.show_and_focus(),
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
                    state.set_timer_state(false);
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
            let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut HostState;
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

        // AppUserModelID explicite : force la barre des tâches Windows 11 à utiliser les icônes
        // en direct (cyan veille / vert actif) plutôt que le cache figé d'un ancien raccourci .lnk.
        let app_id = to_wide_null(APP_USER_MODEL_ID);
        let _ = SetCurrentProcessExplicitAppUserModelID(app_id.as_ptr());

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

        let init_dpi = GetDpiForSystem().max(96);
        let hinstance = GetModuleHandleW(null());
        let class_name = to_wide_null(WINDOW_CLASS);
        let title = to_wide_null("DFWOptimizer");
        let big_size = GetSystemMetricsForDpi(SM_CXICON, init_dpi)
            .max(GetSystemMetricsForDpi(SM_CYICON, init_dpi))
            .max(48);
        let small_size = GetSystemMetricsForDpi(SM_CXSMICON, init_dpi)
            .max(GetSystemMetricsForDpi(SM_CYSMICON, init_dpi))
            .max(20);

        let icon_idle_big = load_app_icon(hinstance, big_size, false);
        let icon_idle_small = load_app_icon(hinstance, small_size, false);
        let icon_active_big = load_app_icon(hinstance, big_size, true);
        let icon_active_small = load_app_icon(hinstance, small_size, true);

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

        let mut wr = RECT {
            left: 0,
            top: 0,
            right: scale_px(1180, init_dpi),
            bottom: scale_px(800, init_dpi),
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
            return Err("Impossible de créer la fenêtre DFWOptimizer.".to_string());
        }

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
        let host = Box::new(HostState {
            hwnd,
            controller,
            config_path,
            dpi,
            msg_taskbar_created,
            icon_idle_big,
            icon_idle_small,
            icon_active_big,
            icon_active_small,
            tray_active_state: false,
            hotkey_registered: false,
            last_seen_notification_seq: 0,
            tracking_mouse_leave: false,
            high_surrogate: None,
            runtime: Runtime::new(dfw_theme(true, false)),
            app: PeakApp::new(),
            surface: DibSurface::new(),
            surface_exposed: true,
            last_frame: Instant::now(),
            animating: false,
            timer_armed: false,
            cursor: CursorIcon::Default,
            exiting: false,
        });
        host.apply_dwm_theme(true);
        host.apply_window_icons(false);
        host.add_tray_icon();

        let raw_ptr = Box::into_raw(host);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, raw_ptr as isize);
        (*raw_ptr).sync_hotkey(initial_hotkey_enabled);

        if !opts.start_minimized {
            ShowWindow(hwnd, SW_SHOW);
            (*raw_ptr).apply_window_icons(false);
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
