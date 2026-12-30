//! Utilitaires système Windows : élévation admin, conversion UTF-16, lancement détaché, GUID.

use std::process::{Command, Output};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

/// Convertit une chaîne Rust en tampon UTF-16 terminé par `\0` pour les API Win32 `W`.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn to_wide_null(s: &str) -> Vec<u16> {
    let mut out = Vec::with_capacity(s.len() + 1);
    out.extend(s.encode_utf16());
    out.push(0);
    out
}

/// Convertit un tampon UTF-16 terminé par `\0` en `String`.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn from_wide_null(slice: &[u16]) -> String {
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(&slice[..end])
}

/// Horodatage UNIX courant en secondes.
pub fn unix_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Vérifie si le processus courant dispose des privilèges administrateur (mis en cache).
#[cfg(windows)]
pub fn is_elevated() -> bool {
    static ELEVATED: OnceLock<bool> = OnceLock::new();
    *ELEVATED.get_or_init(|| {
        use std::ffi::c_void;
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        use windows_sys::Win32::Security::{
            GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut returned_len: u32 = 0;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                (&mut elevation as *mut TOKEN_ELEVATION).cast::<c_void>(),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut returned_len,
            );
            CloseHandle(token);
            ok != 0 && elevation.TokenIsElevated != 0
        }
    })
}

#[cfg(not(windows))]
pub fn is_elevated() -> bool {
    false
}

/// Masque la fenêtre console courante sous Windows sans la détacher (`FreeConsole`),
/// afin que les logs et le gestionnaire `Ctrl+C` (déconnexion/arrêt) restent actifs.
#[cfg(windows)]
pub fn hide_console_window() {
    use windows_sys::Win32::System::Console::GetConsoleWindow;
    use windows_sys::Win32::UI::WindowsAndMessaging::{ShowWindow, SW_HIDE};

    unsafe {
        let hwnd = GetConsoleWindow();
        if !hwnd.is_null() {
            ShowWindow(hwnd, SW_HIDE);
        }
    }
}

#[cfg(not(windows))]
pub fn hide_console_window() {}

/// Retourne l'ID de session Windows d'un PID (0 = services système, >= 1 = bureau interactif).
#[cfg(windows)]
pub fn query_process_session_id(pid: u32) -> Option<u32> {
    use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;

    let mut session_id: u32 = 0;
    let ok = unsafe { ProcessIdToSessionId(pid, &mut session_id) };
    if ok != 0 {
        Some(session_id)
    } else {
        None
    }
}

#[cfg(not(windows))]
pub fn query_process_session_id(_pid: u32) -> Option<u32> {
    None
}

/// Inspecte l'en-tête PE d'un exécutable et retourne `true` si son sous-système est
/// `IMAGE_SUBSYSTEM_WINDOWS_CUI` (3 = application console CLI).
pub fn is_console_subsystem_exe(exe_path: &str) -> bool {
    use std::fs::File;
    use std::io::{Read, Seek, SeekFrom};

    let Ok(mut file) = File::open(exe_path) else {
        return false;
    };
    let mut dos = [0u8; 64];
    if file.read_exact(&mut dos).is_err() || &dos[0..2] != b"MZ" {
        return false;
    }
    let e_lfanew = u32::from_le_bytes([dos[60], dos[61], dos[62], dos[63]]) as u64;
    if file.seek(SeekFrom::Start(e_lfanew)).is_err() {
        return false;
    }
    let mut pe = [0u8; 94];
    if file.read_exact(&mut pe).is_err() || &pe[0..4] != b"PE\0\0" {
        return false;
    }
    let magic = u16::from_le_bytes([pe[24], pe[25]]);
    if magic != 0x010B && magic != 0x020B {
        return false;
    }
    let subsystem = u16::from_le_bytes([pe[92], pe[93]]);
    subsystem == 3
}

/// Interroge l'identifiant d'application Microsoft Store / MSIX (`AUMID`) d'un PID.
#[cfg(windows)]
pub fn query_process_aumid(pid: u32) -> Option<String> {
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS};
    use windows_sys::Win32::Storage::Packaging::Appx::GetApplicationUserModelId;
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut len: u32 = 0;
        let _ = GetApplicationUserModelId(handle, &mut len, std::ptr::null_mut());
        if len == 0 || len > 512 {
            CloseHandle(handle);
            return None;
        }
        let mut buf = vec![0u16; len as usize];
        let rc = GetApplicationUserModelId(handle, &mut len, buf.as_mut_ptr());
        CloseHandle(handle);
        if rc == ERROR_SUCCESS {
            let aumid = from_wide_null(&buf);
            if aumid.trim().is_empty() {
                None
            } else {
                Some(aumid)
            }
        } else {
            None
        }
    }
}

#[cfg(not(windows))]
pub fn query_process_aumid(_pid: u32) -> Option<String> {
    None
}

/// Détecte un exécutable géré par Squirrel (Discord, Slack, Medal, etc.) situé dans
/// `...\app-X.Y.Z\App.exe` et retourne `(Update.exe, ["--processStart", "App.exe"])`.
pub fn resolve_squirrel_launcher(exe_path: &str) -> Option<(String, Vec<String>)> {
    use std::path::Path;

    let path = Path::new(exe_path);
    let file_name = path.file_name()?.to_string_lossy().into_owned();
    if file_name.is_empty() || file_name.eq_ignore_ascii_case("Update.exe") {
        return None;
    }
    let parent = path.parent()?;
    let parent_name = parent.file_name()?.to_string_lossy().to_ascii_lowercase();
    if !parent_name.starts_with("app-") {
        return None;
    }
    let grandparent = parent.parent()?;
    let candidate = grandparent.join("Update.exe");
    if candidate.exists() {
        Some((
            candidate.to_string_lossy().into_owned(),
            vec!["--processStart".to_string(), file_name],
        ))
    } else {
        None
    }
}

pub fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat('\\').take(backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat('\\').take(backslashes));
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    out.extend(std::iter::repeat('\\').take(backslashes * 2));
    out.push('"');
    out
}

/// Construit une ligne de commande Windows correctement échappée pour `CreateProcessWithTokenW`.
pub fn build_windows_cmdline(program: &str, args: &[String]) -> String {
    let mut parts = Vec::with_capacity(1 + args.len());
    parts.push(quote_windows_arg(program));
    for arg in args {
        parts.push(quote_windows_arg(arg));
    }
    parts.join(" ")
}

#[cfg(windows)]
mod com_batch_launcher {
    use super::{build_windows_cmdline, quote_windows_arg, to_wide_null};
    use std::ffi::c_void;
    use std::path::Path;
    use std::ptr::{null, null_mut};
    use windows_sys::core::{GUID, HRESULT, PCWSTR};
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, SysAllocString, SysFreeString, HANDLE, WAIT_FAILED,
        WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Security::{
        DuplicateTokenEx, SecurityImpersonation, TokenPrimary, TOKEN_ADJUST_DEFAULT,
        TOKEN_ADJUST_SESSIONID, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
        CLSCTX_LOCAL_SERVER, COINIT_APARTMENTTHREADED, DISPATCH_METHOD, DISPPARAMS,
    };
    use windows_sys::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
    use windows_sys::Win32::System::Threading::{
        CreateProcessWithTokenW, GetExitCodeProcess, OpenProcess, OpenProcessToken,
        WaitForMultipleObjects, WaitForSingleObject, CREATE_UNICODE_ENVIRONMENT,
        LOGON_WITH_PROFILE, PROCESS_INFORMATION, PROCESS_QUERY_INFORMATION,
        PROCESS_QUERY_LIMITED_INFORMATION, STARTF_USESHOWWINDOW, STARTUPINFOW,
    };
    use windows_sys::Win32::System::Variant::{VARIANT, VT_BSTR, VT_EMPTY, VT_I4};
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetShellWindow, GetWindowThreadProcessId, SW_SHOWNORMAL,
    };

    const CLSID_SHELL_WINDOWS: GUID = GUID {
        data1: 0x9BA0_5972,
        data2: 0xF6A8,
        data3: 0x11CF,
        data4: [0xA4, 0x42, 0x00, 0xA0, 0xC9, 0x0A, 0x8F, 0x39],
    };
    const IID_ISHELL_WINDOWS: GUID = GUID {
        data1: 0x85CB_6900,
        data2: 0x4D95,
        data3: 0x11CF,
        data4: [0x96, 0x0C, 0x00, 0x80, 0xC7, 0xF4, 0xEE, 0x85],
    };
    const IID_ISERVICE_PROVIDER: GUID = GUID {
        data1: 0x6D51_40C1,
        data2: 0x7436,
        data3: 0x11CE,
        data4: [0x80, 0x34, 0x00, 0xAA, 0x00, 0x60, 0x09, 0xFA],
    };
    const SID_STOP_LEVEL_BROWSER: GUID = GUID {
        data1: 0x4C96_BE40,
        data2: 0x915C,
        data3: 0x11CF,
        data4: [0x99, 0xD3, 0x00, 0xAA, 0x00, 0x4A, 0xE8, 0x37],
    };
    const IID_ISHELL_BROWSER: GUID = GUID {
        data1: 0x0002_14E2,
        data2: 0x0000,
        data3: 0x0000,
        data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    };
    const IID_IDISPATCH: GUID = GUID {
        data1: 0x0002_0400,
        data2: 0x0000,
        data3: 0x0000,
        data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    };
    const IID_ISHELL_FOLDER_VIEW_DUAL: GUID = GUID {
        data1: 0xE7A1_AF80,
        data2: 0x4D96,
        data3: 0x11CF,
        data4: [0x96, 0x0C, 0x00, 0x80, 0xC7, 0xF4, 0xEE, 0x85],
    };
    const CLSID_APPLICATION_ACTIVATION_MANAGER: GUID = GUID {
        data1: 0x45BA_127D,
        data2: 0x10A8,
        data3: 0x46EA,
        data4: [0x8A, 0xB7, 0x56, 0xEA, 0x90, 0x78, 0x94, 0x3C],
    };
    const IID_IAPPLICATION_ACTIVATION_MANAGER: GUID = GUID {
        data1: 0x2E94_1141,
        data2: 0x7F97,
        data3: 0x4756,
        data4: [0xBA, 0x1D, 0x9D, 0xEC, 0xDE, 0x89, 0x4A, 0x3D],
    };
    const SWC_DESKTOP: i32 = 8;
    const SWFO_NEEDDISPATCH: i32 = 1;
    const SVGIO_BACKGROUND: u32 = 0;
    const STILL_ACTIVE: u32 = 259;

    #[repr(C)]
    struct IUnknownVtbl {
        query_interface:
            unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
    }

    #[repr(C)]
    struct IDispatchVtbl {
        base: IUnknownVtbl,
        get_type_info_count: unsafe extern "system" fn(*mut c_void, *mut u32) -> HRESULT,
        get_type_info:
            unsafe extern "system" fn(*mut c_void, u32, u32, *mut *mut c_void) -> HRESULT,
        get_ids_of_names: unsafe extern "system" fn(
            *mut c_void,
            *const GUID,
            *const PCWSTR,
            u32,
            u32,
            *mut i32,
        ) -> HRESULT,
        invoke: unsafe extern "system" fn(
            *mut c_void,
            i32,
            *const GUID,
            u32,
            u16,
            *const DISPPARAMS,
            *mut VARIANT,
            *mut c_void,
            *mut u32,
        ) -> HRESULT,
    }

    #[repr(C)]
    struct IShellWindowsVtbl {
        dispatch: IDispatchVtbl,
        get_count: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT,
        item: unsafe extern "system" fn(*mut c_void, VARIANT, *mut *mut c_void) -> HRESULT,
        new_enum: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT,
        register:
            unsafe extern "system" fn(*mut c_void, *mut c_void, i32, i32, *mut i32) -> HRESULT,
        register_pending: unsafe extern "system" fn(
            *mut c_void,
            i32,
            *const VARIANT,
            *const VARIANT,
            i32,
            *mut i32,
        ) -> HRESULT,
        revoke: unsafe extern "system" fn(*mut c_void, i32) -> HRESULT,
        on_navigate: unsafe extern "system" fn(*mut c_void, i32, *const VARIANT) -> HRESULT,
        on_activated: unsafe extern "system" fn(*mut c_void, i32, i32) -> HRESULT,
        find_window_sw: unsafe extern "system" fn(
            *mut c_void,
            *const VARIANT,
            *const VARIANT,
            i32,
            *mut i32,
            i32,
            *mut *mut c_void,
        ) -> HRESULT,
    }

    #[repr(C)]
    struct IServiceProviderVtbl {
        base: IUnknownVtbl,
        query_service: unsafe extern "system" fn(
            *mut c_void,
            *const GUID,
            *const GUID,
            *mut *mut c_void,
        ) -> HRESULT,
    }

    #[repr(C)]
    struct IShellBrowserVtbl {
        base: IUnknownVtbl,
        _ole_win: [usize; 2],
        _browser: [usize; 10],
        query_active_shell_view:
            unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT,
    }

    #[repr(C)]
    struct IShellViewVtbl {
        base: IUnknownVtbl,
        _ole_win: [usize; 2],
        _view: [usize; 10],
        get_item_object:
            unsafe extern "system" fn(*mut c_void, u32, *const GUID, *mut *mut c_void) -> HRESULT,
    }

    #[repr(C)]
    struct IShellFolderViewDualVtbl {
        dispatch: IDispatchVtbl,
        get_application: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT,
    }

    #[repr(C)]
    struct IApplicationActivationManagerVtbl {
        query_interface:
            unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        activate_application: unsafe extern "system" fn(
            *mut c_void,
            *const u16,
            *const u16,
            u32,
            *mut u32,
        ) -> HRESULT,
    }

    unsafe fn com_release(ptr: *mut c_void) {
        if !ptr.is_null() {
            let vtbl = *(ptr as *const *const IUnknownVtbl);
            ((*vtbl).release)(ptr);
        }
    }

    unsafe fn make_bstr_variant(s: &str) -> VARIANT {
        let wide = to_wide_null(s);
        let bstr = SysAllocString(wide.as_ptr());
        let mut v: VARIANT = std::mem::zeroed();
        v.Anonymous.Anonymous.vt = VT_BSTR;
        v.Anonymous.Anonymous.Anonymous.bstrVal = bstr;
        v
    }

    unsafe fn make_i4_variant(val: i32) -> VARIANT {
        let mut v: VARIANT = std::mem::zeroed();
        v.Anonymous.Anonymous.vt = VT_I4;
        v.Anonymous.Anonymous.Anonymous.lVal = val;
        v
    }

    unsafe fn free_bstr_variant(v: &mut VARIANT) {
        if v.Anonymous.Anonymous.vt == VT_BSTR {
            let bstr = v.Anonymous.Anonymous.Anonymous.bstrVal;
            if !bstr.is_null() {
                SysFreeString(bstr);
            }
            v.Anonymous.Anonymous.vt = VT_EMPTY;
        }
    }

    struct ExplorerDispatchCtx {
        app_disp: *mut c_void,
        dispid: i32,
    }

    impl ExplorerDispatchCtx {
        unsafe fn acquire() -> Result<Self, String> {
            let mut sw: *mut c_void = null_mut();
            let hr = CoCreateInstance(
                &CLSID_SHELL_WINDOWS,
                null_mut(),
                CLSCTX_LOCAL_SERVER,
                &IID_ISHELL_WINDOWS,
                &mut sw,
            );
            if hr < 0 || sw.is_null() {
                return Err(format!("IShellWindows indisponible (0x{:08X})", hr as u32));
            }

            let mut empty: VARIANT = std::mem::zeroed();
            empty.Anonymous.Anonymous.vt = VT_EMPTY;
            let mut hwnd: i32 = 0;
            let mut desktop_disp: *mut c_void = null_mut();
            let sw_vtbl = *(sw as *const *const IShellWindowsVtbl);
            let hr = ((*sw_vtbl).find_window_sw)(
                sw,
                &empty,
                &empty,
                SWC_DESKTOP,
                &mut hwnd,
                SWFO_NEEDDISPATCH,
                &mut desktop_disp,
            );
            com_release(sw);
            if hr < 0 || desktop_disp.is_null() {
                return Err(format!("FindWindowSW(desktop) échoué (0x{:08X})", hr as u32));
            }

            let mut sp: *mut c_void = null_mut();
            let dd_vtbl = *(desktop_disp as *const *const IUnknownVtbl);
            let hr =
                ((*dd_vtbl).query_interface)(desktop_disp, &IID_ISERVICE_PROVIDER, &mut sp);
            com_release(desktop_disp);
            if hr < 0 || sp.is_null() {
                return Err(format!("IServiceProvider échoué (0x{:08X})", hr as u32));
            }

            let mut browser: *mut c_void = null_mut();
            let sp_vtbl = *(sp as *const *const IServiceProviderVtbl);
            let hr = ((*sp_vtbl).query_service)(
                sp,
                &SID_STOP_LEVEL_BROWSER,
                &IID_ISHELL_BROWSER,
                &mut browser,
            );
            com_release(sp);
            if hr < 0 || browser.is_null() {
                return Err(format!("IShellBrowser échoué (0x{:08X})", hr as u32));
            }

            let mut view: *mut c_void = null_mut();
            let br_vtbl = *(browser as *const *const IShellBrowserVtbl);
            let hr = ((*br_vtbl).query_active_shell_view)(browser, &mut view);
            com_release(browser);
            if hr < 0 || view.is_null() {
                return Err(format!("QueryActiveShellView échoué (0x{:08X})", hr as u32));
            }

            let mut bg_disp: *mut c_void = null_mut();
            let vw_vtbl = *(view as *const *const IShellViewVtbl);
            let hr = ((*vw_vtbl).get_item_object)(
                view,
                SVGIO_BACKGROUND,
                &IID_IDISPATCH,
                &mut bg_disp,
            );
            com_release(view);
            if hr < 0 || bg_disp.is_null() {
                return Err(format!(
                    "GetItemObject(background) échoué (0x{:08X})",
                    hr as u32
                ));
            }

            let mut sfvd: *mut c_void = null_mut();
            let bg_vtbl = *(bg_disp as *const *const IUnknownVtbl);
            let hr =
                ((*bg_vtbl).query_interface)(bg_disp, &IID_ISHELL_FOLDER_VIEW_DUAL, &mut sfvd);
            com_release(bg_disp);
            if hr < 0 || sfvd.is_null() {
                return Err(format!("IShellFolderViewDual échoué (0x{:08X})", hr as u32));
            }

            let mut app_disp: *mut c_void = null_mut();
            let sfvd_vtbl = *(sfvd as *const *const IShellFolderViewDualVtbl);
            let hr = ((*sfvd_vtbl).get_application)(sfvd, &mut app_disp);
            com_release(sfvd);
            if hr < 0 || app_disp.is_null() {
                return Err(format!("get_Application échoué (0x{:08X})", hr as u32));
            }

            let method_name = to_wide_null("ShellExecute");
            let names: [PCWSTR; 1] = [method_name.as_ptr()];
            let mut dispid: i32 = 0;
            let app_vtbl = *(app_disp as *const *const IDispatchVtbl);
            let hr_id = ((*app_vtbl).get_ids_of_names)(
                app_disp,
                &GUID::from_u128(0),
                names.as_ptr(),
                1,
                0,
                &mut dispid,
            );
            if hr_id < 0 {
                com_release(app_disp);
                return Err(format!(
                    "GetIDsOfNames(ShellExecute) échoué (0x{:08X})",
                    hr_id as u32
                ));
            }

            Ok(Self { app_disp, dispid })
        }

        unsafe fn shell_execute(
            &self,
            program: &str,
            args_str: &str,
            work_dir: &str,
        ) -> Result<(), String> {
            let app_vtbl = *(self.app_disp as *const *const IDispatchVtbl);
            // Ordre INVERSE requis par IDispatch::Invoke :
            // [vShow, vOperation, vDirectory, vArgs, vFile]
            let mut params_args = [
                make_i4_variant(SW_SHOWNORMAL),
                make_bstr_variant("open"),
                make_bstr_variant(work_dir),
                make_bstr_variant(args_str),
                make_bstr_variant(program),
            ];
            let dp = DISPPARAMS {
                rgvarg: params_args.as_mut_ptr(),
                rgdispidNamedArgs: null_mut(),
                cArgs: params_args.len() as u32,
                cNamedArgs: 0,
            };
            let mut result: VARIANT = std::mem::zeroed();
            let hr_inv = ((*app_vtbl).invoke)(
                self.app_disp,
                self.dispid,
                &GUID::from_u128(0),
                0,
                DISPATCH_METHOD,
                &dp,
                &mut result,
                null_mut(),
                null_mut(),
            );
            for v in &mut params_args {
                free_bstr_variant(v);
            }
            if hr_inv < 0 {
                return Err(format!("ShellExecute COM échoué (0x{:08X})", hr_inv as u32));
            }
            Ok(())
        }
    }

    impl Drop for ExplorerDispatchCtx {
        fn drop(&mut self) {
            unsafe { com_release(self.app_disp) };
        }
    }

    struct AumidActivationCtx {
        mgr: *mut c_void,
    }

    impl AumidActivationCtx {
        unsafe fn acquire() -> Result<Self, String> {
            let mut mgr: *mut c_void = null_mut();
            let hr_create = CoCreateInstance(
                &CLSID_APPLICATION_ACTIVATION_MANAGER,
                null_mut(),
                CLSCTX_LOCAL_SERVER | CLSCTX_INPROC_SERVER,
                &IID_IAPPLICATION_ACTIVATION_MANAGER,
                &mut mgr,
            );
            if hr_create < 0 || mgr.is_null() {
                return Err(format!(
                    "CoCreateInstance(ApplicationActivationManager) échoué (0x{:08X})",
                    hr_create as u32
                ));
            }
            Ok(Self { mgr })
        }

        unsafe fn activate(&self, aumid: &str) -> Result<u32, String> {
            let id = aumid.trim();
            if id.is_empty() {
                return Err("AUMID vide".to_string());
            }
            let vtbl = *(self.mgr as *const *const IApplicationActivationManagerVtbl);
            let id_wide = to_wide_null(id);
            let mut pid: u32 = 0;
            let hr_act = ((*vtbl).activate_application)(self.mgr, id_wide.as_ptr(), null(), 0, &mut pid);
            if hr_act < 0 {
                return Err(format!(
                    "ActivateApplication('{id}') échoué (0x{:08X})",
                    hr_act as u32
                ));
            }
            if pid == 0 {
                return Err(format!(
                    "ActivateApplication('{id}') a retourné un PID nul"
                ));
            }
            Ok(pid)
        }
    }

    impl Drop for AumidActivationCtx {
        fn drop(&mut self) {
            unsafe { com_release(self.mgr) };
        }
    }

    struct ShellTokenCtx {
        primary_token: HANDLE,
        env_block: *mut c_void,
    }

    impl ShellTokenCtx {
        unsafe fn acquire() -> Result<Self, String> {
            let _ = crate::memory_cleaner::enable_privilege("SeImpersonatePrivilege");
            let _ = crate::memory_cleaner::enable_privilege("SeIncreaseQuotaPrivilege");

            let shell_hwnd = GetShellWindow();
            if shell_hwnd.is_null() {
                return Err("Fenêtre shell Explorer introuvable".to_string());
            }
            let mut shell_pid: u32 = 0;
            GetWindowThreadProcessId(shell_hwnd, &mut shell_pid);
            if shell_pid == 0 {
                return Err("PID d'Explorer introuvable".to_string());
            }

            let mut shell_proc: HANDLE = OpenProcess(PROCESS_QUERY_INFORMATION, 0, shell_pid);
            if shell_proc.is_null() {
                shell_proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, shell_pid);
            }
            if shell_proc.is_null() {
                return Err(format!(
                    "Impossible d'ouvrir Explorer (code {})",
                    GetLastError()
                ));
            }

            let mut shell_token: HANDLE = null_mut();
            let ok_tok = OpenProcessToken(shell_proc, TOKEN_DUPLICATE, &mut shell_token);
            CloseHandle(shell_proc);
            if ok_tok == 0 || shell_token.is_null() {
                return Err(format!(
                    "OpenProcessToken sur Explorer a échoué (code {})",
                    GetLastError()
                ));
            }

            let mut primary_token: HANDLE = null_mut();
            let desired = TOKEN_QUERY
                | TOKEN_ASSIGN_PRIMARY
                | TOKEN_DUPLICATE
                | TOKEN_ADJUST_DEFAULT
                | TOKEN_ADJUST_SESSIONID;
            let ok_dup = DuplicateTokenEx(
                shell_token,
                desired,
                null(),
                SecurityImpersonation,
                TokenPrimary,
                &mut primary_token,
            );
            CloseHandle(shell_token);
            if ok_dup == 0 || primary_token.is_null() {
                return Err(format!(
                    "DuplicateTokenEx a échoué (code {})",
                    GetLastError()
                ));
            }

            let mut env_block: *mut c_void = null_mut();
            let has_env = CreateEnvironmentBlock(&mut env_block, primary_token, 0) != 0
                && !env_block.is_null();
            if !has_env {
                env_block = null_mut();
            }

            Ok(Self {
                primary_token,
                env_block,
            })
        }

        unsafe fn spawn(
            &self,
            program: &str,
            args: &[String],
            working_dir: Option<&str>,
        ) -> Result<HANDLE, String> {
            let has_env = !self.env_block.is_null();
            let creation_flags = if has_env {
                CREATE_UNICODE_ENVIRONMENT
            } else {
                0
            };

            let cmdline = build_windows_cmdline(program, args);
            let mut cmdline_wide = to_wide_null(&cmdline);
            let work_dir_wide = working_dir.map(to_wide_null);
            let work_dir_ptr = work_dir_wide
                .as_ref()
                .map(|w| w.as_ptr())
                .unwrap_or(null());

            let mut si: STARTUPINFOW = std::mem::zeroed();
            si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
            si.dwFlags = STARTF_USESHOWWINDOW;
            si.wShowWindow = SW_SHOWNORMAL as u16;

            let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
            let ok_proc = CreateProcessWithTokenW(
                self.primary_token,
                LOGON_WITH_PROFILE,
                null(),
                cmdline_wide.as_mut_ptr(),
                creation_flags,
                if has_env { self.env_block } else { null() },
                work_dir_ptr,
                &si,
                &mut pi,
            );
            let last_err = GetLastError();
            if ok_proc == 0 {
                return Err(format!(
                    "CreateProcessWithTokenW a échoué pour '{program}' (code {last_err})"
                ));
            }
            if !pi.hThread.is_null() {
                CloseHandle(pi.hThread);
            }
            Ok(pi.hProcess)
        }
    }

    impl Drop for ShellTokenCtx {
        fn drop(&mut self) {
            unsafe {
                if !self.env_block.is_null() {
                    DestroyEnvironmentBlock(self.env_block);
                }
                if !self.primary_token.is_null() {
                    CloseHandle(self.primary_token);
                }
            }
        }
    }

    enum PreparedEntry {
        Aumid(String),
        Desktop {
            executable: String,
            args: Vec<String>,
            args_str: String,
            working_dir: Option<String>,
        },
        Invalid(String),
    }

    fn shell_execute_fallback(
        program: &str,
        args: &[String],
        working_dir: Option<&str>,
    ) -> Result<(), String> {
        let op_wide = to_wide_null("open");
        let prog_wide = to_wide_null(program);
        let params_str = args
            .iter()
            .map(|a| quote_windows_arg(a))
            .collect::<Vec<_>>()
            .join(" ");
        let params_wide = if params_str.is_empty() {
            None
        } else {
            Some(to_wide_null(&params_str))
        };
        let dir_wide = working_dir.map(to_wide_null);

        let res = unsafe {
            ShellExecuteW(
                null_mut(),
                op_wide.as_ptr(),
                prog_wide.as_ptr(),
                params_wide
                    .as_ref()
                    .map(|v| v.as_ptr())
                    .unwrap_or(null()),
                dir_wide
                    .as_ref()
                    .map(|v| v.as_ptr())
                    .unwrap_or(null()),
                SW_SHOWNORMAL,
            )
        };
        if (res as isize) > 32 {
            return Ok(());
        }

        let mut cmd = std::process::Command::new(program);
        cmd.args(args);
        if let Some(dir) = working_dir {
            cmd.current_dir(dir);
        }
        cmd.spawn()
            .map(|_| ())
            .map_err(|e| format!("Échec de la relance de '{program}' : {e}"))
    }

    pub fn spawn_batch(entries: &[(String, Vec<String>, Option<String>)]) -> Vec<Result<(), String>> {
        if entries.is_empty() {
            return Vec::new();
        }
        let elevated = super::is_elevated();
        let mut prepared: Vec<PreparedEntry> = Vec::with_capacity(entries.len());
        let mut need_com_thread = false;

        for (executable, args, aumid) in entries {
            if let Some(id) = aumid.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                need_com_thread = true;
                prepared.push(PreparedEntry::Aumid(id.to_string()));
                continue;
            }
            if !Path::new(executable).exists() {
                prepared.push(PreparedEntry::Invalid(format!(
                    "Exécutable introuvable : '{executable}'"
                )));
                continue;
            }
            if args.is_empty() && super::is_console_subsystem_exe(executable) {
                prepared.push(PreparedEntry::Invalid(format!(
                    "Exécutable console sans arguments ignoré : '{executable}' (évite une fenêtre terminal vide)"
                )));
                continue;
            }
            let working_dir = Path::new(executable)
                .parent()
                .filter(|p| !p.as_os_str().is_empty() && p.exists())
                .map(|p| p.to_string_lossy().into_owned());
            let args_str = args
                .iter()
                .map(|a| quote_windows_arg(a))
                .collect::<Vec<_>>()
                .join(" ");
            if elevated {
                need_com_thread = true;
            }
            prepared.push(PreparedEntry::Desktop {
                executable: executable.clone(),
                args: args.clone(),
                args_str,
                working_dir,
            });
        }

        // Phase 1 : thread COM STA unique (réutilise IApplicationActivationManager + IShellDispatch2).
        let mut results: Vec<Option<Result<(), String>>> = vec![None; prepared.len()];
        if need_com_thread {
            let com_inputs: Vec<Option<(bool, String, String, String)>> = prepared
                .iter()
                .map(|e| match e {
                    PreparedEntry::Aumid(id) => Some((true, id.clone(), String::new(), String::new())),
                    PreparedEntry::Desktop {
                        executable,
                        args_str,
                        working_dir,
                        ..
                    } if elevated => Some((
                        false,
                        executable.clone(),
                        args_str.clone(),
                        working_dir.clone().unwrap_or_default(),
                    )),
                    _ => None,
                })
                .collect();

            let com_outcomes = std::thread::Builder::new()
                .name("dfw-com-batch-launch".to_string())
                .spawn(move || unsafe {
                    let hr_init = CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32);
                    let mut aumid_ctx: Option<Result<AumidActivationCtx, String>> = None;
                    let mut explorer_ctx: Option<Result<ExplorerDispatchCtx, String>> = None;
                    let mut out: Vec<Option<bool>> = vec![None; com_inputs.len()];

                    for (idx, item) in com_inputs.into_iter().enumerate() {
                        let Some((is_aumid, target, args_str, work_dir)) = item else {
                            continue;
                        };
                        if is_aumid {
                            let ctx_res = aumid_ctx.get_or_insert_with(|| AumidActivationCtx::acquire());
                            if let Ok(ctx) = ctx_res {
                                if ctx.activate(&target).is_ok() {
                                    out[idx] = Some(true);
                                    continue;
                                }
                            }
                            if elevated {
                                let shell_arg = format!(r"shell:AppsFolder\{target}");
                                let exp_res =
                                    explorer_ctx.get_or_insert_with(|| ExplorerDispatchCtx::acquire());
                                if let Ok(exp) = exp_res {
                                    if exp
                                        .shell_execute(
                                            r"C:\Windows\explorer.exe",
                                            &shell_arg,
                                            "",
                                        )
                                        .is_ok()
                                    {
                                        out[idx] = Some(true);
                                        continue;
                                    }
                                }
                            }
                            out[idx] = Some(false);
                        } else {
                            let exp_res =
                                explorer_ctx.get_or_insert_with(|| ExplorerDispatchCtx::acquire());
                            if let Ok(exp) = exp_res {
                                if exp.shell_execute(&target, &args_str, &work_dir).is_ok() {
                                    out[idx] = Some(true);
                                    continue;
                                }
                            }
                            out[idx] = Some(false);
                        }
                    }

                    drop(explorer_ctx);
                    drop(aumid_ctx);
                    if hr_init >= 0 {
                        CoUninitialize();
                    }
                    out
                })
                .ok()
                .and_then(|h| h.join().ok());

            if let Some(outcomes) = com_outcomes {
                for (idx, ok_opt) in outcomes.into_iter().enumerate() {
                    if ok_opt == Some(true) {
                        results[idx] = Some(Ok(()));
                    }
                }
            }
        }

        // Marque les entrées invalides avant les replis.
        for (idx, entry) in prepared.iter().enumerate() {
            if let PreparedEntry::Invalid(err) = entry {
                results[idx] = Some(Err(err.clone()));
            }
        }

        // Phase 2 : repli via CreateProcessWithTokenW en réutilisant le jeton primaire Explorer
        // et le bloc d'environnement une seule fois pour tout le lot, sans sleep série de 120 ms.
        let pending_indices: Vec<usize> = results
            .iter()
            .enumerate()
            .filter_map(|(i, r)| r.is_none().then_some(i))
            .collect();

        if elevated && !pending_indices.is_empty() {
            if let Ok(token_ctx) = unsafe { ShellTokenCtx::acquire() } {
                let mut spawned_handles: Vec<(usize, HANDLE)> =
                    Vec::with_capacity(pending_indices.len());
                for &idx in &pending_indices {
                    let spawned = unsafe {
                        match &prepared[idx] {
                            PreparedEntry::Aumid(id) => {
                                let shell_arg = format!(r"shell:AppsFolder\{id}");
                                token_ctx.spawn(
                                    r"C:\Windows\explorer.exe",
                                    std::slice::from_ref(&shell_arg),
                                    None,
                                )
                            }
                            PreparedEntry::Desktop {
                                executable,
                                args,
                                working_dir,
                                ..
                            } => token_ctx.spawn(executable, args, working_dir.as_deref()),
                            PreparedEntry::Invalid(_) => continue,
                        }
                    };
                    if let Ok(handle) = spawned {
                        if !handle.is_null() {
                            spawned_handles.push((idx, handle));
                        } else {
                            results[idx] = Some(Ok(()));
                        }
                    }
                }

                // Vérifie les sorties immédiates en parallèle (<= 120 ms au total pour tout le lot).
                if !spawned_handles.is_empty() {
                    let deadline =
                        std::time::Instant::now() + std::time::Duration::from_millis(120);
                    let mut pending = spawned_handles;
                    while !pending.is_empty() {
                        let now = std::time::Instant::now();
                        let rem_ms = deadline.saturating_duration_since(now).as_millis() as u32;
                        if pending.len() <= 64 {
                            let raw: Vec<HANDLE> = pending.iter().map(|&(_, h)| h).collect();
                            let rc = unsafe {
                                WaitForMultipleObjects(raw.len() as u32, raw.as_ptr(), 1, rem_ms)
                            };
                            if rc != WAIT_FAILED
                                && rc.wrapping_sub(WAIT_OBJECT_0) < raw.len() as u32
                            {
                                break;
                            }
                            if rem_ms == 0 {
                                break;
                            }
                            // Temps écoulé ou attente terminée
                            break;
                        } else {
                            let mut still_running = Vec::new();
                            let mut finished = Vec::new();
                            for (idx, h) in pending {
                                let rc = unsafe { WaitForSingleObject(h, 0) };
                                if rc == WAIT_OBJECT_0 {
                                    finished.push((idx, h));
                                } else {
                                    still_running.push((idx, h));
                                }
                            }
                            for (idx, h) in finished {
                                let mut exit_code: u32 = STILL_ACTIVE;
                                let failed = unsafe {
                                    GetExitCodeProcess(h, &mut exit_code) != 0
                                        && exit_code != 0
                                        && exit_code != STILL_ACTIVE
                                };
                                unsafe { CloseHandle(h) };
                                if !failed {
                                    results[idx] = Some(Ok(()));
                                }
                            }
                            pending = still_running;
                            if pending.is_empty() || rem_ms == 0 {
                                break;
                            }
                            std::thread::sleep(std::time::Duration::from_millis(rem_ms.min(25) as u64));
                        }
                    }
                    for (idx, h) in pending {
                        let mut exit_code: u32 = STILL_ACTIVE;
                        let failed = unsafe {
                            WaitForSingleObject(h, 0) == WAIT_OBJECT_0
                                && GetExitCodeProcess(h, &mut exit_code) != 0
                                && exit_code != 0
                                && exit_code != STILL_ACTIVE
                        };
                        unsafe { CloseHandle(h) };
                        if !failed {
                            results[idx] = Some(Ok(()));
                        }
                    }
                }
            }
        }

        // Phase 3 : repli ShellExecuteW (+ Command::new) par application restante.
        for (idx, entry) in prepared.iter().enumerate() {
            if results[idx].is_some() {
                continue;
            }
            let res = match entry {
                PreparedEntry::Aumid(id) => {
                    let shell_arg = format!(r"shell:AppsFolder\{id}");
                    let op_wide = to_wide_null("open");
                    let target_wide = to_wide_null(&shell_arg);
                    let rc = unsafe {
                        ShellExecuteW(
                            null_mut(),
                            op_wide.as_ptr(),
                            target_wide.as_ptr(),
                            null(),
                            null(),
                            SW_SHOWNORMAL,
                        )
                    };
                    if (rc as isize) > 32 {
                        Ok(())
                    } else {
                        Err(format!("Échec de l'activation Store/MSIX pour '{id}'"))
                    }
                }
                PreparedEntry::Desktop {
                    executable,
                    args,
                    working_dir,
                    ..
                } => shell_execute_fallback(executable, args, working_dir.as_deref()),
                PreparedEntry::Invalid(err) => Err(err.clone()),
            };
            results[idx] = Some(res);
        }

        results
            .into_iter()
            .map(|r| r.unwrap_or_else(|| Err("Résultat de lancement manquant".to_string())))
            .collect()
    }
}

/// Lance un lot d'applications utilisateur en réutilisant une seule session COM STA
/// (`IApplicationActivationManager` + `IShellDispatch2`) et un seul jeton primaire Explorer.
#[cfg(windows)]
pub fn spawn_user_apps_batch(
    entries: &[(String, Vec<String>, Option<String>)],
) -> Vec<Result<(), String>> {
    com_batch_launcher::spawn_batch(entries)
}

#[cfg(not(windows))]
pub fn spawn_user_apps_batch(
    entries: &[(String, Vec<String>, Option<String>)],
) -> Vec<Result<(), String>> {
    vec![
        Err("Relance d'application disponible uniquement sous Windows".to_string());
        entries.len()
    ]
}

/// Lance une application utilisateur proprement (non-élevée si possible, compatible MSIX/Store et Squirrel).
#[cfg(windows)]
pub fn spawn_user_app(
    executable: &str,
    args: &[String],
    aumid: Option<&str>,
) -> Result<(), String> {
    let single = [(
        executable.to_string(),
        args.to_vec(),
        aumid.map(str::to_string),
    )];
    spawn_user_apps_batch(&single)
        .into_iter()
        .next()
        .unwrap_or_else(|| Err("Résultat de lancement manquant".to_string()))
}

#[cfg(not(windows))]
pub fn spawn_user_app(
    _executable: &str,
    _args: &[String],
    _aumid: Option<&str>,
) -> Result<(), String> {
    Err("Relance d'application disponible uniquement sous Windows".to_string())
}

/// Recherche le chemin d'un exécutable dans le registre Windows `App Paths` (`HKCU` puis `HKLM`).
#[cfg(windows)]
pub fn lookup_app_path_in_registry(exe_name: &str) -> Option<String> {
    use std::path::Path;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
        KEY_READ, REG_EXPAND_SZ, REG_SZ,
    };

    let trimmed = exe_name.trim();
    if trimmed.is_empty() {
        return None;
    }
    let with_ext = if trimmed.to_ascii_lowercase().ends_with(".exe") {
        trimmed.to_string()
    } else {
        format!("{trimmed}.exe")
    };
    let subkey = format!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{with_ext}");
    let subkey_w = to_wide_null(&subkey);

    for root in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
        unsafe {
            let mut hkey: HKEY = null_mut();
            if RegOpenKeyExW(root, subkey_w.as_ptr(), 0, KEY_READ, &mut hkey) != ERROR_SUCCESS {
                continue;
            }
            let mut kind: u32 = 0;
            let mut size: u32 = 0;
            let rc = RegQueryValueExW(hkey, null(), null(), &mut kind, null_mut(), &mut size);
            let mut result = None;
            if rc == ERROR_SUCCESS && size > 0 && (kind == REG_SZ || kind == REG_EXPAND_SZ) {
                let mut buf = vec![0u16; (size as usize / 2) + 2];
                let mut real_size = (buf.len() * 2) as u32;
                let rc2 = RegQueryValueExW(
                    hkey,
                    null(),
                    null(),
                    &mut kind,
                    buf.as_mut_ptr().cast::<u8>(),
                    &mut real_size,
                );
                if rc2 == ERROR_SUCCESS {
                    let raw = from_wide_null(&buf);
                    let unquoted = raw.trim().trim_matches('"').trim();
                    if !unquoted.is_empty() {
                        let expanded = expand_env_vars_simple(unquoted);
                        if Path::new(&expanded).exists() {
                            result = Some(expanded);
                        }
                    }
                }
            }
            RegCloseKey(hkey);
            if result.is_some() {
                return result;
            }
        }
    }
    None
}

#[cfg(windows)]
fn expand_env_vars_simple(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after_start = &rest[start + 1..];
        if let Some(end) = after_start.find('%') {
            let var_name = &after_start[..end];
            if !var_name.is_empty() {
                if let Ok(val) = std::env::var(var_name) {
                    out.push_str(&val);
                    rest = &after_start[end + 1..];
                    continue;
                }
            }
            out.push('%');
            rest = after_start;
        } else {
            out.push('%');
            rest = after_start;
            break;
        }
    }
    out.push_str(rest);
    out
}

#[cfg(not(windows))]
pub fn lookup_app_path_in_registry(_exe_name: &str) -> Option<String> {
    None
}

/// Ouvre la boîte de dialogue native Windows « Enregistrer sous » pour exporter un fichier JSON.
/// À appeler depuis un thread dédié (`hwndOwner = null_mut()`) pour éviter tout blocage UI.
#[cfg(windows)]
pub fn pick_export_json_path(default_name: &str) -> Option<std::path::PathBuf> {
    use std::path::PathBuf;
    use std::ptr::null_mut;
    use windows_sys::Win32::UI::Controls::Dialogs::{
        GetSaveFileNameW, OFN_EXPLORER, OFN_NOCHANGEDIR, OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST,
        OPENFILENAMEW,
    };

    let filter: Vec<u16> = "Fichiers JSON (*.json)\0*.json\0Tous les fichiers (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let title = to_wide_null("Exporter la configuration DFWOptimizer");
    let def_ext = to_wide_null("json");
    let mut file_buf = vec![0u16; 32768];
    let default_w: Vec<u16> = default_name.encode_utf16().collect();
    let copy_len = default_w.len().min(file_buf.len().saturating_sub(1));
    file_buf[..copy_len].copy_from_slice(&default_w[..copy_len]);

    let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = null_mut();
    ofn.lpstrFilter = filter.as_ptr();
    ofn.nFilterIndex = 1;
    ofn.lpstrFile = file_buf.as_mut_ptr();
    ofn.nMaxFile = file_buf.len() as u32;
    ofn.lpstrTitle = title.as_ptr();
    ofn.lpstrDefExt = def_ext.as_ptr();
    ofn.Flags = OFN_EXPLORER | OFN_PATHMUSTEXIST | OFN_OVERWRITEPROMPT | OFN_NOCHANGEDIR;

    let ok = unsafe { GetSaveFileNameW(&mut ofn) };
    if ok != 0 {
        let selected = from_wide_null(&file_buf);
        if !selected.trim().is_empty() {
            return Some(PathBuf::from(selected));
        }
    }
    None
}

#[cfg(not(windows))]
pub fn pick_export_json_path(_default_name: &str) -> Option<std::path::PathBuf> {
    None
}

/// Ouvre la boîte de dialogue native Windows « Ouvrir » pour importer un fichier JSON.
/// À appeler depuis un thread dédié (`hwndOwner = null_mut()`) pour éviter tout blocage UI.
#[cfg(windows)]
pub fn pick_import_json_path() -> Option<std::path::PathBuf> {
    use std::path::PathBuf;
    use std::ptr::null_mut;
    use windows_sys::Win32::UI::Controls::Dialogs::{
        GetOpenFileNameW, OFN_EXPLORER, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST,
        OPENFILENAMEW,
    };

    let filter: Vec<u16> = "Fichiers JSON (*.json)\0*.json\0Tous les fichiers (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let title = to_wide_null("Importer une configuration DFWOptimizer");
    let def_ext = to_wide_null("json");
    let mut file_buf = vec![0u16; 32768];

    let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = null_mut();
    ofn.lpstrFilter = filter.as_ptr();
    ofn.nFilterIndex = 1;
    ofn.lpstrFile = file_buf.as_mut_ptr();
    ofn.nMaxFile = file_buf.len() as u32;
    ofn.lpstrTitle = title.as_ptr();
    ofn.lpstrDefExt = def_ext.as_ptr();
    ofn.Flags = OFN_EXPLORER | OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR;

    let ok = unsafe { GetOpenFileNameW(&mut ofn) };
    if ok != 0 {
        let selected = from_wide_null(&file_buf);
        if !selected.trim().is_empty() {
            return Some(PathBuf::from(selected));
        }
    }
    None
}

#[cfg(not(windows))]
pub fn pick_import_json_path() -> Option<std::path::PathBuf> {
    None
}

/// Demande à Windows de réduire immédiatement la mémoire résidente (Working Set) du processus courant.
/// Ne nécessite aucun privilège administrateur.
#[cfg(windows)]
pub fn trim_current_process_working_set() {
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, SetProcessWorkingSetSize};
    unsafe {
        let _ = SetProcessWorkingSetSize(GetCurrentProcess(), usize::MAX, usize::MAX);
    }
}

#[cfg(not(windows))]
pub fn trim_current_process_working_set() {}

const STARTUP_TASK_NAME: &str = "DFWOptimizer";
#[cfg(windows)]
const LEGACY_STARTUP_TASK_NAME: &str = "gamemode-rs";
#[cfg(windows)]
const RUN_REG_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
#[cfg(windows)]
const RUN_REG_VALUE_NAME: &str = "DFWOptimizer";

fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Formate la valeur enregistrée dans `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.
pub fn format_startup_run_value(exe_path: &std::path::Path) -> String {
    format!("\"{}\" --minimized", exe_path.display())
}

/// Construit un XML Task Scheduler 1.2 optimisé pour un démarrage immédiat (`PT0S`, priorité 4, minimisé).
pub fn build_startup_task_xml(exe_path: &str, args: &str, user_id: &str) -> String {
    let exe_esc = escape_xml(exe_path);
    let args_esc = escape_xml(args);
    let work_dir = std::path::Path::new(exe_path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| escape_xml(&p.to_string_lossy()))
        .unwrap_or_default();
    let user_block = if user_id.trim().is_empty() {
        String::new()
    } else {
        format!("\n      <UserId>{}</UserId>", escape_xml(user_id.trim()))
    };
    let work_dir_block = if work_dir.is_empty() {
        String::new()
    } else {
        format!("\n      <WorkingDirectory>{work_dir}</WorkingDirectory>")
    };
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n\
<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n\
  <RegistrationInfo>\r\n\
    <Description>Surveillance passive {STARTUP_TASK_NAME} (libère RAM/CPU/VRAM en jeu et restaure automatiquement).</Description>\r\n\
  </RegistrationInfo>\r\n\
  <Triggers>\r\n\
    <LogonTrigger>\r\n\
      <Enabled>true</Enabled>\r\n\
      <Delay>PT0S</Delay>{user_block}\r\n\
    </LogonTrigger>\r\n\
  </Triggers>\r\n\
  <Principals>\r\n\
    <Principal id=\"Author\">{user_block}\r\n\
      <LogonType>InteractiveToken</LogonType>\r\n\
      <RunLevel>HighestAvailable</RunLevel>\r\n\
    </Principal>\r\n\
  </Principals>\r\n\
  <Settings>\r\n\
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n\
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n\
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n\
    <AllowHardTerminate>true</AllowHardTerminate>\r\n\
    <StartWhenAvailable>true</StartWhenAvailable>\r\n\
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\r\n\
    <IdleSettings>\r\n\
      <StopOnIdleEnd>false</StopOnIdleEnd>\r\n\
      <RestartOnIdle>false</RestartOnIdle>\r\n\
    </IdleSettings>\r\n\
    <AllowStartOnDemand>true</AllowStartOnDemand>\r\n\
    <Enabled>true</Enabled>\r\n\
    <Hidden>true</Hidden>\r\n\
    <RunOnlyIfIdle>false</RunOnlyIfIdle>\r\n\
    <WakeToRun>false</WakeToRun>\r\n\
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n\
    <Priority>4</Priority>\r\n\
  </Settings>\r\n\
  <Actions Context=\"Author\">\r\n\
    <Exec>\r\n\
      <Command>{exe_esc}</Command>\r\n\
      <Arguments>{args_esc}</Arguments>{work_dir_block}\r\n\
    </Exec>\r\n\
  </Actions>\r\n\
</Task>\r\n"
    )
}

#[cfg(windows)]
fn current_windows_user_id() -> String {
    let user = std::env::var("USERNAME").unwrap_or_default();
    let domain = std::env::var("USERDOMAIN").unwrap_or_default();
    if user.trim().is_empty() {
        String::new()
    } else if domain.trim().is_empty() {
        user
    } else {
        format!("{domain}\\{user}")
    }
}

#[cfg(windows)]
fn read_hkcu_run_value() -> Option<String> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ,
        REG_EXPAND_SZ, REG_SZ,
    };

    let subkey_w = to_wide_null(RUN_REG_SUBKEY);
    let val_w = to_wide_null(RUN_REG_VALUE_NAME);
    unsafe {
        let mut hkey: HKEY = null_mut();
        if RegOpenKeyExW(HKEY_CURRENT_USER, subkey_w.as_ptr(), 0, KEY_READ, &mut hkey)
            != ERROR_SUCCESS
        {
            return None;
        }
        let mut kind: u32 = 0;
        let mut size: u32 = 0;
        let rc = RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            null(),
            &mut kind,
            null_mut(),
            &mut size,
        );
        let mut result = None;
        if rc == ERROR_SUCCESS && size > 0 && (kind == REG_SZ || kind == REG_EXPAND_SZ) {
            let mut buf = vec![0u16; (size as usize / 2) + 2];
            let mut real_size = (buf.len() * 2) as u32;
            let rc2 = RegQueryValueExW(
                hkey,
                val_w.as_ptr(),
                null(),
                &mut kind,
                buf.as_mut_ptr().cast::<u8>(),
                &mut real_size,
            );
            if rc2 == ERROR_SUCCESS {
                let s = from_wide_null(&buf);
                if !s.trim().is_empty() {
                    result = Some(s);
                }
            }
        }
        RegCloseKey(hkey);
        result
    }
}

#[cfg(windows)]
fn write_hkcu_run_value(value: &str) -> Result<(), String> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE,
        REG_OPTION_NON_VOLATILE, REG_SZ,
    };

    let subkey_w = to_wide_null(RUN_REG_SUBKEY);
    let val_w = to_wide_null(RUN_REG_VALUE_NAME);
    let data_w = to_wide_null(value);
    unsafe {
        let mut hkey: HKEY = null_mut();
        let mut disposition: u32 = 0;
        let rc = RegCreateKeyExW(
            HKEY_CURRENT_USER,
            subkey_w.as_ptr(),
            0,
            null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            null(),
            &mut hkey,
            &mut disposition,
        );
        if rc != ERROR_SUCCESS {
            return Err(format!("Impossible d'ouvrir la clé Run HKCU (code {rc})."));
        }
        let byte_len = (data_w.len() * 2) as u32;
        let rc_set = RegSetValueExW(
            hkey,
            val_w.as_ptr(),
            0,
            REG_SZ,
            data_w.as_ptr().cast::<u8>(),
            byte_len,
        );
        RegCloseKey(hkey);
        if rc_set != ERROR_SUCCESS {
            return Err(format!(
                "Impossible d'écrire la valeur Run HKCU (code {rc_set})."
            ));
        }
    }
    Ok(())
}

#[cfg(windows)]
fn delete_hkcu_run_value() -> Result<(), String> {
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE,
    };

    let subkey_w = to_wide_null(RUN_REG_SUBKEY);
    let val_w = to_wide_null(RUN_REG_VALUE_NAME);
    unsafe {
        let mut hkey: HKEY = null_mut();
        let rc = RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey_w.as_ptr(),
            0,
            KEY_SET_VALUE,
            &mut hkey,
        );
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(());
        }
        if rc != ERROR_SUCCESS {
            return Err(format!("Impossible d'ouvrir la clé Run HKCU (code {rc})."));
        }
        let rc_del = RegDeleteValueW(hkey, val_w.as_ptr());
        RegCloseKey(hkey);
        if rc_del != ERROR_SUCCESS && rc_del != ERROR_FILE_NOT_FOUND {
            return Err(format!(
                "Impossible de supprimer la valeur Run HKCU (code {rc_del})."
            ));
        }
    }
    Ok(())
}

#[cfg(windows)]
fn query_startup_task_xml() -> Option<String> {
    let out = run_hidden_command("schtasks.exe", &["/Query", "/TN", STARTUP_TASK_NAME, "/XML"])
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(windows)]
fn startup_task_exists(task_name: &str) -> bool {
    run_hidden_command("schtasks.exe", &["/Query", "/TN", task_name])
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[cfg(windows)]
fn create_startup_task(exe_path: &std::path::Path) -> Result<(), String> {
    let exe_str = exe_path.to_string_lossy();
    let user_id = current_windows_user_id();
    let xml = build_startup_task_xml(&exe_str, "--minimized", &user_id);

    let mut bytes = Vec::with_capacity(2 + xml.len() * 2);
    bytes.extend_from_slice(&[0xFF, 0xFE]);
    for unit in xml.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }

    let nanos = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path = std::env::temp_dir().join(format!(
        "dfw_opt_startup_{}_{nanos}.xml",
        std::process::id()
    ));
    std::fs::write(&tmp_path, &bytes)
        .map_err(|e| format!("Impossible d'écrire le XML temporaire : {e}"))?;

    let tmp_str = tmp_path.to_string_lossy().into_owned();
    let out = run_hidden_command(
        "schtasks.exe",
        &["/Create", "/F", "/TN", STARTUP_TASK_NAME, "/XML", &tmp_str],
    );
    let _ = std::fs::remove_file(&tmp_path);

    let out = out?;
    if out.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let msg = if !stderr.is_empty() { stderr } else { stdout };
        Err(format!("schtasks /Create a échoué : {msg}"))
    }
}

#[cfg(windows)]
fn delete_startup_task(task_name: &str) -> Result<bool, String> {
    if !startup_task_exists(task_name) {
        return Ok(false);
    }
    let out = run_hidden_command("schtasks.exe", &["/Delete", "/F", "/TN", task_name])?;
    if out.status.success() {
        return Ok(true);
    }
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let combined = format!("{stderr} {stdout}").to_ascii_lowercase();
    if combined.contains("cannot find") || combined.contains("introuvable") {
        return Ok(false);
    }
    Err(if !stderr.is_empty() { stderr } else { stdout })
}

pub(crate) fn startup_task_xml_matches_exe(xml: &str, exe_path: &std::path::Path) -> bool {
    let xml_lower = xml.to_ascii_lowercase();
    let exe_lower = escape_xml(&exe_path.to_string_lossy()).to_ascii_lowercase();
    let raw_exe_lower = exe_path.to_string_lossy().to_ascii_lowercase();
    (xml_lower.contains(&exe_lower) || xml_lower.contains(&raw_exe_lower))
        && xml_lower.contains("--minimized")
        && xml_lower.contains("<priority>4</priority>")
}

/// Vérifie si le démarrage automatique Windows correspond déjà à cet exécutable (`--minimized`, sans doublon).
#[cfg(windows)]
pub fn is_windows_startup_registered_for(exe_path: &std::path::Path) -> bool {
    if is_elevated() {
        let Some(xml) = query_startup_task_xml() else {
            return false;
        };
        startup_task_xml_matches_exe(&xml, exe_path) && read_hkcu_run_value().is_none()
    } else {
        if let Some(xml) = query_startup_task_xml() {
            if startup_task_xml_matches_exe(&xml, exe_path) {
                let _ = delete_hkcu_run_value();
                return true;
            }
        }
        let expected = format_startup_run_value(exe_path);
        read_hkcu_run_value()
            .map(|v| v.trim().eq_ignore_ascii_case(expected.trim()))
            .unwrap_or(false)
    }
}

#[cfg(not(windows))]
pub fn is_windows_startup_registered_for(_exe_path: &std::path::Path) -> bool {
    false
}

/// Synchronise l'enregistrement du démarrage automatique avec Windows (Tâche planifiée si admin,
/// clé `HKCU\...\Run` sinon, sans doublon).
#[cfg(windows)]
pub fn sync_windows_startup(enabled: bool, exe_path: &std::path::Path) -> Result<String, String> {
    if enabled {
        if is_elevated() {
            match create_startup_task(exe_path) {
                Ok(()) => {
                    let _ = delete_startup_task(LEGACY_STARTUP_TASK_NAME);
                    let _ = delete_hkcu_run_value();
                    Ok("Démarrage automatique Windows activé (tâche administrateur rapide, minimisé).".to_string())
                }
                Err(_) => {
                    write_hkcu_run_value(&format_startup_run_value(exe_path))?;
                    Ok("Démarrage automatique Windows activé (session utilisateur, minimisé).".to_string())
                }
            }
        } else {
            if let Some(xml) = query_startup_task_xml() {
                if startup_task_xml_matches_exe(&xml, exe_path) {
                    let _ = delete_hkcu_run_value();
                    return Ok(
                        "Démarrage automatique Windows déjà actif (tâche planifiée administrateur)."
                            .to_string(),
                    );
                }
            }
            write_hkcu_run_value(&format_startup_run_value(exe_path))?;
            Ok("Démarrage automatique Windows activé (session utilisateur, minimisé).".to_string())
        }
    } else {
        let _ = delete_hkcu_run_value();
        let _ = delete_startup_task(LEGACY_STARTUP_TASK_NAME);
        match delete_startup_task(STARTUP_TASK_NAME) {
            Ok(_) => Ok("Démarrage automatique avec Windows désactivé.".to_string()),
            Err(_) => Err(
                "La tâche planifiée administrateur nécessite de lancer DFWOptimizer en administrateur pour être désactivée."
                    .to_string(),
            ),
        }
    }
}

#[cfg(not(windows))]
pub fn sync_windows_startup(
    _enabled: bool,
    _exe_path: &std::path::Path,
) -> Result<String, String> {
    Ok("Démarrage automatique ignoré hors Windows.".to_string())
}

/// Exécute une commande utilitaire (ex. `powercfg`, `nvidia-smi`) sans fenêtre flash sous Windows.
pub fn run_hidden_command(program: &str, args: &[&str]) -> Result<Output, String> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.output()
        .map_err(|e| format!("Impossible d'exécuter '{program}' : {e}"))
}

/// Valide strictement le format GUID `8-4-4-4-12` hexadécimal.
pub fn is_valid_guid(s: &str) -> bool {
    let bytes = s.trim().as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// Extrait tous les GUIDs (`8-4-4-4-12`) en minuscules depuis un texte quelconque
/// (indépendant de la langue de `powercfg`).
pub fn extract_guids(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut guids = Vec::new();
    if bytes.len() < 36 {
        return guids;
    }
    let mut i = 0;
    while i + 36 <= bytes.len() {
        if let Ok(candidate) = std::str::from_utf8(&bytes[i..i + 36]) {
            if is_valid_guid(candidate) {
                let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
                let next_ok = i + 36 == bytes.len() || !bytes[i + 36].is_ascii_alphanumeric();
                if prev_ok && next_ok {
                    guids.push(candidate.to_ascii_lowercase());
                    i += 36;
                    continue;
                }
            }
        }
        i += 1;
    }
    guids
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_string_round_trip() {
        let wide = to_wide_null("DFWOptimizer");
        assert_eq!(*wide.last().unwrap(), 0);
        assert_eq!(from_wide_null(&wide), "DFWOptimizer");
        assert_eq!(from_wide_null(&[65, 66, 0, 67]), "AB");
    }

    #[test]
    fn detects_pe_console_subsystem() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let make_pe = |subsystem: u16| {
            let mut buf = vec![0u8; 256];
            buf[0] = b'M';
            buf[1] = b'Z';
            buf[60..64].copy_from_slice(&128u32.to_le_bytes());
            buf[128..132].copy_from_slice(b"PE\0\0");
            buf[128 + 24..128 + 26].copy_from_slice(&0x020Bu16.to_le_bytes()); // PE32+
            buf[128 + 92..128 + 94].copy_from_slice(&subsystem.to_le_bytes());
            buf
        };

        let cui_path = std::env::temp_dir().join(format!(
            "dfw_opt_cui_{}_{nanos}.exe",
            std::process::id()
        ));
        let gui_path = std::env::temp_dir().join(format!(
            "dfw_opt_gui_{}_{nanos}.exe",
            std::process::id()
        ));
        let bad_path = std::env::temp_dir().join(format!(
            "dfw_opt_bad_{}_{nanos}.exe",
            std::process::id()
        ));

        std::fs::write(&cui_path, make_pe(3)).unwrap();
        std::fs::write(&gui_path, make_pe(2)).unwrap();
        std::fs::write(&bad_path, b"not a pe file").unwrap();

        assert!(is_console_subsystem_exe(&cui_path.to_string_lossy()));
        assert!(!is_console_subsystem_exe(&gui_path.to_string_lossy()));
        assert!(!is_console_subsystem_exe(&bad_path.to_string_lossy()));

        let _ = std::fs::remove_file(&cui_path);
        let _ = std::fs::remove_file(&gui_path);
        let _ = std::fs::remove_file(&bad_path);
    }

    #[test]
    fn validates_guids() {
        assert!(is_valid_guid("8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c"));
        assert!(is_valid_guid("381B4222-F694-41F0-9685-FF5BB260DF2E"));
        assert!(!is_valid_guid("not-a-guid"));
        assert!(!is_valid_guid("8c5e7fda-e8bf-4a96-9a85-a6e23a8c635g"));
        assert!(!is_valid_guid("8c5e7fda_e8bf_4a96_9a85_a6e23a8c635c"));
    }

    #[test]
    fn extracts_guids_from_french_and_english_powercfg() {
        let fr = "GUID du mode de gestion de l'alimentation : 381B4222-F694-41F0-9685-FF5BB260DF2E  (Utilisation normale)";
        assert_eq!(
            extract_guids(fr),
            vec!["381b4222-f694-41f0-9685-ff5bb260df2e"]
        );

        let en_list = "\
Existing Power Schemes (* Active)
-----------------------------------
Power Scheme GUID: 381b4222-f694-41f0-9685-ff5bb260df2e  (Balanced) *
Power Scheme GUID: 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c  (High performance)
";
        assert_eq!(
            extract_guids(en_list),
            vec![
                "381b4222-f694-41f0-9685-ff5bb260df2e",
                "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c",
            ]
        );
    }

    #[test]
    fn builds_quoted_windows_cmdline() {
        let cmd = build_windows_cmdline(
            r"C:\Program Files\My App\app.exe",
            &[
                "--processStart".to_string(),
                "My App.exe".to_string(),
                r"shell:AppsFolder\SpotifyAB.SpotifyMusic_zpdnekdrzrea0!Spotify".to_string(),
            ],
        );
        assert_eq!(
            cmd,
            r#""C:\Program Files\My App\app.exe" --processStart "My App.exe" shell:AppsFolder\SpotifyAB.SpotifyMusic_zpdnekdrzrea0!Spotify"#
        );
    }

    #[test]
    fn resolves_squirrel_launcher_when_update_exe_exists() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "dfw_opt_sq_{}_{nanos}",
            std::process::id()
        ));
        let app_dir = root.join("app-1.0.99");
        std::fs::create_dir_all(&app_dir).unwrap();
        let update_exe = root.join("Update.exe");
        let app_exe = app_dir.join("Discord.exe");
        std::fs::write(&update_exe, b"").unwrap();
        std::fs::write(&app_exe, b"").unwrap();

        let resolved = resolve_squirrel_launcher(&app_exe.to_string_lossy()).unwrap();
        assert_eq!(resolved.0, update_exe.to_string_lossy());
        assert_eq!(resolved.1, vec!["--processStart", "Discord.exe"]);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn builds_valid_startup_task_xml_with_minimized_and_zero_delay() {
        let xml = build_startup_task_xml(
            r"C:\Program Files\A & B <Apps>\DFWOptimizer.exe",
            "--minimized",
            r"PC\User&1",
        );
        assert!(xml.contains("encoding=\"UTF-16\""));
        assert!(xml.contains("<Delay>PT0S</Delay>"));
        assert!(xml.contains("<Priority>4</Priority>"));
        assert!(xml.contains("<RunLevel>HighestAvailable</RunLevel>"));
        assert!(xml.contains("<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>"));
        assert!(xml.contains("<Arguments>--minimized</Arguments>"));
        assert!(xml.contains(r"C:\Program Files\A &amp; B &lt;Apps&gt;\DFWOptimizer.exe"));
        assert!(xml.contains(r"<WorkingDirectory>C:\Program Files\A &amp; B &lt;Apps&gt;</WorkingDirectory>"));
        assert!(xml.contains(r"<UserId>PC\User&amp;1</UserId>"));
        assert_eq!(
            format_startup_run_value(std::path::Path::new(r"C:\Apps\DFWOptimizer.exe")),
            r#""C:\Apps\DFWOptimizer.exe" --minimized"#
        );
        assert!(startup_task_xml_matches_exe(
            &xml,
            std::path::Path::new(r"C:\Program Files\A & B <Apps>\DFWOptimizer.exe")
        ));
        assert!(!startup_task_xml_matches_exe(
            &xml,
            std::path::Path::new(r"C:\Other\DFWOptimizer.exe")
        ));
    }

    #[test]
    fn startup_task_xml_matches_standard_and_escaped_paths() {
        let standard_path = std::path::Path::new(r"C:\Program Files\gamemode-rs\DFWOptimizer.exe");
        let standard_xml =
            build_startup_task_xml(r"C:\Program Files\gamemode-rs\DFWOptimizer.exe", "--minimized", r"PC\user");
        assert!(startup_task_xml_matches_exe(&standard_xml, standard_path));
        assert!(!startup_task_xml_matches_exe(
            &standard_xml.replace("--minimized", ""),
            standard_path
        ));
        assert!(!startup_task_xml_matches_exe(
            &standard_xml.replace("<Priority>4</Priority>", "<Priority>7</Priority>"),
            standard_path
        ));

        let escaped_path = std::path::Path::new(r"C:\Apps\A & B\DFWOptimizer.exe");
        let escaped_xml =
            build_startup_task_xml(r"C:\Apps\A & B\DFWOptimizer.exe", "--minimized", "");
        assert!(startup_task_xml_matches_exe(&escaped_xml, escaped_path));
    }
}
