//! Utilitaires système Windows : élévation admin, conversion UTF-16, lancement détaché, GUID.

use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

/// Convertit une chaîne Rust en tampon UTF-16 terminé par `\0` pour les API Win32 `W`.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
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

/// Vérifie si le processus courant dispose des privilèges administrateur.
#[cfg(windows)]
pub fn is_elevated() -> bool {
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
fn spawn_deelevated_via_shell(
    program: &str,
    args: &[String],
    working_dir: Option<&str>,
) -> Result<(), String> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
    use windows_sys::Win32::Security::{
        DuplicateTokenEx, SecurityImpersonation, TokenPrimary, TOKEN_ADJUST_DEFAULT,
        TOKEN_ADJUST_SESSIONID, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{
        CreateProcessWithTokenW, OpenProcess, OpenProcessToken, LOGON_WITH_PROFILE,
        PROCESS_INFORMATION, PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
        STARTF_USESHOWWINDOW, STARTUPINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetShellWindow, GetWindowThreadProcessId, SW_SHOWNORMAL,
    };

    // Best-effort privileges utiles pour certaines configurations Windows
    let _ = crate::memory_cleaner::enable_privilege("SeImpersonatePrivilege");
    let _ = crate::memory_cleaner::enable_privilege("SeIncreaseQuotaPrivilege");

    unsafe {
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
            return Err(format!("Impossible d'ouvrir Explorer (code {})", GetLastError()));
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
            primary_token,
            LOGON_WITH_PROFILE,
            null(),
            cmdline_wide.as_mut_ptr(),
            0,
            null(),
            work_dir_ptr,
            &si,
            &mut pi,
        );
        let last_err = GetLastError();
        CloseHandle(primary_token);

        if ok_proc == 0 {
            return Err(format!(
                "CreateProcessWithTokenW a échoué pour '{program}' (code {last_err})"
            ));
        }

        if !pi.hProcess.is_null() {
            CloseHandle(pi.hProcess);
        }
        if !pi.hThread.is_null() {
            CloseHandle(pi.hThread);
        }
        Ok(())
    }
}

#[cfg(windows)]
fn activate_app_by_aumid(aumid: &str) -> Result<u32, String> {
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use windows_sys::core::{GUID, HRESULT};
    use windows_sys::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
        CLSCTX_LOCAL_SERVER, COINIT_APARTMENTTHREADED,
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

    let id = aumid.trim().to_string();
    if id.is_empty() {
        return Err("AUMID vide".to_string());
    }

    std::thread::Builder::new()
        .name("dfw-optimizer-aumid".to_string())
        .spawn(move || unsafe {
            let hr_init = CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32);
            let res = (|| -> Result<u32, String> {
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
                let vtbl = *(mgr as *const *const IApplicationActivationManagerVtbl);
                let id_wide = to_wide_null(&id);
                let mut pid: u32 = 0;
                let hr_act = ((*vtbl).activate_application)(mgr, id_wide.as_ptr(), null(), 0, &mut pid);
                ((*vtbl).release)(mgr);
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
            })();
            if hr_init >= 0 {
                CoUninitialize();
            }
            res
        })
        .map_err(|e| format!("Impossible de créer le thread COM AUMID : {e}"))?
        .join()
        .unwrap_or_else(|_| Err("Thread COM AUMID interrompu".to_string()))
}

/// Lance une application utilisateur proprement (non-élevée si possible, compatible MSIX/Store et Squirrel).
#[cfg(windows)]
pub fn spawn_user_app(
    executable: &str,
    args: &[String],
    aumid: Option<&str>,
) -> Result<(), String> {
    use std::path::Path;
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    // 1. Applications Microsoft Store / MSIX via IApplicationActivationManager
    if let Some(id) = aumid.map(str::trim).filter(|s| !s.is_empty()) {
        if activate_app_by_aumid(id).is_ok() {
            return Ok(());
        }
        let shell_arg = format!(r"shell:AppsFolder\{id}");
        if is_elevated()
            && spawn_deelevated_via_shell(
                r"C:\Windows\explorer.exe",
                std::slice::from_ref(&shell_arg),
                None,
            )
            .is_ok()
        {
            return Ok(());
        }
        let op_wide = to_wide_null("open");
        let target_wide = to_wide_null(&shell_arg);
        let res = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                op_wide.as_ptr(),
                target_wide.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        };
        if (res as isize) > 32 {
            return Ok(());
        }
        return Err(format!("Échec de l'activation Store/MSIX pour '{id}'"));
    }

    // 2. Exécutables bureau classiques / Squirrel
    if !Path::new(executable).exists() {
        return Err(format!("Exécutable introuvable : '{executable}'"));
    }
    if args.is_empty() && is_console_subsystem_exe(executable) {
        return Err(format!(
            "Exécutable console sans arguments ignoré : '{executable}' (évite une fenêtre terminal vide)"
        ));
    }

    let working_dir = Path::new(executable)
        .parent()
        .filter(|p| !p.as_os_str().is_empty() && p.exists())
        .map(|p| p.to_string_lossy().into_owned());

    if is_elevated()
        && spawn_deelevated_via_shell(executable, args, working_dir.as_deref()).is_ok()
    {
        return Ok(());
    }

    // Repli propre via ShellExecuteW (sans DETACHED_PROCESS ni Stdio::null qui cassent Electron/Spotify)
    let op_wide = to_wide_null("open");
    let prog_wide = to_wide_null(executable);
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
    let dir_wide = working_dir.as_deref().map(to_wide_null);

    let res = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            op_wide.as_ptr(),
            prog_wide.as_ptr(),
            params_wide
                .as_ref()
                .map(|v| v.as_ptr())
                .unwrap_or(std::ptr::null()),
            dir_wide
                .as_ref()
                .map(|v| v.as_ptr())
                .unwrap_or(std::ptr::null()),
            SW_SHOWNORMAL,
        )
    };
    if (res as isize) > 32 {
        return Ok(());
    }

    // Dernier repli standard
    let mut cmd = Command::new(executable);
    cmd.args(args);
    if let Some(dir) = working_dir {
        cmd.current_dir(dir);
    }
    cmd.spawn()
        .map(|_| ())
        .map_err(|e| format!("Échec de la relance de '{executable}' : {e}"))
}

#[cfg(not(windows))]
pub fn spawn_user_app(
    _executable: &str,
    _args: &[String],
    _aumid: Option<&str>,
) -> Result<(), String> {
    Err("Relance d'application disponible uniquement sous Windows".to_string())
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
}
