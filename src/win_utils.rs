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

/// Lance un exécutable en processus détaché sans fenêtre console héritée.
#[cfg(windows)]
pub fn spawn_detached(executable: &str) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    use std::path::Path;
    use std::process::Stdio;

    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

    let mut cmd = Command::new(executable);
    if let Some(parent) = Path::new(executable).parent() {
        if !parent.as_os_str().is_empty() && parent.exists() {
            cmd.current_dir(parent);
        }
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP)
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("Échec du lancement détaché de '{executable}' : {e}"))
}

#[cfg(not(windows))]
pub fn spawn_detached(_executable: &str) -> Result<(), String> {
    Err("Relance détachée disponible uniquement sous Windows".to_string())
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
        let wide = to_wide_null("gamemode-rs");
        assert_eq!(*wide.last().unwrap(), 0);
        assert_eq!(from_wide_null(&wide), "gamemode-rs");
        assert_eq!(from_wide_null(&[65, 66, 0, 67]), "AB");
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
}
