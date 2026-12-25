//! Diagnostic Windows Gamer strictement en lecture seule.
//!
//! Ne modifie JAMAIS le registre, les fichiers de configuration tiers ni les réglages d'affichage :
//! inspecte l'état réel de la machine et fournit des recommandations en français.

use crate::optimizer;
use crate::win_utils;
use std::fs;
use std::path::PathBuf;

/// Gravité / état d'un point de contrôle gamer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GamerCheckStatus {
    Optimal,
    Attention,
    Info,
}

impl GamerCheckStatus {
    pub fn label_fr(self) -> &'static str {
        match self {
            GamerCheckStatus::Optimal => "Optimal",
            GamerCheckStatus::Attention => "À vérifier",
            GamerCheckStatus::Info => "Info",
        }
    }
}

/// Résultat individuel du diagnostic Windows Gamer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GamerCheckItem {
    pub id: &'static str,
    pub category: &'static str,
    pub title: String,
    pub current_value: String,
    pub status: GamerCheckStatus,
    pub recommendation: String,
}

/// Rapport global de diagnostic Windows Gamer (lecture seule).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GamerCheckReport {
    pub score: u8,
    pub optimal_count: usize,
    pub attention_count: usize,
    pub info_count: usize,
    pub checked_at_unix: u64,
    pub items: Vec<GamerCheckItem>,
}

/// Agrège une liste d'items et calcule le score (les éléments `Info` ne pénalisent pas le score).
pub fn compute_report(items: Vec<GamerCheckItem>) -> GamerCheckReport {
    let mut optimal_count = 0usize;
    let mut attention_count = 0usize;
    let mut info_count = 0usize;
    for item in &items {
        match item.status {
            GamerCheckStatus::Optimal => optimal_count += 1,
            GamerCheckStatus::Attention => attention_count += 1,
            GamerCheckStatus::Info => info_count += 1,
        }
    }
    let scorable = optimal_count + attention_count;
    let score = if scorable == 0 {
        100
    } else {
        ((optimal_count * 100 + scorable / 2) / scorable) as u8
    };
    GamerCheckReport {
        score,
        optimal_count,
        attention_count,
        info_count,
        checked_at_unix: win_utils::unix_timestamp_secs(),
        items,
    }
}

/// Analyse le fichier `%APPDATA%\discord\settings.json` pour savoir si l'accélération matérielle est active.
/// Si le JSON est un objet valide sans la clé explicite, Discord l'active par défaut (`Some(true)`).
pub fn parse_discord_hw_accel(json: &str) -> Option<bool> {
    let val: serde_json::Value = serde_json::from_str(json).ok()?;
    let obj = val.as_object()?;
    Some(
        obj.get("ENABLE_HARDWARE_ACCELERATION")
            .and_then(|v| v.as_bool())
            .unwrap_or(true),
    )
}

/// Analyse le fichier Brave `Local State` pour connaître l'état de l'accélération graphique.
/// Si le JSON est un objet valide sans la clé explicite, Brave l'active par défaut (`Some(true)`).
pub fn parse_brave_hw_accel(json: &str) -> Option<bool> {
    let val: serde_json::Value = serde_json::from_str(json).ok()?;
    let obj = val.as_object()?;
    Some(
        obj.get("hardware_acceleration_mode")
            .and_then(|m| m.get("enabled"))
            .and_then(|v| v.as_bool())
            .unwrap_or(true),
    )
}

#[cfg(windows)]
fn reg_read_dword(
    root: windows_sys::Win32::System::Registry::HKEY,
    subkey: &str,
    name: &str,
) -> Option<u32> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, KEY_READ, REG_DWORD,
    };

    let subkey_w = win_utils::to_wide_null(subkey);
    let name_w = win_utils::to_wide_null(name);
    unsafe {
        let mut hkey: HKEY = null_mut();
        if RegOpenKeyExW(root, subkey_w.as_ptr(), 0, KEY_READ, &mut hkey) != ERROR_SUCCESS {
            return None;
        }
        let mut kind: u32 = 0;
        let mut val: u32 = 0;
        let mut size = std::mem::size_of::<u32>() as u32;
        let rc = RegQueryValueExW(
            hkey,
            name_w.as_ptr(),
            null(),
            &mut kind,
            (&mut val as *mut u32).cast::<u8>(),
            &mut size,
        );
        RegCloseKey(hkey);
        if rc == ERROR_SUCCESS && kind == REG_DWORD {
            Some(val)
        } else {
            None
        }
    }
}

#[cfg(windows)]
fn reg_read_sz(
    root: windows_sys::Win32::System::Registry::HKEY,
    subkey: &str,
    name: &str,
) -> Option<String> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, KEY_READ, REG_EXPAND_SZ, REG_SZ,
    };

    let subkey_w = win_utils::to_wide_null(subkey);
    let name_w = win_utils::to_wide_null(name);
    unsafe {
        let mut hkey: HKEY = null_mut();
        if RegOpenKeyExW(root, subkey_w.as_ptr(), 0, KEY_READ, &mut hkey) != ERROR_SUCCESS {
            return None;
        }
        let mut kind: u32 = 0;
        let mut size: u32 = 0;
        let rc = RegQueryValueExW(hkey, name_w.as_ptr(), null(), &mut kind, null_mut(), &mut size);
        let mut out = None;
        if rc == ERROR_SUCCESS && size > 0 && (kind == REG_SZ || kind == REG_EXPAND_SZ) {
            let mut buf = vec![0u16; (size as usize / 2) + 2];
            let mut real_size = (buf.len() * 2) as u32;
            let rc2 = RegQueryValueExW(
                hkey,
                name_w.as_ptr(),
                null(),
                &mut kind,
                buf.as_mut_ptr().cast::<u8>(),
                &mut real_size,
            );
            if rc2 == ERROR_SUCCESS {
                out = Some(win_utils::from_wide_null(&buf));
            }
        }
        RegCloseKey(hkey);
        out
    }
}

#[cfg(windows)]
fn query_primary_display_hz() -> Option<(u32, u32, u32, u32)> {
    use std::ptr::null;
    use windows_sys::Win32::Graphics::Gdi::{
        EnumDisplaySettingsW, DEVMODEW, ENUM_CURRENT_SETTINGS,
    };

    unsafe {
        let mut cur: DEVMODEW = std::mem::zeroed();
        cur.dmSize = std::mem::size_of::<DEVMODEW>() as u16;
        if EnumDisplaySettingsW(null(), ENUM_CURRENT_SETTINGS, &mut cur) == 0 {
            return None;
        }
        let width = cur.dmPelsWidth;
        let height = cur.dmPelsHeight;
        let current_hz = cur.dmDisplayFrequency;
        let mut max_hz = current_hz;

        for mode in 0u32..512 {
            let mut dm: DEVMODEW = std::mem::zeroed();
            dm.dmSize = std::mem::size_of::<DEVMODEW>() as u16;
            if EnumDisplaySettingsW(null(), mode, &mut dm) == 0 {
                break;
            }
            if dm.dmPelsWidth == width && dm.dmPelsHeight == height && dm.dmDisplayFrequency > max_hz
            {
                max_hz = dm.dmDisplayFrequency;
            }
        }
        Some((width, height, current_hz, max_hz))
    }
}

fn check_discord_hw_accel() -> Option<GamerCheckItem> {
    let appdata = std::env::var_os("APPDATA")?;
    let path = PathBuf::from(appdata).join("discord").join("settings.json");
    if !path.exists() {
        return None;
    }
    let content = fs::read_to_string(path).ok()?;
    let enabled = parse_discord_hw_accel(&content)?;
    Some(if enabled {
        GamerCheckItem {
            id: "discord_hw_accel",
            category: "Apps",
            title: "Accélération matérielle Discord".to_string(),
            current_value: "Activée".to_string(),
            status: GamerCheckStatus::Info,
            recommendation: "Si vous laissez Discord ouvert pendant Valorant / Steam, désactivez l'accélération matérielle (Paramètres → Avancé) pour éviter la contention GPU.".to_string(),
        }
    } else {
        GamerCheckItem {
            id: "discord_hw_accel",
            category: "Apps",
            title: "Accélération matérielle Discord".to_string(),
            current_value: "Désactivée".to_string(),
            status: GamerCheckStatus::Optimal,
            recommendation: "Discord n'utilise pas le GPU en arrière-plan.".to_string(),
        }
    })
}

fn check_brave_hw_accel() -> Option<GamerCheckItem> {
    let local_app = std::env::var_os("LOCALAPPDATA")?;
    let path = PathBuf::from(local_app)
        .join("BraveSoftware")
        .join("Brave-Browser")
        .join("User Data")
        .join("Local State");
    if !path.exists() {
        return None;
    }
    let content = fs::read_to_string(path).ok()?;
    let enabled = parse_brave_hw_accel(&content)?;
    Some(if enabled {
        GamerCheckItem {
            id: "brave_hw_accel",
            category: "Apps",
            title: "Accélération graphique Brave".to_string(),
            current_value: "Activée".to_string(),
            status: GamerCheckStatus::Info,
            recommendation: "Fermez Brave via le mode jeu (recommandé) ou désactivez l'accélération graphique dans Brave → Système si vous le gardez ouvert.".to_string(),
        }
    } else {
        GamerCheckItem {
            id: "brave_hw_accel",
            category: "Apps",
            title: "Accélération graphique Brave".to_string(),
            current_value: "Désactivée".to_string(),
            status: GamerCheckStatus::Optimal,
            recommendation: "Brave n'utilise pas d'accélération GPU matérielle.".to_string(),
        }
    })
}

fn check_power_plan() -> GamerCheckItem {
    let guid = optimizer::get_active_power_plan_guid()
        .unwrap_or_default()
        .to_ascii_lowercase();
    match guid.as_str() {
        "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c" => GamerCheckItem {
            id: "power_plan",
            category: "Système",
            title: "Plan d'alimentation actif".to_string(),
            current_value: "Performances élevées".to_string(),
            status: GamerCheckStatus::Optimal,
            recommendation: "Fréquences CPU réactives déjà actives.".to_string(),
        },
        "e9a42b02-d5df-448d-aa00-03f14749eb61" => GamerCheckItem {
            id: "power_plan",
            category: "Système",
            title: "Plan d'alimentation actif".to_string(),
            current_value: "Performances optimales".to_string(),
            status: GamerCheckStatus::Optimal,
            recommendation: "Plan Ultimate Performance actif.".to_string(),
        },
        "381b4222-f694-41f0-9685-ff5bb260df2e" => GamerCheckItem {
            id: "power_plan",
            category: "Système",
            title: "Plan d'alimentation actif".to_string(),
            current_value: "Utilisation normale (Balanced)".to_string(),
            status: GamerCheckStatus::Info,
            recommendation: "Normal hors jeu : DFWOptimizer bascule automatiquement en Performances élevées pendant le mode jeu.".to_string(),
        },
        "a1841308-3541-4fab-bc81-f71556f20b4a" => GamerCheckItem {
            id: "power_plan",
            category: "Système",
            title: "Plan d'alimentation actif".to_string(),
            current_value: "Économie d'énergie".to_string(),
            status: GamerCheckStatus::Attention,
            recommendation: "Ce plan bride fortement le CPU et peut causer des micro-stutters. Activez Performances élevées via le mode jeu ou Windows.".to_string(),
        },
        "" => GamerCheckItem {
            id: "power_plan",
            category: "Système",
            title: "Plan d'alimentation actif".to_string(),
            current_value: "Inconnu".to_string(),
            status: GamerCheckStatus::Info,
            recommendation: "Impossible de lire le plan d'alimentation via powercfg.".to_string(),
        },
        other => GamerCheckItem {
            id: "power_plan",
            category: "Système",
            title: "Plan d'alimentation actif".to_string(),
            current_value: format!("Personnalisé ({other})"),
            status: GamerCheckStatus::Info,
            recommendation: "Un plan personnalisé est actif. DFWOptimizer basculera vers votre GUID cible pendant le mode jeu si activé.".to_string(),
        },
    }
}

/// Exécute tous les contrôles Windows Gamer en lecture seule.
#[cfg(windows)]
pub fn run_gamer_diagnostics() -> GamerCheckReport {
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

    let mut items = Vec::with_capacity(10);

    // 1. HAGS (Hardware-Accelerated GPU Scheduling)
    let hags = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers",
        "HwSchMode",
    );
    items.push(match hags {
        Some(2) => GamerCheckItem {
            id: "hags",
            category: "GPU",
            title: "Planification GPU matérielle (HAGS)".to_string(),
            current_value: "Activée (HwSchMode=2)".to_string(),
            status: GamerCheckStatus::Optimal,
            recommendation: "Réduit la latence de rendu sur la plupart des GPU modernes.".to_string(),
        },
        Some(1) => GamerCheckItem {
            id: "hags",
            category: "GPU",
            title: "Planification GPU matérielle (HAGS)".to_string(),
            current_value: "Désactivée (HwSchMode=1)".to_string(),
            status: GamerCheckStatus::Attention,
            recommendation: "Testez l'activation dans Paramètres → Système → Écran → Graphiques (redémarrage requis).".to_string(),
        },
        _ => GamerCheckItem {
            id: "hags",
            category: "GPU",
            title: "Planification GPU matérielle (HAGS)".to_string(),
            current_value: "Par défaut Windows".to_string(),
            status: GamerCheckStatus::Info,
            recommendation: "Aucune valeur explicite trouvée. Windows applique le réglage par défaut de votre pilote GPU.".to_string(),
        },
    });

    // 2. Mode Jeu Windows
    let game_mode = reg_read_dword(
        HKEY_CURRENT_USER,
        r"Software\Microsoft\GameBar",
        "AutoGameModeEnabled",
    )
    .or_else(|| {
        reg_read_dword(
            HKEY_CURRENT_USER,
            r"Software\Microsoft\GameBar",
            "AllowAutoGameMode",
        )
    });
    items.push(if game_mode == Some(0) {
        GamerCheckItem {
            id: "game_mode",
            category: "Windows",
            title: "Mode Jeu Windows".to_string(),
            current_value: "Désactivé".to_string(),
            status: GamerCheckStatus::Attention,
            recommendation: "Activez le Mode Jeu (Paramètres → Jeux → Mode Jeu) pour stabiliser la priorité CPU et bloquer les redémarrages Windows Update.".to_string(),
        }
    } else {
        GamerCheckItem {
            id: "game_mode",
            category: "Windows",
            title: "Mode Jeu Windows".to_string(),
            current_value: "Activé".to_string(),
            status: GamerCheckStatus::Optimal,
            recommendation: "Windows priorise correctement les jeux en cours.".to_string(),
        }
    });

    // 3. Fréquence écran principal vs max supporté
    if let Some((w, h, cur_hz, max_hz)) = query_primary_display_hz() {
        if max_hz == 0 || cur_hz >= max_hz {
            items.push(GamerCheckItem {
                id: "display_hz",
                category: "Écran",
                title: "Fréquence de l'écran principal".to_string(),
                current_value: format!("{w}×{h} @ {cur_hz} Hz (max {max_hz} Hz)"),
                status: GamerCheckStatus::Optimal,
                recommendation: "Votre écran fonctionne déjà à sa fréquence maximale supportée.".to_string(),
            });
        } else {
            items.push(GamerCheckItem {
                id: "display_hz",
                category: "Écran",
                title: "Fréquence de l'écran principal".to_string(),
                current_value: format!("{w}×{h} @ {cur_hz} Hz (max {max_hz} Hz)"),
                status: GamerCheckStatus::Attention,
                recommendation: "Votre écran supporte une fréquence supérieure ! Passez en valeur max dans Paramètres → Système → Écran → Affichage avancé.".to_string(),
            });
        }
    }

    // 4. Accélération souris (Précision du pointeur)
    let mouse_speed = reg_read_sz(HKEY_CURRENT_USER, r"Control Panel\Mouse", "MouseSpeed");
    items.push(match mouse_speed.as_deref() {
        Some("0") => GamerCheckItem {
            id: "mouse_accel",
            category: "Entrée",
            title: "Accélération souris Windows".to_string(),
            current_value: "Désactivée (raw)".to_string(),
            status: GamerCheckStatus::Optimal,
            recommendation: "Aim constant sans accélération Windows.".to_string(),
        },
        Some(v) => GamerCheckItem {
            id: "mouse_accel",
            category: "Entrée",
            title: "Accélération souris Windows".to_string(),
            current_value: format!("Activée (MouseSpeed={v})"),
            status: GamerCheckStatus::Attention,
            recommendation: "Décochez « Améliorer la précision du pointeur » (Panneau de configuration → Souris) pour un aim prévisible dans Valorant / FPS.".to_string(),
        },
        None => GamerCheckItem {
            id: "mouse_accel",
            category: "Entrée",
            title: "Accélération souris Windows".to_string(),
            current_value: "Indéterminée".to_string(),
            status: GamerCheckStatus::Info,
            recommendation: "Vérifiez manuellement l'option « Améliorer la précision du pointeur ».".to_string(),
        },
    });

    // 5. Game DVR / Capture en arrière-plan
    let game_dvr = reg_read_dword(
        HKEY_CURRENT_USER,
        r"System\GameConfigStore",
        "GameDVR_Enabled",
    );
    let app_capture = reg_read_dword(
        HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\GameDVR",
        "AppCaptureEnabled",
    );
    items.push(if game_dvr == Some(1) || app_capture == Some(1) {
        GamerCheckItem {
            id: "game_dvr",
            category: "Capture",
            title: "Xbox Game DVR / Capture en fond".to_string(),
            current_value: "Activé".to_string(),
            status: GamerCheckStatus::Attention,
            recommendation: "Désactivez l'enregistrement en arrière-plan Windows si vous utilisez déjà Medal / ShadowPlay afin d'économiser GPU et VRAM.".to_string(),
        }
    } else {
        GamerCheckItem {
            id: "game_dvr",
            category: "Capture",
            title: "Xbox Game DVR / Capture en fond".to_string(),
            current_value: "Désactivé".to_string(),
            status: GamerCheckStatus::Optimal,
            recommendation: "Aucune capture en fond Xbox ne consomme d'encodeur GPU.".to_string(),
        }
    });

    // 6. Plan d'alimentation actif
    items.push(check_power_plan());

    // 7. MPO (Multi-Plane Overlay)
    let mpo = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\Dwm",
        "OverlayTestMode",
    );
    items.push(if mpo == Some(5) {
        GamerCheckItem {
            id: "mpo",
            category: "GPU",
            title: "MPO (Multi-Plane Overlay)".to_string(),
            current_value: "Désactivé (OverlayTestMode=5)".to_string(),
            status: GamerCheckStatus::Info,
            recommendation: "MPO est désactivé manuellement. Utile uniquement pour contourner des scintillements ou écrans noirs en Alt+Tab.".to_string(),
        }
    } else {
        GamerCheckItem {
            id: "mpo",
            category: "GPU",
            title: "MPO (Multi-Plane Overlay)".to_string(),
            current_value: "Activé (défaut Win11)".to_string(),
            status: GamerCheckStatus::Info,
            recommendation: "Comportement normal Windows 11. Ne désactivez MPO que si vous constatez des scintillements ou freezes en Alt+Tab.".to_string(),
        }
    });

    // 8. Intégrité mémoire HVCI / VBS (attention Valorant / Vanguard)
    let hvci = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
        "Enabled",
    );
    items.push(if hvci == Some(1) {
        GamerCheckItem {
            id: "hvci",
            category: "Sécurité",
            title: "Intégrité de la mémoire (HVCI / VBS)".to_string(),
            current_value: "Activée".to_string(),
            status: GamerCheckStatus::Info,
            recommendation: "Coût CPU léger (~3–5 % selon les jeux), MAIS Riot Vanguard (Valorant) exige souvent HVCI/VBS actif : conservez-la si vous jouez à Valorant.".to_string(),
        }
    } else {
        GamerCheckItem {
            id: "hvci",
            category: "Sécurité",
            title: "Intégrité de la mémoire (HVCI / VBS)".to_string(),
            current_value: "Désactivée".to_string(),
            status: GamerCheckStatus::Info,
            recommendation: "Meilleure marge CPU brute, mais Riot Vanguard (Valorant) peut exiger sa réactivation selon votre configuration TPM / Secure Boot.".to_string(),
        }
    });

    // 9. Discord hardware acceleration (lecture JSON uniquement)
    if let Some(item) = check_discord_hw_accel() {
        items.push(item);
    }

    // 10. Brave hardware acceleration (lecture JSON uniquement)
    if let Some(item) = check_brave_hw_accel() {
        items.push(item);
    }

    compute_report(items)
}

#[cfg(not(windows))]
pub fn run_gamer_diagnostics() -> GamerCheckReport {
    compute_report(vec![GamerCheckItem {
        id: "platform",
        category: "Système",
        title: "Diagnostic Windows Gamer".to_string(),
        current_value: "Non-Windows".to_string(),
        status: GamerCheckStatus::Info,
        recommendation: "Disponible uniquement sous Windows.".to_string(),
    }])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_report_ignores_info_items_in_score() {
        let report = compute_report(vec![
            GamerCheckItem {
                id: "a",
                category: "GPU",
                title: "A".to_string(),
                current_value: "OK".to_string(),
                status: GamerCheckStatus::Optimal,
                recommendation: String::new(),
            },
            GamerCheckItem {
                id: "b",
                category: "GPU",
                title: "B".to_string(),
                current_value: "KO".to_string(),
                status: GamerCheckStatus::Attention,
                recommendation: String::new(),
            },
            GamerCheckItem {
                id: "c",
                category: "Sécurité",
                title: "C".to_string(),
                current_value: "Info".to_string(),
                status: GamerCheckStatus::Info,
                recommendation: String::new(),
            },
        ]);
        assert_eq!(report.optimal_count, 1);
        assert_eq!(report.attention_count, 1);
        assert_eq!(report.info_count, 1);
        assert_eq!(report.score, 50);

        let all_info = compute_report(vec![GamerCheckItem {
            id: "i",
            category: "Info",
            title: "I".to_string(),
            current_value: "x".to_string(),
            status: GamerCheckStatus::Info,
            recommendation: String::new(),
        }]);
        assert_eq!(all_info.score, 100);
    }

    #[test]
    fn parses_discord_and_brave_hw_accel_safely() {
        assert_eq!(
            parse_discord_hw_accel(r#"{"ENABLE_HARDWARE_ACCELERATION": false}"#),
            Some(false)
        );
        assert_eq!(parse_discord_hw_accel(r#"{}"#), Some(true));
        assert_eq!(parse_discord_hw_accel("not json"), None);

        assert_eq!(
            parse_brave_hw_accel(r#"{"hardware_acceleration_mode":{"enabled":false}}"#),
            Some(false)
        );
        assert_eq!(parse_brave_hw_accel(r#"{"hardware_acceleration_mode":{}}"#), Some(true));
        assert_eq!(parse_brave_hw_accel("invalid"), None);
    }

    #[test]
    fn run_gamer_diagnostics_returns_valid_report() {
        let rep = run_gamer_diagnostics();
        assert!(!rep.items.is_empty());
        assert!(rep.score <= 100);
    }
}
