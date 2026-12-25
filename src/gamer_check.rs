//! Diagnostic Windows Gamer (lecture par défaut + actions individuelles à la demande).
//!
//! Ne modifie JAMAIS automatiquement un réglage : chaque correction applicable dispose
//! de son propre bouton « Appliquer » exécuté une par une via [`apply_single_gamer_fix`].

use crate::config;
use crate::i18n::{tr, Lang};
use crate::optimizer;
use crate::win_utils;

/// Gravité / état d'un point de contrôle Windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GamerCheckStatus {
    Optimal,
    Attention,
    Info,
}

impl GamerCheckStatus {
    pub fn label(self, lang: Lang) -> &'static str {
        match self {
            GamerCheckStatus::Optimal => "Optimal",
            GamerCheckStatus::Attention => tr(lang, "À vérifier", "Check"),
            GamerCheckStatus::Info => "Info",
        }
    }

    pub fn label_fr(self) -> &'static str {
        self.label(Lang::Fr)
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
    /// `true` uniquement lorsqu'un bouton individuel « Appliquer » est sûr et pris en charge.
    pub can_apply: bool,
}

/// Rapport global de diagnostic Windows Gamer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GamerCheckReport {
    pub score: u8,
    pub optimal_count: usize,
    pub attention_count: usize,
    pub info_count: usize,
    pub checked_at_unix: u64,
    pub items: Vec<GamerCheckItem>,
}

/// Résultat d'une correction individuelle déclenchée par l'utilisateur.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GamerFixOutcome {
    pub ok: bool,
    pub requires_reboot: bool,
    pub message: String,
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
fn reg_write_dword(
    root: windows_sys::Win32::System::Registry::HKEY,
    subkey: &str,
    name: &str,
    value: u32,
) -> Result<(), String> {
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY, KEY_WRITE, REG_DWORD,
        REG_OPTION_NON_VOLATILE,
    };

    let subkey_w = win_utils::to_wide_null(subkey);
    let name_w = win_utils::to_wide_null(name);
    unsafe {
        let mut hkey: HKEY = null_mut();
        let rc_open = RegCreateKeyExW(
            root,
            subkey_w.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            std::ptr::null(),
            &mut hkey,
            null_mut(),
        );
        if rc_open != ERROR_SUCCESS {
            return Err(format!("RegCreateKeyExW({subkey}) code {rc_open}"));
        }
        let rc_set = RegSetValueExW(
            hkey,
            name_w.as_ptr(),
            0,
            REG_DWORD,
            (&value as *const u32).cast::<u8>(),
            std::mem::size_of::<u32>() as u32,
        );
        RegCloseKey(hkey);
        if rc_set != ERROR_SUCCESS {
            return Err(format!("RegSetValueExW({name}) code {rc_set}"));
        }
        Ok(())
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

fn check_power_plan(lang: Lang) -> GamerCheckItem {
    let guid = optimizer::get_active_power_plan_guid()
        .unwrap_or_default()
        .to_ascii_lowercase();
    match guid.as_str() {
        "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c" => GamerCheckItem {
            id: "power_plan",
            category: tr(lang, "Système", "System"),
            title: tr(lang, "Plan d'alimentation actif", "Active power plan").to_string(),
            current_value: tr(lang, "Performances élevées", "High Performance").to_string(),
            status: GamerCheckStatus::Optimal,
            recommendation: tr(
                lang,
                "Fréquences CPU réactives déjà actives.",
                "Responsive CPU clocks are already active.",
            )
            .to_string(),
            can_apply: false,
        },
        "e9a42b02-d5df-448d-aa00-03f14749eb61" => GamerCheckItem {
            id: "power_plan",
            category: tr(lang, "Système", "System"),
            title: tr(lang, "Plan d'alimentation actif", "Active power plan").to_string(),
            current_value: tr(lang, "Performances optimales", "Ultimate Performance").to_string(),
            status: GamerCheckStatus::Optimal,
            recommendation: tr(
                lang,
                "Plan Performances optimales actif.",
                "Ultimate Performance power plan is active.",
            )
            .to_string(),
            can_apply: false,
        },
        "381b4222-f694-41f0-9685-ff5bb260df2e" => GamerCheckItem {
            id: "power_plan",
            category: tr(lang, "Système", "System"),
            title: tr(lang, "Plan d'alimentation actif", "Active power plan").to_string(),
            current_value: tr(lang, "Utilisation normale (Balanced)", "Balanced").to_string(),
            status: GamerCheckStatus::Info,
            recommendation: tr(
                lang,
                "Normal hors jeu : DFWOptimizer bascule automatiquement en Performances élevées pendant le mode jeu.",
                "Normal outside games: DFWOptimizer switches to High Performance automatically during Game Mode.",
            )
            .to_string(),
            can_apply: false,
        },
        "a1841308-3541-4fab-bc81-f71556f20b4a" => GamerCheckItem {
            id: "power_plan",
            category: tr(lang, "Système", "System"),
            title: tr(lang, "Plan d'alimentation actif", "Active power plan").to_string(),
            current_value: tr(lang, "Économie d'énergie", "Power Saver").to_string(),
            status: GamerCheckStatus::Attention,
            recommendation: tr(
                lang,
                "Ce plan bride fortement le CPU et peut causer des micro-stutters. Passez en Performances élevées.",
                "This plan throttles the CPU and can cause micro-stutters. Switch to High Performance.",
            )
            .to_string(),
            can_apply: true,
        },
        "" => GamerCheckItem {
            id: "power_plan",
            category: tr(lang, "Système", "System"),
            title: tr(lang, "Plan d'alimentation actif", "Active power plan").to_string(),
            current_value: tr(lang, "Inconnu", "Unknown").to_string(),
            status: GamerCheckStatus::Info,
            recommendation: tr(
                lang,
                "Impossible de lire le plan d'alimentation via powercfg.",
                "Could not read the active power plan via powercfg.",
            )
            .to_string(),
            can_apply: false,
        },
        other => GamerCheckItem {
            id: "power_plan",
            category: tr(lang, "Système", "System"),
            title: tr(lang, "Plan d'alimentation actif", "Active power plan").to_string(),
            current_value: format!("{} ({other})", tr(lang, "Personnalisé", "Custom")),
            status: GamerCheckStatus::Info,
            recommendation: tr(
                lang,
                "Un plan personnalisé est actif.",
                "A custom power plan is currently active.",
            )
            .to_string(),
            can_apply: false,
        },
    }
}

/// Exécute tous les contrôles Windows Gamer en lecture seule dans la langue demandée.
#[cfg(windows)]
pub fn run_gamer_diagnostics_lang(lang: Lang) -> GamerCheckReport {
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

    let mut items = Vec::with_capacity(8);

    // 1. HAGS
    let hags = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers",
        "HwSchMode",
    );
    items.push(match hags {
        Some(2) => GamerCheckItem {
            id: "hags",
            category: "GPU",
            title: tr(
                lang,
                "Planification GPU matérielle (HAGS)",
                "Hardware-Accelerated GPU Scheduling (HAGS)",
            )
            .to_string(),
            current_value: tr(lang, "Activée (HwSchMode=2)", "Enabled (HwSchMode=2)").to_string(),
            status: GamerCheckStatus::Optimal,
            recommendation: tr(
                lang,
                "Réduit la latence de rendu sur la plupart des GPU modernes.",
                "Reduces render latency on most modern GPUs.",
            )
            .to_string(),
            can_apply: false,
        },
        Some(1) => GamerCheckItem {
            id: "hags",
            category: "GPU",
            title: tr(
                lang,
                "Planification GPU matérielle (HAGS)",
                "Hardware-Accelerated GPU Scheduling (HAGS)",
            )
            .to_string(),
            current_value: tr(lang, "Désactivée (HwSchMode=1)", "Disabled (HwSchMode=1)").to_string(),
            status: GamerCheckStatus::Attention,
            recommendation: tr(
                lang,
                "Activer HAGS peut réduire la latence GPU (redémarrage requis).",
                "Enabling HAGS can lower GPU latency (reboot required).",
            )
            .to_string(),
            can_apply: true,
        },
        _ => GamerCheckItem {
            id: "hags",
            category: "GPU",
            title: tr(
                lang,
                "Planification GPU matérielle (HAGS)",
                "Hardware-Accelerated GPU Scheduling (HAGS)",
            )
            .to_string(),
            current_value: tr(lang, "Par défaut Windows", "Windows default").to_string(),
            status: GamerCheckStatus::Info,
            recommendation: tr(
                lang,
                "Windows applique le réglage par défaut de votre pilote GPU.",
                "Windows uses your GPU driver default setting.",
            )
            .to_string(),
            can_apply: false,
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
            title: tr(lang, "Mode Jeu Windows", "Windows Game Mode").to_string(),
            current_value: tr(lang, "Désactivé", "Disabled").to_string(),
            status: GamerCheckStatus::Attention,
            recommendation: tr(
                lang,
                "Activez le Mode Jeu pour stabiliser la priorité CPU et éviter les redémarrages Windows Update.",
                "Enable Game Mode to prioritize CPU scheduling and suppress Windows Update restarts.",
            )
            .to_string(),
            can_apply: true,
        }
    } else {
        GamerCheckItem {
            id: "game_mode",
            category: "Windows",
            title: tr(lang, "Mode Jeu Windows", "Windows Game Mode").to_string(),
            current_value: tr(lang, "Activé", "Enabled").to_string(),
            status: GamerCheckStatus::Optimal,
            recommendation: tr(
                lang,
                "Windows priorise correctement les jeux en cours.",
                "Windows properly prioritizes active games.",
            )
            .to_string(),
            can_apply: false,
        }
    });

    // 3. Fréquence écran principal vs max supporté
    if let Some((w, h, cur_hz, max_hz)) = query_primary_display_hz() {
        if max_hz == 0 || cur_hz >= max_hz {
            items.push(GamerCheckItem {
                id: "display_hz",
                category: tr(lang, "Écran", "Display"),
                title: tr(lang, "Fréquence de l'écran principal", "Primary display refresh rate").to_string(),
                current_value: format!("{w}×{h} @ {cur_hz} Hz (max {max_hz} Hz)"),
                status: GamerCheckStatus::Optimal,
                recommendation: tr(
                    lang,
                    "Votre écran fonctionne déjà à sa fréquence maximale supportée.",
                    "Your display is already running at its maximum supported refresh rate.",
                )
                .to_string(),
                can_apply: false,
            });
        } else {
            items.push(GamerCheckItem {
                id: "display_hz",
                category: tr(lang, "Écran", "Display"),
                title: tr(lang, "Fréquence de l'écran principal", "Primary display refresh rate").to_string(),
                current_value: format!("{w}×{h} @ {cur_hz} Hz (max {max_hz} Hz)"),
                status: GamerCheckStatus::Attention,
                recommendation: tr(
                    lang,
                    "Votre écran supporte une fréquence supérieure à la même résolution.",
                    "Your display supports a higher refresh rate at the same resolution.",
                )
                .to_string(),
                can_apply: true,
            });
        }
    }

    // 4. Accélération souris
    let mouse_speed = reg_read_sz(HKEY_CURRENT_USER, r"Control Panel\Mouse", "MouseSpeed");
    items.push(match mouse_speed.as_deref() {
        Some("0") => GamerCheckItem {
            id: "mouse_accel",
            category: tr(lang, "Entrée", "Input"),
            title: tr(lang, "Accélération souris Windows", "Windows mouse acceleration").to_string(),
            current_value: tr(lang, "Désactivée (raw)", "Disabled (raw)").to_string(),
            status: GamerCheckStatus::Optimal,
            recommendation: tr(
                lang,
                "Visée constante sans accélération Windows.",
                "Consistent aim without Windows pointer acceleration.",
            )
            .to_string(),
            can_apply: false,
        },
        Some(v) => GamerCheckItem {
            id: "mouse_accel",
            category: tr(lang, "Entrée", "Input"),
            title: tr(lang, "Accélération souris Windows", "Windows mouse acceleration").to_string(),
            current_value: format!("{} (MouseSpeed={v})", tr(lang, "Activée", "Enabled")),
            status: GamerCheckStatus::Attention,
            recommendation: tr(
                lang,
                "Désactivez « Améliorer la précision du pointeur » pour une visée constante en jeu.",
                "Disable 'Enhance pointer precision' for consistent in-game aim.",
            )
            .to_string(),
            can_apply: true,
        },
        None => GamerCheckItem {
            id: "mouse_accel",
            category: tr(lang, "Entrée", "Input"),
            title: tr(lang, "Accélération souris Windows", "Windows mouse acceleration").to_string(),
            current_value: tr(lang, "Indéterminée", "Unknown").to_string(),
            status: GamerCheckStatus::Info,
            recommendation: tr(
                lang,
                "Vérifiez manuellement l'option « Améliorer la précision du pointeur ».",
                "Check 'Enhance pointer precision' manually in Mouse settings.",
            )
            .to_string(),
            can_apply: false,
        },
    });

    // 5. Game DVR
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
            category: tr(lang, "Capture", "Capture"),
            title: tr(lang, "Xbox Game DVR / Capture en fond", "Xbox Game DVR / Background capture").to_string(),
            current_value: tr(lang, "Activé", "Enabled").to_string(),
            status: GamerCheckStatus::Attention,
            recommendation: tr(
                lang,
                "Désactivez l'enregistrement en fond Windows pour économiser GPU et VRAM.",
                "Disable Windows background recording to save GPU and VRAM.",
            )
            .to_string(),
            can_apply: true,
        }
    } else {
        GamerCheckItem {
            id: "game_dvr",
            category: tr(lang, "Capture", "Capture"),
            title: tr(lang, "Xbox Game DVR / Capture en fond", "Xbox Game DVR / Background capture").to_string(),
            current_value: tr(lang, "Désactivé", "Disabled").to_string(),
            status: GamerCheckStatus::Optimal,
            recommendation: tr(
                lang,
                "Aucune capture en fond Xbox ne consomme d'encodeur GPU.",
                "No Xbox background recording is using the GPU encoder.",
            )
            .to_string(),
            can_apply: false,
        }
    });

    // 6. Plan d'alimentation actif
    items.push(check_power_plan(lang));

    // 7. MPO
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
            current_value: tr(lang, "Désactivé (OverlayTestMode=5)", "Disabled (OverlayTestMode=5)").to_string(),
            status: GamerCheckStatus::Info,
            recommendation: tr(
                lang,
                "Désactivé manuellement. Utile uniquement contre les scintillements ou écrans noirs en Alt+Tab.",
                "Manually disabled. Only needed to work around Alt+Tab flickering or black screens.",
            )
            .to_string(),
            can_apply: false,
        }
    } else {
        GamerCheckItem {
            id: "mpo",
            category: "GPU",
            title: "MPO (Multi-Plane Overlay)".to_string(),
            current_value: tr(lang, "Activé (défaut Win11)", "Enabled (Win11 default)").to_string(),
            status: GamerCheckStatus::Info,
            recommendation: tr(
                lang,
                "Comportement normal. Ne désactivez MPO qu'en cas de scintillements ou freezes en Alt+Tab.",
                "Normal default. Only disable MPO if you see Alt+Tab flickering or freezes.",
            )
            .to_string(),
            can_apply: false,
        }
    });

    // 8. Intégrité mémoire HVCI / VBS
    let hvci = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
        "Enabled",
    );
    items.push(if hvci == Some(1) {
        GamerCheckItem {
            id: "hvci",
            category: tr(lang, "Sécurité", "Security"),
            title: tr(lang, "Intégrité de la mémoire (HVCI / VBS)", "Memory Integrity (HVCI / VBS)").to_string(),
            current_value: tr(lang, "Activée", "Enabled").to_string(),
            status: GamerCheckStatus::Info,
            recommendation: tr(
                lang,
                "Coût CPU léger (~3–5 %), mais certains anti-cheats noyau exigent HVCI/VBS actif : modification volontairement manuelle.",
                "Slight CPU cost (~3–5%), but some kernel anti-cheats require HVCI/VBS enabled: kept manual on purpose.",
            )
            .to_string(),
            can_apply: false,
        }
    } else {
        GamerCheckItem {
            id: "hvci",
            category: tr(lang, "Sécurité", "Security"),
            title: tr(lang, "Intégrité de la mémoire (HVCI / VBS)", "Memory Integrity (HVCI / VBS)").to_string(),
            current_value: tr(lang, "Désactivée", "Disabled").to_string(),
            status: GamerCheckStatus::Info,
            recommendation: tr(
                lang,
                "Meilleure marge CPU brute, mais certains anti-cheats noyau peuvent demander sa réactivation.",
                "More CPU headroom, though some kernel anti-cheats may require re-enabling it.",
            )
            .to_string(),
            can_apply: false,
        }
    });

    compute_report(items)
}

#[cfg(not(windows))]
pub fn run_gamer_diagnostics_lang(lang: Lang) -> GamerCheckReport {
    compute_report(vec![GamerCheckItem {
        id: "platform",
        category: tr(lang, "Système", "System"),
        title: tr(lang, "Diagnostic Windows Gamer", "Windows Gaming Diagnostics").to_string(),
        current_value: "Non-Windows".to_string(),
        status: GamerCheckStatus::Info,
        recommendation: tr(
            lang,
            "Disponible uniquement sous Windows.",
            "Available on Windows only.",
        )
        .to_string(),
        can_apply: false,
    }])
}

pub fn run_gamer_diagnostics() -> GamerCheckReport {
    run_gamer_diagnostics_lang(Lang::Fr)
}

/// Applique **un seul** réglage Windows Gamer à la demande (jamais en lot).
#[cfg(windows)]
pub fn apply_single_gamer_fix(id: &str, lang: Lang) -> GamerFixOutcome {
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

    match id {
        "hags" => {
            if !win_utils::is_elevated() {
                return GamerFixOutcome {
                    ok: false,
                    requires_reboot: false,
                    message: tr(
                        lang,
                        "Droits administrateur requis pour activer HAGS.",
                        "Administrator privileges are required to enable HAGS.",
                    )
                    .to_string(),
                };
            }
            match reg_write_dword(
                HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers",
                "HwSchMode",
                2,
            ) {
                Ok(()) => GamerFixOutcome {
                    ok: true,
                    requires_reboot: true,
                    message: tr(
                        lang,
                        "HAGS activé (HwSchMode=2). Redémarrez Windows pour appliquer.",
                        "HAGS enabled (HwSchMode=2). Reboot Windows to take effect.",
                    )
                    .to_string(),
                },
                Err(e) => GamerFixOutcome {
                    ok: false,
                    requires_reboot: false,
                    message: e,
                },
            }
        }
        "game_mode" => {
            let r1 = reg_write_dword(
                HKEY_CURRENT_USER,
                r"Software\Microsoft\GameBar",
                "AutoGameModeEnabled",
                1,
            );
            let r2 = reg_write_dword(
                HKEY_CURRENT_USER,
                r"Software\Microsoft\GameBar",
                "AllowAutoGameMode",
                1,
            );
            match r1.and(r2) {
                Ok(()) => GamerFixOutcome {
                    ok: true,
                    requires_reboot: false,
                    message: tr(
                        lang,
                        "Mode Jeu Windows activé.",
                        "Windows Game Mode enabled.",
                    )
                    .to_string(),
                },
                Err(e) => GamerFixOutcome {
                    ok: false,
                    requires_reboot: false,
                    message: e,
                },
            }
        }
        "display_hz" => {
            use std::ptr::null;
            use windows_sys::Win32::Graphics::Gdi::{
                ChangeDisplaySettingsW, EnumDisplaySettingsW, CDS_TEST, CDS_UPDATEREGISTRY,
                DEVMODEW, DISP_CHANGE_SUCCESSFUL, DM_DISPLAYFREQUENCY, ENUM_CURRENT_SETTINGS,
            };

            let Some((w, h, cur_hz, max_hz)) = query_primary_display_hz() else {
                return GamerFixOutcome {
                    ok: false,
                    requires_reboot: false,
                    message: tr(
                        lang,
                        "Impossible de lire les modes d'affichage.",
                        "Unable to query display modes.",
                    )
                    .to_string(),
                };
            };
            if max_hz == 0 || cur_hz >= max_hz {
                return GamerFixOutcome {
                    ok: true,
                    requires_reboot: false,
                    message: format!("{w}×{h} @ {cur_hz} Hz"),
                };
            }
            unsafe {
                let mut dm: DEVMODEW = std::mem::zeroed();
                dm.dmSize = std::mem::size_of::<DEVMODEW>() as u16;
                if EnumDisplaySettingsW(null(), ENUM_CURRENT_SETTINGS, &mut dm) == 0 {
                    return GamerFixOutcome {
                        ok: false,
                        requires_reboot: false,
                        message: tr(
                            lang,
                            "Lecture du mode écran courant impossible.",
                            "Failed to read current display mode.",
                        )
                        .to_string(),
                    };
                }
                dm.dmDisplayFrequency = max_hz;
                dm.dmFields = DM_DISPLAYFREQUENCY;
                let test_rc = ChangeDisplaySettingsW(&dm, CDS_TEST);
                if test_rc != DISP_CHANGE_SUCCESSFUL {
                    return GamerFixOutcome {
                        ok: false,
                        requires_reboot: false,
                        message: format!(
                            "{} ({test_rc})",
                            tr(
                                lang,
                                "Fréquence refusée par le pilote",
                                "Refresh rate rejected by display driver",
                            )
                        ),
                    };
                }
                let apply_rc = ChangeDisplaySettingsW(&dm, CDS_UPDATEREGISTRY);
                if apply_rc != DISP_CHANGE_SUCCESSFUL {
                    return GamerFixOutcome {
                        ok: false,
                        requires_reboot: false,
                        message: format!(
                            "{} ({apply_rc})",
                            tr(
                                lang,
                                "Échec du changement de fréquence",
                                "Failed to apply refresh rate",
                            )
                        ),
                    };
                }
            }
            GamerFixOutcome {
                ok: true,
                requires_reboot: false,
                message: format!(
                    "{} {w}×{h} @ {max_hz} Hz",
                    tr(lang, "Écran réglé sur", "Display set to")
                ),
            }
        }
        "mouse_accel" => {
            use windows_sys::Win32::UI::WindowsAndMessaging::{
                SystemParametersInfoW, SPIF_SENDCHANGE, SPIF_UPDATEINIFILE, SPI_SETMOUSE,
            };
            let mut params: [i32; 3] = [0, 0, 0];
            let ok = unsafe {
                SystemParametersInfoW(
                    SPI_SETMOUSE,
                    0,
                    params.as_mut_ptr().cast(),
                    SPIF_UPDATEINIFILE | SPIF_SENDCHANGE,
                )
            };
            if ok != 0 {
                GamerFixOutcome {
                    ok: true,
                    requires_reboot: false,
                    message: tr(
                        lang,
                        "Accélération souris désactivée (raw).",
                        "Mouse acceleration disabled (raw).",
                    )
                    .to_string(),
                }
            } else {
                GamerFixOutcome {
                    ok: false,
                    requires_reboot: false,
                    message: tr(
                        lang,
                        "SystemParametersInfoW(SPI_SETMOUSE) a échoué.",
                        "SystemParametersInfoW(SPI_SETMOUSE) failed.",
                    )
                    .to_string(),
                }
            }
        }
        "game_dvr" => {
            let r1 = reg_write_dword(
                HKEY_CURRENT_USER,
                r"System\GameConfigStore",
                "GameDVR_Enabled",
                0,
            );
            let r2 = reg_write_dword(
                HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\GameDVR",
                "AppCaptureEnabled",
                0,
            );
            match r1.and(r2) {
                Ok(()) => GamerFixOutcome {
                    ok: true,
                    requires_reboot: false,
                    message: tr(
                        lang,
                        "Xbox Game DVR / Capture en fond désactivé.",
                        "Xbox Game DVR / background capture disabled.",
                    )
                    .to_string(),
                },
                Err(e) => GamerFixOutcome {
                    ok: false,
                    requires_reboot: false,
                    message: e,
                },
            }
        }
        "power_plan" => {
            if !win_utils::is_elevated() {
                return GamerFixOutcome {
                    ok: false,
                    requires_reboot: false,
                    message: tr(
                        lang,
                        "Droits administrateur requis pour changer le plan d'alimentation.",
                        "Administrator privileges are required to change the power plan.",
                    )
                    .to_string(),
                };
            }
            match optimizer::set_power_plan_guid(config::DEFAULT_HIGH_PERF_PLAN_GUID) {
                Ok(()) => GamerFixOutcome {
                    ok: true,
                    requires_reboot: false,
                    message: tr(
                        lang,
                        "Plan Performances élevées activé.",
                        "High Performance power plan enabled.",
                    )
                    .to_string(),
                },
                Err(e) => GamerFixOutcome {
                    ok: false,
                    requires_reboot: false,
                    message: e,
                },
            }
        }
        _ => GamerFixOutcome {
            ok: false,
            requires_reboot: false,
            message: tr(
                lang,
                "Ce réglage est volontairement manuel et ne peut pas être modifié automatiquement.",
                "This setting is intentionally manual and cannot be changed automatically.",
            )
            .to_string(),
        },
    }
}

#[cfg(not(windows))]
pub fn apply_single_gamer_fix(_id: &str, lang: Lang) -> GamerFixOutcome {
    GamerFixOutcome {
        ok: false,
        requires_reboot: false,
        message: tr(
            lang,
            "Disponible uniquement sous Windows.",
            "Available on Windows only.",
        )
        .to_string(),
    }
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
                can_apply: false,
            },
            GamerCheckItem {
                id: "b",
                category: "GPU",
                title: "B".to_string(),
                current_value: "KO".to_string(),
                status: GamerCheckStatus::Attention,
                recommendation: String::new(),
                can_apply: true,
            },
            GamerCheckItem {
                id: "c",
                category: "Sécurité",
                title: "C".to_string(),
                current_value: "Info".to_string(),
                status: GamerCheckStatus::Info,
                recommendation: String::new(),
                can_apply: false,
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
            can_apply: false,
        }]);
        assert_eq!(all_info.score, 100);
    }

    #[test]
    fn run_gamer_diagnostics_returns_only_windows_items() {
        let rep = run_gamer_diagnostics_lang(Lang::En);
        assert!(!rep.items.is_empty());
        assert!(rep.score <= 100);
        assert!(rep.items.iter().all(|i| i.category != "Apps"));
    }

    #[test]
    fn apply_single_gamer_fix_rejects_non_applicable_ids() {
        for blocked in ["mpo", "hvci", "unknown"] {
            let res = apply_single_gamer_fix(blocked, Lang::Fr);
            assert!(!res.ok, "{blocked} must be rejected");
        }
    }
}
