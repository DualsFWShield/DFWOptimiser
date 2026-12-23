//! Liste d'exclusion (denylist) codée en dur et impossible à contourner via `config.json`.
//!
//! Toutes les comparaisons sont insensibles à la casse et normalisent les noms de processus
//! (nom de fichier sans chemin, sans suffixe `.exe`).

/// Module dédié aux processus de pilotes GPU (NVIDIA, AMD, Intel).
pub mod gpu_drivers {
    /// Noms normalisés (minuscules, sans `.exe`) des processus de pilotes GPU protégés.
    pub const DENIED_GPU_DRIVER_PROCESSES: &[&str] = &[
        // NVIDIA
        "nvdisplay.container",
        "nvcontainer",
        "nvrla",
        "nvsphelper64",
        // AMD
        "amdrsserv",
        "amdow",
        "radeonsoftware",
        "amddvr",
        "atieclxx",
        "atiesrxx",
        "cncmd",
        "amdcrashdefender",
        "amdfendrsr",
        // Intel
        "igfxem",
        "igfxhk",
        "igfxtray",
        "igfxcuiservice",
        "igfxext",
        "intelcphecisvc",
        "oneapp.igcc.winservice",
        "igcc",
        "igcctray",
    ];
}

/// Processus critiques Windows, sécurité et outil lui-même (normalisés sans `.exe`).
pub const DENIED_SYSTEM_PROCESSES: &[&str] = &[
    "system",
    "idle",
    "system idle process",
    "registry",
    "memory compression",
    "secure system",
    "smss",
    "csrss",
    "wininit",
    "services",
    "lsass",
    "winlogon",
    "dwm",
    "explorer",
    "msmpeng",
    "nissrv",
    "securityhealthservice",
    "securityhealthsystray",
    "fontdrvhost",
    "audiodg",
    "svchost",
    "sihost",
    "taskhostw",
    "ctfmon",
    "runtimebroker",
    "gamemode-rs",
    "gamemode-gui",
];

/// Launchers de jeux et services/processus anti-cheat (normalisés sans `.exe`).
pub const DENIED_LAUNCHER_AND_ANTICHEAT_PROCESSES: &[&str] = &[
    "valorant",
    "valorant-win64-shipping",
    "riotclientservices",
    "riotclientcrashhandler",
    "riotclientux",
    "riotclientuxrender",
    "vgc",
    "vgtray",
    "steam",
    "steamservice",
    "steamwebhelper",
    "gameoverlayui",
    "easyanticheat",
    "easyanticheat_eos",
    "beservice",
    "bedaisy",
    "pnkbstra",
    "pnkbstrb",
];

/// Services Windows essentiels, sécurité et anti-cheat (normalisés en minuscules).
pub const DENIED_SERVICES: &[&str] = &[
    "windefend",
    "mpssvc",
    "bfe",
    "rpcss",
    "dcomlaunch",
    "lsm",
    "eventlog",
    "audiosrv",
    "audioendpointbuilder",
    "dhcp",
    "dnscache",
    "nsi",
    "netman",
    "plugplay",
    "power",
    "profsvc",
    "samss",
    "schedule",
    "vgc",
    "securityhealthservice",
    "sense",
    "wdnissvc",
    "beservice",
    "easyanticheat",
    "easyanticheat_eos",
    "nvdisplay.containerlocalsystem",
];

/// Normalise un nom de processus : supprime les espaces, extrait le nom de fichier
/// après le dernier `\` ou `/`, passe en minuscules ASCII et retire le suffixe `.exe`.
pub fn normalize_process_name(name: &str) -> String {
    let trimmed = name.trim();
    let base = trimmed
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(trimmed);
    let lower = base.to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_string()
}

/// Normalise un nom de service : supprime les espaces et passe en minuscules ASCII.
pub fn normalize_service_name(name: &str) -> String {
    name.trim().to_ascii_lowercase()
}

/// Retourne la raison du blocage si le processus fait partie de la denylist codée en dur.
pub fn denylist_reason_process(name: &str) -> Option<&'static str> {
    let normalized = normalize_process_name(name);
    if normalized.is_empty() {
        return Some("nom de processus vide");
    }
    if DENIED_SYSTEM_PROCESSES.contains(&normalized.as_str()) {
        return Some("processus système Windows ou sécurité protégé");
    }
    if gpu_drivers::DENIED_GPU_DRIVER_PROCESSES.contains(&normalized.as_str()) {
        return Some("processus de pilote GPU protégé");
    }
    if DENIED_LAUNCHER_AND_ANTICHEAT_PROCESSES.contains(&normalized.as_str()) {
        return Some("launcher ou anti-cheat protégé");
    }
    None
}

/// Indique si le processus est interdit par la denylist codée en dur.
pub fn is_process_denied(name: &str) -> bool {
    denylist_reason_process(name).is_some()
}

/// Retourne la raison du blocage si le service fait partie de la denylist codée en dur.
pub fn denylist_reason_service(name: &str) -> Option<&'static str> {
    let normalized = normalize_service_name(name);
    if normalized.is_empty() {
        return Some("nom de service vide");
    }
    if DENIED_SERVICES.contains(&normalized.as_str()) {
        return Some("service essentiel Windows, sécurité ou anti-cheat protégé");
    }
    None
}

/// Indique si le service est interdit par la denylist codée en dur.
pub fn is_service_denied(name: &str) -> bool {
    denylist_reason_service(name).is_some()
}

/// Indique si `name` correspond à un processus surveillé (`watch_processes`).
/// Empêche de cibler un jeu même s'il été ajouté par erreur à `kill_processes`.
pub fn is_watched_process(name: &str, watch_list: &[String]) -> bool {
    let target = normalize_process_name(name);
    if target.is_empty() {
        return false;
    }
    watch_list
        .iter()
        .any(|watched| normalize_process_name(watched) == target)
}

/// Indique si `name` est protégé par la whitelist utilisateur (`whitelist_processes`).
pub fn is_whitelisted_process(name: &str, whitelist: &[String]) -> bool {
    let target = normalize_process_name(name);
    if target.is_empty() {
        return false;
    }
    whitelist
        .iter()
        .any(|entry| normalize_process_name(entry) == target)
}

/// Applications utilisateur courantes pouvant généralement être arrêtées sans risque pendant un jeu.
pub const KNOWN_STOPPABLE_USER_APPS: &[&str] = &[
    "widgets",
    "widgetservice",
    "chrome",
    "msedge",
    "brave",
    "firefox",
    "opera",
    "vivaldi",
    "discord",
    "spotify",
    "msedgewebview2",
    "phoneexperiencehost",
    "crossdeviceservice",
    "wallpaper64",
    "wallpaper32",
    "teams",
    "ms-teams",
    "slack",
    "telegram",
    "whatsapp",
    "obs64",
    "obs32",
    "vlc",
    "notion",
    "code",
    "onedrive",
    "dropbox",
    "googledrivesync",
    "icue",
    "lghub",
    "lghub_agent",
    "armourycrate",
    "razercentral",
    "rzsynapse",
    "epicgameslauncher",
    "battlenet",
    "ubisoftconnect",
    "eadesktop",
    "medal",
    "overwolf",
    "clips",
    "blitz",
    "porofessor",
    "curseforge",
    "steelseriesgg",
    "nvidia broadcast",
    "streamdeck",
    "voicemeeter",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_case_extension_and_path() {
        assert_eq!(normalize_process_name("EXPLORER.EXE"), "explorer");
        assert_eq!(normalize_process_name("explorer"), "explorer");
        assert_eq!(
            normalize_process_name(r"C:\Windows\System32\MsMpEng.exe"),
            "msmpeng"
        );
        assert_eq!(
            normalize_process_name("  /opt/test/Chrome.Exe  "),
            "chrome"
        );
        assert_eq!(normalize_service_name("  WinDefend  "), "windefend");
    }

    #[test]
    fn blocks_required_system_processes() {
        let required = [
            "system",
            "System",
            "smss.exe",
            "SMSS",
            "csrss.exe",
            "wininit",
            "services.exe",
            "LSASS.EXE",
            "winlogon.exe",
            "dwm",
            "explorer.exe",
            "MsMpEng.exe",
            "nissrv",
            "SecurityHealthService.exe",
            "fontdrvhost.exe",
            "audiodg",
            "svchost.exe",
            "sihost.exe",
            "taskhostw.exe",
            "ctfmon.exe",
            "RuntimeBroker.exe",
            "gamemode-rs.exe",
        ];
        for proc_name in required {
            assert!(
                is_process_denied(proc_name),
                "Le processus {proc_name} doit être bloqué"
            );
        }
    }

    #[test]
    fn blocks_gpu_driver_processes() {
        let drivers = [
            "NVDisplay.Container.exe",
            "nvdisplay.container",
            "NVContainer.exe",
            "AMDRSServ.exe",
            "RadeonSoftware",
            "igfxEM.exe",
            "igcc.exe",
        ];
        for proc_name in drivers {
            assert_eq!(
                denylist_reason_process(proc_name),
                Some("processus de pilote GPU protégé"),
                "Le pilote GPU {proc_name} doit être bloqué"
            );
        }
    }

    #[test]
    fn blocks_launchers_and_anticheats() {
        let protected = [
            "VALORANT.exe",
            "valorant",
            "VALORANT-Win64-Shipping.exe",
            "VALORANT-Win64-Shipping",
            "RiotClientServices.exe",
            "RiotClientCrashHandler.exe",
            "vgc.exe",
            "vgc",
            "vgtray.exe",
            "steam.exe",
            "STEAM",
            "steamservice.exe",
            "steamwebhelper.exe",
            "EasyAntiCheat.exe",
            "EasyAntiCheat_EOS",
            "BEService.exe",
        ];
        for proc_name in protected {
            assert!(
                is_process_denied(proc_name),
                "Le launcher/anti-cheat {proc_name} doit être bloqué"
            );
        }
    }

    #[test]
    fn blocks_essential_services_case_insensitively() {
        let required = [
            "WinDefend",
            "windefend",
            "MPSSVC",
            "BFE",
            "RpcSs",
            "DcomLaunch",
            "LSM",
            "EventLog",
            "AudioSrv",
            "AudioEndpointBuilder",
            "Dhcp",
            "Dnscache",
            "nsi",
            "Netman",
            "PlugPlay",
            "Power",
            "ProfSvc",
            "SamSs",
            "Schedule",
            "vgc",
            "VGC",
        ];
        for svc in required {
            assert!(
                is_service_denied(svc),
                "Le service {svc} doit être bloqué"
            );
        }
    }

    #[test]
    fn allows_regular_user_apps_and_optional_services() {
        for app in ["Widgets.exe", "WidgetService.exe", "chrome.exe", "Discord"] {
            assert!(
                !is_process_denied(app),
                "L'application {app} ne doit pas être bloquée"
            );
        }
        for svc in ["DiagTrack", "MapsBroker", "WSearch", "SysMain", "Spooler"] {
            assert!(
                !is_service_denied(svc),
                "Le service {svc} ne doit pas être bloqué"
            );
        }
    }

    #[test]
    fn detects_watched_processes() {
        let watch = vec!["CustomGame.exe".to_string()];
        assert!(is_watched_process("customgame", &watch));
        assert!(is_watched_process("C:\\Games\\CUSTOMGAME.EXE", &watch));
        assert!(!is_watched_process("Widgets.exe", &watch));
    }

    #[test]
    fn protects_gamemode_gui_and_checks_whitelist() {
        assert!(is_process_denied("gamemode-gui.exe"));
        assert!(is_process_denied("GAMEMODE-GUI"));
        let wl = vec!["Discord.exe".to_string(), "Spotify".to_string()];
        assert!(is_whitelisted_process("discord", &wl));
        assert!(is_whitelisted_process(r"C:\Apps\SPOTIFY.EXE", &wl));
        assert!(!is_whitelisted_process("chrome.exe", &wl));
    }
}
