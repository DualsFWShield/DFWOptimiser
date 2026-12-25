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
    "dfwoptimizer",
    "dfwoptimizer-cli",
];

/// Launchers de jeux et services/processus anti-cheat (normalisés sans `.exe`).
pub const DENIED_LAUNCHER_AND_ANTICHEAT_PROCESSES: &[&str] = &[
    "valorant",
    "valorant-win64-shipping",
    "riotclientservices",
    "riotclientcrashhandler",
    "riotclientux",
    "riotclientuxrender",
    "riotclientelectron",
    "riot client",
    "riot client ux",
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
    let compact: String = normalized
        .chars()
        .filter(|c| !matches!(c, ' ' | '-' | '_'))
        .collect();
    if matches!(
        compact.as_str(),
        "riotclient"
            | "riotclientservices"
            | "riotclientux"
            | "riotclientuxrender"
            | "riotclientelectron"
            | "riotclientcrashhandler"
    ) {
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

/// Processus compagnons Windows relancés automatiquement par l'OS à la demande
/// (inutile de les relancer explicitement à la fermeture du jeu sauf choix explicite).
pub const OS_AUTO_RESPAWN_HELPERS: &[&str] = &[
    "widgets",
    "widgetservice",
    "msedgewebview2",
    "crossdeviceservice",
];

/// Indique si le processus est un helper Windows relancé automatiquement par l'OS.
pub fn is_os_auto_respawn_helper(name: &str) -> bool {
    let norm = normalize_process_name(name);
    OS_AUTO_RESPAWN_HELPERS.contains(&norm.as_str())
}

/// Interpréteurs CLI, shells, helpers et lanceurs intermédiaires à ne JAMAIS relancer
/// automatiquement (évite les consoles vides type `Python >>>` et les helpers orphelins).
pub const NON_RELAUNCHABLE_CONSOLE_AND_HELPERS: &[&str] = &[
    // Interpréteurs / shells / runtimes CLI
    "python",
    "pythonw",
    "py",
    "node",
    "deno",
    "bun",
    "ruby",
    "perl",
    "php",
    "java",
    "javaw",
    "dotnet",
    "cmd",
    "powershell",
    "pwsh",
    "bash",
    "sh",
    "wsl",
    "conhost",
    "openconsole",
    "wt",
    "windowsterminal",
    // Helpers / language servers / crash handlers / lanceurs intermédiaires
    "epicwebhelper",
    "steamwebhelper",
    "language_server",
    "msedgewebview2",
    "crashpad_handler",
    "bravecrashhandler",
    "bravecrashhandler64",
    "spotifylauncher",
    "geminiapplauncher",
    "widgets",
    "widgetservice",
    "crossdeviceservice",
    "spotifyxboxgamebarwebview",
    "agy",
];

/// Indique si le processus est un exécutable console/CLI, helper ou lanceur intermédiaire
/// qui ne doit jamais être relancé automatiquement à la fermeture du jeu.
pub fn is_non_relaunchable_console_or_helper(name: &str) -> bool {
    let norm = normalize_process_name(name);
    NON_RELAUNCHABLE_CONSOLE_AND_HELPERS.contains(&norm.as_str())
}

/// Processus internes Windows (shell, tâches système, terminaux) à ne pas classer
/// automatiquement comme « application utilisateur non essentielle ».
pub const WINDOWS_INTERNAL_PROCESSES: &[&str] = &[
    "searchhost",
    "searchapp",
    "searchindexer",
    "searchprotocolhost",
    "searchfilterhost",
    "startmenuexperiencehost",
    "shellexperiencehost",
    "shellhost",
    "textinputhost",
    "lockapp",
    "dllhost",
    "conhost",
    "openconsole",
    "wmiprvse",
    "spoolsv",
    "applicationframehost",
    "backgroundtaskhost",
    "systemsettings",
    "systemsettingsbroker",
    "dashost",
    "sppsvc",
    "trustedinstaller",
    "tiworker",
    "wuauclt",
    "usoclient",
    "mousocoreworker",
    "smartscreen",
    "aggregatorhost",
    "compattelrunner",
    "sedsvc",
    "wudfhost",
    "unsecapp",
    "wlanext",
    "msdtc",
    "vssvc",
    "msiexec",
    "lsaiso",
    "sgrmbroker",
    "spooler",
    "useroobebroker",
    "taskmgr",
    "mmc",
    "regedit",
    "cmd",
    "powershell",
    "pwsh",
    "windowsterminal",
    "wt",
    "explorer",
    "dwm",
    "sihost",
    "taskhostw",
    "ctfmon",
    "runtimebroker",
    "fontdrvhost",
    "audiodg",
    "svchost",
    "consent",
    "audiodg",
    "credentialuibroker",
    "pickerhost",
    "smartscreen",
    "wermgr",
    "werfault",
    "gamebar",
    "gamebarpresencewriter",
];

/// Indique si un nom normalisé correspond à un processus interne Windows.
pub fn is_windows_internal_process(name: &str) -> bool {
    let norm = normalize_process_name(name);
    WINDOWS_INTERNAL_PROCESSES.contains(&norm.as_str())
}

/// Catalogue d'identification lisible : `(nom normalisé, nom affiché, rôle court)`.
pub const FRIENDLY_APPS: &[(&str, &str, &str)] = &[
    // Navigateurs
    ("chrome", "Google Chrome", "Navigateur"),
    ("msedge", "Microsoft Edge", "Navigateur"),
    ("brave", "Brave Browser", "Navigateur"),
    ("firefox", "Mozilla Firefox", "Navigateur"),
    ("opera", "Opera", "Navigateur"),
    ("operagx", "Opera GX", "Navigateur"),
    ("vivaldi", "Vivaldi", "Navigateur"),
    ("arc", "Arc Browser", "Navigateur"),
    ("zen", "Zen Browser", "Navigateur"),
    ("waterfox", "Waterfox", "Navigateur"),
    ("librewolf", "LibreWolf", "Navigateur"),
    // Communication & social
    ("discord", "Discord", "Chat / Vocal"),
    ("discordptb", "Discord PTB", "Chat / Vocal"),
    ("discordcanary", "Discord Canary", "Chat / Vocal"),
    ("teams", "Microsoft Teams", "Visio / Chat"),
    ("ms-teams", "Microsoft Teams", "Visio / Chat"),
    ("slack", "Slack", "Messagerie"),
    ("telegram", "Telegram", "Messagerie"),
    ("whatsapp", "WhatsApp", "Messagerie"),
    ("zoom", "Zoom", "Visio"),
    ("skype", "Skype", "Visio / Chat"),
    ("signal", "Signal", "Messagerie"),
    // Audio / Vidéo / Streaming
    ("spotify", "Spotify", "Musique"),
    ("applemusic", "Apple Music", "Musique"),
    ("tidal", "Tidal", "Musique"),
    ("deezer", "Deezer", "Musique"),
    ("itunes", "iTunes", "Musique"),
    ("vlc", "VLC Media Player", "Lecteur vidéo"),
    ("obs64", "OBS Studio", "Capture / Stream"),
    ("obs32", "OBS Studio", "Capture / Stream"),
    ("streamlabs obs", "Streamlabs", "Capture / Stream"),
    ("medal", "Medal.tv", "Clips / Capture"),
    ("medalencoder", "Medal Encoder", "Clips / Capture"),
    ("nvidia broadcast", "NVIDIA Broadcast", "IA Audio / Vidéo"),
    ("streamdeck", "Elgato Stream Deck", "Stream"),
    ("voicemeeter", "Voicemeeter", "Mixeur audio"),
    ("voicemeeterpro", "Voicemeeter Banana", "Mixeur audio"),
    ("voicemeeter8", "Voicemeeter Potato", "Mixeur audio"),
    ("voicemod", "Voicemod", "Effets vocaux"),
    ("voicemoddesktop", "Voicemod", "Effets vocaux"),
    // Personnalisation & Widgets
    ("wallpaper64", "Wallpaper Engine", "Fond animé GPU"),
    ("wallpaper32", "Wallpaper Engine", "Fond animé GPU"),
    ("lively", "Lively Wallpaper", "Fond animé GPU"),
    ("rainmeter", "Rainmeter", "Widgets bureau"),
    ("translucenttb", "TranslucentTB", "Barre des tâches"),
    ("widgets", "Widgets Windows", "Widget OS"),
    ("widgetservice", "Widgets Service", "Widget OS"),
    ("msedgewebview2", "Edge WebView2", "Moteur web"),
    ("phoneexperiencehost", "Mobile connecté", "Sync téléphone"),
    ("crossdeviceservice", "Appareils associés", "Sync Windows"),
    // RGB & utilitaires périphériques
    ("icue", "Corsair iCUE", "RGB / Périphériques"),
    ("lghub", "Logitech G HUB", "Périphériques"),
    ("lghub_agent", "Logitech G HUB Agent", "Périphériques"),
    ("lghub_system_tray", "Logitech G HUB Tray", "Périphériques"),
    ("razercentral", "Razer Central", "RGB / Périphériques"),
    ("rzsynapse", "Razer Synapse", "RGB / Périphériques"),
    ("razerappengine", "Razer AppEngine", "RGB / Périphériques"),
    ("steelseriesgg", "SteelSeries GG", "Périphériques"),
    ("steelseriesprism", "SteelSeries Prism", "RGB"),
    ("armourycrate", "ASUS Armoury Crate", "Utilitaire ASUS"),
    ("msicenter", "MSI Center", "Utilitaire MSI"),
    ("nzxt cam", "NZXT CAM", "Monitoring / RGB"),
    ("signalrgb", "SignalRGB", "Contrôle RGB"),
    ("openrgb", "OpenRGB", "Contrôle RGB"),
    ("fancontrol", "FanControl", "Ventilation"),
    // Launchers tiers & overlays (hors Steam/Riot protégés)
    ("epicgameslauncher", "Epic Games Launcher", "Launcher"),
    ("battlenet", "Battle.net", "Launcher"),
    ("ubisoftconnect", "Ubisoft Connect", "Launcher"),
    ("upc", "Ubisoft Connect", "Launcher"),
    ("eadesktop", "EA App", "Launcher"),
    ("eabackgroundservice", "EA Background", "Launcher"),
    ("galaxyclient", "GOG Galaxy", "Launcher"),
    ("xboxpcapp", "Xbox App", "Launcher"),
    ("xboxapp", "Xbox App", "Launcher"),
    ("overwolf", "Overwolf", "Overlay jeu"),
    ("overwolfbrowser", "Overwolf Browser", "Overlay jeu"),
    ("overwolfhelper", "Overwolf Helper", "Overlay jeu"),
    ("overwolfhelper64", "Overwolf Helper", "Overlay jeu"),
    ("overwolflauncher", "Overwolf Launcher", "Overlay jeu"),
    ("curseforge", "CurseForge", "Mods"),
    ("blitz", "Blitz.gg", "Overlay jeu"),
    ("porofessor", "Porofessor", "Overlay jeu"),
    ("mobalytics", "Mobalytics", "Overlay jeu"),
    ("u.gg", "U.GG", "Overlay jeu"),
    ("ugg", "U.GG", "Overlay jeu"),
    ("facecheck", "Facecheck", "Overlay jeu"),
    ("outplayed", "Outplayed", "Clips jeu"),
    ("insights-capture", "Insights Capture", "Clips jeu"),
    ("steelseriesmoments", "SteelSeries Moments", "Clips jeu"),
    ("clips", "Clips", "Capture"),
    ("rtss", "RivaTuner (RTSS)", "Overlay perf."),
    ("msiafterburner", "MSI Afterburner", "Monitoring GPU"),
    ("hwinfo64", "HWiNFO64", "Monitoring"),
    ("capframex", "CapFrameX", "Benchmark"),
    ("exitlag", "ExitLag", "Routage jeu"),
    ("ts3client_win64", "TeamSpeak 3", "Chat / Vocal"),
    ("vesktop", "Vesktop", "Chat / Vocal"),
    ("vencord", "Vencord", "Chat / Vocal"),
    ("guilded", "Guilded", "Chat / Vocal"),
    ("losslessscaling", "Lossless Scaling", "Mise à l'échelle"),
    ("crosshairx", "Crosshair X", "Overlay jeu"),
    // Productivité, cloud, dev & capture
    ("onedrive", "Microsoft OneDrive", "Sync cloud"),
    ("dropbox", "Dropbox", "Sync cloud"),
    ("googledrivesync", "Google Drive", "Sync cloud"),
    ("googledrivefs", "Google Drive", "Sync cloud"),
    ("creative cloud", "Adobe Creative Cloud", "Suite Adobe"),
    ("adobe desktop service", "Adobe Desktop", "Suite Adobe"),
    ("notion", "Notion", "Productivité"),
    ("obsidian", "Obsidian", "Notes"),
    ("code", "VS Code", "Éditeur code"),
    ("cursor", "Cursor", "Éditeur code"),
    ("powertoys", "PowerToys", "Utilitaire Windows"),
    ("sharex", "ShareX", "Capture d'écran"),
    ("greenshot", "Greenshot", "Capture d'écran"),
    ("everything", "Everything", "Recherche fichiers"),
    ("winword", "Microsoft Word", "Bureautique"),
    ("excel", "Microsoft Excel", "Bureautique"),
    ("powerpnt", "Microsoft PowerPoint", "Bureautique"),
    ("outlook", "Microsoft Outlook", "Messagerie"),
    ("olk", "Nouveau Outlook", "Messagerie"),
    ("thunderbird", "Thunderbird", "Messagerie"),
    ("notepad", "Bloc-notes", "Éditeur texte"),
    ("mspaint", "Paint", "Image"),
    ("photos", "Photos Windows", "Image"),
];

/// Retourne `(Nom affiché, Rôle)` si l'application figure dans le catalogue connu.
pub fn friendly_app_info(name: &str) -> Option<(&'static str, &'static str)> {
    let norm = normalize_process_name(name);
    FRIENDLY_APPS
        .iter()
        .find(|(key, _, _)| *key == norm)
        .map(|(_, display, role)| (*display, *role))
}

/// Indique si le processus figure dans les applications utilisateur connues comme arrêtables.
pub fn is_known_stoppable_app(name: &str) -> bool {
    friendly_app_info(name).is_some()
}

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
    fn protects_dfwoptimizer_and_gamemode_gui_and_checks_whitelist() {
        assert!(is_process_denied("DFWOptimizer.exe"));
        assert!(is_process_denied("dfwoptimizer"));
        assert!(is_process_denied("DFWOptimizer-cli.exe"));
        assert!(is_process_denied("gamemode-gui.exe"));
        assert!(is_process_denied("GAMEMODE-GUI"));
        let wl = vec!["Discord.exe".to_string(), "Spotify".to_string()];
        assert!(is_whitelisted_process("discord", &wl));
        assert!(is_whitelisted_process(r"C:\Apps\SPOTIFY.EXE", &wl));
        assert!(!is_whitelisted_process("chrome.exe", &wl));
    }

    #[test]
    fn identifies_non_relaunchable_consoles_and_helpers() {
        for cli in [
            "python.exe",
            "Python",
            "node.exe",
            "powershell.exe",
            "cmd.exe",
            "EpicWebHelper.exe",
            "language_server.exe",
            "SpotifyLauncher.exe",
            "GeminiAppLauncher.exe",
            "Widgets.exe",
            "agy.exe",
        ] {
            assert!(
                is_non_relaunchable_console_or_helper(cli),
                "{cli} doit être classé non relançable"
            );
        }
        for app in [
            "Spotify.exe",
            "Discord.exe",
            "chrome.exe",
            "brave.exe",
            "Antigravity.exe",
            "WhatsApp.Root.exe",
            "Gemini.exe",
            "dfw-audio.exe",
        ] {
            assert!(
                !is_non_relaunchable_console_or_helper(app),
                "{app} doit rester relançable"
            );
        }
    }
}
