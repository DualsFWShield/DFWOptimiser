//! Liste d'exclusion (denylist) codée en dur et impossible à contourner via `config.json`.
//!
//! Toutes les comparaisons sont insensibles à la casse et normalisent les noms de processus
//! (nom de fichier sans chemin, sans suffixe `.exe`).

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

fn gpu_driver_set() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| gpu_drivers::DENIED_GPU_DRIVER_PROCESSES.iter().copied().collect())
}

fn denied_system_set() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| DENIED_SYSTEM_PROCESSES.iter().copied().collect())
}

fn denied_launcher_anticheat_set() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| {
        DENIED_LAUNCHER_AND_ANTICHEAT_PROCESSES
            .iter()
            .copied()
            .collect()
    })
}

fn denied_services_set() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| DENIED_SERVICES.iter().copied().collect())
}

fn os_auto_respawn_set() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| OS_AUTO_RESPAWN_HELPERS.iter().copied().collect())
}

fn non_relaunchable_set() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| {
        NON_RELAUNCHABLE_CONSOLE_AND_HELPERS
            .iter()
            .copied()
            .collect()
    })
}

fn windows_internal_set() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| WINDOWS_INTERNAL_PROCESSES.iter().copied().collect())
}

fn windows_service_backed_set() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| WINDOWS_SERVICE_BACKED_PROCESSES.iter().copied().collect())
}

fn safe_to_kill_process_map() -> &'static HashMap<&'static str, &'static SafeToKillEntry> {
    static MAP: OnceLock<HashMap<&'static str, &'static SafeToKillEntry>> = OnceLock::new();
    MAP.get_or_init(|| SAFE_TO_KILL_PROCESSES.iter().map(|e| (e.name, e)).collect())
}

fn safe_to_kill_service_map() -> &'static HashMap<String, &'static SafeToKillService> {
    static MAP: OnceLock<HashMap<String, &'static SafeToKillService>> = OnceLock::new();
    MAP.get_or_init(|| {
        SAFE_TO_KILL_SERVICES
            .iter()
            .map(|s| (normalize_service_name(s.name), s))
            .collect()
    })
}

fn friendly_apps_map() -> &'static HashMap<&'static str, (&'static str, &'static str)> {
    static MAP: OnceLock<HashMap<&'static str, (&'static str, &'static str)>> = OnceLock::new();
    MAP.get_or_init(|| {
        FRIENDLY_APPS
            .iter()
            .map(|&(k, d, r)| (k, (d, r)))
            .collect()
    })
}

fn voice_overlay_music_set() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| VOICE_OVERLAY_AND_MUSIC_APPS.iter().copied().collect())
}

#[inline]
fn process_basename(name: &str) -> &str {
    let trimmed = name.trim();
    trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed)
}

#[inline]
fn strip_exe_suffix_ci(s: &str) -> &str {
    let bytes = s.as_bytes();
    if bytes.len() >= 4 && bytes[bytes.len() - 4..].eq_ignore_ascii_case(b".exe") {
        &s[..s.len() - 4]
    } else {
        s
    }
}

#[inline]
fn eq_normalized_process_name(raw: &str, normalized_target: &str) -> bool {
    strip_exe_suffix_ci(process_basename(raw)).eq_ignore_ascii_case(normalized_target)
}

#[inline]
fn compact_starts_with(norm: &str, prefix: &str, skip: fn(char) -> bool) -> bool {
    let mut it = norm.chars().filter(|&c| !skip(c));
    for p in prefix.chars() {
        match it.next() {
            Some(c) if c == p => {}
            _ => return false,
        }
    }
    true
}

#[inline]
fn compact_eq(norm: &str, target: &str, skip: fn(char) -> bool) -> bool {
    let mut it = norm.chars().filter(|&c| !skip(c));
    for t in target.chars() {
        match it.next() {
            Some(c) if c == t => {}
            _ => return false,
        }
    }
    it.next().is_none()
}

#[inline]
fn skip_self_separators(c: char) -> bool {
    matches!(c, ' ' | '-' | '_' | '.')
}

#[inline]
fn skip_riot_separators(c: char) -> bool {
    matches!(c, ' ' | '-' | '_')
}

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
    strip_exe_suffix_ci(process_basename(name)).to_ascii_lowercase()
}

/// Normalise un nom de service : supprime les espaces et passe en minuscules ASCII.
pub fn normalize_service_name(name: &str) -> String {
    name.trim().to_ascii_lowercase()
}

/// Nom normalisé (minuscules, sans `.exe`) du binaire courant, mis en cache.
pub fn current_exe_normalized_name() -> Option<&'static str> {
    static CURRENT_EXE_NAME: OnceLock<Option<String>> = OnceLock::new();
    CURRENT_EXE_NAME
        .get_or_init(|| {
            let exe = std::env::current_exe().ok()?;
            let file_name = exe.file_name()?.to_string_lossy();
            let norm = normalize_process_name(&file_name);
            (!norm.is_empty()).then_some(norm)
        })
        .as_deref()
}

fn normalize_exe_path_for_compare(raw: &str) -> String {
    let normalized = raw
        .trim()
        .trim_matches('"')
        .replace('/', "\\")
        .to_ascii_lowercase();
    normalized
        .strip_prefix(r"\\?\")
        .unwrap_or(&normalized)
        .to_string()
}

/// Chemin complet normalisé du binaire courant, mis en cache.
pub fn current_exe_canonical_path() -> Option<&'static str> {
    static CURRENT_EXE_PATH: OnceLock<Option<String>> = OnceLock::new();
    CURRENT_EXE_PATH
        .get_or_init(|| {
            let exe = std::env::current_exe().ok()?;
            let resolved = std::fs::canonicalize(&exe).unwrap_or(exe);
            let s = normalize_exe_path_for_compare(&resolved.to_string_lossy());
            (!s.is_empty()).then_some(s)
        })
        .as_deref()
}

fn is_self_process_normalized(norm: &str) -> bool {
    if norm.is_empty() {
        return false;
    }
    if compact_starts_with(norm, "dfwoptimizer", skip_self_separators)
        || compact_starts_with(norm, "dfwoptimiser", skip_self_separators)
        || compact_eq(norm, "gamemoders", skip_self_separators)
        || compact_eq(norm, "gamemodegui", skip_self_separators)
    {
        return true;
    }
    current_exe_normalized_name()
        .map(|cur| cur == norm)
        .unwrap_or(false)
}

/// Détecte DFWOptimizer / DFWOptimiser (y compris variantes `-cli`, `-updater`, `-setup`,
/// binaires renommés et anciens noms `gamemode-rs` / `gamemode-gui`).
/// Ne bloque pas `DFWAudio.exe` / `dfw-audio.exe`.
pub fn is_self_process(name: &str) -> bool {
    let norm = normalize_process_name(name);
    is_self_process_normalized(&norm)
}

/// Indique si un chemin d'exécutable pointe vers DFWOptimizer lui-même.
pub fn is_self_executable_path(path: &str) -> bool {
    if is_self_process(path) {
        return true;
    }
    let Some(cur) = current_exe_canonical_path() else {
        return false;
    };
    let candidate = normalize_exe_path_for_compare(path);
    !candidate.is_empty() && candidate == cur
}

/// Retourne la raison du blocage si le processus fait partie de la denylist codée en dur.
pub fn denylist_reason_process(name: &str) -> Option<&'static str> {
    let normalized = normalize_process_name(name);
    if normalized.is_empty() {
        return Some("nom de processus vide");
    }
    if is_self_process_normalized(&normalized) {
        return Some("DFWOptimizer lui-même (auto-protection)");
    }
    let key = normalized.as_str();
    if denied_system_set().contains(key) {
        return Some("processus système Windows ou sécurité protégé");
    }
    if gpu_driver_set().contains(key) {
        return Some("processus de pilote GPU protégé");
    }
    if denied_launcher_anticheat_set().contains(key) {
        return Some("launcher ou anti-cheat protégé");
    }
    if compact_eq(key, "riotclient", skip_riot_separators)
        || compact_eq(key, "riotclientservices", skip_riot_separators)
        || compact_eq(key, "riotclientux", skip_riot_separators)
        || compact_eq(key, "riotclientuxrender", skip_riot_separators)
        || compact_eq(key, "riotclientelectron", skip_riot_separators)
        || compact_eq(key, "riotclientcrashhandler", skip_riot_separators)
    {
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
    if denied_services_set().contains(normalized.as_str()) {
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
        .any(|watched| eq_normalized_process_name(watched, &target))
}

/// Indique si `name` est protégé par la whitelist utilisateur (`whitelist_processes`).
pub fn is_whitelisted_process(name: &str, whitelist: &[String]) -> bool {
    let target = normalize_process_name(name);
    if target.is_empty() {
        return false;
    }
    whitelist
        .iter()
        .any(|entry| eq_normalized_process_name(entry, &target))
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
    os_auto_respawn_set().contains(norm.as_str())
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
    "opencode",
    "msedgewebview2",
    "crashpad_handler",
    "bravecrashhandler",
    "bravecrashhandler64",
    "spotifylauncher",
    "geminiapplauncher",
    "widgets",
    "widgetservice",
    "widgetboard",
    "microsoftstartfeedprovider",
    "crossdeviceservice",
    "crossdeviceresume",
    "spotifyxboxgamebarwebview",
    "agy",
    "discord helper (crash handler)",
    "discordsystemhelper",
    "searchindexer",
    "searchprotocolhost",
    "searchfilterhost",
    "searchhost",
    "tabtip",
    "wpcmon",
    "compattelrunner",
    "useroobebroker",
    "wermgr",
    "werfault",
    "msdtc",
    "dbus-daemon",
    "overwolfbrowser",
    "overwolfhelper",
    "overwolfhelper64",
    "medalencoder",
    "nordsec-threatprotection-service",
    "nordupdateservice",
    "officeclicktorun",
    "filesynchelper",
    "lghub_updater",
    "logi_lamparray_service.amd64",
    "msi.centralserver",
    "msi_central_service",
    "msi_case_service",
    "msi.terminalserver",
    "cc_engine_x64",
    "gamingservices",
    "gamingservicesnet",
    "wslservice",
    "wallpaperservice64",
    "agent_ovpnconnect",
    "ovpnhelper_service",
    "argus-service",
];

/// Indique si le processus est un exécutable console/CLI, helper ou lanceur intermédiaire
/// qui ne doit jamais être relancé automatiquement à la fermeture du jeu.
pub fn is_non_relaunchable_console_or_helper(name: &str) -> bool {
    let norm = normalize_process_name(name);
    non_relaunchable_set().contains(norm.as_str())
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
    windows_internal_set().contains(norm.as_str())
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
    ("valoranttracker", "Valorant Tracker", "Overlay jeu"),
    ("valorant tracker", "Valorant Tracker", "Overlay jeu"),
    ("trackergg", "Tracker.gg", "Overlay jeu"),
    ("wooting-bg-service", "Wooting Service", "Périphériques"),
    ("wootility", "Wootility", "Périphériques"),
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

/// Exécutables propres à des services Windows gérés exclusivement dans `Système → Services`
/// (ne doivent jamais apparaître dans `Applications`).
pub const WINDOWS_SERVICE_BACKED_PROCESSES: &[&str] = &[
    "searchindexer",
    "searchprotocolhost",
    "searchfilterhost",
    "msdtc",
    "spoolsv",
    "wpcmon",
    "tiworker",
    "trustedinstaller",
    "vssvc",
    "vds",
    "vmcompute",
    "wbengine",
    "wmiapsrv",
    "alg",
    "sppsvc",
    "snmptrap",
    "perfhost",
    "refsdedupsvc",
    "midisrv",
    "gameinputsvc",
    "sensordataservice",
    "tieringengineservice",
    "appvclient",
    "agentservice",
    "locator",
    "ssh-agent",
];

/// Indique si l'exécutable appartient à un service Windows natif géré dans `Système → Services`.
pub fn is_windows_service_backed_process(name: &str) -> bool {
    let norm = normalize_process_name(name);
    windows_service_backed_set().contains(norm.as_str())
}

/// Entrée de la préliste `STK` (Safe To Kill) pour les processus / apps tiers sûrs à fermer
/// pendant une session de jeu (les services Windows natifs sont gérés dans `Système → Services`).
#[derive(Debug, Clone, Copy)]
pub struct SafeToKillEntry {
    pub name: &'static str,
    pub exe_name: &'static str,
    pub display_name: &'static str,
    pub role: &'static str,
    pub category: crate::config::ResourceCategory,
    pub force_kill: bool,
    pub reason_fr: &'static str,
}

/// Entrée de la préliste `STK` (Safe To Kill) pour les services Windows natifs
/// sûrs à arrêter temporairement pendant le jeu (`StartType` jamais modifié).
#[derive(Debug, Clone, Copy)]
pub struct SafeToKillService {
    pub name: &'static str,
    pub display_name: &'static str,
    pub reason_fr: &'static str,
}

pub const SAFE_TO_KILL_PROCESSES: &[SafeToKillEntry] = {
    use crate::config::ResourceCategory::{Cpu, Gpu, Ram};
    &[
        // Navigateurs & Electron / IDE
        SafeToKillEntry { name: "brave", exe_name: "brave.exe", display_name: "Brave Browser", role: "Navigateur", category: Gpu, force_kill: false, reason_fr: "Forte consommation RAM/VRAM/GPU en arrière-plan ; sûr à fermer en jeu." },
        SafeToKillEntry { name: "chrome", exe_name: "chrome.exe", display_name: "Google Chrome", role: "Navigateur", category: Gpu, force_kill: false, reason_fr: "Forte consommation RAM/VRAM/GPU ; sûr à fermer pendant le jeu." },
        SafeToKillEntry { name: "msedge", exe_name: "msedge.exe", display_name: "Microsoft Edge", role: "Navigateur", category: Gpu, force_kill: false, reason_fr: "Forte consommation RAM/VRAM/GPU ; sûr à fermer pendant le jeu." },
        SafeToKillEntry { name: "firefox", exe_name: "firefox.exe", display_name: "Mozilla Firefox", role: "Navigateur", category: Gpu, force_kill: false, reason_fr: "Forte consommation RAM/VRAM/GPU ; sûr à fermer pendant le jeu." },
        SafeToKillEntry { name: "opera", exe_name: "opera.exe", display_name: "Opera", role: "Navigateur", category: Gpu, force_kill: false, reason_fr: "Navigateur consommateur de RAM/GPU ; sûr à fermer en jeu." },
        SafeToKillEntry { name: "operagx", exe_name: "opera.exe", display_name: "Opera GX", role: "Navigateur", category: Gpu, force_kill: false, reason_fr: "Navigateur consommateur de RAM/GPU ; sûr à fermer en jeu." },
        SafeToKillEntry { name: "vivaldi", exe_name: "vivaldi.exe", display_name: "Vivaldi", role: "Navigateur", category: Gpu, force_kill: false, reason_fr: "Navigateur consommateur de RAM/GPU ; sûr à fermer en jeu." },
        SafeToKillEntry { name: "arc", exe_name: "Arc.exe", display_name: "Arc Browser", role: "Navigateur", category: Gpu, force_kill: false, reason_fr: "Navigateur consommateur de RAM/GPU ; sûr à fermer en jeu." },
        SafeToKillEntry { name: "zen", exe_name: "zen.exe", display_name: "Zen Browser", role: "Navigateur", category: Gpu, force_kill: false, reason_fr: "Navigateur consommateur de RAM/GPU ; sûr à fermer en jeu." },
        SafeToKillEntry { name: "freecode", exe_name: "freecode.exe", display_name: "FreeCode", role: "IDE / Electron", category: Gpu, force_kill: true, reason_fr: "IDE Electron très gourmand en RAM/GPU ; relancé automatiquement si ouvert avant jeu." },
        SafeToKillEntry { name: "opencode", exe_name: "opencode.exe", display_name: "OpenCode Engine", role: "Moteur IDE", category: Ram, force_kill: true, reason_fr: "Moteur compagnon de FreeCode (~300 Mo RAM) ; sûr à fermer en jeu." },
        SafeToKillEntry { name: "antigravity", exe_name: "Antigravity.exe", display_name: "Antigravity IDE", role: "IDE / Electron", category: Gpu, force_kill: true, reason_fr: "IDE Electron gourmand en RAM/GPU ; relancé automatiquement si ouvert avant jeu." },
        SafeToKillEntry { name: "language_server", exe_name: "language_server.exe", display_name: "Language Server", role: "Helper IDE", category: Ram, force_kill: true, reason_fr: "Serveur de langage d'IDE inutile pendant une session de jeu." },
        SafeToKillEntry { name: "code", exe_name: "Code.exe", display_name: "VS Code", role: "Éditeur code", category: Gpu, force_kill: false, reason_fr: "Éditeur Electron consommateur de RAM/GPU ; sûr à fermer en jeu." },
        SafeToKillEntry { name: "cursor", exe_name: "Cursor.exe", display_name: "Cursor", role: "Éditeur code", category: Gpu, force_kill: false, reason_fr: "Éditeur Electron consommateur de RAM/GPU ; sûr à fermer en jeu." },
        SafeToKillEntry { name: "msedgewebview2", exe_name: "msedgewebview2.exe", display_name: "Edge WebView2", role: "Moteur web", category: Gpu, force_kill: true, reason_fr: "Moteur WebView2 partagé (~480 Mo RAM) ; relancé automatiquement à la demande par l'OS." },
        // Social / Overlays / Clips / Musique
        SafeToKillEntry { name: "discord", exe_name: "Discord.exe", display_name: "Discord", role: "Chat / Vocal", category: Gpu, force_kill: true, reason_fr: "Client Electron gourmand en RAM/GPU ; à protéger via Whitelist si vous utilisez le vocal." },
        SafeToKillEntry { name: "discordsystemhelper", exe_name: "DiscordSystemHelper.exe", display_name: "Discord System Helper", role: "Helper Discord", category: Ram, force_kill: true, reason_fr: "Helper compagnon de Discord ; inutile sans Discord actif." },
        SafeToKillEntry { name: "discord helper (crash handler)", exe_name: "Discord Helper (Crash Handler).exe", display_name: "Discord Crash Handler", role: "Helper Discord", category: Ram, force_kill: true, reason_fr: "Gestionnaire de crash Discord ; sans risque à fermer en jeu." },
        SafeToKillEntry { name: "spotify", exe_name: "Spotify.exe", display_name: "Spotify", role: "Musique", category: Ram, force_kill: true, reason_fr: "Lecteur musique consommateur de RAM/GPU ; protégez-le si vous jouez avec de la musique." },
        SafeToKillEntry { name: "spotifyxboxgamebarwebview", exe_name: "SpotifyXboxGamebarWebView.exe", display_name: "Spotify Game Bar", role: "Widget Xbox", category: Ram, force_kill: true, reason_fr: "WebView Spotify pour Game Bar (~35 Mo) ; totalement facultatif en jeu." },
        SafeToKillEntry { name: "overwolf", exe_name: "Overwolf.exe", display_name: "Overwolf", role: "Overlay jeu", category: Gpu, force_kill: true, reason_fr: "Overlay jeu gourmand en RAM/GPU ; protégez-le via Whitelist par jeu si vous utilisez Tracker/Outplayed." },
        SafeToKillEntry { name: "overwolfbrowser", exe_name: "OverwolfBrowser.exe", display_name: "Overwolf Browser", role: "Helper Overlay", category: Gpu, force_kill: true, reason_fr: "Sous-processus navigateur Overwolf (~100 Mo) ; protégez Overwolf.exe si besoin." },
        SafeToKillEntry { name: "overwolfhelper", exe_name: "OverwolfHelper.exe", display_name: "Overwolf Helper", role: "Helper Overlay", category: Ram, force_kill: true, reason_fr: "Helper compagnon d'Overwolf ; sûr à fermer si Overwolf n'est pas protégé." },
        SafeToKillEntry { name: "overwolfhelper64", exe_name: "OverwolfHelper64.exe", display_name: "Overwolf Helper 64", role: "Helper Overlay", category: Ram, force_kill: true, reason_fr: "Helper 64-bit d'Overwolf ; sûr à fermer si Overwolf n'est pas protégé." },
        SafeToKillEntry { name: "medal", exe_name: "Medal.exe", display_name: "Medal.tv", role: "Clips / Capture", category: Gpu, force_kill: true, reason_fr: "Capture de clips consommateur de RAM/GPU ; protégez-le via Whitelist par jeu si utilisé." },
        SafeToKillEntry { name: "medalencoder", exe_name: "MedalEncoder.exe", display_name: "Medal Encoder", role: "Encodeur clips", category: Gpu, force_kill: true, reason_fr: "Encodeur vidéo de Medal (~140 Mo) ; sûr à fermer si vous ne clippez pas." },
        SafeToKillEntry { name: "obs64", exe_name: "obs64.exe", display_name: "OBS Studio", role: "Capture / Stream", category: Gpu, force_kill: false, reason_fr: "Logiciel de stream/capture ; sûr à fermer hors enregistrement." },
        SafeToKillEntry { name: "slack", exe_name: "slack.exe", display_name: "Slack", role: "Messagerie", category: Gpu, force_kill: true, reason_fr: "Client Electron inutile pendant une session de jeu." },
        SafeToKillEntry { name: "teams", exe_name: "Teams.exe", display_name: "Microsoft Teams", role: "Visio / Chat", category: Gpu, force_kill: true, reason_fr: "Client visio lourd en RAM/GPU ; sûr à fermer en jeu." },
        SafeToKillEntry { name: "ms-teams", exe_name: "ms-teams.exe", display_name: "Microsoft Teams", role: "Visio / Chat", category: Gpu, force_kill: true, reason_fr: "Client visio lourd en RAM/GPU ; sûr à fermer en jeu." },
        SafeToKillEntry { name: "telegram", exe_name: "Telegram.exe", display_name: "Telegram", role: "Messagerie", category: Ram, force_kill: true, reason_fr: "Messagerie desktop facultative pendant le jeu." },
        SafeToKillEntry { name: "whatsapp", exe_name: "WhatsApp.exe", display_name: "WhatsApp", role: "Messagerie", category: Ram, force_kill: true, reason_fr: "Messagerie desktop facultative pendant le jeu." },
        SafeToKillEntry { name: "zoom", exe_name: "Zoom.exe", display_name: "Zoom", role: "Visio", category: Gpu, force_kill: false, reason_fr: "Client visio facultatif pendant le jeu." },
        SafeToKillEntry { name: "vlc", exe_name: "vlc.exe", display_name: "VLC Media Player", role: "Lecteur vidéo", category: Gpu, force_kill: false, reason_fr: "Lecteur multimédia facultatif pendant le jeu." },
        SafeToKillEntry { name: "notion", exe_name: "Notion.exe", display_name: "Notion", role: "Productivité", category: Ram, force_kill: true, reason_fr: "Application Electron de notes inutile en jeu." },
        SafeToKillEntry { name: "obsidian", exe_name: "Obsidian.exe", display_name: "Obsidian", role: "Notes", category: Ram, force_kill: true, reason_fr: "Application Electron de notes inutile en jeu." },
        // Utilitaires / Sync / Accès distant / RGB / Updaters détectés sur ce PC
        SafeToKillEntry { name: "rustdesk", exe_name: "RustDesk.exe", display_name: "RustDesk", role: "Bureau distant", category: Cpu, force_kill: true, reason_fr: "Accès bureau à distance inutile en jeu." },
        SafeToKillEntry { name: "kdeconnectd", exe_name: "kdeconnectd.exe", display_name: "KDE Connect Daemon", role: "Sync téléphone", category: Ram, force_kill: true, reason_fr: "Daemon de synchronisation téléphone (~73 Mo RAM) ; sûr à fermer en jeu." },
        SafeToKillEntry { name: "kdeconnect-indicator", exe_name: "kdeconnect-indicator.exe", display_name: "KDE Connect Tray", role: "Sync téléphone", category: Ram, force_kill: true, reason_fr: "Icône tray KDE Connect ; sûr à fermer en jeu." },
        SafeToKillEntry { name: "dbus-daemon", exe_name: "dbus-daemon.exe", display_name: "D-Bus Daemon", role: "Helper KDE Connect", category: Ram, force_kill: true, reason_fr: "Bus IPC compagnon de KDE Connect ; sûr à fermer en jeu." },
        SafeToKillEntry { name: "onedrive", exe_name: "OneDrive.exe", display_name: "Microsoft OneDrive", role: "Sync cloud", category: Cpu, force_kill: true, reason_fr: "Synchronisation cloud pouvant créer des pics disque/réseau en jeu." },
        SafeToKillEntry { name: "filesynchelper", exe_name: "FileSyncHelper.exe", display_name: "OneDrive FileSyncHelper", role: "Sync cloud", category: Cpu, force_kill: true, reason_fr: "Service de synchronisation OneDrive ; sûr à arrêter en jeu." },
        SafeToKillEntry { name: "officeclicktorun", exe_name: "OfficeClickToRun.exe", display_name: "Office Click-to-Run", role: "Mise à jour Office", category: Cpu, force_kill: true, reason_fr: "Service de mise à jour Microsoft Office ; inutile pendant le jeu." },
        SafeToKillEntry { name: "nordsec-threatprotection-service", exe_name: "nordsec-threatprotection-service.exe", display_name: "NordSec Threat Protection", role: "Service tiers", category: Cpu, force_kill: true, reason_fr: "Analyse web/fichiers NordVPN en fond (CPU/disque) ; Windows Defender reste actif." },
        SafeToKillEntry { name: "nordupdateservice", exe_name: "NordUpdateService.exe", display_name: "NordSec Updater", role: "Mise à jour", category: Ram, force_kill: true, reason_fr: "Service de mise à jour NordVPN ; inutile pendant le jeu." },
        SafeToKillEntry { name: "lghub_updater", exe_name: "lghub_updater.exe", display_name: "Logitech G HUB Updater", role: "Mise à jour", category: Ram, force_kill: true, reason_fr: "Updater Logitech en fond ; vos réglages souris/clavier restent actifs." },
        SafeToKillEntry { name: "logi_lamparray_service.amd64", exe_name: "logi_lamparray_service.AMD64.exe", display_name: "Logitech LampArray", role: "RGB Logitech", category: Ram, force_kill: true, reason_fr: "Contrôle RGB Windows LampArray Logitech ; aucun impact gameplay." },
        SafeToKillEntry { name: "msi.centralserver", exe_name: "MSI.CentralServer.exe", display_name: "MSI Central Server", role: "Utilitaire MSI", category: Ram, force_kill: true, reason_fr: "Serveur MSI Center en fond ; sûr à fermer en jeu." },
        SafeToKillEntry { name: "msi_central_service", exe_name: "MSI_Central_Service.exe", display_name: "MSI Center Service", role: "Service MSI", category: Ram, force_kill: true, reason_fr: "Service MSI Center en fond ; sûr à arrêter pendant le jeu." },
        SafeToKillEntry { name: "msi_case_service", exe_name: "MSI_Case_Service.exe", display_name: "MSI Case Service", role: "RGB boîtier MSI", category: Ram, force_kill: true, reason_fr: "Service RGB boîtier MSI ; aucun impact gameplay." },
        SafeToKillEntry { name: "msi.terminalserver", exe_name: "MSI.TerminalServer.exe", display_name: "MSI Terminal Server", role: "Utilitaire MSI", category: Ram, force_kill: true, reason_fr: "Composant MSI Center en fond ; sûr à fermer en jeu." },
        SafeToKillEntry { name: "cc_engine_x64", exe_name: "CC_Engine_x64.exe", display_name: "MSI Mystic Light / CC Engine", role: "RGB / MSI", category: Ram, force_kill: true, reason_fr: "Moteur RGB/monitoring MSI ; sûr à fermer en jeu." },
        SafeToKillEntry { name: "agent_ovpnconnect", exe_name: "agent_ovpnconnect.exe", display_name: "OpenVPN Agent", role: "Service VPN", category: Ram, force_kill: true, reason_fr: "Agent OpenVPN inutile si vous jouez sans VPN." },
        SafeToKillEntry { name: "ovpnhelper_service", exe_name: "ovpnhelper_service.exe", display_name: "OpenVPN Helper", role: "Service VPN", category: Ram, force_kill: true, reason_fr: "Service helper OpenVPN inutile hors connexion VPN." },
        SafeToKillEntry { name: "argus-service", exe_name: "argus-service.exe", display_name: "Argus Service", role: "Service tiers", category: Ram, force_kill: true, reason_fr: "Service tiers Argus ; sûr à fermer si non utilisé en jeu." },
        SafeToKillEntry { name: "wallpaper64", exe_name: "wallpaper64.exe", display_name: "Wallpaper Engine", role: "Fond animé GPU", category: Gpu, force_kill: true, reason_fr: "Libère directement de la VRAM et de la charge GPU 3D." },
        SafeToKillEntry { name: "wallpaper32", exe_name: "wallpaper32.exe", display_name: "Wallpaper Engine (32-bit)", role: "Fond animé GPU", category: Gpu, force_kill: true, reason_fr: "Libère directement de la VRAM et de la charge GPU 3D." },
        SafeToKillEntry { name: "wallpaperservice64", exe_name: "wallpaperservice64.exe", display_name: "Wallpaper Engine Service", role: "Service fond animé", category: Ram, force_kill: true, reason_fr: "Service compagnon Wallpaper Engine ; sûr à arrêter en jeu." },
        SafeToKillEntry { name: "lively", exe_name: "Lively.exe", display_name: "Lively Wallpaper", role: "Fond animé GPU", category: Gpu, force_kill: true, reason_fr: "Fond d'écran animé consommateur de GPU/VRAM." },
        SafeToKillEntry { name: "rainmeter", exe_name: "Rainmeter.exe", display_name: "Rainmeter", role: "Widgets bureau", category: Ram, force_kill: true, reason_fr: "Widgets bureau facultatifs pendant le jeu." },
        SafeToKillEntry { name: "translucenttb", exe_name: "TranslucentTB.exe", display_name: "TranslucentTB", role: "Barre des tâches", category: Ram, force_kill: true, reason_fr: "Personnalisation visuelle barre des tâches ; sûr à fermer en jeu." },
        // Composants Windows non-services & apps tierces / Store sans risque en jeu
        SafeToKillEntry { name: "widgets", exe_name: "Widgets.exe", display_name: "Widgets Windows", role: "Widget OS", category: Gpu, force_kill: true, reason_fr: "Widgets Windows 11 (WebView2, RAM et GPU) ; sûr à fermer." },
        SafeToKillEntry { name: "widgetservice", exe_name: "WidgetService.exe", display_name: "Widgets Service", role: "Widget OS", category: Ram, force_kill: true, reason_fr: "Service compagnon Widgets Windows 11 ; sûr à fermer." },
        SafeToKillEntry { name: "widgetboard", exe_name: "WidgetBoard.exe", display_name: "Widget Board", role: "Widget OS", category: Ram, force_kill: true, reason_fr: "Panneau de widgets Windows 11 ; sûr à fermer en jeu." },
        SafeToKillEntry { name: "microsoftstartfeedprovider", exe_name: "MicrosoftStartFeedProvider.exe", display_name: "Microsoft Start Feed", role: "Fil actualités OS", category: Ram, force_kill: true, reason_fr: "Fournisseur d'actualités Widgets/Start ; inutile en jeu." },
        SafeToKillEntry { name: "phoneexperiencehost", exe_name: "PhoneExperienceHost.exe", display_name: "Mobile connecté", role: "Sync téléphone", category: Ram, force_kill: true, reason_fr: "Lien téléphone Windows ; sûr à fermer en jeu." },
        SafeToKillEntry { name: "crossdeviceservice", exe_name: "CrossDeviceService.exe", display_name: "Appareils associés", role: "Sync Windows", category: Ram, force_kill: true, reason_fr: "Synchronisation inter-appareils Windows 11 ; sûr à fermer." },
        SafeToKillEntry { name: "crossdeviceresume", exe_name: "CrossDeviceResume.exe", display_name: "Reprise inter-appareils", role: "Sync Windows", category: Ram, force_kill: true, reason_fr: "Reprise inter-appareils Windows 11 ; inutile en jeu." },
        SafeToKillEntry { name: "searchhost", exe_name: "SearchHost.exe", display_name: "Windows Search Host", role: "Recherche OS", category: Ram, force_kill: true, reason_fr: "Interface de recherche barre des tâches (~83 Mo) ; relancée automatiquement à l'ouverture." },
        SafeToKillEntry { name: "gamebar", exe_name: "GameBar.exe", display_name: "Xbox Game Bar", role: "Overlay Windows", category: Gpu, force_kill: true, reason_fr: "Overlay Xbox inutile si vous n'utilisez pas Game Bar." },
        SafeToKillEntry { name: "gamebarpresencewriter", exe_name: "GameBarPresenceWriter.exe", display_name: "Game Bar Presence", role: "Overlay Windows", category: Ram, force_kill: true, reason_fr: "Processus de présence Game Bar ; sans risque à fermer." },
        SafeToKillEntry { name: "tabtip", exe_name: "TabTip.exe", display_name: "Clavier tactile Windows", role: "Système tactile", category: Ram, force_kill: true, reason_fr: "Clavier tactile/stylet Windows (~13 Mo) ; inutile sur PC fixe gamer." },
        SafeToKillEntry { name: "compattelrunner", exe_name: "CompatTelRunner.exe", display_name: "Télémétrie compatibilité", role: "Télémétrie OS", category: Cpu, force_kill: true, reason_fr: "Scan de télémétrie Microsoft (pics CPU/disque) ; sûr à fermer." },
        SafeToKillEntry { name: "useroobebroker", exe_name: "UserOOBEBroker.exe", display_name: "OOBE Broker", role: "Tâche Windows", category: Ram, force_kill: true, reason_fr: "Assistant post-installation Windows ; inutile en jeu." },
        SafeToKillEntry { name: "wermgr", exe_name: "wermgr.exe", display_name: "Rapport d'erreurs Windows", role: "Télémétrie OS", category: Ram, force_kill: true, reason_fr: "Envoi de rapports d'erreurs Microsoft ; sans risque à fermer." },
        SafeToKillEntry { name: "werfault", exe_name: "WerFault.exe", display_name: "Windows Error Reporting", role: "Télémétrie OS", category: Ram, force_kill: true, reason_fr: "Capture de crash Windows ; sans risque à fermer." },
        SafeToKillEntry { name: "gamingservices", exe_name: "GamingServices.exe", display_name: "Xbox Gaming Services", role: "Service Xbox", category: Ram, force_kill: true, reason_fr: "Service Xbox / Microsoft Store ; inutile hors jeux Xbox / Microsoft Store." },
        SafeToKillEntry { name: "gamingservicesnet", exe_name: "GamingServicesNet.exe", display_name: "Xbox Gaming Services Net", role: "Service Xbox", category: Ram, force_kill: true, reason_fr: "Service réseau Xbox Store ; inutile hors jeux Xbox / Microsoft Store." },
        SafeToKillEntry { name: "xboxpcappft", exe_name: "XboxPcAppFT.exe", display_name: "Xbox App Background", role: "App Xbox", category: Ram, force_kill: true, reason_fr: "Tâche de fond Xbox App (~31 Mo) ; inutile hors jeux Xbox / Microsoft Store." },
        SafeToKillEntry { name: "xboxpcapp", exe_name: "XboxPcApp.exe", display_name: "Xbox App", role: "Launcher Xbox", category: Gpu, force_kill: true, reason_fr: "Launcher Xbox ; inutile hors jeux Xbox / Microsoft Store." },
        SafeToKillEntry { name: "xboxapp", exe_name: "XboxApp.exe", display_name: "Xbox App", role: "Launcher Xbox", category: Gpu, force_kill: true, reason_fr: "Launcher Xbox ; inutile hors jeux Xbox / Microsoft Store." },
        SafeToKillEntry { name: "wslservice", exe_name: "wslservice.exe", display_name: "WSL Service", role: "Linux / WSL", category: Ram, force_kill: true, reason_fr: "Sous-système Windows pour Linux ; inutile pendant le jeu." },
        SafeToKillEntry { name: "bravecrashhandler", exe_name: "BraveCrashHandler.exe", display_name: "Brave Crash Handler", role: "Helper Brave", category: Ram, force_kill: true, reason_fr: "Gestionnaire de crash Brave ; sans risque à fermer." },
        SafeToKillEntry { name: "bravecrashhandler64", exe_name: "BraveCrashHandler64.exe", display_name: "Brave Crash Handler 64", role: "Helper Brave", category: Ram, force_kill: true, reason_fr: "Gestionnaire de crash Brave 64-bit ; sans risque à fermer." },
        SafeToKillEntry { name: "crashpad_handler", exe_name: "crashpad_handler.exe", display_name: "Crashpad Handler", role: "Helper crash", category: Ram, force_kill: true, reason_fr: "Gestionnaire de crash d'applications Chromium/Electron ; sûr à fermer." },
    ]
};

pub const SAFE_TO_KILL_SERVICES: &[SafeToKillService] = &[
    // Uniquement des services Windows natifs (les services tiers sont gérés dans Applications)
    SafeToKillService { name: "WSearch", display_name: "Windows Search", reason_fr: "Indexation disque/CPU en arrière-plan ; relancée automatiquement ensuite." },
    SafeToKillService { name: "SysMain", display_name: "SysMain (Superfetch)", reason_fr: "Préchargement mémoire pouvant générer des accès disque/RAM en jeu." },
    SafeToKillService { name: "DiagTrack", display_name: "Télémétrie Windows", reason_fr: "Télémétrie et expériences connectées Microsoft (CPU/I/O)." },
    SafeToKillService { name: "MapsBroker", display_name: "Cartes téléchargées", reason_fr: "Gestionnaire des cartes hors-ligne Windows." },
    SafeToKillService { name: "Spooler", display_name: "Spouleur d'impression", reason_fr: "Gestion d'imprimantes inutile pendant le jeu." },
    SafeToKillService { name: "DPS", display_name: "Stratégie de diagnostic", reason_fr: "Diagnostics Windows en arrière-plan ; sans impact gameplay." },
    SafeToKillService { name: "WdiSystemHost", display_name: "Hôte système diagnostics", reason_fr: "Processus compagnon des diagnostics Windows." },
    SafeToKillService { name: "PcaSvc", display_name: "Assistant Compatibilité", reason_fr: "Assistant compatibilité des programmes ; sûr à arrêter temporairement." },
    SafeToKillService { name: "InventorySvc", display_name: "Inventaire et compatibilité", reason_fr: "Scan d'inventaire/compatibilité Windows en fond." },
    SafeToKillService { name: "WSAIFabricSvc", display_name: "Composants IA Windows", reason_fr: "Service IA Windows 11 facultatif en jeu." },
    SafeToKillService { name: "UsoSvc", display_name: "Orchestrator Windows Update", reason_fr: "Empêche les vérifications de mises à jour Windows pendant le jeu." },
    SafeToKillService { name: "wuauserv", display_name: "Windows Update", reason_fr: "Empêche les téléchargements/installations Windows en pleine partie." },
    SafeToKillService { name: "DoSvc", display_name: "Optimisation de livraison", reason_fr: "Partage P2P de mises à jour Windows (bande passante/ping)." },
    SafeToKillService { name: "InstallService", display_name: "Installation Microsoft Store", reason_fr: "Empêche les installs automatiques du Store pendant le jeu." },
    SafeToKillService { name: "WpnService", display_name: "Notifications Push Windows", reason_fr: "Notifications toast Windows facultatives en jeu." },
    SafeToKillService { name: "CDPSvc", display_name: "Appareils connectés", reason_fr: "Plateforme appareils connectés Microsoft ; inutile en jeu." },
    SafeToKillService { name: "DusmSvc", display_name: "Consommation des données", reason_fr: "Statistiques de consommation réseau Windows." },
    SafeToKillService { name: "TrkWks", display_name: "Suivi de lien distribué", reason_fr: "Maintenance des raccourcis NTFS réseau ; inutile en jeu." },
    SafeToKillService { name: "StiSvc", display_name: "Acquisition d'image (WIA)", reason_fr: "Scanners/appareils photo USB ; inutile pendant le jeu." },
    SafeToKillService { name: "WpcMonSvc", display_name: "Contrôle parental", reason_fr: "Surveillance contrôle parental Windows ; sûr si non utilisé." },
    SafeToKillService { name: "PhoneSvc", display_name: "Service téléphonique", reason_fr: "Téléphonie Windows inutile sur PC gamer." },
    SafeToKillService { name: "lfsvc", display_name: "Géolocalisation", reason_fr: "Service de localisation Windows inutile en jeu." },
    SafeToKillService { name: "SSDPSRV", display_name: "Découverte SSDP", reason_fr: "Découverte réseau UPnP/DLNA locale ; réduit le trafic broadcast." },
    SafeToKillService { name: "MSDTC", display_name: "MSDTC", reason_fr: "Transactions distribuées COM+ ; inutile en jeu." },
    SafeToKillService { name: "XblAuthManager", display_name: "Xbox Live Auth Manager", reason_fr: "Authentification Xbox Live inutile hors jeux Xbox / Microsoft Store." },
    SafeToKillService { name: "DisplayEnhancementService", display_name: "Amélioration affichage", reason_fr: "Ajustement auto de luminosité écran ; inutile sur PC fixe." },
];

/// Retourne les métadonnées `STK` d'un processus s'il est dans la préliste sûre.
pub fn safe_to_kill_process_info(name: &str) -> Option<&'static SafeToKillEntry> {
    let norm = normalize_process_name(name);
    safe_to_kill_process_map().get(norm.as_str()).copied()
}

/// Indique si le processus figure dans la préliste `STK` (Safe To Kill).
pub fn is_safe_to_kill_process(name: &str) -> bool {
    safe_to_kill_process_info(name).is_some()
}

/// Retourne les métadonnées `STK` d'un service s'il est dans la préliste sûre.
pub fn safe_to_kill_service_info(name: &str) -> Option<&'static SafeToKillService> {
    let norm = normalize_service_name(name);
    safe_to_kill_service_map().get(norm.as_str()).copied()
}

/// Indique si le service figure dans la préliste `STK` (Safe To Kill).
pub fn is_safe_to_kill_service(name: &str) -> bool {
    safe_to_kill_service_info(name).is_some()
}

/// Retourne `(Nom affiché, Rôle)` si l'application figure dans le catalogue connu
/// ou dans la préliste `STK`.
pub fn friendly_app_info(name: &str) -> Option<(&'static str, &'static str)> {
    let norm = normalize_process_name(name);
    if let Some(&info) = friendly_apps_map().get(norm.as_str()) {
        return Some(info);
    }
    safe_to_kill_process_map()
        .get(norm.as_str())
        .map(|e| (e.display_name, e.role))
}

/// Indique si le processus figure dans les applications utilisateur connues comme arrêtables.
pub fn is_known_stoppable_app(name: &str) -> bool {
    friendly_app_info(name).is_some()
}

/// Applications vocales, musique, overlays, trackers, clips et périphériques actifs en jeu
/// ignorées par défaut lors de l'armement en masse « STK » et protégées inconditionnellement
/// lors de la configuration automatique.
pub const VOICE_OVERLAY_AND_MUSIC_APPS: &[&str] = &[
    // Vocal / Audio / Chat en jeu
    "discord",
    "discordptb",
    "discordcanary",
    "discordsystemhelper",
    "discord helper (crash handler)",
    "vesktop",
    "vencord",
    "guilded",
    "teamspeak",
    "ts3client_win64",
    "ts5client",
    "mumble",
    "voicemeeter",
    "voicemeeterpro",
    "voicemeeter8",
    "voicemod",
    "voicemoddesktop",
    "dfw-audio",
    "dfwaudio",
    "nvidia broadcast",
    "streamdeck",
    "steelseriesgg",
    "steelseriesprism",
    "steelseriesmoments",
    // Musique
    "spotify",
    "spotifylauncher",
    "spotifyxboxgamebarwebview",
    "applemusic",
    "deezer",
    "tidal",
    "itunes",
    "foobar2000",
    "musicbee",
    "ytmdesktop",
    // Overlays, Trackers & Clips en jeu
    "blitz",
    "blitzupdater",
    "overwolf",
    "overwolfbrowser",
    "overwolfhelper",
    "overwolfhelper64",
    "overwolflauncher",
    "valoranttracker",
    "valorant tracker",
    "tracker",
    "trackergg",
    "tracker.gg",
    "trn",
    "trntracker",
    "porofessor",
    "mobalytics",
    "u.gg",
    "ugg",
    "facecheck",
    "opgg",
    "op.gg",
    "senpai",
    "zar",
    "lolwiz",
    "curseforge",
    "medal",
    "medalencoder",
    "outplayed",
    "insights-capture",
    "obs64",
    "obs32",
    "streamlabs obs",
    "streamlabs",
    "nvidia share",
    "nvidia overlay",
    "nvidiaapp",
    "geforceexperience",
    "rtss",
    "msiafterburner",
    "capframex",
    "hwinfo64",
    "losslessscaling",
    "crosshairx",
    "exitlag",
    "wtfast",
    "gearup",
    // Périphériques / Ventilation actifs en jeu
    "lghub",
    "lghub_agent",
    "lghub_system_tray",
    "rzsynapse",
    "razercentral",
    "icue",
    "fancontrol",
    "wooting",
    "wooting-bg-service",
    "wootility",
];

const IN_GAME_COMPANION_SUBSTRINGS: &[&str] = &[
    "discord",
    "spotify",
    "overwolf",
    "blitz",
    "valorant tracker",
    "valoranttracker",
    "tracker.gg",
    "trackergg",
    "trntracker",
    "porofessor",
    "mobalytics",
    "outplayed",
    "medal",
    "voicemeeter",
    "voicemod",
    "teamspeak",
    "streamlabs",
    "afterburner",
    "rivatuner",
    "wooting",
    "exitlag",
];

/// Indique si le processus est une application compagnon utilisée en jeu (vocal, musique,
/// overlay, tracker, clips ou périphériques) protégée inconditionnellement par la config auto.
pub fn is_in_game_companion_app(name: &str) -> bool {
    let norm = normalize_process_name(name);
    if norm.is_empty() {
        return false;
    }
    if voice_overlay_music_set().contains(norm.as_str()) {
        return true;
    }
    IN_GAME_COMPANION_SUBSTRINGS
        .iter()
        .any(|needle| norm.contains(needle))
}

/// Indique si l'application fait partie des outils vocal / musique / overlays courants.
pub fn is_voice_overlay_or_music_app(name: &str) -> bool {
    is_in_game_companion_app(name)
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
    fn self_protection_covers_variants_and_current_exe_without_blocking_dfw_audio() {
        for self_name in [
            "DFWOptimizer.exe",
            "DFWOptimiser.exe",
            "dfw-optimizer.exe",
            "DFWOptimizer-cli.exe",
            "DFWOptimizer-updater.exe",
            "DFWOptimizer-setup.exe",
            "DFWOptimizer_portable.exe",
            "gamemode-gui.exe",
            "gamemode-rs.exe",
        ] {
            assert!(is_self_process(self_name), "{self_name} must be self-protected");
            assert!(is_process_denied(self_name), "{self_name} must be denied");
        }
        let current = current_exe_normalized_name().expect("current exe name");
        assert!(is_self_process(current));
        assert!(is_process_denied(current));

        for external in ["DFWAudio.exe", "dfw-audio.exe", "chrome.exe"] {
            assert!(!is_self_process(external), "{external} must not match self");
            assert!(!is_process_denied(external), "{external} must not be denied");
        }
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
            "freecode.exe",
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

    #[test]
    fn stk_catalogs_never_conflict_with_denylist_or_games_or_audio() {
        let forbidden = [
            "valorant",
            "valorant-win64-shipping",
            "riotclientservices",
            "vgc",
            "vgtray",
            "steam",
            "steamservice",
            "steamwebhelper",
            "dfw-audio",
            "dfwvirtualcables",
            "dfwoptimizer",
            "nvdisplay.container",
            "nvcontainer",
            "msmpeng",
            "windefend",
            "audiosrv",
        ];
        for entry in SAFE_TO_KILL_PROCESSES {
            assert!(
                !is_process_denied(entry.exe_name),
                "STK process '{}' conflicts with denylist",
                entry.exe_name
            );
            let norm = normalize_process_name(entry.exe_name);
            assert!(
                !forbidden.contains(&norm.as_str()),
                "STK process '{}' is forbidden",
                entry.exe_name
            );
        }
        for svc in SAFE_TO_KILL_SERVICES {
            assert!(
                !is_service_denied(svc.name),
                "STK service '{}' conflicts with denylist",
                svc.name
            );
            let norm = normalize_service_name(svc.name);
            assert!(
                !forbidden.contains(&norm.as_str()),
                "STK service '{}' is forbidden",
                svc.name
            );
        }
        assert!(is_safe_to_kill_process("nordsec-threatprotection-service.exe"));
        assert!(is_safe_to_kill_process("freecode.exe"));
        assert!(is_safe_to_kill_process("Antigravity.exe"));
        assert!(!is_safe_to_kill_process("SearchIndexer.exe"));
        assert!(is_windows_service_backed_process("SearchIndexer.exe"));
        assert!(!is_safe_to_kill_service("nordsec-threatprotection-service"));
        assert!(is_safe_to_kill_service("WSearch"));
    }

    #[test]
    fn stk_processes_and_services_are_strictly_disjoint() {
        for entry in SAFE_TO_KILL_PROCESSES {
            assert!(
                !is_windows_service_backed_process(entry.exe_name),
                "STK process '{}' ne doit pas être un service Windows",
                entry.exe_name
            );
            let proc_norm = normalize_process_name(entry.exe_name);
            assert!(
                SAFE_TO_KILL_SERVICES
                    .iter()
                    .all(|s| normalize_service_name(s.name) != proc_norm),
                "Conflit STK processus/service pour '{}'",
                entry.exe_name
            );
        }
    }

    #[test]
    fn protects_in_game_companion_apps_and_allows_regular_background_apps() {
        let protected = [
            "Discord.exe",
            "DiscordPTB.exe",
            "DiscordCanary.exe",
            "DiscordSystemHelper.exe",
            "Discord Helper (Crash Handler).exe",
            "Vesktop.exe",
            "Blitz.exe",
            "BlitzUpdater.exe",
            "Spotify.exe",
            "SpotifyLauncher.exe",
            "SpotifyXboxGamebarWebView.exe",
            "Overwolf.exe",
            "OverwolfBrowser.exe",
            "OverwolfHelper.exe",
            "OverwolfHelper64.exe",
            "Valorant Tracker.exe",
            "ValorantTracker.exe",
            "Tracker.gg.exe",
            "TrackerGG.exe",
            "TrnTracker.exe",
            "Medal.exe",
            "MedalEncoder.exe",
            "Outplayed.exe",
            "obs64.exe",
            "Streamlabs OBS.exe",
            "Porofessor.exe",
            "Mobalytics.exe",
            "Voicemeeter.exe",
            "VoicemeeterPro.exe",
            "VoicemodDesktop.exe",
            "RTSS.exe",
            "MSIAfterburner.exe",
            "RivaTunerStatisticsServer.exe",
            "Wooting-bg-service.exe",
            "Wootility.exe",
            "ExitLag.exe",
            "dfw-audio.exe",
        ];
        for app in protected {
            assert!(
                is_in_game_companion_app(app),
                "{app} doit être protégée comme compagnon en jeu"
            );
            assert!(
                is_voice_overlay_or_music_app(app),
                "{app} doit être couverte par is_voice_overlay_or_music_app"
            );
        }

        let regular = [
            "brave.exe",
            "chrome.exe",
            "Widgets.exe",
            "OneDrive.exe",
            "wallpaper64.exe",
            "RustDesk.exe",
        ];
        for app in regular {
            assert!(
                !is_in_game_companion_app(app),
                "{app} ne doit pas être protégée comme compagnon en jeu"
            );
        }
    }
}
