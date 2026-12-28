//! Détection passive des jeux (registre Steam + snapshot processus) et machine à états debounce.
//!
//! Aucun `OpenProcess` n'est jamais appelé sur un jeu ou un anti-cheat lors de la détection.

use crate::safety;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

fn known_game_set() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| KNOWN_GAME_PROCESSES.iter().copied().collect())
}

fn game_launcher_set() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| GAME_LAUNCHER_PROCESSES.iter().copied().collect())
}

fn launcher_parent_set() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| LAUNCHER_PARENT_PROCESSES.iter().copied().collect())
}

fn non_game_fullscreen_set() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| NON_GAME_FULLSCREEN_PROCESSES.iter().copied().collect())
}

fn non_game_steam_app_id_set() -> &'static HashSet<u32> {
    static SET: OnceLock<HashSet<u32>> = OnceLock::new();
    SET.get_or_init(|| NON_GAME_STEAM_APP_IDS.iter().copied().collect())
}

#[inline]
fn compact_starts_with_no_alloc(norm: &str, prefix: &str) -> bool {
    let mut it = norm
        .chars()
        .filter(|c| !matches!(c, ' ' | '-' | '_' | '.'));
    for p in prefix.chars() {
        match it.next() {
            Some(c) if c == p => {}
            _ => return false,
        }
    }
    true
}

/// Principaux jeux PC (hors Steam et Steam) détectés automatiquement en mode passif.
/// Noms normalisés en minuscules, sans `.exe`.
pub const KNOWN_GAME_PROCESSES: &[&str] = &[
    // Riot / FPS compétitifs
    "valorant-win64-shipping",
    "league of legends",
    "fortniteclient-win64-shipping",
    "r5apex",
    "r5apex_dx12",
    "cs2",
    "tslgame",
    "overwatch",
    "cod",
    "modernwarfare",
    "rainbowsix",
    "rainbowsix_vulkan",
    "bf2042",
    "escapefromtarkov",
    "marvelrivals-win64-shipping",
    "helldivers2",
    "destiny2",
    // MOBA / RPG / MMO / Sandbox
    "dota2",
    "diablo iv",
    "wow",
    "wowclassic",
    "hearthstone",
    "robloxplayerbeta",
    "minecraft.windows",
    "genshinimpact",
    "starrail",
    "zenlesszonezero",
    "pathofexile",
    "pathofexilesteam",
    "pathofexile2",
    "warframe.x64",
    "dofus",
    "baldursgate3",
    "bg3",
    "bg3_dx11",
    "eldenring",
    "cyberpunk2077",
    "witcher3",
    "starfield",
    "mhworld",
    "monsterhunterwilds",
    // Action / Monde ouvert / Sport / Survie / Rythme
    "gta5",
    "gta5_enhanced",
    "fivem_gtaprocess",
    "rdr2",
    "rocketleague",
    "fc24",
    "fc25",
    "forzahorizon5",
    "trackmania",
    "deadbydaylight-win64-shipping",
    "palworld-win64-shipping",
    "rustclient",
    "dayz_x64",
    "valheim",
    "satisfactory-win64-shipping",
    "factorio",
    "sims4_x64",
    "ts4_x64",
    "osu!",
];

/// Processus du launcher League of Legends (client LoL) : ils sont assimilés au jeu
/// lui-même et déclenchent donc la détection « League of Legends » comme le vrai jeu.
const LEAGUE_LAUNCHER_GAME_PROCESSES: &[&str] = &[
    "leagueclient",
    "leagueclientux",
    "leagueclientuxrender",
];

/// Nom canonique du jeu League of Legends (processus réel et launcher confondus).
pub const LEAGUE_OF_LEGENDS_GAME: &str = "League of Legends.exe";

/// Indique si le processus appartient au launcher League of Legends, considéré comme le jeu.
pub fn is_league_launcher_game(name: &str) -> bool {
    let norm = safety::normalize_process_name(name);
    !norm.is_empty() && LEAGUE_LAUNCHER_GAME_PROCESSES.contains(&norm.as_str())
}

/// Nom de jeu canonique d'un processus : le launcher League of Legends est assimilé à
/// `League of Legends.exe` ; tout autre processus conserve son nom.
pub fn canonical_game_name(name: &str) -> String {
    if is_league_launcher_game(name) {
        LEAGUE_OF_LEGENDS_GAME.to_string()
    } else {
        name.trim().to_string()
    }
}

/// Launchers dont les processus enfants sont protégés contre `OpenProcess` pendant le jeu.
const LAUNCHER_PARENT_PROCESSES: &[&str] = &[
    "steam",
    "riotclientservices",
    "riotclientux",
    "riotclientelectron",
    "riotclient",
    "riot client",
    "leagueclient",
    "leagueclientux",
    "epicgameslauncher",
    "battlenet",
    "battle.net",
    "eadesktop",
    "ealauncher",
    "origin",
    "ubisoftconnect",
    "upc",
    "galaxyclient",
    "xboxpcapp",
    "xboxapp",
    "playnite.desktopapp",
    "playnite.fullscreenapp",
    "minecraftlauncher",
    "hyp",
    "amazongames",
    "ankamalauncher",
    "wgc",
    "bsglauncher",
];

/// Launchers, lobbies, clients compagnons, overlays et utilitaires qui ne doivent jamais
/// être considérés comme des jeux.
pub const GAME_LAUNCHER_PROCESSES: &[&str] = &[
    // Steam
    "steam",
    "steamservice",
    "steamwebhelper",
    "gameoverlayui",
    "gameoverlayui64",
    "steamerrorreporter",
    "steamerrorreporter64",
    "steam_monitor",
    "streaming_client",
    "gldriverquery",
    "gldriverquery64",
    "vulkandriverquery",
    "vulkandriverquery64",
    "fossilize_replay",
    "steamxboxutil",
    "steamxboxutil64",
    "vrmonitor",
    "vrserver",
    "vrcompositor",
    "vrdashboard",
    // Riot / League lobby
    "riotclientservices",
    "riotclientux",
    "riotclientuxrender",
    "riotclientelectron",
    "riotclient",
    "riot client",
    "riotclientcrashhandler",
    "riotclientfoundation",
    "leagueclient",
    "leagueclientux",
    "leagueclientuxrender",
    "leaguecrashhandler",
    "leaguecrashhandler64",
    "valorant",
    // Epic
    "epicgameslauncher",
    "epicwebhelper",
    "epiconlineservicesuserhelper",
    "epiconlineserviceshost",
    "unrealcefsubprocess",
    "eosoverlayrenderer-win64-shipping",
    "eosoverlayrenderer-win32-shipping",
    "crashreportclient",
    // Battle.net
    "battle.net",
    "battlenet",
    "battle.net helper",
    "agent",
    "blizzardbrowser",
    "blizzarderror",
    // EA / Origin
    "eadesktop",
    "ealauncher",
    "eabackgroundservice",
    "ealocalhostsvc",
    "eaconnect_microsoft",
    "link2ea",
    "igoproxy",
    "igoproxy64",
    "eacefsubprocess",
    "eaerrorreporter",
    "origin",
    "originwebhelperservice",
    "originthinsetupinternal",
    // Ubisoft
    "ubisoftconnect",
    "upc",
    "uplaywebcore",
    "ubisoftgamelauncher",
    "ubisoftgamelauncher64",
    "ubisoftextension",
    "uplayservice",
    "uplaycrashreporter",
    // GOG / Xbox / Rockstar / Playnite / Autres launchers
    "galaxyclient",
    "galaxyclientservice",
    "galaxyclient helper",
    "galaxycommunication",
    "xboxpcapp",
    "xboxapp",
    "xboxpcappft",
    "gamingservices",
    "gamingservicesnet",
    "gamebar",
    "gamebarftserver",
    "playnite.desktopapp",
    "playnite.fullscreenapp",
    "launcher",
    "launcherpatcher",
    "socialclubhelper",
    "rockstarservice",
    "rockstarerrorhandler",
    "minecraftlauncher",
    "hyp",
    "hyphelper",
    "zfgamebrowser",
    "amazongames",
    "amazongamesui",
    "paradox launcher",
    "dowser",
    "2klauncher",
    "redprelauncher",
    "larilauncher",
    "bsglauncher",
    "wgc",
    "ankamalauncher",
    // Overlays & outils bureau
    "overwolf",
    "overwolfbrowser",
    "overwolfhelper",
    "overwolfhelper64",
    "overwolflauncher",
    "curseforge",
    "blitz",
    "porofessor",
    "outplayed",
    "medal",
    "medalencoder",
    "wemod",
    "wallpaper64",
    "wallpaper32",
    "ui32",
    "webwallpaper32",
    "lively",
    "losslessscaling",
    "borderlessgaming",
    "crosshairx",
    "soundpad",
    "rtss",
    "msiafterburner",
    "nvidia overlay",
    "nvidia share",
    "geforceexperience",
];

/// AppIDs Steam correspondant à des outils / fonds d'écran / utilitaires (pas des jeux).
pub const NON_GAME_STEAM_APP_IDS: &[u32] = &[
    228980,  // Steamworks Common Redistributables
    431960,  // Wallpaper Engine
    993090,  // Lossless Scaling
    629520,  // Soundpad
    1070560, // Steam Linux Runtime
    1366800, // Crosshair X
    1391110, // Steam Linux Runtime - Soldier
    1628350, // Steam Linux Runtime - Sniper
    1812620, // DSX
    388080,  // Borderless Gaming
    1905180, // OBS Studio
    250820,  // SteamVR
    365670,  // Blender
    431730,  // Aseprite
    367670,  // Controller Companion
    400040,  // ShareX
];

/// Applications non-jeux susceptibles d'être en plein écran Direct3D (vidéo, navigateur, éditeur…).
const NON_GAME_FULLSCREEN_PROCESSES: &[&str] = &[
    "chrome",
    "msedge",
    "firefox",
    "brave",
    "opera",
    "operagx",
    "vivaldi",
    "arc",
    "zen",
    "vlc",
    "mpv",
    "mpc-hc64",
    "potplayermini64",
    "wmplayer",
    "photos",
    "obs64",
    "obs32",
    "discord",
    "spotify",
    "code",
    "cursor",
];

/// Représentation minimale d'un processus issu de `CreateToolhelp32Snapshot`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningProcess {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
}

/// Instantané des signaux de jeu détectés à un instant donné.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DetectionSnapshot {
    pub steam_app_id: Option<u32>,
    pub matched_process: Option<String>,
    pub fullscreen_game: Option<String>,
}

impl DetectionSnapshot {
    pub fn is_detected(&self) -> bool {
        self.steam_app_id.is_some()
            || self.matched_process.is_some()
            || self.fullscreen_game.is_some()
    }

    /// Clé stable identifiant la session de jeu courante (utile pour détecter un changement de jeu).
    pub fn session_key(&self) -> String {
        if let Some(app_id) = self.steam_app_id {
            return format!("steam:{app_id}");
        }
        if let Some(ref proc_name) = self.matched_process {
            return format!("proc:{}", safety::normalize_process_name(proc_name));
        }
        if let Some(ref fs_name) = self.fullscreen_game {
            return format!("d3d:{}", safety::normalize_process_name(fs_name));
        }
        String::new()
    }

    pub fn describe(&self) -> String {
        let mut parts = Vec::new();
        if let Some(app_id) = self.steam_app_id {
            parts.push(format!("Steam RunningAppID={app_id}"));
        }
        if let Some(ref proc_name) = self.matched_process {
            parts.push(format!("processus {proc_name}"));
        }
        if let Some(ref fs_name) = self.fullscreen_game {
            if self
                .matched_process
                .as_ref()
                .map(|p| {
                    safety::normalize_process_name(p) != safety::normalize_process_name(fs_name)
                })
                .unwrap_or(true)
            {
                parts.push(format!("plein écran D3D {fs_name}"));
            }
        }
        if parts.is_empty() {
            "aucun jeu détecté".to_string()
        } else {
            parts.join(" + ")
        }
    }
}

/// Énumère passivement les processus en cours via `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)`.
#[cfg(windows)]
pub fn enumerate_processes() -> Result<Vec<RunningProcess>, String> {
    use crate::win_utils::from_wide_null;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE || snapshot.is_null() {
            return Err("Échec de CreateToolhelp32Snapshot".to_string());
        }

        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut processes = Vec::with_capacity(256);

        if Process32FirstW(snapshot, &mut entry) != 0 {
            loop {
                processes.push(RunningProcess {
                    pid: entry.th32ProcessID,
                    parent_pid: entry.th32ParentProcessID,
                    name: from_wide_null(&entry.szExeFile),
                });
                if Process32NextW(snapshot, &mut entry) == 0 {
                    break;
                }
            }
        }

        CloseHandle(snapshot);
        Ok(processes)
    }
}

#[cfg(not(windows))]
pub fn enumerate_processes() -> Result<Vec<RunningProcess>, String> {
    Ok(Vec::new())
}

/// Lit passivement `HKCU\Software\Valve\Steam\RunningAppID` (`REG_DWORD`).
/// Retourne `Some(id)` si et seulement si la valeur existe et est différente de `0`.
#[cfg(windows)]
pub fn read_steam_running_app_id() -> Option<u32> {
    use crate::win_utils::to_wide_null;
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD};

    let subkey = to_wide_null(r"Software\Valve\Steam");
    let value_name = to_wide_null("RunningAppID");
    let mut data: u32 = 0;
    let mut data_size: u32 = std::mem::size_of::<u32>() as u32;

    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            value_name.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&mut data as *mut u32).cast::<c_void>(),
            &mut data_size,
        )
    };

    if status == ERROR_SUCCESS && data != 0 && !non_game_steam_app_id_set().contains(&data) {
        Some(data)
    } else {
        None
    }
}

#[cfg(not(windows))]
pub fn read_steam_running_app_id() -> Option<u32> {
    None
}

/// Indique si le processus est un launcher, un client compagnon, un overlay ou un outil
/// non-jeu qui ne doit jamais être détecté comme jeu.
pub fn is_game_launcher_or_non_game(name: &str) -> bool {
    let norm = safety::normalize_process_name(name);
    if norm.is_empty() {
        return true;
    }
    if known_game_set().contains(norm.as_str()) || LEAGUE_LAUNCHER_GAME_PROCESSES.contains(&norm.as_str()) {
        return false;
    }
    if game_launcher_set().contains(norm.as_str())
        || non_game_fullscreen_set().contains(norm.as_str())
        || safety::is_windows_internal_process(name)
        || safety::is_process_denied(name)
    {
        return true;
    }
    const PREFIXES: &[&str] = &[
        "riotclient",
        "leagueclient",
        "steam",
        "epicgames",
        "battlenet",
        "uplay",
        "ubisoft",
        "galaxyclient",
        "overwolf",
        "eadesktop",
        "ealauncher",
        "xboxpcapp",
    ];
    if PREFIXES
        .iter()
        .any(|p| norm.starts_with(p) || compact_starts_with_no_alloc(&norm, p))
    {
        return true;
    }
    const SUFFIXES: &[&str] = &[
        "ux",
        "uxrender",
        "launcher",
        "updater",
        "helper",
        "helper64",
        "webhelper",
        "crashhandler",
        "crashreporter",
        "service",
        "services",
    ];
    SUFFIXES.iter().any(|s| norm.ends_with(s))
}

/// Recherche le premier processus surveillé actif dans un snapshot (exclut les launchers).
pub fn find_watched_process(
    processes: &[RunningProcess],
    watch_processes: &[String],
) -> Option<String> {
    if watch_processes.is_empty() {
        return None;
    }
    let watched_norm: HashSet<String> = watch_processes
        .iter()
        .map(|w| safety::normalize_process_name(w))
        .filter(|n| !n.is_empty())
        .collect();
    if watched_norm.is_empty() {
        return None;
    }
    processes.iter().find_map(|p| {
        let norm = safety::normalize_process_name(&p.name);
        if watched_norm.contains(&norm) && !is_game_launcher_or_non_game(&p.name) {
            Some(p.name.clone())
        } else {
            None
        }
    })
}

/// Indique si le processus correspond à un jeu PC connu intégré (le launcher
/// League of Legends est assimilé au jeu).
pub fn is_known_game_process(name: &str) -> bool {
    let norm = safety::normalize_process_name(name);
    !norm.is_empty()
        && (known_game_set().contains(norm.as_str()) || LEAGUE_LAUNCHER_GAME_PROCESSES.contains(&norm.as_str()))
}

/// Recherche le premier jeu PC connu actif dans un snapshot.
/// Priorité au vrai processus de jeu ; à défaut, le launcher League of Legends est
/// retourné sous son nom canonique `League of Legends.exe`.
pub fn find_known_game_process(processes: &[RunningProcess]) -> Option<String> {
    let known = known_game_set();
    let real_game = processes.iter().find_map(|p| {
        let norm = safety::normalize_process_name(&p.name);
        if !norm.is_empty() && known.contains(norm.as_str()) {
            Some(p.name.clone())
        } else {
            None
        }
    });
    real_game.or_else(|| {
        processes.iter().find_map(|p| {
            if is_league_launcher_game(&p.name) {
                Some(LEAGUE_OF_LEGENDS_GAME.to_string())
            } else {
                None
            }
        })
    })
}

/// PIDs possédant au moins une fenêtre principale visible, non-cloaked et de taille réelle
/// (`EnumWindows` + `DwmGetWindowAttribute`, 0 `OpenProcess`).
/// Vérifie `GetWindowThreadProcessId` contre `filter` AVANT les appels coûteux DWM/Rect.
#[cfg(windows)]
fn visible_window_pids_filtered(filter: &HashSet<u32>) -> HashSet<u32> {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM, RECT};
    use windows_sys::Win32::Graphics::Dwm::{DwmGetWindowAttribute, DWMWA_CLOAKED};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetParent, GetWindow, GetWindowRect, GetWindowThreadProcessId,
        IsWindowVisible, GW_OWNER,
    };

    if filter.is_empty() {
        return HashSet::new();
    }

    struct Ctx<'a> {
        filter: &'a HashSet<u32>,
        pids: HashSet<u32>,
    }

    unsafe extern "system" fn callback(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let ctx = &mut *(lparam as *mut Ctx<'_>);
        let mut pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid == 0 || !ctx.filter.contains(&pid) {
            return 1;
        }
        if IsWindowVisible(hwnd) == 0 {
            return 1;
        }
        if !GetParent(hwnd).is_null() || !GetWindow(hwnd, GW_OWNER).is_null() {
            return 1;
        }
        let mut cloaked: u32 = 0;
        let hr = DwmGetWindowAttribute(
            hwnd,
            DWMWA_CLOAKED as u32,
            (&mut cloaked as *mut u32).cast::<c_void>(),
            std::mem::size_of::<u32>() as u32,
        );
        if hr == 0 && cloaked != 0 {
            return 1;
        }
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        if GetWindowRect(hwnd, &mut rect) == 0 {
            return 1;
        }
        if (rect.right - rect.left) <= 160 || (rect.bottom - rect.top) <= 120 {
            return 1;
        }
        ctx.pids.insert(pid);
        1
    }

    let mut ctx = Ctx {
        filter,
        pids: HashSet::new(),
    };
    unsafe {
        EnumWindows(Some(callback), (&mut ctx as *mut Ctx<'_>) as LPARAM);
    }
    ctx.pids
}

#[cfg(not(windows))]
fn visible_window_pids_filtered(_filter: &HashSet<u32>) -> HashSet<u32> {
    HashSet::new()
}

/// Marqueurs de processus auxiliaires lancés par les launchers (à ignorer).
const LAUNCHER_HELPER_MARKERS: &[&str] = &[
    "webhelper",
    "helper",
    "crashhandler",
    "crashreport",
    "crashpad",
    "crash",
    "renderer",
    "render",
    "gpu-process",
    "utility",
    "updater",
    "update",
    "overlay",
    "launcher",
    "bootstrapper",
    "setup",
    "install",
    "services",
    "cef",
    "webview",
    "browser",
    "agent",
    "error",
    "reporter",
    "patcher",
    "background",
    "proxy",
    "watchdog",
    "anticheat",
];

/// Collecte passivement (via `parent_pid`, sans `OpenProcess`) tous les PIDs descendants
/// des processus racines fournis.
pub fn collect_descendant_pids(processes: &[RunningProcess], root_pids: &[u32]) -> HashSet<u32> {
    let mut children_by_parent: HashMap<u32, Vec<u32>> = HashMap::new();
    for p in processes {
        if p.parent_pid != 0 {
            children_by_parent
                .entry(p.parent_pid)
                .or_default()
                .push(p.pid);
        }
    }

    let mut queue: Vec<u32> = root_pids.iter().copied().filter(|&id| id != 0).collect();
    let mut visited = HashSet::new();

    while let Some(parent_pid) = queue.pop() {
        if let Some(children) = children_by_parent.get(&parent_pid) {
            for &child_pid in children {
                if visited.insert(child_pid) {
                    queue.push(child_pid);
                }
            }
        }
    }

    visited
}

/// Variante testable de `find_launcher_game_process` utilisant un ensemble explicite de PIDs
/// ayant une fenêtre principale visible. Ne retourne JAMAIS de processus sans fenêtre visible.
pub fn find_launcher_game_process_with_visible(
    processes: &[RunningProcess],
    visible: &HashSet<u32>,
) -> Option<String> {
    let launcher_parents = launcher_parent_set();
    let root_pids: Vec<u32> = processes
        .iter()
        .filter(|p| {
            let norm = safety::normalize_process_name(&p.name);
            launcher_parents.contains(norm.as_str())
        })
        .map(|p| p.pid)
        .collect();
    if root_pids.is_empty() {
        return None;
    }

    let descendants = collect_descendant_pids(processes, &root_pids);
    processes.iter().find_map(|child| {
        if !descendants.contains(&child.pid) || !visible.contains(&child.pid) {
            return None;
        }
        let norm = safety::normalize_process_name(&child.name);
        if is_game_launcher_or_non_game(&child.name)
            || LAUNCHER_HELPER_MARKERS.iter().any(|m| norm.contains(m))
        {
            return None;
        }
        Some(canonical_game_name(&child.name))
    })
}

/// Détecte dynamiquement un jeu comme processus descendant d'un launcher de jeux
/// (Steam, Riot Client, Epic, Battle.net, EA, Ubisoft, Xbox…) possédant une fenêtre visible.
/// Aucun catalogue de jeux n'est nécessaire et aucun `OpenProcess` n'est appelé.
pub fn find_launcher_game_process(processes: &[RunningProcess]) -> Option<String> {
    let launcher_parents = launcher_parent_set();
    let root_pids: Vec<u32> = processes
        .iter()
        .filter(|p| {
            let norm = safety::normalize_process_name(&p.name);
            launcher_parents.contains(norm.as_str())
        })
        .map(|p| p.pid)
        .collect();
    if root_pids.is_empty() {
        return None;
    }

    let descendants = collect_descendant_pids(processes, &root_pids);
    let candidates: Vec<&RunningProcess> = processes
        .iter()
        .filter(|child| {
            if !descendants.contains(&child.pid) {
                return false;
            }
            let norm = safety::normalize_process_name(&child.name);
            !is_game_launcher_or_non_game(&child.name)
                && !LAUNCHER_HELPER_MARKERS.iter().any(|m| norm.contains(m))
        })
        .collect();
    if candidates.is_empty() {
        return None;
    }

    let candidate_pids: HashSet<u32> = candidates.iter().map(|p| p.pid).collect();
    let visible = visible_window_pids_filtered(&candidate_pids);
    candidates
        .into_iter()
        .find(|child| visible.contains(&child.pid))
        .map(|child| canonical_game_name(&child.name))
}

/// Collecte passivement (via `parent_pid`, sans `OpenProcess`) tous les PIDs descendants
/// d'un launcher de jeux connu afin de ne jamais les toucher avec `EmptyWorkingSet`.
pub fn collect_launcher_descendant_pids(processes: &[RunningProcess]) -> HashSet<u32> {
    let launcher_parents = launcher_parent_set();
    let root_pids: Vec<u32> = processes
        .iter()
        .filter(|p| {
            let norm = safety::normalize_process_name(&p.name);
            launcher_parents.contains(norm.as_str())
        })
        .map(|p| p.pid)
        .collect();
    collect_descendant_pids(processes, &root_pids)
}

/// Retourne le PID de la fenêtre actuellement au premier plan (0 `OpenProcess`).
#[cfg(windows)]
pub fn get_foreground_window_pid() -> Option<u32> {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetForegroundWindow, GetWindowThreadProcessId,
    };

    unsafe {
        let hwnd = GetForegroundWindow();
        if hwnd.is_null() {
            return None;
        }
        let mut pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid != 0 {
            Some(pid)
        } else {
            None
        }
    }
}

#[cfg(not(windows))]
pub fn get_foreground_window_pid() -> Option<u32> {
    None
}

/// Détecte un jeu en mode plein écran exclusif Direct3D via `SHQueryUserNotificationState` (0 `OpenProcess`).
#[cfg(windows)]
pub fn detect_fullscreen_d3d_game(processes: &[RunningProcess]) -> Option<String> {
    use windows_sys::Win32::UI::Shell::{
        SHQueryUserNotificationState, QUNS_RUNNING_D3D_FULL_SCREEN,
    };

    let mut state: i32 = 0;
    let hr = unsafe { SHQueryUserNotificationState(&mut state) };
    if hr != 0 || state != QUNS_RUNNING_D3D_FULL_SCREEN {
        return None;
    }

    let fg_pid = get_foreground_window_pid()?;
    if fg_pid == std::process::id() {
        return None;
    }
    let proc_info = processes.iter().find(|p| p.pid == fg_pid)?;
    if is_game_launcher_or_non_game(&proc_info.name) {
        return None;
    }
    Some(canonical_game_name(&proc_info.name))
}

#[cfg(not(windows))]
pub fn detect_fullscreen_d3d_game(_processes: &[RunningProcess]) -> Option<String> {
    None
}

/// Effectue un cycle complet de détection passive configurable (Steam, `watch_processes`,
/// jeux PC connus et plein écran Direct3D).
pub fn detect_game_with_options(
    watch_processes: &[String],
    detect_known_games: bool,
    detect_fullscreen_d3d: bool,
) -> DetectionSnapshot {
    let steam_app_id = read_steam_running_app_id();
    let processes = enumerate_processes().unwrap_or_default();
    let matched_process = find_watched_process(&processes, watch_processes).or_else(|| {
        if detect_known_games {
            // Priorité aux jeux connus réels (ex: League of Legends.exe), puis détection
            // dynamique parmi les processus descendants d'un launcher ayant une fenêtre visible.
            find_known_game_process(&processes).or_else(|| find_launcher_game_process(&processes))
        } else {
            None
        }
    });
    let fullscreen_game = if detect_fullscreen_d3d {
        detect_fullscreen_d3d_game(&processes)
    } else {
        None
    };
    DetectionSnapshot {
        steam_app_id,
        matched_process,
        fullscreen_game,
    }
}

/// Effectue un cycle complet de détection passive (toutes les méthodes activées).
pub fn detect_game(watch_processes: &[String]) -> DetectionSnapshot {
    detect_game_with_options(watch_processes, true, true)
}

/// Transition émise par la machine à états anti-rebond.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DebounceAction {
    None,
    Activate(DetectionSnapshot),
    Deactivate(DetectionSnapshot),
}

#[derive(Debug, Clone)]
enum DebounceState {
    Idle,
    Starting {
        since: Instant,
    },
    Active {
        last_signal: DetectionSnapshot,
    },
    Stopping {
        missing_since: Instant,
        last_signal: DetectionSnapshot,
    },
}

/// Machine à états anti-rebond pour éviter les bascules intempestives.
#[derive(Debug, Clone)]
pub struct DebounceMachine {
    start_delay: Duration,
    stop_grace: Duration,
    state: DebounceState,
}

impl DebounceMachine {
    pub fn new(start_delay_secs: u64, stop_grace_secs: u64) -> Self {
        Self {
            start_delay: Duration::from_secs(start_delay_secs),
            stop_grace: Duration::from_secs(stop_grace_secs),
            state: DebounceState::Idle,
        }
    }

    pub fn is_active(&self) -> bool {
        matches!(
            self.state,
            DebounceState::Active { .. } | DebounceState::Stopping { .. }
        )
    }

    pub fn state_label(&self) -> &'static str {
        match self.state {
            DebounceState::Idle => "idle",
            DebounceState::Starting { .. } => "starting",
            DebounceState::Active { .. } => "active",
            DebounceState::Stopping { .. } => "stopping",
        }
    }

    /// Met à jour l'état selon le signal courant (`Some` si jeu détecté, `None` sinon).
    pub fn update(&mut self, detected: Option<DetectionSnapshot>, now: Instant) -> DebounceAction {
        match (&self.state, detected) {
            (DebounceState::Idle, None) => DebounceAction::None,
            (DebounceState::Idle, Some(signal)) => {
                if self.start_delay.is_zero() {
                    self.state = DebounceState::Active {
                        last_signal: signal.clone(),
                    };
                    DebounceAction::Activate(signal)
                } else {
                    self.state = DebounceState::Starting { since: now };
                    DebounceAction::None
                }
            }
            (DebounceState::Starting { .. }, None) => {
                self.state = DebounceState::Idle;
                DebounceAction::None
            }
            (DebounceState::Starting { since }, Some(signal)) => {
                if now.saturating_duration_since(*since) >= self.start_delay {
                    self.state = DebounceState::Active {
                        last_signal: signal.clone(),
                    };
                    DebounceAction::Activate(signal)
                } else {
                    DebounceAction::None
                }
            }
            (DebounceState::Active { .. }, Some(signal)) => {
                self.state = DebounceState::Active {
                    last_signal: signal,
                };
                DebounceAction::None
            }
            (DebounceState::Active { last_signal }, None) => {
                let saved = last_signal.clone();
                if self.stop_grace.is_zero() {
                    self.state = DebounceState::Idle;
                    DebounceAction::Deactivate(saved)
                } else {
                    self.state = DebounceState::Stopping {
                        missing_since: now,
                        last_signal: saved,
                    };
                    DebounceAction::None
                }
            }
            (DebounceState::Stopping { .. }, Some(signal)) => {
                self.state = DebounceState::Active {
                    last_signal: signal,
                };
                DebounceAction::None
            }
            (
                DebounceState::Stopping {
                    missing_since,
                    last_signal,
                },
                None,
            ) => {
                if now.saturating_duration_since(*missing_since) >= self.stop_grace {
                    let saved = last_signal.clone();
                    self.state = DebounceState::Idle;
                    DebounceAction::Deactivate(saved)
                } else {
                    DebounceAction::None
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn steam_signal(id: u32) -> DetectionSnapshot {
        DetectionSnapshot {
            steam_app_id: Some(id),
            matched_process: None,
            fullscreen_game: None,
        }
    }

    #[test]
    fn debounce_ignores_transient_start_spike() {
        let mut machine = DebounceMachine::new(3, 10);
        let t0 = Instant::now();

        assert_eq!(machine.update(Some(steam_signal(730)), t0), DebounceAction::None);
        assert_eq!(machine.state_label(), "starting");
        assert_eq!(
            machine.update(Some(steam_signal(730)), t0 + Duration::from_secs(2)),
            DebounceAction::None
        );
        assert_eq!(
            machine.update(None, t0 + Duration::from_secs(3)),
            DebounceAction::None
        );
        assert_eq!(machine.state_label(), "idle");
        assert!(!machine.is_active());
    }

    #[test]
    fn debounce_activates_after_start_delay_and_survives_brief_dip() {
        let mut machine = DebounceMachine::new(3, 10);
        let t0 = Instant::now();

        assert_eq!(machine.update(Some(steam_signal(730)), t0), DebounceAction::None);
        assert_eq!(
            machine.update(Some(steam_signal(730)), t0 + Duration::from_secs(3)),
            DebounceAction::Activate(steam_signal(730))
        );
        assert!(machine.is_active());

        // Absence temporaire < 10s : aucune restauration
        assert_eq!(
            machine.update(None, t0 + Duration::from_secs(5)),
            DebounceAction::None
        );
        assert_eq!(machine.state_label(), "stopping");
        assert_eq!(
            machine.update(None, t0 + Duration::from_secs(14)),
            DebounceAction::None
        );
        // Le jeu revient avant expiration de stop_grace_secs
        assert_eq!(
            machine.update(Some(steam_signal(730)), t0 + Duration::from_secs(14)),
            DebounceAction::None
        );
        assert_eq!(machine.state_label(), "active");

        // Nouvelle absence >= 10s : déclenche la désactivation
        assert_eq!(
            machine.update(None, t0 + Duration::from_secs(20)),
            DebounceAction::None
        );
        assert_eq!(
            machine.update(None, t0 + Duration::from_secs(30)),
            DebounceAction::Deactivate(steam_signal(730))
        );
        assert!(!machine.is_active());
        assert_eq!(machine.state_label(), "idle");
    }

    #[test]
    fn debounce_handles_zero_delays() {
        let mut machine = DebounceMachine::new(0, 0);
        let t0 = Instant::now();
        let sig = DetectionSnapshot {
            steam_app_id: None,
            matched_process: Some("VALORANT-Win64-Shipping.exe".to_string()),
            fullscreen_game: None,
        };

        assert_eq!(
            machine.update(Some(sig.clone()), t0),
            DebounceAction::Activate(sig.clone())
        );
        assert_eq!(
            machine.update(None, t0 + Duration::from_secs(1)),
            DebounceAction::Deactivate(sig)
        );
    }

    #[test]
    fn finds_watched_process_case_insensitively() {
        let procs = vec![
            RunningProcess {
                pid: 100,
                parent_pid: 0,
                name: "explorer.exe".to_string(),
            },
            RunningProcess {
                pid: 200,
                parent_pid: 0,
                name: "VALORANT-Win64-Shipping.exe".to_string(),
            },
        ];
        let watch = vec!["valorant-win64-shipping".to_string()];
        assert_eq!(
            find_watched_process(&procs, &watch),
            Some("VALORANT-Win64-Shipping.exe".to_string())
        );
    }

    #[test]
    fn recognizes_known_game_processes_case_insensitively() {
        assert!(is_known_game_process("cs2.exe"));
        assert!(is_known_game_process("FortniteClient-Win64-Shipping.exe"));
        assert!(is_known_game_process("League of Legends.exe"));
        assert!(!is_known_game_process("chrome.exe"));
        assert!(!is_known_game_process("Discord.exe"));
    }

    #[test]
    fn detects_game_dynamically_as_launcher_child() {
        let mk = |pid, parent_pid, name: &str| RunningProcess {
            pid,
            parent_pid,
            name: name.to_string(),
        };
        let procs = vec![
            mk(10, 1, "steam.exe"),
            mk(11, 10, "steamwebhelper.exe"),
            mk(12, 10, "RiotClientUx.exe"),
            mk(13, 10, "SomeUnlistedGame-Win64-Shipping.exe"),
            mk(20, 1, "explorer.exe"),
            mk(21, 20, "notepad.exe"),
        ];
        // Sans fenêtre visible, aucun enfant de launcher n'est considéré comme jeu.
        assert_eq!(
            find_launcher_game_process_with_visible(&procs, &HashSet::new()),
            None
        );
        let visible = HashSet::from([13]);
        assert_eq!(
            find_launcher_game_process_with_visible(&procs, &visible),
            Some("SomeUnlistedGame-Win64-Shipping.exe".to_string())
        );

        // Sans launcher, aucun jeu n'est inventé.
        let no_launcher = vec![mk(1, 0, "explorer.exe"), mk(2, 1, "notepad.exe")];
        assert_eq!(
            find_launcher_game_process_with_visible(&no_launcher, &HashSet::from([2])),
            None
        );
    }

    #[test]
    fn launchers_are_never_detected_as_games() {
        let non_games = [
            "Riot Client.exe",
            "RiotClientUx.exe",
            "RiotClientServices.exe",
            "RiotClientElectron.exe",
            "RiotClientUxRender.exe",
            "VALORANT.exe",
            "steam.exe",
            "steamwebhelper.exe",
            "gameoverlayui.exe",
            "EpicGamesLauncher.exe",
            "EpicWebHelper.exe",
            "Battle.net.exe",
            "Agent.exe",
            "EADesktop.exe",
            "EALauncher.exe",
            "UbisoftConnect.exe",
            "UplayWebCore.exe",
            "GalaxyClient.exe",
            "XboxPcApp.exe",
            "Overwolf.exe",
            "OverwolfBrowser.exe",
            "OverwolfHelper64.exe",
            "wallpaper64.exe",
            "Blitz.exe",
            "Medal.exe",
            "MedalEncoder.exe",
            "discord.exe",
            "chrome.exe",
        ];
        for name in non_games {
            assert!(
                is_game_launcher_or_non_game(name),
                "{name} ne doit jamais être détecté comme un jeu"
            );
        }

        let real_games = [
            "VALORANT-Win64-Shipping.exe",
            "League of Legends.exe",
            "cs2.exe",
            "FortniteClient-Win64-Shipping.exe",
            "eldenring.exe",
            "SomeIndieGame-Win64-Shipping.exe",
        ];
        for name in real_games {
            assert!(
                !is_game_launcher_or_non_game(name),
                "{name} doit pouvoir être détecté comme jeu"
            );
        }

        // Même si Riot/Steam/Overwolf ont une fenêtre visible, ils sont rejetés.
        let mk = |pid, parent_pid, name: &str| RunningProcess {
            pid,
            parent_pid,
            name: name.to_string(),
        };
        let procs = vec![
            mk(1, 0, "RiotClientServices.exe"),
            mk(2, 1, "RiotClientUx.exe"),
            mk(3, 1, "RiotClientElectron.exe"),
            mk(5, 0, "steam.exe"),
            mk(6, 5, "wallpaper64.exe"),
            mk(7, 5, "Overwolf.exe"),
        ];
        let all_visible = HashSet::from([1, 2, 3, 5, 6, 7]);
        assert_eq!(find_launcher_game_process_with_visible(&procs, &all_visible), None);

        // Enfant réel avec fenêtre visible : détecté.
        let mut procs_with_game = procs;
        procs_with_game.push(mk(8, 5, "MySteamGame.exe"));
        assert_eq!(
            find_launcher_game_process_with_visible(&procs_with_game, &HashSet::from([2, 6, 7, 8])),
            Some("MySteamGame.exe".to_string())
        );

        // watch_processes ignore aussi les launchers.
        let watch = vec!["RiotClientUx.exe".to_string(), "steam.exe".to_string()];
        assert_eq!(find_watched_process(&procs_with_game, &watch), None);
    }

    #[test]
    fn league_launcher_is_treated_as_the_game() {
        let mk = |pid, parent_pid, name: &str| RunningProcess {
            pid,
            parent_pid,
            name: name.to_string(),
        };

        // Les processus du client LoL sont le jeu League of Legends.
        for name in [
            "LeagueClient.exe",
            "LeagueClientUx.exe",
            "LeagueClientUxRender.exe",
            "leagueclientux.exe",
        ] {
            assert!(is_league_launcher_game(name), "{name} doit être assimilé au jeu");
            assert!(is_known_game_process(name), "{name} doit être un jeu connu");
            assert!(
                !is_game_launcher_or_non_game(name),
                "{name} doit être accepté comme jeu"
            );
            assert_eq!(canonical_game_name(name), "League of Legends.exe");
        }

        // Le Riot Client (commun à plusieurs jeux) reste un launcher non-jeu.
        for name in [
            "RiotClientServices.exe",
            "RiotClientUx.exe",
            "RiotClientElectron.exe",
            "Riot Client.exe",
        ] {
            assert!(!is_league_launcher_game(name));
            assert!(is_game_launcher_or_non_game(name), "{name} reste un launcher");
        }

        // Launcher seul : le jeu League of Legends est détecté.
        let launcher_only = vec![
            mk(10, 1, "RiotClientServices.exe"),
            mk(11, 10, "LeagueClient.exe"),
            mk(12, 11, "LeagueClientUx.exe"),
            mk(13, 1, "explorer.exe"),
        ];
        assert_eq!(
            find_known_game_process(&launcher_only),
            Some("League of Legends.exe".to_string())
        );

        // Launcher + vrai processus de jeu : le vrai jeu garde la priorité.
        let mut with_real = launcher_only.clone();
        with_real.push(mk(14, 11, "VALORANT-Win64-Shipping.exe"));
        assert_eq!(
            find_known_game_process(&with_real),
            Some("VALORANT-Win64-Shipping.exe".to_string())
        );
        let mut with_lol = launcher_only.clone();
        with_lol.push(mk(15, 11, "League of Legends.exe"));
        assert_eq!(
            find_known_game_process(&with_lol),
            Some("League of Legends.exe".to_string())
        );

        // Détection dynamique par launcher : le client LoL visible est assimilé au jeu.
        assert_eq!(
            find_launcher_game_process_with_visible(&launcher_only, &HashSet::from([12])),
            Some("League of Legends.exe".to_string())
        );

        // watch_processes accepte le launcher LoL (considéré comme le jeu).
        assert_eq!(
            find_watched_process(&launcher_only, &["LeagueClientUx.exe".to_string()]),
            Some("LeagueClientUx.exe".to_string())
        );
    }

    #[test]
    fn collects_launcher_descendant_pids_recursively() {
        let procs = vec![
            RunningProcess {
                pid: 10,
                parent_pid: 1,
                name: "steam.exe".to_string(),
            },
            RunningProcess {
                pid: 20,
                parent_pid: 10,
                name: "game_launcher.exe".to_string(),
            },
            RunningProcess {
                pid: 30,
                parent_pid: 20,
                name: "CustomIndieGame.exe".to_string(),
            },
            RunningProcess {
                pid: 40,
                parent_pid: 1,
                name: "chrome.exe".to_string(),
            },
        ];
        let descendants = collect_launcher_descendant_pids(&procs);
        assert!(descendants.contains(&20));
        assert!(descendants.contains(&30));
        assert!(!descendants.contains(&10));
        assert!(!descendants.contains(&40));
    }

    #[test]
    fn detection_snapshot_describes_and_deduplicates_fullscreen() {
        let snap = DetectionSnapshot {
            steam_app_id: Some(730),
            matched_process: Some("cs2.exe".to_string()),
            fullscreen_game: Some("cs2.exe".to_string()),
        };
        assert_eq!(snap.describe(), "Steam RunningAppID=730 + processus cs2.exe");
        assert_eq!(snap.session_key(), "steam:730");

        let fs_only = DetectionSnapshot {
            steam_app_id: None,
            matched_process: None,
            fullscreen_game: Some("IndieGame.exe".to_string()),
        };
        assert!(fs_only.is_detected());
        assert_eq!(fs_only.describe(), "plein écran D3D IndieGame.exe");
        assert_eq!(fs_only.session_key(), "d3d:indiegame");
    }
}
