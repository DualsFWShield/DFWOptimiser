//! Détection des jeux installés (Steam, Epic, Riot, Minecraft, Roblox, Xbox, Ubisoft, EA, GOG)
//! et extraction native Win32 d'icônes 32×32 RGBA sans décodeur externe.

use crate::detect;
use crate::safety;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Jeu détecté localement sur le PC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledGame {
    pub name: String,
    pub exe_name: String,
    pub exe_norm: String,
    pub exe_path: Option<String>,
    pub icon_source: Option<String>,
    pub source: &'static str,
}

/// Extrait les chemins de bibliothèques depuis `libraryfolders.vdf` (Steam).
pub fn parse_steam_library_paths(vdf: &str) -> Vec<String> {
    let mut paths = Vec::new();
    for line in vdf.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("\"path\"") else {
            continue;
        };
        let rest = rest.trim();
        if let Some(val_part) = rest.strip_prefix('"') {
            if let Some(end) = val_part.rfind('"') {
                let unescaped = val_part[..end].replace("\\\\", "\\");
                if !unescaped.trim().is_empty()
                    && !paths.iter().any(|p: &String| p.eq_ignore_ascii_case(&unescaped))
                {
                    paths.push(unescaped);
                }
            }
        }
    }
    paths
}

fn extract_vdf_value(content: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    for line in content.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix(&needle) else {
            continue;
        };
        let rest = rest.trim();
        let Some(val_part) = rest.strip_prefix('"') else {
            continue;
        };
        let Some(end) = val_part.rfind('"') else {
            continue;
        };
        return Some(val_part[..end].replace("\\\\", "\\"));
    }
    None
}

/// Extrait `(appid, name, installdir)` d'un fichier `appmanifest_*.acf`.
pub fn parse_steam_manifest(acf: &str) -> Option<(u32, String, String)> {
    let appid = extract_vdf_value(acf, "appid")?.parse::<u32>().ok()?;
    let name = extract_vdf_value(acf, "name")?;
    let installdir = extract_vdf_value(acf, "installdir")?;
    if name.trim().is_empty() || installdir.trim().is_empty() {
        return None;
    }
    Some((appid, name, installdir))
}

/// Indique si une entrée Steam doit être exclue de « Mes Jeux » (outils, runtimes, serveurs…).
pub fn is_excluded_steam_app(appid: u32, name: &str) -> bool {
    if detect::NON_GAME_STEAM_APP_IDS.contains(&appid) {
        return true;
    }
    let low = name.trim().to_ascii_lowercase();
    const BLOCKED_KEYWORDS: &[&str] = &[
        "redistributable",
        "proton",
        "steam linux runtime",
        "soundtrack",
        "dedicated server",
        "steamworks",
        "benchmark",
        " sdk",
        "wallpaper engine",
        "lossless scaling",
    ];
    BLOCKED_KEYWORDS.iter().any(|k| low.contains(k))
}

/// Extrait `(DisplayName, InstallLocation, LaunchExecutable)` d'un manifeste Epic `.item`.
pub fn parse_epic_manifest(json: &str) -> Option<(String, String, String)> {
    let val: serde_json::Value = serde_json::from_str(json).ok()?;
    let obj = val.as_object()?;
    if obj
        .get("bIsIncompleteInstall")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        return None;
    }
    let name = obj.get("DisplayName")?.as_str()?.trim().to_string();
    let install_loc = obj.get("InstallLocation")?.as_str()?.trim().to_string();
    let launch_exe = obj
        .get("LaunchExecutable")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if name.is_empty() || install_loc.is_empty() {
        return None;
    }
    Some((name, install_loc, launch_exe))
}

fn is_ignored_exe_name(file_name: &str) -> bool {
    let low = file_name.to_ascii_lowercase();
    if !low.ends_with(".exe") {
        return true;
    }
    const IGNORED_PREFIXES: &[&str] = &[
        "unins",
        "crash",
        "vc_redist",
        "vcredist",
        "dxsetup",
        "redist",
        "prereq",
        "ue4prereq",
        "ueprereq",
        "unitycrashhandler",
        "beservice",
        "easyanticheat",
        "dotnetfx",
        "ndp",
        "steamerrorreporter",
        "steamwebhelper",
        "steamservice",
        "epicwebhelper",
        "riotclient",
        "cleanup",
        "touchup",
        "helper",
        "updater",
        "launcher_crash",
    ];
    if IGNORED_PREFIXES.iter().any(|p| low.starts_with(p)) {
        return true;
    }
    let stem = low.strip_suffix(".exe").unwrap_or(&low);
    matches!(
        stem,
        "steam"
            | "epicgameslauncher"
            | "eadesktop"
            | "origin"
            | "ubisoftconnect"
            | "upc"
            | "battle.net"
            | "gog galaxy"
            | "vgc"
            | "vgtray"
            | "report"
            | "senddmp"
            | "cefprocess"
            | "crashreportclient"
            | "webhelper"
    )
}

/// Parcourt un dossier d'installation (borné en profondeur et nombre d'entrées)
/// pour trouver le véritable exécutable principal du jeu.
pub fn pick_best_game_exe(dir: &Path, hint_name: &str) -> Option<PathBuf> {
    if !dir.is_dir() {
        return None;
    }
    let hint_low = hint_name
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>();

    let mut stack: Vec<(PathBuf, usize)> = vec![(dir.to_path_buf(), 0)];
    let mut visited = 0usize;
    let mut best: Option<(u32, u64, PathBuf)> = None;

    while let Some((cur, depth)) = stack.pop() {
        if visited >= 450 {
            break;
        }
        let Ok(rd) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in rd.flatten() {
            visited += 1;
            if visited >= 450 {
                break;
            }
            let path = entry.path();
            if path.is_dir() {
                if depth < 4 {
                    let folder = entry.file_name().to_string_lossy().to_ascii_lowercase();
                    if matches!(
                        folder.as_str(),
                        "redist"
                            | "_commonredist"
                            | "directx"
                            | "vcredist"
                            | "support"
                            | "installer"
                            | "uninstall"
                            | "easyanticheat"
                            | "battleye"
                            | "crashreporter"
                            | "locales"
                    ) {
                        continue;
                    }
                    stack.push((path, depth + 1));
                }
                continue;
            }
            let fname = entry.file_name().to_string_lossy().into_owned();
            if is_ignored_exe_name(&fname) {
                continue;
            }
            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
            if size < 64 * 1024 {
                continue;
            }
            let flow = fname.to_ascii_lowercase();
            let stem_alnum: String = flow
                .strip_suffix(".exe")
                .unwrap_or(&flow)
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .collect();
            let mut score = 0u32;
            if flow.ends_with("-win64-shipping.exe") {
                score += 100;
            }
            if !hint_low.is_empty()
                && !stem_alnum.is_empty()
                && (hint_low.contains(&stem_alnum) || stem_alnum.contains(&hint_low))
            {
                score += 40;
            }
            if depth == 0 {
                score += 10;
            }
            let candidate = (score, size, path);
            let replace = match &best {
                None => true,
                Some((bs, bz, _)) => (candidate.0, candidate.1) > (*bs, *bz),
            };
            if replace {
                best = Some(candidate);
            }
        }
    }
    best.map(|(_, _, p)| p)
}

#[cfg(windows)]
fn reg_read_sz(
    root: windows_sys::Win32::System::Registry::HKEY,
    subkey: &str,
    value_name: &str,
) -> Option<String> {
    use crate::win_utils;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, KEY_READ, REG_EXPAND_SZ, REG_SZ,
    };

    let sub_w = win_utils::to_wide_null(subkey);
    let val_w = win_utils::to_wide_null(value_name);
    unsafe {
        let mut hkey: HKEY = null_mut();
        if RegOpenKeyExW(root, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) != ERROR_SUCCESS {
            return None;
        }
        let mut kind: u32 = 0;
        let mut size: u32 = 0;
        let rc = RegQueryValueExW(hkey, val_w.as_ptr(), null(), &mut kind, null_mut(), &mut size);
        let mut out = None;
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
                let s = win_utils::from_wide_null(&buf);
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    out = Some(trimmed.to_string());
                }
            }
        }
        RegCloseKey(hkey);
        out
    }
}

#[cfg(windows)]
fn parallel_map_capped<T, R, F>(items: &[T], max_threads: usize, f: &F) -> Vec<R>
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> R + Sync,
{
    if items.is_empty() {
        return Vec::new();
    }
    let threads = max_threads.max(1).min(items.len());
    if threads <= 1 {
        return items.iter().map(f).collect();
    }
    let chunk_size = items.len().div_ceil(threads);
    let mut results = Vec::with_capacity(items.len());
    std::thread::scope(|s| {
        let handles: Vec<_> = items
            .chunks(chunk_size)
            .map(|chunk| s.spawn(move || chunk.iter().map(f).collect::<Vec<_>>()))
            .collect();
        for handle in handles {
            if let Ok(mut part) = handle.join() {
                results.append(&mut part);
            }
        }
    });
    results
}

#[cfg(windows)]
fn scan_steam(out: &mut Vec<InstalledGame>) {
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

    let steam_root = reg_read_sz(HKEY_CURRENT_USER, r"Software\Valve\Steam", "SteamPath")
        .or_else(|| {
            reg_read_sz(
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\WOW6432Node\Valve\Steam",
                "InstallPath",
            )
        });
    let Some(steam_root) = steam_root else {
        return;
    };
    let root_path = PathBuf::from(steam_root.replace('/', "\\"));
    let mut libs = vec![root_path.clone()];
    let vdf_path = root_path.join("steamapps").join("libraryfolders.vdf");
    if let Ok(vdf) = fs::read_to_string(vdf_path) {
        for p in parse_steam_library_paths(&vdf) {
            let pb = PathBuf::from(p);
            if !libs
                .iter()
                .any(|x| x.to_string_lossy().eq_ignore_ascii_case(&pb.to_string_lossy()))
            {
                libs.push(pb);
            }
        }
    }

    let mut manifests: Vec<(u32, String, String, PathBuf)> = Vec::new();
    for lib in libs {
        let steamapps = lib.join("steamapps");
        let Ok(rd) = fs::read_dir(&steamapps) else {
            continue;
        };
        for entry in rd.flatten() {
            let fname = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if !(fname.starts_with("appmanifest_") && fname.ends_with(".acf")) {
                continue;
            }
            let Ok(content) = fs::read_to_string(entry.path()) else {
                continue;
            };
            let Some((appid, name, installdir)) = parse_steam_manifest(&content) else {
                continue;
            };
            if is_excluded_steam_app(appid, &name) {
                continue;
            }
            let game_dir = steamapps.join("common").join(&installdir);
            manifests.push((appid, name, installdir, game_dir));
        }
    }

    let games = parallel_map_capped(&manifests, 6, &|(appid, name, installdir, game_dir)| {
        let exe_path = pick_best_game_exe(game_dir, name);
        let exe_name = exe_path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| format!("{}.exe", installdir.trim()));
        if detect::is_game_launcher_or_non_game(&exe_name) {
            return None;
        }
        let uninstall_key =
            format!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Steam App {appid}");
        let icon_from_reg = reg_read_sz(HKEY_LOCAL_MACHINE, &uninstall_key, "DisplayIcon")
            .or_else(|| reg_read_sz(HKEY_CURRENT_USER, &uninstall_key, "DisplayIcon"));
        let exe_path_str = exe_path.as_ref().map(|p| p.to_string_lossy().into_owned());
        let icon_source = icon_from_reg.or_else(|| exe_path_str.clone());
        Some(InstalledGame {
            name: name.clone(),
            exe_norm: safety::normalize_process_name(&exe_name),
            exe_name,
            exe_path: exe_path_str,
            icon_source,
            source: "Steam",
        })
    });
    out.extend(games.into_iter().flatten());
}

#[cfg(windows)]
fn scan_epic(out: &mut Vec<InstalledGame>) {
    let Some(prog_data) = std::env::var_os("ProgramData") else {
        return;
    };
    let manifests_dir = PathBuf::from(prog_data)
        .join("Epic")
        .join("EpicGamesLauncher")
        .join("Data")
        .join("Manifests");
    let Ok(rd) = fs::read_dir(manifests_dir) else {
        return;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        if path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| !e.eq_ignore_ascii_case("item"))
            .unwrap_or(true)
        {
            continue;
        }
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        let Some((name, install_loc, launch_exe)) = parse_epic_manifest(&content) else {
            continue;
        };
        let loc_path = PathBuf::from(&install_loc);
        let candidate = if !launch_exe.is_empty() {
            let joined = loc_path.join(&launch_exe);
            if joined.exists() && !is_ignored_exe_name(&joined.file_name().unwrap_or_default().to_string_lossy()) {
                Some(joined)
            } else {
                pick_best_game_exe(&loc_path, &name)
            }
        } else {
            pick_best_game_exe(&loc_path, &name)
        };
        let Some(exe_pb) = candidate else {
            continue;
        };
        let exe_name = exe_pb
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if exe_name.is_empty() || detect::is_game_launcher_or_non_game(&exe_name) {
            continue;
        }
        let exe_str = exe_pb.to_string_lossy().into_owned();
        out.push(InstalledGame {
            name,
            exe_norm: safety::normalize_process_name(&exe_name),
            exe_name,
            exe_path: Some(exe_str.clone()),
            icon_source: Some(exe_str),
            source: "Epic",
        });
    }
}

#[cfg(windows)]
fn scan_riot(out: &mut Vec<InstalledGame>) {
    let Some(prog_data) = std::env::var_os("ProgramData") else {
        return;
    };
    let riot_dir = PathBuf::from(&prog_data).join("Riot Games");
    let installs_path = riot_dir.join("RiotClientInstalls.json");
    let Ok(content) = fs::read_to_string(installs_path) else {
        return;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&content) else {
        return;
    };
    let Some(assoc) = val.get("associated_client").and_then(|v| v.as_object()) else {
        return;
    };
    for raw_dir in assoc.keys() {
        let dir = PathBuf::from(raw_dir.replace('/', "\\"));
        let low = raw_dir.to_ascii_lowercase();
        if low.contains("valorant") {
            let exe = dir
                .join("ShooterGame")
                .join("Binaries")
                .join("Win64")
                .join("VALORANT-Win64-Shipping.exe");
            let ico = riot_dir
                .join("Metadata")
                .join("valorant.live")
                .join("valorant.live.ico");
            let exe_str = exe.exists().then(|| exe.to_string_lossy().into_owned());
            let icon_source = if ico.exists() {
                Some(ico.to_string_lossy().into_owned())
            } else {
                exe_str.clone()
            };
            out.push(InstalledGame {
                name: "VALORANT".to_string(),
                exe_name: "VALORANT-Win64-Shipping.exe".to_string(),
                exe_norm: "valorant-win64-shipping".to_string(),
                exe_path: exe_str,
                icon_source,
                source: "Riot",
            });
        } else if low.contains("league of legends") {
            let exe = dir.join("Game").join("League of Legends.exe");
            let ico = riot_dir
                .join("Metadata")
                .join("league_of_legends.live")
                .join("league_of_legends.live.ico");
            let exe_str = exe.exists().then(|| exe.to_string_lossy().into_owned());
            let icon_source = if ico.exists() {
                Some(ico.to_string_lossy().into_owned())
            } else {
                exe_str.clone()
            };
            out.push(InstalledGame {
                name: "League of Legends".to_string(),
                exe_name: "League of Legends.exe".to_string(),
                exe_norm: "league of legends".to_string(),
                exe_path: exe_str,
                icon_source,
                source: "Riot",
            });
        }
    }
}

#[cfg(windows)]
fn scan_minecraft_and_roblox(out: &mut Vec<InstalledGame>) {
    // Minecraft Java
    if let Some(appdata) = std::env::var_os("APPDATA") {
        let mc_dir = PathBuf::from(appdata).join(".minecraft");
        if mc_dir.is_dir() {
            let launcher_candidates = [
                std::env::var_os("ProgramFiles(x86)")
                    .map(|p| PathBuf::from(p).join("Minecraft Launcher").join("Minecraft.exe")),
                std::env::var_os("ProgramFiles")
                    .map(|p| PathBuf::from(p).join("Minecraft Launcher").join("Minecraft.exe")),
                std::env::var_os("LOCALAPPDATA").map(|p| {
                    PathBuf::from(p)
                        .join("Microsoft")
                        .join("WindowsApps")
                        .join("Minecraft.exe")
                }),
            ];
            let icon_src = launcher_candidates
                .into_iter()
                .flatten()
                .find(|p| p.exists())
                .map(|p| p.to_string_lossy().into_owned());
            out.push(InstalledGame {
                name: "Minecraft (Java)".to_string(),
                exe_name: "javaw.exe".to_string(),
                exe_norm: "javaw".to_string(),
                exe_path: icon_src.clone(),
                icon_source: icon_src,
                source: "Minecraft",
            });
        }
    }

    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        let local_pb = PathBuf::from(local);
        // Minecraft Bedrock
        let bedrock = local_pb
            .join("Packages")
            .join("Microsoft.MinecraftUWP_8wekyb3d8bbwe");
        if bedrock.is_dir() {
            out.push(InstalledGame {
                name: "Minecraft (Bedrock)".to_string(),
                exe_name: "Minecraft.Windows.exe".to_string(),
                exe_norm: "minecraft.windows".to_string(),
                exe_path: None,
                icon_source: None,
                source: "Minecraft",
            });
        }

        // Minecraft Dungeons standalone
        let dungeons = local_pb
            .join("Mojang")
            .join("products")
            .join("dungeons")
            .join("dungeons")
            .join("Dungeons")
            .join("Binaries")
            .join("Win64")
            .join("Dungeons-Win64-Shipping.exe");
        if dungeons.exists() {
            let s = dungeons.to_string_lossy().into_owned();
            out.push(InstalledGame {
                name: "Minecraft Dungeons".to_string(),
                exe_name: "Dungeons-Win64-Shipping.exe".to_string(),
                exe_norm: "dungeons-win64-shipping".to_string(),
                exe_path: Some(s.clone()),
                icon_source: Some(s),
                source: "Minecraft",
            });
        }

        // Roblox
        let roblox_versions = local_pb.join("Roblox").join("Versions");
        if let Ok(rd) = fs::read_dir(roblox_versions) {
            let mut newest: Option<(std::time::SystemTime, PathBuf)> = None;
            for entry in rd.flatten() {
                let exe = entry.path().join("RobloxPlayerBeta.exe");
                if !exe.exists() {
                    continue;
                }
                let mtime = entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .unwrap_or(std::time::UNIX_EPOCH);
                if newest.as_ref().map(|(t, _)| mtime > *t).unwrap_or(true) {
                    newest = Some((mtime, exe));
                }
            }
            if let Some((_, exe_pb)) = newest {
                let s = exe_pb.to_string_lossy().into_owned();
                out.push(InstalledGame {
                    name: "Roblox".to_string(),
                    exe_name: "RobloxPlayerBeta.exe".to_string(),
                    exe_norm: "robloxplayerbeta".to_string(),
                    exe_path: Some(s.clone()),
                    icon_source: Some(s),
                    source: "Roblox",
                });
            }
        }
    }
}

#[cfg(windows)]
fn scan_generic_store_folders(out: &mut Vec<InstalledGame>) {
    let roots: Vec<(PathBuf, &'static str)> = vec![
        (PathBuf::from(r"C:\XboxGames"), "Xbox"),
        (PathBuf::from(r"D:\XboxGames"), "Xbox"),
        (PathBuf::from(r"E:\XboxGames"), "Xbox"),
        (
            PathBuf::from(r"C:\Program Files (x86)\Ubisoft\Ubisoft Game Launcher\games"),
            "Ubisoft",
        ),
        (PathBuf::from(r"C:\Program Files\EA Games"), "EA"),
        (PathBuf::from(r"C:\Program Files (x86)\GOG Galaxy\Games"), "GOG"),
    ];
    let mut dirs: Vec<(PathBuf, String, &'static str)> = Vec::new();
    for (root, source) in roots {
        let Ok(rd) = fs::read_dir(&root) else {
            continue;
        };
        for entry in rd.flatten() {
            let game_dir = entry.path();
            if !game_dir.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.trim().is_empty() {
                continue;
            }
            dirs.push((game_dir, name, source));
        }
    }

    let games = parallel_map_capped(&dirs, 6, &|(game_dir, name, source)| {
        let exe_pb = pick_best_game_exe(game_dir, name)?;
        let exe_name = exe_pb
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if exe_name.is_empty() || detect::is_game_launcher_or_non_game(&exe_name) {
            return None;
        }
        let s = exe_pb.to_string_lossy().into_owned();
        Some(InstalledGame {
            name: name.clone(),
            exe_norm: safety::normalize_process_name(&exe_name),
            exe_name,
            exe_path: Some(s.clone()),
            icon_source: Some(s),
            source,
        })
    });
    out.extend(games.into_iter().flatten());
}

/// Scanne tous les jeux installés localement (dédupliqués et triés alphabétiquement).
#[cfg(windows)]
pub fn scan_installed_games() -> Vec<InstalledGame> {
    let mut raw = Vec::new();
    let (steam, epic, riot, mc_roblox, generic) = std::thread::scope(|s| {
        let h_steam = s.spawn(|| {
            let mut v = Vec::new();
            scan_steam(&mut v);
            v
        });
        let h_epic = s.spawn(|| {
            let mut v = Vec::new();
            scan_epic(&mut v);
            v
        });
        let h_riot = s.spawn(|| {
            let mut v = Vec::new();
            scan_riot(&mut v);
            v
        });
        let h_mc = s.spawn(|| {
            let mut v = Vec::new();
            scan_minecraft_and_roblox(&mut v);
            v
        });
        let h_generic = s.spawn(|| {
            let mut v = Vec::new();
            scan_generic_store_folders(&mut v);
            v
        });
        (
            h_steam.join().unwrap_or_default(),
            h_epic.join().unwrap_or_default(),
            h_riot.join().unwrap_or_default(),
            h_mc.join().unwrap_or_default(),
            h_generic.join().unwrap_or_default(),
        )
    });
    raw.extend(steam);
    raw.extend(epic);
    raw.extend(riot);
    raw.extend(mc_roblox);
    raw.extend(generic);

    let mut dedup: HashMap<String, InstalledGame> = HashMap::new();
    for g in raw {
        if g.exe_norm.is_empty() {
            continue;
        }
        dedup
            .entry(g.exe_norm.clone())
            .and_modify(|existing| {
                if existing.icon_source.is_none() && g.icon_source.is_some() {
                    existing.icon_source = g.icon_source.clone();
                }
                if existing.exe_path.is_none() && g.exe_path.is_some() {
                    existing.exe_path = g.exe_path.clone();
                }
            })
            .or_insert(g);
    }

    let mut list: Vec<InstalledGame> = dedup.into_values().collect();
    list.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
    });
    list
}

#[cfg(not(windows))]
pub fn scan_installed_games() -> Vec<InstalledGame> {
    Vec::new()
}

/// Parse `"C:\path\file.ico,0"` ou `"C:\path\game.exe"` en `(chemin, index_icone)`.
pub fn parse_icon_spec(spec: &str) -> (String, i32) {
    let trimmed = spec.trim().trim_matches('"').trim();
    if let Some((path, idx_str)) = trimmed.rsplit_once(',') {
        if let Ok(idx) = idx_str.trim().parse::<i32>() {
            return (path.trim().trim_matches('"').to_string(), idx);
        }
    }
    (trimmed.to_string(), 0)
}

/// Extrait l'icône Windows 32×32 en pixels RGBA non-prémultipliés (4 096 octets).
/// Reconstruit proprement le canal alpha des icônes 24-bit masquées via rendu noir + blanc.
#[cfg(windows)]
pub fn extract_icon_rgba_32(icon_source: &str) -> Option<Vec<u8>> {
    use crate::win_utils::to_wide_null;
    use std::ffi::c_void;
    use std::ptr::null_mut;
    use windows_sys::Win32::Graphics::Gdi::{
        CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, GetDC, ReleaseDC,
        SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS,
    };
    use windows_sys::Win32::UI::Shell::{ExtractIconExW, SHGetFileInfoW, SHFILEINFOW, SHGFI_ICON};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        DestroyIcon, DrawIconEx, LoadImageW, DI_NORMAL, HICON, IMAGE_ICON, LR_LOADFROMFILE,
    };

    const SIZE: usize = 32;
    const PIXELS: usize = SIZE * SIZE;
    const BYTES: usize = PIXELS * 4;

    let (clean_path, icon_index) = parse_icon_spec(icon_source);
    if clean_path.is_empty() || !Path::new(&clean_path).exists() {
        return None;
    }
    let path_w = to_wide_null(&clean_path);
    let is_ico = clean_path.to_ascii_lowercase().ends_with(".ico");

    unsafe {
        let mut hicon: HICON = if is_ico {
            LoadImageW(
                null_mut(),
                path_w.as_ptr(),
                IMAGE_ICON,
                SIZE as i32,
                SIZE as i32,
                LR_LOADFROMFILE,
            ) as HICON
        } else {
            let mut large: HICON = null_mut();
            let extracted = ExtractIconExW(path_w.as_ptr(), icon_index, &mut large, null_mut(), 1);
            if extracted > 0 && !large.is_null() {
                large
            } else {
                null_mut()
            }
        };

        if hicon.is_null() {
            let mut sfi: SHFILEINFOW = std::mem::zeroed();
            let ok = SHGetFileInfoW(
                path_w.as_ptr(),
                0,
                &mut sfi,
                std::mem::size_of::<SHFILEINFOW>() as u32,
                SHGFI_ICON,
            );
            if ok != 0 && !sfi.hIcon.is_null() {
                hicon = sfi.hIcon;
            }
        }
        if hicon.is_null() {
            return None;
        }

        let screen_dc = GetDC(null_mut());
        let mem_dc = CreateCompatibleDC(screen_dc);
        let mut bmi: BITMAPINFO = std::mem::zeroed();
        bmi.bmiHeader = BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: SIZE as i32,
            biHeight: -(SIZE as i32), // top-down
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            ..std::mem::zeroed()
        };

        let render_on_bg = |bg_byte: u8| -> Option<Vec<u8>> {
            let mut bits: *mut c_void = null_mut();
            let hbmp = CreateDIBSection(mem_dc, &bmi, DIB_RGB_COLORS, &mut bits, null_mut(), 0);
            if hbmp.is_null() || bits.is_null() {
                if !hbmp.is_null() {
                    DeleteObject(hbmp);
                }
                return None;
            }
            let dst = std::slice::from_raw_parts_mut(bits as *mut u8, BYTES);
            dst.fill(bg_byte);
            let old = SelectObject(mem_dc, hbmp);
            DrawIconEx(
                mem_dc,
                0,
                0,
                hicon,
                SIZE as i32,
                SIZE as i32,
                0,
                null_mut(),
                DI_NORMAL,
            );
            let captured = dst.to_vec();
            SelectObject(mem_dc, old);
            DeleteObject(hbmp);
            Some(captured)
        };

        let on_black = render_on_bg(0x00);
        let on_white = render_on_bg(0xFF);

        DeleteDC(mem_dc);
        ReleaseDC(null_mut(), screen_dc);
        DestroyIcon(hicon);

        let (black, white) = (on_black?, on_white?);
        let has_real_alpha = black.chunks_exact(4).any(|px| px[3] != 0);
        let mut rgba = vec![0u8; BYTES];

        if has_real_alpha {
            for (i, px) in black.chunks_exact(4).enumerate() {
                let (b, g, r, a) = (px[0], px[1], px[2], px[3]);
                let out = &mut rgba[i * 4..i * 4 + 4];
                if a == 0 {
                    out.copy_from_slice(&[0, 0, 0, 0]);
                } else {
                    out[0] = r;
                    out[1] = g;
                    out[2] = b;
                    out[3] = a;
                }
            }
        } else {
            for i in 0..PIXELS {
                let bp = &black[i * 4..i * 4 + 4];
                let wp = &white[i * 4..i * 4 + 4];
                let diff = ((wp[2] as i32 - bp[2] as i32)
                    + (wp[1] as i32 - bp[1] as i32)
                    + (wp[0] as i32 - bp[0] as i32))
                    / 3;
                let a = (255 - diff).clamp(0, 255) as u8;
                let out = &mut rgba[i * 4..i * 4 + 4];
                if a == 0 {
                    out.copy_from_slice(&[0, 0, 0, 0]);
                } else {
                    out[0] = ((bp[2] as u32 * 255) / a as u32).min(255) as u8;
                    out[1] = ((bp[1] as u32 * 255) / a as u32).min(255) as u8;
                    out[2] = ((bp[0] as u32 * 255) / a as u32).min(255) as u8;
                    out[3] = a;
                }
            }
        }
        Some(rgba)
    }
}

#[cfg(not(windows))]
pub fn extract_icon_rgba_32(_icon_source: &str) -> Option<Vec<u8>> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_steam_vdf_and_acf_manifests() {
        let vdf = r#"
"libraryfolders"
{
    "0"
    {
        "path"		"C:\\Program Files (x86)\\Steam"
    }
    "1"
    {
        "path"		"D:\\SteamLibrary"
    }
}
"#;
        let libs = parse_steam_library_paths(vdf);
        assert_eq!(
            libs,
            vec![
                r"C:\Program Files (x86)\Steam".to_string(),
                r"D:\SteamLibrary".to_string()
            ]
        );

        let acf = r#"
"AppState"
{
    "appid"		"526870"
    "name"		"Satisfactory"
    "installdir"		"Satisfactory"
}
"#;
        assert_eq!(
            parse_steam_manifest(acf),
            Some((
                526870,
                "Satisfactory".to_string(),
                "Satisfactory".to_string()
            ))
        );
    }

    #[test]
    fn excludes_steam_tools_and_redistributables() {
        assert!(is_excluded_steam_app(228980, "Steamworks Common Redistributables"));
        assert!(is_excluded_steam_app(431960, "Wallpaper Engine"));
        assert!(is_excluded_steam_app(993090, "Lossless Scaling"));
        assert!(is_excluded_steam_app(1812620, "DSX"));
        assert!(is_excluded_steam_app(999999, "Proton Experimental"));
        assert!(!is_excluded_steam_app(526870, "Satisfactory"));
        assert!(!is_excluded_steam_app(1912410, "Minecraft Dungeons II"));
    }

    #[test]
    fn parses_epic_manifest_and_skips_incomplete() {
        let valid = r#"{
            "DisplayName": "Fortnite",
            "InstallLocation": "C:\\Program Files\\Epic Games\\Fortnite",
            "LaunchExecutable": "FortniteGame/Binaries/Win64/FortniteClient-Win64-Shipping.exe",
            "bIsIncompleteInstall": false
        }"#;
        assert_eq!(
            parse_epic_manifest(valid),
            Some((
                "Fortnite".to_string(),
                r"C:\Program Files\Epic Games\Fortnite".to_string(),
                "FortniteGame/Binaries/Win64/FortniteClient-Win64-Shipping.exe".to_string(),
            ))
        );
        let incomplete = r#"{
            "DisplayName": "Demo",
            "InstallLocation": "C:\\Games\\Demo",
            "bIsIncompleteInstall": true
        }"#;
        assert!(parse_epic_manifest(incomplete).is_none());
    }

    #[test]
    fn parses_icon_spec_with_index_and_quotes() {
        assert_eq!(
            parse_icon_spec(r#""C:\Games\foo.exe",0"#),
            (r"C:\Games\foo.exe".to_string(), 0)
        );
        assert_eq!(
            parse_icon_spec(r"C:\Games\bar.ico"),
            (r"C:\Games\bar.ico".to_string(), 0)
        );
    }
}
