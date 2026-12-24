//! Description lisible en français et classification « défauts strictement sûrs » des règles
//! `Winapp2.ini` / `Winsys.ini` / `Winsys2.ini`.

use crate::disk_cleaner::parser::{resolve_category, CleanerEntry, FileKeyEntry};

/// Résumé humain en français et verdict de sécurité par défaut d'une règle de nettoyage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryDescription {
    /// Synthèse concise affichée directement sous le nom de la règle.
    pub summary_fr: String,
    /// `true` uniquement si la règle ne supprime que des déchets manifestement jetables
    /// (fichiers temporaires, logs, rapports de crash, caches web purs).
    pub safe_default: bool,
    /// Explication concise lorsque `safe_default == false`.
    pub caution_reason: Option<String>,
    /// Jusqu'à 5 cibles concrètes (chemins/motifs/clés registre) pour l'info-bulle.
    pub target_preview: Vec<String>,
}

const MAX_PREVIEW_TARGETS: usize = 5;
const MAX_TARGET_LEN: usize = 76;
const MAX_SUMMARY_LABELS: usize = 4;

fn is_log_only_token(token: &str) -> bool {
    let t = token.trim().to_ascii_lowercase();
    matches!(
        t.as_str(),
        "*.log"
            | "*.log*"
            | "*.log.txt"
            | "*.etl"
            | "*.etl*"
            | "log"
            | "log.old"
            | "debug.log"
            | "*.dmp"
            | "*netlog.txt"
            | "*r3dlog.txt"
            | "*.odl"
            | "*.txt.log"
    )
}

/// Retourne `true` si la `FileKey` ne cible strictement que des fichiers journaux / traces / dumps.
pub fn is_log_only_filekey(fk: &FileKeyEntry) -> bool {
    let pat = fk.pattern.trim();
    if pat.is_empty() {
        return false;
    }
    let tokens: Vec<&str> = pat
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    !tokens.is_empty() && tokens.iter().all(|t| is_log_only_token(t))
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| haystack.contains(n))
}

fn push_unique(list: &mut Vec<&'static str>, label: &'static str) {
    if !list.contains(&label) {
        list.push(label);
    }
}

fn shorten_path_keep_tail(text: &str, max_chars: usize) -> String {
    let count = text.chars().count();
    if count <= max_chars {
        return text.to_string();
    }
    if max_chars <= 3 {
        return text.chars().take(max_chars).collect();
    }
    let tail: String = text
        .chars()
        .skip(count.saturating_sub(max_chars - 3))
        .collect();
    format!("...{tail}")
}

fn format_target_filekey(fk: &FileKeyEntry) -> String {
    let pat = fk.pattern.trim();
    let raw = if pat.is_empty() || pat == "*" || pat == "*.*" {
        fk.path.clone()
    } else {
        format!("{} ({pat})", fk.path)
    };
    shorten_path_keep_tail(&raw, MAX_TARGET_LEN)
}

fn build_target_preview(entry: &CleanerEntry) -> Vec<String> {
    let mut all: Vec<String> = Vec::new();
    let mut seen: Vec<String> = Vec::new();

    let mut push_unique_str = |s: String| {
        let key = s.to_ascii_lowercase();
        if !seen.contains(&key) {
            seen.push(key);
            all.push(s);
        }
    };

    if let Some(ref vc) = entry.volume_cache {
        push_unique_str(format!("COM VolumeCache: {vc}"));
    }
    for fk in &entry.file_keys {
        push_unique_str(format_target_filekey(fk));
    }
    for rk in &entry.reg_keys {
        let lbl = format!("REG: {}", rk.display_label());
        push_unique_str(shorten_path_keep_tail(&lbl, MAX_TARGET_LEN));
    }

    if all.len() <= MAX_PREVIEW_TARGETS {
        all
    } else {
        let remaining = all.len() - MAX_PREVIEW_TARGETS;
        all.truncate(MAX_PREVIEW_TARGETS);
        all.push(format!("+ {remaining} autre(s) cible(s)"));
        all
    }
}

fn describe_volume_cache(vc: &str) -> String {
    let low = vc.trim().to_ascii_lowercase();
    let mapped = match low.as_str() {
        "previous installations" => "ancienne installation Windows (Windows.old)",
        "temporary setup files" => "fichiers temporaires de mise à niveau Windows",
        "update cleanup" => "anciennes mises à jour Windows Update (WinSxS)",
        "device driver packages" => "anciennes versions de pilotes Windows",
        "windows upgrade log files" => "logs d'anciennes mises à niveau Windows",
        "upgrade discarded files" => "fichiers écartés lors d'une mise à niveau Windows",
        "language pack" => "ressources de langues et claviers inutilisés",
        "windows esd installation files" => "image locale ESD (Réinitialiser ce PC)",
        "windows defender" => "fichiers temporaires de Windows Defender",
        "feedback hub archive log files" => "logs archivés du Hub de commentaires",
        "diagnostic data viewer database files" => "base locale du visualiseur de diagnostics",
        "old chkdsk files" => "fragments récupérés par ChkDsk (FOUND.000)",
        "windows reset log files" => "logs de réinitialisation Windows",
        "temporary sync files" => "résidus de synchronisation (fichiers hors ligne)",
        "branchcache" => "cache réseau BranchCache (entreprise)",
        "recycle bin" => "Corbeille de tous les lecteurs",
        "temporary files" => "fichiers temporaires Windows",
        "thumbnail cache" => "cache des miniatures Windows",
        "internet cache files" => "cache Internet temporaire Windows",
        "d3d shader cache" => "cache de shaders DirectX (recompilation)",
        "delivery optimization files" => "cache Delivery Optimization (Windows Update)",
        "windows error reporting files" => "rapports d'erreurs Windows (WER)",
        "system error memory dump files" => "dumps mémoire système (BSOD)",
        "system error minidump files" => "minidumps d'erreurs Windows",
        "setup log files" => "logs d'installation Windows",
        "downloaded program files" => "contrôles / fichiers programmes téléchargés",
        _ => return format!("Handler Windows Disk Cleanup ({vc})"),
    };
    mapped.to_string()
}

/// Analyse le contenu réel d'une règle pour expliquer ce qu'elle nettoie en français
/// et déterminer si elle est strictement sûre à cocher par défaut.
pub fn describe_entry(entry: &CleanerEntry) -> EntryDescription {
    let name_low = entry.name.to_ascii_lowercase();
    let (cat_name, _) = resolve_category(entry);
    let cat_low = cat_name.to_ascii_lowercase();
    let target_preview = build_target_preview(entry);

    if let Some(ref vc) = entry.volume_cache {
        return EntryDescription {
            summary_fr: describe_volume_cache(vc),
            safe_default: false,
            caution_reason: Some("Nettoyage système Windows Disk Cleanup (optionnel)".to_string()),
            target_preview,
        };
    }

    // Détection fine des catégories de cibles (sensibles d'abord, jetables ensuite).
    let mut has_anticheat = contains_any(
        &name_low,
        &[
            "vanguard",
            "easyanticheat",
            "battleye",
            "faceit",
            "ricochet",
            "gameguard",
        ],
    );
    let mut has_unsaved_or_bin =
        contains_any(&name_low, &["recycle bin", "unsaved", "autosave"]);
    let mut has_cookies_or_auth = contains_any(
        &name_low,
        &[
            "cookie",
            "password",
            "credential",
            "autofill",
            "login",
            "session",
            "sync data",
        ],
    );
    let mut has_sync = contains_any(&name_low, &["sync data"]);
    let mut has_credentials = contains_any(&name_low, &["password", "credential", "autofill"]);
    let mut has_shaders = contains_any(
        &name_low,
        &["shader cache", "shadercache", "shader-cache"],
    );
    let mut has_downloads = false;
    let mut has_depot_or_packages = contains_any(&name_low, &["steam packages"]);
    let mut has_installers = contains_any(&name_low, &["installer", "update files"]);
    let mut has_cmd_history = contains_any(&name_low, &["powershell"]);
    let mut has_browsing_history = contains_any(&name_low, &["history", "recent"]);
    let mut has_favicons_or_thumbs =
        contains_any(&name_low, &["favicon", "bookmark", "thumbnail"]);
    let mut has_prefs_or_drm = contains_any(
        &name_low,
        &[
            "pinned",
            "autoplay",
            "default app",
            "progressive web",
            "web applications",
            "drm",
            "privacy sandbox",
            "shopping insights",
            "security & threat",
            "volume mixer",
            "window size",
            "window location",
            "theme colors",
            "folder view",
            "start menu",
            "taskbar",
            "lock screen",
            "notifications",
            "clipboard",
            "sticky notes",
            "photos",
            "spotify",
            "windows search",
            "windows settings",
            "windows snipping tool",
        ],
    );
    let mut has_event_logs = contains_any(&name_low, &["event logs"]);
    let mut has_dev_cache = cat_low == "developer tools"
        || name_low == "python"
        || contains_any(
            &name_low,
            &[
                "pip cache",
                "npm cache",
                "yarn cache",
                "pnpm",
                "cargo",
                "bun cache",
                "node-gyp",
                "nuget",
                "maven",
                "gradle",
                "composer",
                "typescript typings",
                "claude code",
            ],
        );

    let mut has_temp = contains_any(&name_low, &["temporary files", "temp"]);
    let mut has_crashes = contains_any(&name_low, &["crash", "dump"]);
    let mut has_logs = contains_any(&name_low, &["log", "logs"]);
    let mut has_web_cache = false;
    let mut has_app_cache = contains_any(&name_low, &["cache"]);
    let mut has_telemetry = contains_any(&name_low, &["telemetry"]);
    let mut has_history_or_msg = false;
    let mut has_steam_games_risk = false;

    for fk in &entry.file_keys {
        let path_low = fk.path.to_ascii_lowercase();
        let pat_low = fk.pattern.to_ascii_lowercase();
        let combined = format!("{path_low}|{pat_low}");
        let log_only = is_log_only_filekey(fk);

        if contains_any(
            &path_low,
            &[
                "vanguard",
                "easyanticheat",
                "battleye",
                "faceit",
                "ricochet",
                "gameguard",
            ],
        ) {
            has_anticheat = true;
        }

        if contains_any(
            &combined,
            &[
                "shadercache",
                "shader-cache",
                "shader cache",
                "d3dscache",
                "dxcache",
                "glcache",
                "nv_cache",
                "computecache",
                "vkcache",
            ],
        ) {
            has_shaders = true;
        }

        if contains_any(
            &combined,
            &[
                "steamapps\\downloading",
                "workshop\\downloads",
                "\\roblox\\downloads",
                "zoomdownload",
                "downloaded program",
            ],
        ) {
            has_downloads = true;
            if path_low.contains("steamapps\\downloading") {
                has_steam_games_risk = true;
            }
        }
        if contains_any(&combined, &["depotcache", "steam\\package"]) {
            has_depot_or_packages = true;
        }
        if contains_any(&combined, &["ota-artifacts"]) {
            has_installers = true;
        }
        if contains_any(
            &combined,
            &["\\pip\\cache", "\\npm-cache", "\\.cargo\\registry", "\\node-gyp"],
        ) {
            has_dev_cache = true;
        }

        if !log_only {
            if contains_any(
                &combined,
                &[
                    "recycle.bin",
                    "recycle bin",
                    "unsaved",
                    "autosave",
                    "screenclip",
                    "saved games",
                    "rollback",
                ],
            ) {
                has_unsaved_or_bin = true;
            }

            if contains_any(
                &combined,
                &[
                    "cookie",
                    "session storage",
                    "\\sessions",
                    "device bound sessions",
                    "trust tokens",
                    "credential",
                    "password",
                    "login data",
                    "logins",
                    "autofill",
                    "web data",
                    "sync data",
                    "local_sync_state",
                    "clientauthrememberlist",
                    "obs-browser",
                    "\\g hub\\network",
                    "local-files.bnk",
                    "context_player_state",
                    "vault",
                    "wallet",
                ],
            ) {
                has_cookies_or_auth = true;
                if contains_any(&combined, &["sync data", "local_sync_state"]) {
                    has_sync = true;
                }
                if contains_any(
                    &combined,
                    &["credential", "password", "login data", "logins", "autofill", "vault", "wallet"],
                ) {
                    has_credentials = true;
                }
            }

            if contains_any(&combined, &["command_history", "psreadline"]) {
                has_cmd_history = true;
            }
            if contains_any(
                &combined,
                &[
                    "navigationhistory",
                    "searchhistory",
                    "visited links",
                    "top sites",
                    "shortcuts*",
                    "history*",
                    "*.search-ms",
                ],
            ) {
                has_browsing_history = true;
            }
            if contains_any(&combined, &["favicons", "thumbnails"]) {
                has_favicons_or_thumbs = true;
            }
            if contains_any(
                &combined,
                &[
                    "playready",
                    "widevine",
                    "mediafoundationcdmstore",
                    "window-state.json",
                    "user.config",
                ],
            ) {
                has_prefs_or_drm = true;
            }
            if contains_any(&combined, &["music\\_database", "msgcache"]) {
                has_history_or_msg = true;
            }
            if contains_any(&combined, &["winevt\\logs"]) {
                has_event_logs = true;
            }
        }

        // Étiquettes descriptives (déchets jetables)
        if contains_any(&combined, &["temp", "\\tmp", "*.tmp", "tempstate", "squirreltemp"]) {
            has_temp = true;
        }
        if contains_any(
            &combined,
            &["crash", "dump", "crashpad", "*.dmp", "minidump", "\\wer"],
        ) {
            has_crashes = true;
        }
        if log_only
            || contains_any(
                &combined,
                &["\\logs", "debug.log", "*.log", "*.etl", "netlog", "r3dlog"],
            )
        {
            has_logs = true;
        }
        if contains_any(
            &combined,
            &[
                "htmlcache",
                "httpcache",
                "webcache",
                "browsercache",
                "cefcache",
                "webviewcache",
                "service worker",
                "gpucache",
                "code cache",
            ],
        ) {
            has_web_cache = true;
        }
        if contains_any(&combined, &["cache", "blob_storage", "\\ac"]) {
            has_app_cache = true;
        }
        if contains_any(
            &combined,
            &[
                "telemetry",
                "metrics",
                "datareporting",
                "analytics",
                "feedbacks",
                "breadcrumbs",
                "browsingtopics",
            ],
        ) {
            has_telemetry = true;
        }
    }

    // Verdict strict `safe_default` + `caution_reason` (ordre de priorité du plan).
    let (safe_default, caution_reason) = if entry.warning.is_some() {
        (
            false,
            Some("Avertissement Winapp2/Windows : risque d'effet de bord (voir détails)".to_string()),
        )
    } else if !entry.default_checked {
        (
            false,
            Some("Décoché par défaut dans Winapp2 (peut supprimer des données utiles)".to_string()),
        )
    } else if has_anticheat {
        (
            false,
            Some("Dossier lié à un anti-cheat — laissé décoché par précaution".to_string()),
        )
    } else if has_unsaved_or_bin {
        (
            false,
            Some(
                "Peut supprimer des fichiers non enregistrés, captures récentes, sauvegardes ou la Corbeille"
                    .to_string(),
            ),
        )
    } else if has_cookies_or_auth {
        (
            false,
            Some(
                "Contient cookies/sessions, identifiants ou synchronisation (peut vous déconnecter)"
                    .to_string(),
            ),
        )
    } else if has_shaders {
        (
            false,
            Some(
                "Cache de shaders compilés (sa suppression provoque recompilations et micro-saccades en jeu)"
                    .to_string(),
            ),
        )
    } else if has_downloads || has_depot_or_packages || has_installers || has_steam_games_risk {
        (
            false,
            Some(
                "Contient des téléchargements en cours, installeurs ou ressources/paquets à retélécharger"
                    .to_string(),
            ),
        )
    } else if has_cmd_history {
        (
            false,
            Some(
                "Contient l'historique de commandes/chat (ne touche pas vos mondes/fichiers)"
                    .to_string(),
            ),
        )
    } else if has_event_logs {
        (
            false,
            Some("Journaux d'événements Windows utiles au diagnostic".to_string()),
        )
    } else if has_browsing_history || has_favicons_or_thumbs || has_prefs_or_drm || has_history_or_msg
    {
        (
            false,
            Some("Contient historique, préférences, favoris, DRM ou paramètres utilisateur".to_string()),
        )
    } else if has_dev_cache {
        (
            false,
            Some(
                "Cache de paquets/outils développeur (évite de tout retélécharger ou recompiler)"
                    .to_string(),
            ),
        )
    } else if !entry.reg_keys.is_empty() {
        (
            false,
            Some(
                "Modifie des clés du registre Windows (préférences, historique ou télémétrie) — aucune clé registre n'est touchée par défaut"
                    .to_string(),
            ),
        )
    } else {
        (true, None)
    };

    // Construction du résumé français concis (étiquettes sensibles d'abord, max 4).
    let mut labels: Vec<&'static str> = Vec::new();
    if has_anticheat && has_logs && !has_cookies_or_auth && !has_shaders && !has_downloads {
        push_unique(&mut labels, "logs / traces (dossier anti-cheat)");
    }
    if has_unsaved_or_bin {
        if name_low.contains("recycle")
            || entry
                .file_keys
                .iter()
                .any(|fk| fk.path.to_ascii_lowercase().contains("recycle.bin"))
        {
            push_unique(&mut labels, "Corbeille ($Recycle.Bin)");
        } else {
            push_unique(&mut labels, "fichiers non enregistrés / captures");
        }
    }
    if has_cookies_or_auth {
        push_unique(&mut labels, "cookies / sessions");
    }
    if has_credentials {
        push_unique(&mut labels, "identifiants / saisie auto");
    }
    if has_sync {
        push_unique(&mut labels, "données de sync");
    }
    if has_shaders {
        push_unique(&mut labels, "cache shaders GPU/jeu");
    }
    if has_downloads {
        push_unique(&mut labels, "téléchargements / ressources");
    }
    if has_depot_or_packages {
        push_unique(&mut labels, "depotcache / paquets");
    }
    if has_installers {
        push_unique(&mut labels, "installeurs / mises à jour");
    }
    if has_cmd_history {
        push_unique(&mut labels, "historique commandes");
    }
    if has_browsing_history || has_history_or_msg {
        push_unique(&mut labels, "historique navigation / recherche");
    }
    if has_favicons_or_thumbs {
        push_unique(&mut labels, "favoris / icônes / miniatures");
    }
    if has_prefs_or_drm {
        push_unique(&mut labels, "préférences / DRM / applis web");
    }
    if has_dev_cache {
        push_unique(&mut labels, "cache paquets dev");
    }
    if has_event_logs {
        push_unique(&mut labels, "journaux événements Windows");
    }
    if has_temp {
        push_unique(&mut labels, "fichiers temporaires");
    }
    if has_crashes {
        push_unique(&mut labels, "rapports de crash / dumps");
    }
    if has_logs && !labels.contains(&"logs / traces (dossier anti-cheat)") {
        push_unique(&mut labels, "logs / traces");
    }
    if has_web_cache {
        push_unique(&mut labels, "cache web / HTTP");
    } else if has_app_cache {
        push_unique(&mut labels, "caches applicatifs");
    }
    if has_telemetry {
        push_unique(&mut labels, "télémétrie / métriques");
    }

    let truncated = labels.len() > MAX_SUMMARY_LABELS;
    if truncated {
        labels.truncate(MAX_SUMMARY_LABELS);
    }

    let mut summary_fr = if labels.is_empty() {
        format!(
            "fichiers applicatifs ({} cible(s))",
            entry.file_keys.len() + entry.reg_keys.len()
        )
    } else {
        let mut s = labels.join(", ");
        if truncated {
            s.push_str("…");
        }
        s
    };

    if !entry.reg_keys.is_empty() {
        let n = entry.reg_keys.len();
        if n == 1 {
            summary_fr.push_str(" + 1 clé registre");
        } else {
            summary_fr.push_str(&format!(" + {n} clés registre"));
        }
    }

    EntryDescription {
        summary_fr,
        safe_default,
        caution_reason,
        target_preview,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk_cleaner::parser::parse_winapp2;

    const WINAPP2_INI: &str = include_str!("../../rules/Winapp2.ini");
    const WINSYS_INI: &str = include_str!("../../rules/Winsys.ini");
    const WINSYS2_INI: &str = include_str!("../../rules/Winsys2.ini");

    fn find_entry<'a>(entries: &'a [CleanerEntry], name: &str) -> &'a CleanerEntry {
        entries
            .iter()
            .find(|e| e.name.eq_ignore_ascii_case(name))
            .unwrap_or_else(|| panic!("Règle introuvable : {name}"))
    }

    #[test]
    fn risky_real_winapp2_rules_are_unchecked_by_default() {
        let entries = parse_winapp2(WINAPP2_INI, "Winapp2.ini", false);
        let must_be_off = [
            "Steam",
            "Steam Games",
            "Steam Installers",
            "Steam Packages",
            "Minecraft",
            "Riot Client",
            "Riot Vanguard",
            "Roblox",
            "Microsoft Xbox",
            "NVIDIA Shader Cache",
            "Microsoft DirectX Shader Cache",
            "AMD",
            "Spotify",
            "Microsoft Office Unsaved Files",
            "Microsoft Outlook For Windows",
            "Windows Recycle Bin",
            "Windows PowerShell",
            "Windows Volume Mixer",
            "Windows Event Logs",
            "Windows Logs",
            "Windows Snipping Tool",
            "Google Chrome Web Browsing History",
            "Google Chrome Sync Data",
            "Google Chrome Bookmark Favicons",
            "OBS Studio",
            "Logitech G HUB",
            "npm Cache",
            "pip Cache",
            "Python",
            "Cargo Download Cache",
        ];

        for name in must_be_off {
            let entry = find_entry(&entries, name);
            let desc = describe_entry(entry);
            assert!(
                !desc.safe_default,
                "'{name}' aurait dû être décoché par défaut (summary: {})",
                desc.summary_fr
            );
            assert!(
                desc.caution_reason.is_some(),
                "'{name}' devrait avoir une caution_reason"
            );
            assert!(!desc.summary_fr.is_empty(), "'{name}' summary vide");
            assert!(
                !desc.target_preview.is_empty(),
                "'{name}' target_preview vide"
            );
        }
    }

    #[test]
    fn safe_real_winapp2_rules_stay_checked_by_default() {
        let entries = parse_winapp2(WINAPP2_INI, "Winapp2.ini", false);
        let must_be_on = [
            "Windows Temporary Files",
            "Epic Games Launcher",
            "League of Legends",
            "Valorant",
            "Google Chrome Caches",
            "Microsoft Edge Caches",
            "Brave Caches",
            "Discord",
            "Microsoft PowerToys",
            "Microsoft PowerToys Settings",
            "NordVPN",
        ];

        for name in must_be_on {
            let entry = find_entry(&entries, name);
            let desc = describe_entry(entry);
            assert!(
                desc.safe_default,
                "'{name}' aurait dû rester coché par défaut (caution: {:?}, summary: {})",
                desc.caution_reason, desc.summary_fr
            );
            assert!(desc.caution_reason.is_none());
            assert!(!desc.summary_fr.is_empty());
            assert!(!desc.target_preview.is_empty());
        }
    }

    #[test]
    fn specific_summaries_mention_expected_french_labels() {
        let entries = parse_winapp2(WINAPP2_INI, "Winapp2.ini", false);

        let riot = describe_entry(find_entry(&entries, "Riot Client"));
        assert!(riot.summary_fr.contains("cookies / sessions"), "{}", riot.summary_fr);

        let vanguard = describe_entry(find_entry(&entries, "Riot Vanguard"));
        assert!(vanguard.summary_fr.contains("anti-cheat"), "{}", vanguard.summary_fr);

        let steam_games = describe_entry(find_entry(&entries, "Steam Games"));
        assert!(steam_games.summary_fr.contains("cache shaders"), "{}", steam_games.summary_fr);
        assert!(steam_games.summary_fr.contains("téléchargements"), "{}", steam_games.summary_fr);

        let mc = describe_entry(find_entry(&entries, "Minecraft"));
        assert!(mc.summary_fr.contains("historique commandes"), "{}", mc.summary_fr);

        let bin = describe_entry(find_entry(&entries, "Windows Recycle Bin"));
        assert!(bin.summary_fr.contains("Corbeille"), "{}", bin.summary_fr);
    }

    #[test]
    fn winsys_volume_cache_handlers_are_unchecked_and_described_in_french() {
        let ws = parse_winapp2(WINSYS_INI, "Winsys.ini", false);
        let ws2 = parse_winapp2(WINSYS2_INI, "Winsys2.ini", false);
        assert!(!ws.is_empty());
        assert!(!ws2.is_empty());

        for entry in ws.into_iter().chain(ws2) {
            let desc = describe_entry(&entry);
            assert!(!desc.safe_default, "{}", entry.name);
            assert!(desc.caution_reason.is_some(), "{}", entry.name);
            assert!(!desc.summary_fr.is_empty(), "{}", entry.name);
            assert!(!desc.target_preview.is_empty(), "{}", entry.name);
        }
    }

    #[test]
    fn target_preview_truncates_and_caps_at_five_plus_remainder() {
        let sample = "\
[Many Targets *]
Detect=HKLM\\SOFTWARE
FileKey1=%LocalAppData%\\Very\\Long\\Nested\\Directory\\One\\Subfolder\\CacheData|*.tmp
FileKey2=%LocalAppData%\\App\\Dir2|*.log
FileKey3=%LocalAppData%\\App\\Dir3|*.log
FileKey4=%LocalAppData%\\App\\Dir4|*.log
FileKey5=%LocalAppData%\\App\\Dir5|*.log
FileKey6=%LocalAppData%\\App\\Dir6|*.log
FileKey7=%LocalAppData%\\App\\Dir7|*.log
";
        let entry = parse_winapp2(sample, "test", false).remove(0);
        let desc = describe_entry(&entry);
        assert_eq!(desc.target_preview.len(), 6);
        assert!(desc.target_preview[0].len() <= MAX_TARGET_LEN);
        assert_eq!(desc.target_preview[5], "+ 2 autre(s) cible(s)");
    }
}
