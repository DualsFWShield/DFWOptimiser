//! Moteur de conversation local **Chat Opti** capable d'exécuter des actions réelles,
//! d'analyser la télémétrie en direct et d'expliquer honnêtement ses limites.
//!
//! 100 % local (zéro cloud, zéro latence réseau), bilingue FR/EN, tolérant aux fautes
//! de frappe et tournures familières, avec garde-fous de sécurité (confirmation explicite
//! avant suppression disque / effacement d'historique / fermeture d'un compagnon, et refus
//! sur les processus critiques Windows ou les actions hors périmètre de DFWOptimizer).

use crate::analyzer::{AnalyzedApp, AppStopStatus};
use crate::auto_config::OptiPreset;
use crate::config::ResourceCategory;
use crate::gamer_check::GamerCheckStatus;
use crate::gui::controller::{UiSnapshot, UpdateStatus};
use crate::gui::opti::advisor::{compute_health_report, OptiActionBtn};
use crate::gui::opti::{OptiAction, OptiMood};
use crate::gui::view_model::{self, AppsSubTab, CleanSubTab, NavTab, SystemSubTab};
use crate::i18n::{tr, Lang};
use crate::metrics;
use crate::network::{DnsPreset, NetworkRoutingMode};
use crate::safety;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChatSender {
    User,
    Opti,
}

#[derive(Debug, Clone)]
pub struct OptiChatMessage {
    pub sender: ChatSender,
    pub text: String,
    pub executed_badge: Option<String>,
    pub actions: Vec<OptiActionBtn>,
}

#[derive(Debug, Clone)]
pub struct ChatReply {
    pub mood: OptiMood,
    pub text: String,
    pub executed_badge: Option<String>,
    pub auto_actions: Vec<OptiAction>,
    pub suggested_buttons: Vec<OptiActionBtn>,
}

pub fn welcome_message(snap: &UiSnapshot, lang: Lang) -> OptiChatMessage {
    let text = if lang == Lang::En {
        format!(
            "Hey! I'm Opti (local PC assistant, RAM at {}%). Ask me naturally — e.g. \"which app uses the most?\", \"kill useless apps\", \"which apps eat lots of RAM?\", \"protect OBS\", or \"set DNS to Cloudflare\". If DFWOptimizer can't do something, I'll tell you honestly!",
            snap.metrics.ram_load_percent
        )
    } else {
        format!(
            "Salut ! Je suis Opti (assistant PC 100 % local, RAM à {} %). Parle-moi naturellement : « quelle app consomme le plus ? », « vire les apps inutiles », « quelles apps bouffent ma RAM ? », « protège OBS » ou « passe le DNS sur Cloudflare ». Si DFWOptimizer ne peut pas faire une action, je te le dirai clairement !",
            snap.metrics.ram_load_percent
        )
    };
    OptiChatMessage {
        sender: ChatSender::Opti,
        text,
        executed_badge: None,
        actions: Vec::new(),
    }
}

pub fn starter_prompts(lang: Lang) -> [&'static str; 4] {
    if lang == Lang::En {
        [
            "Which app uses the most?",
            "Kill useless apps",
            "Clean my RAM",
            "Check my PC health",
        ]
    } else {
        [
            "Quelle app consomme le plus ?",
            "Vire les apps inutiles",
            "Nettoie ma RAM",
            "Fais le bilan de mon PC",
        ]
    }
}

// -------- Normalisation & matching tolérant aux fautes --------

fn normalize_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        let lower = ch.to_ascii_lowercase();
        let mapped = match lower {
            'à' | 'â' | 'ä' | 'á' | 'ã' | 'À' | 'Â' | 'Ä' | 'Á' | 'Ã' => 'a',
            'é' | 'è' | 'ê' | 'ë' | 'É' | 'È' | 'Ê' | 'Ë' => 'e',
            'î' | 'ï' | 'í' | 'ì' | 'Î' | 'Ï' | 'Í' | 'Ì' => 'i',
            'ô' | 'ö' | 'ó' | 'ò' | 'õ' | 'Ô' | 'Ö' | 'Ó' | 'Ò' | 'Õ' => 'o',
            'ù' | 'û' | 'ü' | 'ú' | 'Ù' | 'Û' | 'Ü' | 'Ú' => 'u',
            'ç' | 'Ç' => 'c',
            'œ' | 'Œ' => 'o',
            '’' | '`' => '\'',
            c if c.is_ascii_alphanumeric() || c == '\'' || c == '.' || c == '-' => c,
            _ => ' ',
        };
        out.push(mapped);
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn tokenize_words(norm: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    for raw_tok in norm.split([' ', '-']) {
        if raw_tok.is_empty() {
            continue;
        }
        // Coupe les élisions françaises fréquentes : qu'est, l'app, d'apps, j'ai, n'est...
        if let Some((prefix, rest)) = raw_tok.split_once('\'') {
            if matches!(prefix, "l" | "d" | "j" | "c" | "qu" | "n" | "s" | "m" | "t")
                && !rest.is_empty()
            {
                tokens.push(prefix.to_string());
                for sub in rest.split('\'') {
                    if !sub.is_empty() {
                        tokens.push(sub.to_string());
                    }
                }
                continue;
            }
        }
        let cleaned = raw_tok.trim_matches(|c: char| c == '\'' || c == '.');
        if !cleaned.is_empty() {
            tokens.push(normalize_abbreviation(cleaned).to_string());
        }
    }
    tokens
}

fn normalize_abbreviation(tok: &str) -> &str {
    match tok {
        "bcp" | "bcq" | "beaucou" | "bcp." => "beaucoup",
        "tjs" | "tjrs" => "toujours",
        "proco" => "cpu",
        "cg" => "gpu",
        "ordi" | "becane" => "pc",
        "svp" | "stp" => "please",
        "maj" => "update",
        "config" => "configuration",
        "params" => "parametres",
        "mem" => "memoire",
        "opti" => "opti",
        other => other,
    }
}

fn dedup_adjacent(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev: Option<char> = None;
    for ch in s.chars() {
        if prev != Some(ch) {
            out.push(ch);
            prev = Some(ch);
        }
    }
    out
}

fn damerau_levenshtein(a: &str, b: &str) -> usize {
    let ab: Vec<u8> = a.bytes().collect();
    let bb: Vec<u8> = b.bytes().collect();
    let n = ab.len();
    let m = bb.len();
    if n == 0 {
        return m;
    }
    if m == 0 {
        return n;
    }
    let mut dp = vec![vec![0usize; m + 1]; n + 1];
    for (i, row) in dp.iter_mut().enumerate().take(n + 1) {
        row[0] = i;
    }
    for (j, cell) in dp[0].iter_mut().enumerate().take(m + 1) {
        *cell = j;
    }
    for i in 1..=n {
        for j in 1..=m {
            let cost = usize::from(ab[i - 1] != bb[j - 1]);
            let mut val = (dp[i - 1][j] + 1)
                .min(dp[i][j - 1] + 1)
                .min(dp[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && ab[i - 1] == bb[j - 2] && ab[i - 2] == bb[j - 1] {
                val = val.min(dp[i - 2][j - 2] + 1);
            }
            dp[i][j] = val;
        }
    }
    dp[n][m]
}

fn token_matches_root(tok: &str, root: &str) -> bool {
    if tok == root {
        return true;
    }
    if root.len() <= 3 {
        return false;
    }
    if tok.starts_with(root) {
        return true;
    }
    if root.len() == 4 {
        return false;
    }
    let dt = dedup_adjacent(tok);
    let dr = dedup_adjacent(root);
    if dt == dr || dt.starts_with(&dr) {
        return true;
    }
    if dr.len() < 5 {
        return false;
    }
    let dt_stem = dt.trim_end_matches('s');
    let dr_stem = dr.trim_end_matches('s');
    if dt_stem == dr_stem {
        return true;
    }
    // Évite les faux positifs comme "overwolf" vs "overclock" (diff >= 3)
    let diff = dt_stem.len().abs_diff(dr_stem.len());
    if diff > 2 {
        return false;
    }
    if dt_stem.len() >= 5 && damerau_levenshtein(dt_stem, dr_stem) <= 1 {
        return true;
    }
    // Tolère un suffixe conjugué (ex. "connsommes" -> "consome" vs "consomm")
    if dt_stem.len() > dr_stem.len() {
        let prefix = &dt_stem[..dr_stem.len().min(dt_stem.len())];
        if damerau_levenshtein(prefix, dr_stem) <= 1 {
            return true;
        }
    }
    false
}

fn has_any(text: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| text.contains(n))
}

fn has_word(tokens: &[String], words: &[&str]) -> bool {
    tokens.iter().any(|tok| words.contains(&tok.as_str()))
}

fn matches_any(norm: &str, tokens: &[String], phrases: &[&str], roots: &[&str]) -> bool {
    if phrases.iter().any(|p| norm.contains(p)) {
        return true;
    }
    roots
        .iter()
        .any(|r| tokens.iter().any(|t| token_matches_root(t, r)))
}

fn is_kill_imperative(norm: &str, tokens: &[String]) -> bool {
    matches_any(
        norm,
        tokens,
        &[
            "fais le menage",
            "faire le menage",
            "grand menage",
            "debarrasse moi",
            "debarrasse-toi",
            "enleve tout",
            "vire tout",
            "tue tout",
            "ferme tout",
            "stoppe tout",
            "coupe tout",
            "degage tout",
            "clean up",
            "shut down",
            "get rid",
            "kill all",
            "close all",
            "arm all",
        ],
        &[
            "vire",
            "virer",
            "tue",
            "tuer",
            "degage",
            "degager",
            "bute",
            "buter",
            "ferme",
            "fermer",
            "stoppe",
            "stopper",
            "arrete",
            "arreter",
            "enleve",
            "enlever",
            "supprime",
            "supprimer",
            "ejecte",
            "menage",
            "kill",
            "close",
            "nuke",
            "terminate",
            "purge",
            "arme",
            "armer",
            "arm",
            "coupe",
            "couper",
        ],
    )
}

fn is_question_or_inspection(has_qmark: bool, norm: &str, tokens: &[String]) -> bool {
    has_qmark
        || matches_any(
            norm,
            tokens,
            &[
                "qu est ce",
                "qu'est ce",
                "qu'est-ce",
                "qu a ",
                "qu'a ",
                "c est quoi",
                "c'est quoi",
                "est ce que",
                "est-ce que",
                "dis moi",
                "dis-moi",
                "montre moi",
                "montre-moi",
                "le plus",
                "la plus",
                "les plus",
                "what is",
                "what are",
                "which app",
                "which apps",
                "who is",
                "how much",
                "how many",
                "tell me",
                "show me",
                "top ",
            ],
            &[
                "quel",
                "quelle",
                "quels",
                "quelles",
                "quoi",
                "qui",
                "combien",
                "liste",
                "classement",
                "montre",
                "affiche",
                "what",
                "which",
                "who",
                "list",
                "ranking",
                "show",
                "top",
                "beaucoup",
                "gourmand",
                "gourmande",
                "gourmandes",
                "lourd",
                "lourde",
                "lourdes",
                "tourne",
                "tournent",
                "ouvert",
                "ouverte",
                "ouvertes",
                "running",
                "heaviest",
                "highest",
                "most",
            ],
        )
}

fn is_consumption_verb(norm: &str, tokens: &[String]) -> bool {
    matches_any(
        norm,
        tokens,
        &["prend toute", "prend beaucoup", "tire sur", "plombe"],
        &[
            "consomme",
            "consomment",
            "bouffe",
            "bouffent",
            "mange",
            "mangent",
            "suce",
            "sucent",
            "utilise",
            "utilisent",
            "pese",
            "ralentit",
            "ralentissent",
            "eating",
            "using",
            "uses",
            "draining",
            "hogging",
            "consuming",
        ],
    )
}

// -------- Alias d'applications & jeux --------

const KNOWN_APP_ALIASES: &[(&str, &str)] = &[
    ("valorant tracker", "Valorant Tracker.exe"),
    ("wallpaper engine", "wallpaper64.exe"),
    ("google chrome", "chrome.exe"),
    ("vs code", "Code.exe"),
    ("discord", "Discord.exe"),
    ("spotify", "Spotify.exe"),
    ("obs64", "obs64.exe"),
    ("obs", "obs64.exe"),
    ("chrome", "chrome.exe"),
    ("brave", "brave.exe"),
    ("firefox", "firefox.exe"),
    ("msedge", "msedge.exe"),
    ("edge", "msedge.exe"),
    ("opera", "opera.exe"),
    ("vivaldi", "vivaldi.exe"),
    ("blitz", "Blitz.exe"),
    ("overwolf", "Overwolf.exe"),
    ("medal", "Medal.exe"),
    ("steam", "steam.exe"),
    ("wallpaper", "wallpaper64.exe"),
    ("onedrive", "OneDrive.exe"),
    ("vscode", "Code.exe"),
    ("cursor", "Cursor.exe"),
    ("widgets", "Widgets.exe"),
    ("teams", "ms-teams.exe"),
    ("slack", "slack.exe"),
    ("telegram", "Telegram.exe"),
    ("vlc", "vlc.exe"),
    ("rustdesk", "RustDesk.exe"),
    ("epic", "EpicGamesLauncher.exe"),
    ("explorer", "explorer.exe"),
    ("notion", "Notion.exe"),
    ("whatsapp", "WhatsApp.exe"),
    ("twitch", "Twitch.exe"),
];

const KNOWN_GAME_ALIASES: &[(&str, &str)] = &[
    ("league of legends", "League of Legends.exe"),
    ("counter strike", "cs2.exe"),
    ("rocket league", "RocketLeague.exe"),
    ("valorant", "VALORANT-Win64-Shipping.exe"),
    ("fortnite", "FortniteClient-Win64-Shipping.exe"),
    ("minecraft", "javaw.exe"),
    ("roblox", "RobloxPlayerBeta.exe"),
    ("overwatch", "Overwatch.exe"),
    ("league", "League of Legends.exe"),
    ("apex", "r5apex.exe"),
    ("cs2", "cs2.exe"),
    ("lol", "League of Legends.exe"),
];

fn extract_target_game(norm: &str, snap: &UiSnapshot) -> Option<(String, String)> {
    let marker_tail = [" pour ", " for ", " sur ", " on ", " dans ", " in "]
        .iter()
        .find_map(|m| norm.split_once(m).map(|(_, tail)| tail.trim()));
    let search_area = marker_tail?;

    for (alias, exe) in KNOWN_GAME_ALIASES {
        if search_area.contains(alias) {
            return Some(((*exe).to_string(), view_model::pretty_game_name(exe)));
        }
    }
    for game in snap.installed_games.iter() {
        let low_name = normalize_text(&game.name);
        let low_exe = normalize_text(&game.exe_name);
        if (!low_name.is_empty() && search_area.contains(&low_name))
            || (!low_exe.is_empty() && search_area.contains(&low_exe))
        {
            return Some((game.exe_name.clone(), game.name.clone()));
        }
    }
    for det in &snap.config.detected_games {
        let low = normalize_text(det);
        if !low.is_empty() && search_area.contains(&low) {
            return Some((det.clone(), view_model::pretty_game_name(det)));
        }
    }
    None
}

fn find_known_app_in_text(text: &str, snap: &UiSnapshot) -> Option<(String, ResourceCategory)> {
    for (alias, exe) in KNOWN_APP_ALIASES {
        let ok = if alias.len() <= 3 {
            text.split([' ', '-', '\'']).any(|t| t == *alias)
        } else {
            text.contains(alias)
        };
        if ok {
            let cat = snap
                .analyzed_apps
                .iter()
                .find(|a| {
                    safety::normalize_process_name(&a.name) == safety::normalize_process_name(exe)
                })
                .map(|a| a.suggested_category)
                .unwrap_or(ResourceCategory::Ram);
            return Some(((*exe).to_string(), cat));
        }
    }
    for app in snap.analyzed_apps.iter() {
        let dn = normalize_text(&app.display_name);
        let nm = normalize_text(&app.name);
        let stem = nm.trim_end_matches(".exe");
        if (dn.len() >= 3 && text.contains(&dn)) || (stem.len() >= 3 && text.contains(stem)) {
            return Some((app.name.clone(), app.suggested_category));
        }
    }
    for tok in text.split(' ') {
        let cleaned = tok.trim_matches(|c: char| c == '\'' || c == '?');
        if cleaned.ends_with(".exe") && cleaned.len() > 4 {
            return Some((cleaned.to_string(), ResourceCategory::Ram));
        }
    }
    None
}

fn extract_target_app(norm: &str, snap: &UiSnapshot) -> Option<(String, ResourceCategory)> {
    let head = [" pour ", " for ", " sur ", " on ", " pendant ", " while "]
        .iter()
        .fold(norm, |acc, m| acc.split_once(m).map(|(h, _)| h).unwrap_or(acc));

    if let Some(found) = find_known_app_in_text(head, snap) {
        return Some(found);
    }

    let stopwords = [
        "protege", "proteger", "deprotege", "whitelist", "whiteliste", "garde", "garder",
        "protect", "unprotect", "keep", "ferme", "fermer", "arme", "armer", "desarme",
        "desarmer", "unarm", "kill", "close", "arm", "tue", "tuer", "vire", "virer",
        "degage", "bute", "retire", "enleve", "remove", "touche", "ouvert", "ouverte",
        "en", "jeu", "game", "mode", "l", "le", "la", "les", "mon", "ma", "mes", "un",
        "une", "de", "du", "d", "ne", "pas", "plus", "never", "my", "the", "app", "appli",
        "applis", "apps", "application", "process", "processus", "please", "svp", "stp",
        "don", "t", "do", "not", "always", "toujours", "global", "globale", "ajoute",
        "add", "a", "au", "aux", "dans", "in", "to", "for", "pour", "est", "ce", "que",
        "sera", "fermee", "protegee", "protege", "with", "from", "of",
    ];
    head.split([' ', '-'])
        .map(|s| s.trim_start_matches("l'").trim_start_matches("d'"))
        .find(|tok| tok.len() >= 3 && !stopwords.contains(tok))
        .map(|tok| (format!("{tok}.exe"), ResourceCategory::Ram))
}

fn parse_dns_preset(norm: &str) -> Option<DnsPreset> {
    if has_any(norm, &["cloudflare", "1.1.1.1", "1 1 1 1"]) {
        Some(DnsPreset::Cloudflare)
    } else if has_any(norm, &["google", "8.8.8.8", "8 8 8 8"]) {
        Some(DnsPreset::Google)
    } else if has_any(norm, &["quad9", "9.9.9.9", "9 9 9 9"]) {
        Some(DnsPreset::Quad9)
    } else if has_any(norm, &["opendns", "open dns", "208.67"]) {
        Some(DnsPreset::OpenDns)
    } else if has_any(norm, &["system", "systeme", "defaut", "default", "box", "routeur"]) {
        Some(DnsPreset::System)
    } else {
        None
    }
}

fn format_mb(mb: u64, en: bool) -> String {
    if mb >= 1024 {
        let gb = mb as f64 / 1024.0;
        if en {
            format!("{gb:.1} GB")
        } else {
            format!("{:.1} Go", gb).replace('.', ",")
        }
    } else if en {
        format!("{mb} MB")
    } else {
        format!("{mb} Mo")
    }
}

fn app_status_badge(app: &AnalyzedApp, lang: Lang) -> &'static str {
    match app.status {
        AppStopStatus::KillEnabled => "Kill ON",
        AppStopStatus::KillDisabled => "Kill OFF",
        AppStopStatus::Whitelisted => "Whitelist",
        AppStopStatus::StoppableCandidate => {
            if safety::is_in_game_companion_app(&app.name) {
                tr(lang, "compagnon protégé", "protected companion")
            } else {
                tr(lang, "sûr à fermer", "safe to pause")
            }
        }
        AppStopStatus::Protected(_) => tr(lang, "protégé", "protected"),
        AppStopStatus::BackgroundOther => tr(lang, "arrière-plan", "background"),
    }
}

fn is_app_armed(snap: &UiSnapshot, name: &str) -> bool {
    let target = safety::normalize_process_name(name);
    snap.config
        .kill_processes
        .iter()
        .any(|r| r.enabled && safety::normalize_process_name(&r.name) == target)
}

fn is_app_whitelisted(snap: &UiSnapshot, name: &str) -> bool {
    let target = safety::normalize_process_name(name);
    snap.config
        .whitelist_processes
        .iter()
        .any(|w| safety::normalize_process_name(w) == target)
}

fn find_safe_unarmed_top<'a>(apps: &[&'a AnalyzedApp]) -> Option<&'a AnalyzedApp> {
    apps.iter().copied().find(|a| {
        a.safe_to_kill
            && a.stoppable
            && !matches!(a.status, AppStopStatus::KillEnabled | AppStopStatus::Whitelisted)
            && !safety::is_in_game_companion_app(&a.name)
    })
}

fn running_safe_candidates(snap: &UiSnapshot) -> Vec<&AnalyzedApp> {
    let mut list: Vec<&AnalyzedApp> = snap
        .analyzed_apps
        .iter()
        .filter(|a| {
            a.running
                && a.safe_to_kill
                && a.stoppable
                && !safety::is_in_game_companion_app(&a.name)
                && !matches!(a.status, AppStopStatus::Whitelisted)
        })
        .collect();
    list.sort_by(|a, b| {
        b.ram_mb
            .saturating_add(b.vram_mb)
            .cmp(&a.ram_mb.saturating_add(a.vram_mb))
    });
    list
}

fn ensure_apps_loaded(lang: Lang) -> ChatReply {
    ChatReply {
        mood: OptiMood::Scanning,
        text: tr(
            lang,
            "Je lance un scan en direct de tes applications… redemande-moi dans 1 seconde pour avoir les chiffres exacts !",
            "Scanning your running apps live… ask me again in a second for exact numbers!",
        )
        .to_string(),
        executed_badge: Some(tr(lang, "Scan applis lancé", "App scan started").to_string()),
        auto_actions: vec![OptiAction::RefreshAppsScan],
        suggested_buttons: Vec::new(),
    }
}

fn format_duration_short(secs: u64) -> String {
    if secs >= 3600 {
        format!("{}h{:02}", secs / 3600, (secs % 3600) / 60)
    } else if secs >= 60 {
        format!("{} min", secs / 60)
    } else {
        format!("{secs} s")
    }
}

// -------- Détection explicite des demandes hors périmètre --------

fn detect_unsupported_request(
    norm: &str,
    tokens: &[String],
    snap: &UiSnapshot,
    lang: Lang,
) -> Option<ChatReply> {
    let en = lang == Lang::En;

    // 1. Overclock / Undervolt / XMP / BIOS / Tension
    if matches_any(
        norm,
        tokens,
        &[
            "msi afterburner",
            "ryzen master",
            "frequence gpu",
            "frequence cpu",
            "monter la frequence",
            "booster le gpu",
            "booster mon gpu",
            "booster le cpu",
            "booster mon cpu",
            "oc mon",
            "oc le",
        ],
        &[
            "overclock",
            "overclocker",
            "undervolt",
            "undervolter",
            "xmp",
            "expo",
            "docp",
            "bios",
            "uefi",
            "voltage",
            "vcore",
            "cadence",
        ],
    ) {
        return Some(ChatReply {
            mood: OptiMood::Thinking,
            text: tr(
                lang,
                "Je ne peux pas faire d'overclocking, d'undervolt ni modifier le BIOS / XMP / tensions matérielles — DFWOptimizer reste 100 % sûr et réversible côté Windows.\nEn revanche, je peux libérer RAM/VRAM, mettre tes applis inutiles en pause ou activer le plan Performances élevées !",
                "I can't overclock, undervolt, or touch BIOS / XMP / hardware voltages — DFWOptimizer stays 100% safe and reversible on Windows.\nWhat I can do instead: free RAM/VRAM, pause background apps, or enable the High Performance power plan!",
            )
            .to_string(),
            executed_badge: None,
            auto_actions: Vec::new(),
            suggested_buttons: vec![OptiActionBtn::primary(
                tr(lang, "Optimiser sans fermer", "Optimize without closing"),
                OptiAction::OptimizeWithoutClosing,
            )],
        });
    }

    // 2. Températures matérielles / ventilateurs / refroidissement / RGB
    if matches_any(
        norm,
        tokens,
        &[
            "fan speed",
            "vitesse ventilo",
            "courbe ventilo",
            "combien de degres",
            "temp cpu",
            "temp gpu",
            "mon pc chauffe",
            "ca chauffe",
        ],
        &[
            "temperature",
            "temperatures",
            "degres",
            "chauffe",
            "surchauffe",
            "ventilo",
            "ventilos",
            "ventilateur",
            "ventilateurs",
            "watercooling",
            "refroidissement",
            "rgb",
            "hwinfo",
            "hwmonitor",
            "rpm",
        ],
    ) {
        return Some(ChatReply {
            mood: OptiMood::Thinking,
            text: tr(
                lang,
                "Je ne peux pas lire les températures CPU/GPU ni piloter tes ventilateurs ou ton RGB : DFWOptimizer n'installe aucun pilote noyau pour rester 100 % passif et sûr anti-cheat (utilise HWiNFO64 ou FanControl pour ça).\nPar contre, je peux te dire quelles applis chargent le plus ton CPU ou ton GPU en ce moment !",
                "I can't read CPU/GPU temperatures or control fans/RGB: DFWOptimizer installs no kernel sensor driver to stay 100% passive and anti-cheat safe (use HWiNFO64 or FanControl for that).\nI can, however, show you which apps are loading your CPU or GPU the most right now!",
            )
            .to_string(),
            executed_badge: None,
            auto_actions: Vec::new(),
            suggested_buttons: Vec::new(),
        });
    }

    // 3. Pilotes GPU & Windows Update (ne bloque PAS les mises à jour de DFWOptimizer lui-même)
    let mentions_driver_or_os_update = matches_any(
        norm,
        tokens,
        &[
            "windows update",
            "mise a jour windows",
            "mises a jour windows",
            "intel arc",
            "pilote graphique",
            "pilotes graphiques",
        ],
        &[
            "pilote",
            "pilotes",
            "driver",
            "drivers",
            "nvidia",
            "geforce",
            "amd",
            "adrenalin",
            "radeon",
            "directx",
            "ddu",
        ],
    );
    let mentions_update_verb = matches_any(
        norm,
        tokens,
        &["mettre a jour", "mets a jour", "mise a jour", "mises a jour"],
        &["update", "telecharge", "installe", "reinstalle", "verifie", "check", "dernier", "latest"],
    );
    if mentions_driver_or_os_update && mentions_update_verb {
        return Some(ChatReply {
            mood: OptiMood::Thinking,
            text: tr(
                lang,
                "Je ne peux pas télécharger ni installer les pilotes GPU (NVIDIA, AMD, Intel) ou Windows Update. DFWOptimizer gère uniquement ses propres mises à jour vérifiées en SHA-256.\nPour tes pilotes, passe par NVIDIA App / AMD Adrenalin / Windows Update.",
                "I can't download or install GPU drivers (NVIDIA, AMD, Intel) or Windows Updates. DFWOptimizer only manages its own SHA-256 verified updates.\nUse NVIDIA App, AMD Adrenalin, or Windows Update for drivers.",
            )
            .to_string(),
            executed_badge: None,
            auto_actions: Vec::new(),
            suggested_buttons: Vec::new(),
        });
    }

    // 4. Désinstallation / installation de logiciels / formatage / défragmentation
    let is_app_self_update =
        has_any(norm, &["mise a jour", "update", "maj"]) && !has_any(norm, &["desinstalle", "formate", "defrag"]);
    if !is_app_self_update
        && matches_any(
            norm,
            tokens,
            &[
                "clone disque",
                "cloner le disque",
                "installe moi",
                "install me",
                "reinstalle windows",
            ],
            &[
                "desinstalle",
                "desinstaller",
                "uninstall",
                "formate",
                "formater",
                "format",
                "defrag",
                "defragmente",
                "defragmenter",
                "partition",
                "telecharge",
                "telecharger",
                "download",
            ],
        )
    {
        return Some(ChatReply {
            mood: OptiMood::Thinking,
            text: tr(
                lang,
                "Je ne peux pas désinstaller ou installer des programmes, télécharger des fichiers, formater ni défragmenter un disque.\nDFWOptimizer met seulement les apps en pause temporairement pendant tes jeux et nettoie les fichiers temporaires sans risque.",
                "I can't uninstall or install programs, download files, format drives, or defragment disks.\nDFWOptimizer only pauses apps temporarily during games and cleans safe temporary caches.",
            )
            .to_string(),
            executed_badge: None,
            auto_actions: Vec::new(),
            suggested_buttons: Vec::new(),
        });
    }

    // 5. Antivirus / malware / registre / réparation Windows / pare-feu / mots de passe
    if matches_any(
        norm,
        tokens,
        &[
            "windows defender",
            "nettoie le registre",
            "nettoyer le registre",
            "repare windows",
            "reparer windows",
            "repair windows",
            "ecran bleu",
            "pare feu",
            "pare-feu",
            "recuperer mot de passe",
            "mot de passe oublie",
        ],
        &[
            "virus",
            "antivirus",
            "malware",
            "trojan",
            "ransomware",
            "spyware",
            "adware",
            "infecte",
            "registre",
            "registry",
            "sfc",
            "dism",
            "bsod",
            "firewall",
            "hack",
            "pirate",
        ],
    ) {
        return Some(ChatReply {
            mood: OptiMood::Alert,
            text: tr(
                lang,
                "Je ne suis ni un antivirus, ni un nettoyeur de registre, ni un outil de réparation Windows (SFC/DISM) — et je ne touche jamais à Windows Defender ou au pare-feu.\nSi tu veux juste libérer de l'espace sans risque, je peux analyser tes fichiers temporaires.",
                "I'm not an antivirus, registry cleaner, or Windows repair tool (SFC/DISM) — and I never touch Windows Defender or your firewall.\nIf you just want to free space safely, I can scan temporary files instead.",
            )
            .to_string(),
            executed_badge: None,
            auto_actions: Vec::new(),
            suggested_buttons: vec![OptiActionBtn::secondary(
                tr(lang, "Analyser le disque (sûr)", "Safe disk scan"),
                if snap.disk_loaded {
                    OptiAction::ScanDiskSafe
                } else {
                    OptiAction::LoadDisk
                },
            )],
        });
    }

    // 6. Réglages en jeu / compteur FPS / overlay / mods / triche
    let mentions_protect_companion =
        has_any(norm, &["protege", "garde", "whitelist", "overwolf", "compagnon"]);
    if !mentions_protect_companion
        && matches_any(
            norm,
            tokens,
            &[
                "ray tracing",
                "cap fps",
                "limiter les fps",
                "limite mes fps",
                "bloque les fps",
                "afficher les fps",
                "affiche les fps",
                "compteur fps",
                "fps counter",
                "fichiers du jeu",
                "game files",
                "config du jeu",
                "reglages du jeu",
                "baisse les graphismes",
                "baisser les graphismes",
            ],
            &[
                "graphismes",
                "graphics",
                "dlss",
                "fsr",
                "ombres",
                "shadows",
                "textures",
                "fov",
                "sensibilite",
                "crosshair",
                "viseur",
                "overlay",
                "hud",
                "reshade",
                "mods",
                "aimbot",
                "wallhack",
                "triche",
                "macro",
                "autoclick",
            ],
        )
    {
        return Some(ChatReply {
            mood: OptiMood::Alert,
            text: tr(
                lang,
                "DFWOptimizer ne peut pas modifier les graphismes en jeu (DLSS, FSR, ombres, FOV), limiter/afficher les FPS en overlay, ni installer des mods ou modifier les fichiers d'un jeu.\nC'est volontaire : zéro injection et zéro modification de fichier jeu = 100 % sûr face aux anti-cheats.",
                "DFWOptimizer can't tweak in-game graphics (DLSS, FSR, shadows, FOV), inject an FPS overlay/cap, install mods, or edit game files.\nThat's intentional: zero injection and zero game file changes = 100% anti-cheat safe.",
            )
            .to_string(),
            executed_badge: None,
            auto_actions: Vec::new(),
            suggested_buttons: Vec::new(),
        });
    }

    // 7. Speedtest débit FAI / routeur / ports / VPN / mot de passe Wi-Fi
    if matches_any(
        norm,
        tokens,
        &[
            "test de debit",
            "vitesse de telechargement",
            "download speed",
            "upload speed",
            "debit max",
            "port forwarding",
            "ouvrir les ports",
            "mot de passe wifi",
            "wifi password",
            "changer d ip",
            "change ip",
        ],
        &[
            "speedtest",
            "fibre",
            "routeur",
            "router",
            "nat",
            "vpn",
            "proxy",
            "operateur",
            "fai",
        ],
    ) {
        return Some(ChatReply {
            mood: OptiMood::Thinking,
            text: tr(
                lang,
                "Je ne peux pas faire un speedtest de débit FAI, configurer ton routeur/ports NAT, récupérer un mot de passe Wi-Fi ni agir comme un VPN.\nEn revanche, je peux mesurer ton ping, ta gigue, la perte de paquets, tester les DNS/MTU et appliquer des tweaks TCP/IP réversibles !",
                "I can't run an ISP bandwidth speedtest, configure your router/port forwarding, recover Wi-Fi passwords, or act as a VPN.\nWhat I can do: measure ping, jitter, packet loss, test DNS/MTU, and apply reversible TCP/IP tweaks!",
            )
            .to_string(),
            executed_badge: None,
            auto_actions: Vec::new(),
            suggested_buttons: vec![OptiActionBtn::primary(
                tr(lang, "Tester mon réseau", "Test my network"),
                OptiAction::AnalyzeNetwork,
            )],
        });
    }

    // 8. Contrôle matériel OS : extinction / redémarrage / veille / volume / luminosité / Hz / capture
    if matches_any(
        norm,
        tokens,
        &[
            "eteins le pc",
            "eteins mon pc",
            "eteindre le pc",
            "eteindre mon pc",
            "redemarre le pc",
            "redemarre mon pc",
            "redemarrer le pc",
            "restart pc",
            "restart my pc",
            "mets le pc en veille",
            "mettre en veille",
            "sleep pc",
            "baisse le son",
            "monte le son",
            "coupe le son",
            "passer en 144",
            "passer en 240",
            "passer en 165",
            "changer les hz",
            "change refresh rate",
            "changer la resolution",
            "change resolution",
            "capture d ecran",
            "capture d'ecran",
        ],
        &[
            "shutdown",
            "reboot",
            "volume",
            "mute",
            "luminosite",
            "brightness",
            "screenshot",
        ],
    ) {
        return Some(ChatReply {
            mood: OptiMood::Thinking,
            text: tr(
                lang,
                "Je ne peux pas éteindre/redémarrer Windows, régler le volume/la luminosité, prendre une capture d'écran ni changer directement les Hz ou la résolution de ton écran (ça se règle dans Paramètres Windows → Écran).\nJe peux par contre lancer le Diagnostic Gamer pour vérifier si ton écran tourne bien à sa fréquence maximale !",
                "I can't shut down/reboot Windows, adjust volume/brightness, take screenshots, or directly change your display Hz/resolution (do that in Windows Settings → Display).\nI can, however, run Gaming Diagnostics to check whether your monitor is running at its max refresh rate!",
            )
            .to_string(),
            executed_badge: None,
            auto_actions: Vec::new(),
            suggested_buttons: vec![OptiActionBtn::secondary(
                tr(lang, "Diagnostic Gamer", "Gaming Diagnostics"),
                OptiAction::RunGamerDiagnostics,
            )],
        });
    }

    // 9. IA générale / web / tâches hors PC
    if matches_any(
        norm,
        tokens,
        &[
            "quel temps",
            "quelle heure",
            "quel jour",
            "cherche sur internet",
            "google moi",
            "ecris un code",
            "ecris-moi",
            "ecris moi",
            "programme en",
            "fais mes devoirs",
            "combien font",
            "envoie un message",
            "envoie un mail",
            "mets de la musique",
            "play music",
            "capitale de",
            "qui est le president",
        ],
        &[
            "meteo",
            "weather",
            "actualite",
            "news",
            "wikipedia",
            "traduis",
            "translate",
            "recette",
            "blague",
            "joke",
            "poeme",
            "poem",
            "calcule",
            "youtube",
            "chatgpt",
        ],
    ) {
        return Some(ChatReply {
            mood: OptiMood::Thinking,
            text: tr(
                lang,
                "Je suis Opti, un assistant d'optimisation PC 100 % local intégré à DFWOptimizer (pas d'accès internet ni de modèle IA cloud) — je ne peux pas répondre aux recherches web, à la météo, coder ou envoyer des messages.\nCe que je fais vraiment :\n• « quelle app consomme le plus ? »\n• « vire les apps inutiles »\n• « nettoie ma RAM »\n• « teste mon réseau » / « passe le DNS sur Cloudflare »",
                "I'm Opti, a 100% local PC optimization assistant inside DFWOptimizer (no internet access or cloud LLM) — I can't look up the web, weather, write code, or send messages.\nWhat I actually do:\n• \"which app uses the most?\"\n• \"kill useless apps\"\n• \"clean my RAM\"\n• \"test my network\" / \"set DNS to Cloudflare\"",
            )
            .to_string(),
            executed_badge: None,
            auto_actions: Vec::new(),
            suggested_buttons: Vec::new(),
        });
    }

    // 10. Demande explicite de lancer une appli / un jeu externe
    if matches_any(
        norm,
        tokens,
        &[],
        &["lance", "ouvre", "demarre", "launch", "start", "open"],
    ) && !has_any(
        norm,
        &[
            "mode jeu",
            "game mode",
            "simulation",
            "diagnostic",
            "scan",
            "test",
            "analyse",
            "config",
            "accueil",
            "home",
            "dashboard",
            "jeux",
            "games",
            "appli",
            "app",
            "whitelist",
            "disque",
            "disk",
            "ram",
            "memoire",
            "service",
            "reseau",
            "network",
            "ping",
            "gamer",
            "parametre",
            "setting",
            "reglage",
        ],
    ) {
        let game_hit = KNOWN_GAME_ALIASES.iter().find(|(alias, _)| norm.contains(alias));
        let app_hit = find_known_app_in_text(norm, snap);
        if game_hit.is_some() || app_hit.is_some() {
            let target = game_hit
                .map(|(_, exe)| view_model::pretty_game_name(exe))
                .or_else(|| app_hit.map(|(exe, _)| exe))
                .unwrap_or_default();
            return Some(ChatReply {
                mood: OptiMood::Thinking,
                text: if en {
                    format!("I can't launch external apps or games like {target} directly from here. Launch it normally — DFWOptimizer detects games automatically and triggers Game Mode for you!")
                } else {
                    format!("Je ne peux pas lancer directement une appli ou un jeu externe comme {target}. Lance-le normalement : DFWOptimizer le détectera automatiquement et activera le Mode Jeu !")
                },
                executed_badge: None,
                auto_actions: Vec::new(),
                suggested_buttons: Vec::new(),
            });
        }
    }

    None
}

// -------- Réponses analytiques temps réel --------

fn try_handle_analytics(
    has_qmark: bool,
    norm: &str,
    tokens: &[String],
    snap: &UiSnapshot,
    lang: Lang,
) -> Option<ChatReply> {
    let en = lang == Lang::En;
    let is_q = is_question_or_inspection(has_qmark, norm, tokens);
    let is_cons = is_consumption_verb(norm, tokens);
    let is_kill = is_kill_imperative(norm, tokens);

    // 3a. Statistiques cumulées & historique de sessions
    if matches_any(
        norm,
        tokens,
        &[
            "combien j ai economise",
            "combien j'ai economise",
            "dernier jeu",
            "derniere session",
            "mes stats",
            "how much saved",
            "last session",
            "session history",
        ],
        &["economise", "economiser", "statistiques", "historique", "history", "lifetime"],
    ) && !matches_any(norm, tokens, &[], &["efface", "vide", "supprime", "clear", "delete"])
    {
        let st = &snap.lifetime_stats;
        let disk = view_model::format_bytes(st.disk_bytes_freed, lang);
        let mut lines = vec![if en {
            format!(
                "Lifetime savings: {} RAM freed · {} disk cleaned · {} app(s) paused.",
                format_mb(st.ram_mb_freed, true),
                disk,
                st.apps_closed
            )
        } else {
            format!(
                "Économies cumulées : {} RAM libérés · {} disque nettoyés · {} appli(s) mises en pause.",
                format_mb(st.ram_mb_freed, false),
                disk,
                st.apps_closed
            )
        }];
        if snap.session_history.is_empty() {
            lines.push(
                tr(
                    lang,
                    "Aucune session enregistrée pour l'instant — joue une partie avec le Mode Jeu actif !",
                    "No recorded sessions yet — play a match with Game Mode enabled!",
                )
                .to_string(),
            );
        } else {
            lines.push(
                tr(lang, "Dernières sessions :", "Recent sessions:").to_string(),
            );
            for entry in snap.session_history.iter().take(3) {
                let game = entry
                    .game_name
                    .as_deref()
                    .map(view_model::pretty_game_name)
                    .unwrap_or_else(|| entry.reason.clone());
                lines.push(if en {
                    format!(
                        "• {game} ({}) — {} RAM, {} app(s) closed",
                        format_duration_short(entry.duration_secs),
                        format_mb(entry.ram_freed_mb, true),
                        entry.apps_closed
                    )
                } else {
                    format!(
                        "• {game} ({}) — {} RAM, {} appli(s) fermée(s)",
                        format_duration_short(entry.duration_secs),
                        format_mb(entry.ram_freed_mb, false),
                        entry.apps_closed
                    )
                });
            }
        }
        return Some(ChatReply {
            mood: OptiMood::Proud,
            text: lines.join("\n"),
            executed_badge: None,
            auto_actions: Vec::new(),
            suggested_buttons: Vec::new(),
        });
    }

    // 3b. Jeux installés / jeu en cours
    if is_q
        && has_word(tokens, &["jeu", "jeux", "game", "games"])
        && !has_any(norm, &["mode jeu", "game mode", "gamer", "diagnostic"])
    {
        let mut lines = vec![if en {
            format!("Detected right now: {}", snap.detected_game)
        } else {
            format!("Détecté actuellement : {}", snap.detected_game)
        }];
        if snap.installed_games.is_empty() {
            lines.push(
                tr(
                    lang,
                    "Aucun jeu scanné dans ta bibliothèque pour le moment.",
                    "No games scanned in your library yet.",
                )
                .to_string(),
            );
            return Some(ChatReply {
                mood: OptiMood::Thinking,
                text: lines.join("\n"),
                executed_badge: None,
                auto_actions: Vec::new(),
                suggested_buttons: vec![OptiActionBtn::primary(
                    tr(lang, "Scanner mes jeux", "Scan my games"),
                    OptiAction::ScanInstalledGames,
                )],
            });
        }
        let names: Vec<String> = snap
            .installed_games
            .iter()
            .take(8)
            .map(|g| g.name.clone())
            .collect();
        let extra = snap.installed_games.len().saturating_sub(8);
        lines.push(if en {
            format!(
                "Library ({} game(s), {} custom profile(s)): {}{}",
                snap.installed_games.len(),
                snap.config.game_profiles.len(),
                names.join(", "),
                if extra > 0 {
                    format!(" (+{extra} more)")
                } else {
                    String::new()
                }
            )
        } else {
            format!(
                "Bibliothèque ({} jeu(x), {} profil(s) personnalisé(s)) : {}{}",
                snap.installed_games.len(),
                snap.config.game_profiles.len(),
                names.join(", "),
                if extra > 0 {
                    format!(" (+{extra} autres)")
                } else {
                    String::new()
                }
            )
        });
        return Some(ChatReply {
            mood: OptiMood::Happy,
            text: lines.join("\n"),
            executed_badge: None,
            auto_actions: Vec::new(),
            suggested_buttons: Vec::new(),
        });
    }

    // 3c. Question sur une app précise : "est-ce que Discord est protégé ?" / "Chrome sera fermé ?"
    if is_q
        && matches_any(
            norm,
            tokens,
            &["sera ferme", "sera fermee", "va fermer", "est protege", "est protegee", "is protected", "will close"],
            &["protege", "protegee", "whitelist", "ferme", "fermee", "arme", "armee", "protected"],
        )
    {
        if let Some((proc_name, cat)) = find_known_app_in_text(norm, snap) {
            let denied = safety::is_process_denied(&proc_name) || safety::is_self_process(&proc_name);
            let wl = is_app_whitelisted(snap, &proc_name);
            let comp = safety::is_in_game_companion_app(&proc_name);
            let armed = is_app_armed(snap, &proc_name);
            let (msg, btns) = if denied {
                (
                    if en {
                        format!("{proc_name} is permanently protected by the Windows / anti-cheat blocklist — it will never be closed.")
                    } else {
                        format!("{proc_name} est protégé de façon permanente par la liste de sécurité Windows / anti-cheat : il ne sera jamais fermé.")
                    },
                    Vec::new(),
                )
            } else if wl {
                (
                    if en {
                        format!("{proc_name} is in your global Whitelist — it stays open during Game Mode.")
                    } else {
                        format!("{proc_name} est dans ta Whitelist globale : il reste ouvert pendant le Mode Jeu.")
                    },
                    vec![OptiActionBtn::secondary(
                        if en {
                            format!("Remove {proc_name} from Whitelist")
                        } else {
                            format!("Retirer {proc_name} de la Whitelist")
                        },
                        OptiAction::UnwhitelistApp(proc_name),
                    )],
                )
            } else if armed {
                (
                    if en {
                        format!("{proc_name} is currently armed (Kill ON) — it will pause during Game Mode and reopen afterward.")
                    } else {
                        format!("{proc_name} est actuellement armé (Kill ON) : il se fermera en Mode Jeu puis se rouvrira automatiquement.")
                    },
                    vec![OptiActionBtn::secondary(
                        if en {
                            format!("Protect {proc_name}")
                        } else {
                            format!("Protéger {proc_name}")
                        },
                        OptiAction::WhitelistApp(proc_name),
                    )],
                )
            } else if comp {
                (
                    if en {
                        format!("{proc_name} is a gaming companion (never auto-closed by Auto Config / presets). It will stay open.")
                    } else {
                        format!("{proc_name} est un compagnon de jeu (jamais fermé par la Config Auto ni les profils). Il restera ouvert.")
                    },
                    vec![OptiActionBtn::secondary(
                        if en {
                            format!("Pin {proc_name} to Whitelist")
                        } else {
                            format!("Épingler {proc_name} en Whitelist")
                        },
                        OptiAction::WhitelistApp(proc_name),
                    )],
                )
            } else {
                (
                    if en {
                        format!("{proc_name} is not armed right now — it will stay open unless you ask me to arm it.")
                    } else {
                        format!("{proc_name} n'est pas armé actuellement : il restera ouvert sauf si tu me demandes de l'armer.")
                    },
                    vec![
                        OptiActionBtn::secondary(
                            if en {
                                format!("Arm {proc_name}")
                            } else {
                                format!("Armer {proc_name}")
                            },
                            OptiAction::SetAppArmed {
                                name: proc_name.clone(),
                                category: cat,
                                armed: true,
                            },
                        ),
                        OptiActionBtn::secondary(
                            if en {
                                format!("Protect {proc_name}")
                            } else {
                                format!("Protéger {proc_name}")
                            },
                            OptiAction::WhitelistApp(proc_name),
                        ),
                    ],
                )
            };
            return Some(ChatReply {
                mood: OptiMood::Happy,
                text: msg,
                executed_badge: None,
                auto_actions: Vec::new(),
                suggested_buttons: btns,
            });
        }
    }

    // 3d. Liste des applis protégées / Whitelist
    if (is_q || has_word(tokens, &["ma", "mes", "my"]))
        && matches_any(
            norm,
            tokens,
            &["liste blanche", "en whitelist", "sont protegees", "are protected"],
            &["whitelist", "protegee", "protegees", "proteges", "protected"],
        )
    {
        let mut lines = Vec::new();
        if snap.config.whitelist_processes.is_empty() {
            lines.push(
                tr(
                    lang,
                    "Ta Whitelist globale est vide pour le moment.",
                    "Your global Whitelist is currently empty.",
                )
                .to_string(),
            );
        } else {
            lines.push(if en {
                format!(
                    "Global Whitelist ({}): {}",
                    snap.config.whitelist_processes.len(),
                    snap.config.whitelist_processes.join(", ")
                )
            } else {
                format!(
                    "Whitelist globale ({}) : {}",
                    snap.config.whitelist_processes.len(),
                    snap.config.whitelist_processes.join(", ")
                )
            });
        }
        if !snap.config.game_whitelists.is_empty() {
            let total_gw: usize = snap.config.game_whitelists.iter().map(|g| g.processes.len()).sum();
            lines.push(if en {
                format!("Per-game exceptions: {total_gw} rule(s) across {} game(s).", snap.config.game_whitelists.len())
            } else {
                format!("Exceptions par jeu : {total_gw} règle(s) sur {} jeu(x).", snap.config.game_whitelists.len())
            });
        }
        lines.push(
            tr(
                lang,
                "De plus, Discord, Spotify, Blitz.gg, Overwolf, Valorant Tracker, Medal.tv, OBS et les composants Windows/anti-cheat ne sont jamais fermés automatiquement.",
                "In addition, Discord, Spotify, Blitz.gg, Overwolf, Valorant Tracker, Medal.tv, OBS, and Windows/anti-cheat processes are never auto-closed.",
            )
            .to_string(),
        );
        return Some(ChatReply {
            mood: OptiMood::Proud,
            text: lines.join("\n"),
            executed_badge: None,
            auto_actions: Vec::new(),
            suggested_buttons: Vec::new(),
        });
    }

    // 3e. Liste des applis actuellement armées ("quelles apps seront fermées ?")
    if is_q
        && matches_any(
            norm,
            tokens,
            &["seront fermees", "va fermer", "vais fermer", "will be closed", "will close", "are armed"],
            &["arme", "armee", "armees", "armes", "armed"],
        )
    {
        let armed: Vec<&str> = snap
            .config
            .kill_processes
            .iter()
            .filter(|r| r.enabled)
            .map(|r| r.name.as_str())
            .collect();
        if armed.is_empty() {
            return Some(ChatReply {
                mood: OptiMood::Thinking,
                text: tr(
                    lang,
                    "Aucune appli n'est armée pour le moment. Dis-moi « vire les apps inutiles » ou « profil équilibré » pour configurer automatiquement !",
                    "No apps are armed right now. Say \"kill useless apps\" or \"balanced preset\" to configure automatically!",
                )
                .to_string(),
                executed_badge: None,
                auto_actions: Vec::new(),
                suggested_buttons: vec![OptiActionBtn::primary(
                    tr(lang, "Profil Équilibré", "Balanced preset"),
                    OptiAction::ApplyOptiPreset(OptiPreset::Balanced),
                )],
            });
        }
        let open_now: Vec<String> = snap
            .analyzed_apps
            .iter()
            .filter(|a| a.running && matches!(a.status, AppStopStatus::KillEnabled))
            .map(|a| format!("{} ({})", a.display_name, format_mb(a.ram_mb, en)))
            .collect();
        let preview = armed.iter().take(8).copied().collect::<Vec<_>>().join(", ");
        let extra = armed.len().saturating_sub(8);
        let text = if !open_now.is_empty() {
            if en {
                format!(
                    "{} app(s) armed in total ({} open right now):\n• Open now: {}\n• Full list: {}{}",
                    armed.len(),
                    open_now.len(),
                    open_now.iter().take(6).cloned().collect::<Vec<_>>().join(", "),
                    preview,
                    if extra > 0 { format!(" (+{extra})") } else { String::new() }
                )
            } else {
                format!(
                    "{} appli(s) armée(s) au total ({} ouverte(s) en ce moment) :\n• Ouvertes maintenant : {}\n• Liste : {}{}",
                    armed.len(),
                    open_now.len(),
                    open_now.iter().take(6).cloned().collect::<Vec<_>>().join(", "),
                    preview,
                    if extra > 0 { format!(" (+{extra})") } else { String::new() }
                )
            }
        } else if en {
            format!(
                "{} app(s) armed (Kill ON): {}{}",
                armed.len(),
                preview,
                if extra > 0 { format!(" (+{extra} more)") } else { String::new() }
            )
        } else {
            format!(
                "{} appli(s) armée(s) (Kill ON) : {}{}",
                armed.len(),
                preview,
                if extra > 0 { format!(" (+{extra} autres)") } else { String::new() }
            )
        };
        return Some(ChatReply {
            mood: OptiMood::Happy,
            text,
            executed_badge: None,
            auto_actions: Vec::new(),
            suggested_buttons: if !snap.active {
                vec![OptiActionBtn::primary(
                    tr(lang, "Activer le Mode Jeu", "Enable Game Mode"),
                    OptiAction::ActivateGameMode,
                )]
            } else {
                Vec::new()
            },
        });
    }

    // 3f. Diagnostic Gamer (résumé à la demande)
    if is_q && matches_any(norm, tokens, &["diagnostic gamer", "gamer check", "reglages windows", "gaming diagnostics"], &["gamer", "diagnostic"]) {
        if let Some(rep) = snap.gamer_report.as_deref() {
            let attention: Vec<String> = rep
                .items
                .iter()
                .filter(|i| i.status == GamerCheckStatus::Attention)
                .map(|i| i.title.clone())
                .collect();
            let first_fix = rep
                .items
                .iter()
                .find(|i| i.status == GamerCheckStatus::Attention && i.can_apply);
            let mut text = if en {
                format!(
                    "Gaming Diagnostics score: {}/100 ({} optimal, {} to check).",
                    rep.score, rep.optimal_count, rep.attention_count
                )
            } else {
                format!(
                    "Score Diagnostic Gamer : {}/100 ({} optimal, {} à vérifier).",
                    rep.score, rep.optimal_count, rep.attention_count
                )
            };
            if !attention.is_empty() {
                text.push_str(&format!("\n• {}", attention.join("\n• ")));
            }
            let btns = first_fix
                .map(|f| {
                    vec![OptiActionBtn::primary(
                        if en {
                            format!("Fix: {}", f.title)
                        } else {
                            format!("Corriger : {}", f.title)
                        },
                        OptiAction::ApplyGamerFix(f.id.to_string()),
                    )]
                })
                .unwrap_or_default();
            return Some(ChatReply {
                mood: if rep.attention_count == 0 {
                    OptiMood::Proud
                } else {
                    OptiMood::Alert
                },
                text,
                executed_badge: None,
                auto_actions: Vec::new(),
                suggested_buttons: btns,
            });
        }
        return Some(ChatReply {
            mood: OptiMood::Scanning,
            text: tr(
                lang,
                "Aucun Diagnostic Gamer récent — je le lance maintenant (lecture seule) !",
                "No recent Gaming Diagnostics scan — running it now (read-only)!",
            )
            .to_string(),
            executed_badge: Some(tr(lang, "Diagnostic lancé", "Scan started").to_string()),
            auto_actions: vec![OptiAction::RunGamerDiagnostics],
            suggested_buttons: Vec::new(),
        });
    }

    // 3g. Question disque récupérable ("combien d'espace disque je peux libérer ?")
    if is_q && has_any(norm, &["disque", "disk", "stockage", "storage", "temporaire"]) {
        if snap.disk_reclaimable_bytes > 0 {
            let sz = view_model::format_bytes(snap.disk_reclaimable_bytes, lang);
            return Some(ChatReply {
                mood: OptiMood::Happy,
                text: if en {
                    format!("{sz} of safe temporary files are ready to clean (passwords, cookies, and GPU shaders stay untouched).")
                } else {
                    format!("{sz} de fichiers temporaires sûrs peuvent être libérés (mots de passe, cookies et shaders GPU restent intacts).")
                },
                executed_badge: None,
                auto_actions: Vec::new(),
                suggested_buttons: vec![OptiActionBtn::primary(
                    tr(lang, "Confirmer le nettoyage", "Confirm disk cleanup"),
                    OptiAction::CleanDiskNow,
                )],
            });
        }
        let auto = if snap.disk_loaded {
            OptiAction::ScanDiskSafe
        } else {
            OptiAction::LoadDisk
        };
        return Some(ChatReply {
            mood: OptiMood::Scanning,
            text: tr(
                lang,
                "Je scanne d'abord le disque en mode sûr (Défaut) pour te dire exactement combien tu peux récupérer.",
                "Running a safe disk scan (Default) first to tell you exactly how much you can free.",
            )
            .to_string(),
            executed_badge: Some(tr(lang, "Analyse disque", "Disk scan").to_string()),
            auto_actions: vec![auto],
            suggested_buttons: Vec::new(),
        });
    }

    // 3h. Question sur les applis inutiles / fermables sans ordre de les tuer
    if !is_kill
        && is_q
        && matches_any(
            norm,
            tokens,
            &["sert a rien", "servent a rien", "peux fermer", "safe to kill", "non essentiell"],
            &["inutile", "inutiles", "superflu", "useless", "unnecessary", "fermable", "bloat", "junk"],
        )
    {
        if snap.analyzed_apps.is_empty() {
            return Some(ensure_apps_loaded(lang));
        }
        let cands = running_safe_candidates(snap);
        if cands.is_empty() {
            return Some(ChatReply {
                mood: OptiMood::Proud,
                text: tr(
                    lang,
                    "Ton PC est déjà super propre ! Aucune appli lourde inutile non-protégée n'est ouverte en ce moment.",
                    "Your PC is already super clean! No heavy unprotected useless apps are open right now.",
                )
                .to_string(),
                executed_badge: None,
                auto_actions: Vec::new(),
                suggested_buttons: Vec::new(),
            });
        }
        let total_ram: u64 = cands.iter().map(|a| a.ram_mb).sum();
        let total_vram: u64 = cands.iter().map(|a| a.vram_mb).sum();
        let mut lines = vec![if en {
            format!(
                "Found {} safe app(s) you can pause (~{} RAM · ~{} VRAM):",
                cands.len(),
                format_mb(total_ram, true),
                format_mb(total_vram, true)
            )
        } else {
            format!(
                "J'ai trouvé {} appli(s) sûre(s) à mettre en pause (~{} RAM · ~{} VRAM) :",
                cands.len(),
                format_mb(total_ram, false),
                format_mb(total_vram, false)
            )
        }];
        for a in cands.iter().take(6) {
            let vram = if a.vram_mb > 0 {
                format!(" · {} VRAM", format_mb(a.vram_mb, en))
            } else {
                String::new()
            };
            lines.push(format!(
                "• {} — {} RAM{vram} ({})",
                a.display_name,
                format_mb(a.ram_mb, en),
                app_status_badge(a, lang)
            ));
        }
        let mut btns = vec![OptiActionBtn::primary(
            tr(lang, "Armer les applis inutiles", "Arm useless apps"),
            OptiAction::ArmAllStkSafe,
        )];
        if !snap.active {
            btns.push(OptiActionBtn::secondary(
                tr(lang, "Activer le Mode Jeu", "Enable Game Mode"),
                OptiAction::ActivateGameMode,
            ));
        }
        return Some(ChatReply {
            mood: OptiMood::Happy,
            text: lines.join("\n"),
            executed_badge: None,
            auto_actions: Vec::new(),
            suggested_buttons: btns,
        });
    }

    // 3i. Questions de consommation (RAM / VRAM / GPU / CPU / Global) — jamais si ordre de tuer
    let asks_consumption = !is_kill && (is_cons || is_q);
    if !asks_consumption {
        return None;
    }

    let mentions_ram = matches_any(norm, tokens, &[], &["ram", "memoire", "memory"]);
    let mentions_vram_gpu = matches_any(
        norm,
        tokens,
        &["carte graphique", "memoire video"],
        &["vram", "gpu", "graphique"],
    );
    let mentions_cpu = matches_any(norm, tokens, &[], &["cpu", "processeur", "processor"]);
    let mentions_app_scope = matches_any(
        norm,
        tokens,
        &["mon pc", "my pc", "en fond", "en arriere plan", "qui tourne", "qui tournent"],
        &[
            "app",
            "apps",
            "appli",
            "applis",
            "application",
            "applications",
            "processus",
            "process",
            "logiciel",
            "logiciels",
            "programme",
            "programmes",
            "prog",
            "truc",
            "trucs",
        ],
    );

    if mentions_ram && (is_cons || is_q) {
        if snap.analyzed_apps.is_empty() {
            return Some(ensure_apps_loaded(lang));
        }
        let mut apps: Vec<&AnalyzedApp> = snap
            .analyzed_apps
            .iter()
            .filter(|a| a.running && !a.is_windows_internal && a.ram_mb > 0)
            .collect();
        apps.sort_by_key(|a| std::cmp::Reverse(a.ram_mb));
        let mut lines = vec![if en {
            format!(
                "RAM right now: {} / {} ({}% · {} free). Top apps:",
                format_mb(snap.metrics.ram_used_mb, true),
                format_mb(snap.metrics.ram_total_mb, true),
                snap.metrics.ram_load_percent,
                format_mb(snap.metrics.ram_free_mb, true)
            )
        } else {
            format!(
                "RAM actuelle : {} / {} ({} % · {} libres). Applis les plus gourmandes :",
                format_mb(snap.metrics.ram_used_mb, false),
                format_mb(snap.metrics.ram_total_mb, false),
                snap.metrics.ram_load_percent,
                format_mb(snap.metrics.ram_free_mb, false)
            )
        }];
        for a in apps.iter().take(5) {
            lines.push(format!(
                "• {} — {} ({})",
                a.display_name,
                format_mb(a.ram_mb, en),
                app_status_badge(a, lang)
            ));
        }
        let mut btns = Vec::new();
        if let Some(top_safe) = find_safe_unarmed_top(&apps) {
            btns.push(OptiActionBtn::primary(
                if en {
                    format!("Arm {}", top_safe.display_name)
                } else {
                    format!("Armer {}", top_safe.display_name)
                },
                OptiAction::SetAppArmed {
                    name: top_safe.name.clone(),
                    category: top_safe.suggested_category,
                    armed: true,
                },
            ));
        }
        if snap.elevated && snap.metrics.ram_load_percent >= 55 {
            btns.push(OptiActionBtn::secondary(
                tr(lang, "Purger la RAM", "Clean RAM"),
                OptiAction::CleanRamNow,
            ));
        }
        return Some(ChatReply {
            mood: if snap.metrics.ram_load_percent >= 80 {
                OptiMood::Alert
            } else {
                OptiMood::Happy
            },
            text: lines.join("\n"),
            executed_badge: None,
            auto_actions: Vec::new(),
            suggested_buttons: btns,
        });
    }

    if mentions_vram_gpu && (is_cons || is_q) {
        if snap.analyzed_apps.is_empty() {
            return Some(ensure_apps_loaded(lang));
        }
        let mut apps: Vec<&AnalyzedApp> = snap
            .analyzed_apps
            .iter()
            .filter(|a| a.running && !a.is_windows_internal && (a.vram_mb > 0 || a.gpu_percent >= 0.5))
            .collect();
        apps.sort_by(|a, b| {
            b.vram_mb
                .cmp(&a.vram_mb)
                .then_with(|| b.gpu_percent.total_cmp(&a.gpu_percent))
        });
        let global = snap
            .metrics
            .vram_used_mb
            .map(|v| format_mb(v, en))
            .unwrap_or_else(|| tr(lang, "n/d", "n/a").to_string());
        let mut lines = vec![if en {
            format!("VRAM used globally: {global}. Top GPU/VRAM apps:")
        } else {
            format!("VRAM globale utilisée : {global}. Applis les plus gourmandes GPU/VRAM :")
        }];
        if apps.is_empty() {
            lines.push(
                tr(
                    lang,
                    "Aucune appli utilisateur ne consomme notablement de VRAM/GPU en ce moment.",
                    "No user app is using noticeable VRAM/GPU right now.",
                )
                .to_string(),
            );
        } else {
            for a in apps.iter().take(5) {
                lines.push(format!(
                    "• {} — {} VRAM · {:.1}% GPU ({})",
                    a.display_name,
                    format_mb(a.vram_mb, en),
                    a.gpu_percent,
                    app_status_badge(a, lang)
                ));
            }
        }
        let btns = find_safe_unarmed_top(&apps)
            .map(|top| {
                vec![OptiActionBtn::primary(
                    if en {
                        format!("Arm {}", top.display_name)
                    } else {
                        format!("Armer {}", top.display_name)
                    },
                    OptiAction::SetAppArmed {
                        name: top.name.clone(),
                        category: top.suggested_category,
                        armed: true,
                    },
                )]
            })
            .unwrap_or_default();
        return Some(ChatReply {
            mood: OptiMood::Happy,
            text: lines.join("\n"),
            executed_badge: None,
            auto_actions: Vec::new(),
            suggested_buttons: btns,
        });
    }

    if mentions_cpu && (is_cons || is_q) {
        if snap.analyzed_apps.is_empty() {
            return Some(ensure_apps_loaded(lang));
        }
        let mut apps: Vec<&AnalyzedApp> = snap
            .analyzed_apps
            .iter()
            .filter(|a| a.running && !a.is_windows_internal)
            .collect();
        apps.sort_by(|a, b| {
            b.cpu_percent
                .total_cmp(&a.cpu_percent)
                .then_with(|| b.impact_score.total_cmp(&a.impact_score))
        });
        let mut lines = vec![if en {
            format!("Global CPU: {:.1}%. Top apps:", snap.metrics.cpu_percent)
        } else {
            format!("CPU global : {:.1} %. Applis les plus actives :", snap.metrics.cpu_percent)
        }];
        for a in apps.iter().take(5) {
            lines.push(format!(
                "• {} — {:.1}% CPU · {} RAM ({})",
                a.display_name,
                a.cpu_percent,
                format_mb(a.ram_mb, en),
                app_status_badge(a, lang)
            ));
        }
        let btns = find_safe_unarmed_top(&apps)
            .map(|top| {
                vec![OptiActionBtn::primary(
                    if en {
                        format!("Arm {}", top.display_name)
                    } else {
                        format!("Armer {}", top.display_name)
                    },
                    OptiAction::SetAppArmed {
                        name: top.name.clone(),
                        category: top.suggested_category,
                        armed: true,
                    },
                )]
            })
            .unwrap_or_default();
        return Some(ChatReply {
            mood: OptiMood::Happy,
            text: lines.join("\n"),
            executed_badge: None,
            auto_actions: Vec::new(),
            suggested_buttons: btns,
        });
    }

    if is_cons || (is_q && mentions_app_scope && !has_any(norm, &["proteg", "whitelist", "ferme", "arme"])) {
        if snap.analyzed_apps.is_empty() {
            return Some(ensure_apps_loaded(lang));
        }
        let mut apps: Vec<&AnalyzedApp> = snap
            .analyzed_apps
            .iter()
            .filter(|a| a.running && !a.is_windows_internal)
            .collect();
        apps.sort_by(|a, b| {
            b.impact_score
                .total_cmp(&a.impact_score)
                .then_with(|| b.ram_mb.saturating_add(b.vram_mb).cmp(&a.ram_mb.saturating_add(a.vram_mb)))
        });
        if apps.is_empty() {
            return Some(ChatReply {
                mood: OptiMood::Proud,
                text: tr(
                    lang,
                    "Aucune appli utilisateur lourde détectée en ce moment !",
                    "No heavy user apps detected right now!",
                )
                .to_string(),
                executed_badge: None,
                auto_actions: Vec::new(),
                suggested_buttons: Vec::new(),
            });
        }
        let safe_cands = running_safe_candidates(snap);
        let safe_mb: u64 = safe_cands.iter().map(|a| a.ram_mb.saturating_add(a.vram_mb)).sum();
        let mut lines = vec![if en {
            format!("Top resource-hungry apps right now (top {}):", apps.len().min(5))
        } else {
            format!("Applis qui consomment le plus en ce moment (top {}) :", apps.len().min(5))
        }];
        for a in apps.iter().take(5) {
            let mut metrics_parts = vec![format!("{} RAM", format_mb(a.ram_mb, en))];
            if a.vram_mb > 0 {
                metrics_parts.push(format!("{} VRAM", format_mb(a.vram_mb, en)));
            }
            if a.cpu_percent >= 0.5 {
                metrics_parts.push(format!("{:.1}% CPU", a.cpu_percent));
            }
            lines.push(format!(
                "• {} — {} ({})",
                a.display_name,
                metrics_parts.join(" · "),
                app_status_badge(a, lang)
            ));
        }
        if !safe_cands.is_empty() {
            lines.push(if en {
                format!(
                    "~{} could be paused safely ({} app(s), companions stay open).",
                    format_mb(safe_mb, true),
                    safe_cands.len()
                )
            } else {
                format!(
                    "~{} récupérables sans risque ({} appli(s), compagnons protégés).",
                    format_mb(safe_mb, false),
                    safe_cands.len()
                )
            });
        }
        let mut btns = Vec::new();
        if let Some(top_safe) = find_safe_unarmed_top(&apps) {
            btns.push(OptiActionBtn::primary(
                if en {
                    format!("Arm {}", top_safe.display_name)
                } else {
                    format!("Armer {}", top_safe.display_name)
                },
                OptiAction::SetAppArmed {
                    name: top_safe.name.clone(),
                    category: top_safe.suggested_category,
                    armed: true,
                },
            ));
        }
        if !safe_cands.is_empty() {
            btns.push(OptiActionBtn::secondary(
                tr(lang, "Armer les applis inutiles", "Arm useless apps"),
                OptiAction::ArmAllStkSafe,
            ));
        }
        return Some(ChatReply {
            mood: OptiMood::Happy,
            text: lines.join("\n"),
            executed_badge: None,
            auto_actions: Vec::new(),
            suggested_buttons: btns,
        });
    }

    None
}

// -------- Routeur principal --------

pub fn process_chat_message(
    input: &str,
    history: &[OptiChatMessage],
    snap: &UiSnapshot,
    armed_kill: usize,
    _dark: bool,
    _animations: bool,
    lang: Lang,
) -> ChatReply {
    let trimmed = input.trim();
    let norm = normalize_text(trimmed);
    let tokens = tokenize_words(&norm);
    let en = lang == Lang::En;

    if norm.is_empty() {
        return ChatReply {
            mood: OptiMood::Happy,
            text: tr(
                lang,
                "Dis-moi ce que je peux faire pour toi (ex. « quelle app consomme le plus ? », « vire les apps inutiles », « nettoie ma RAM »).",
                "Tell me what I can do for you (e.g. \"which app uses the most?\", \"kill useless apps\", \"clean my RAM\").",
            )
            .to_string(),
            executed_badge: None,
            auto_actions: Vec::new(),
            suggested_buttons: Vec::new(),
        };
    }

    // 0a. Suivi conversationnel : "oui" / "vas-y" / "non" sur la dernière action proposée
    let last_opti_with_actions = history
        .iter()
        .rev()
        .find(|m| m.sender == ChatSender::Opti && !m.actions.is_empty());
    let is_short_followup = tokens.len() <= 3;
    if is_short_followup {
        if let Some(prev) = last_opti_with_actions {
            let affirmative = has_any(
                &norm,
                &[
                    "vas y", "vas-y", "fais le", "fais-le", "d'accord", "d accord", "do it",
                    "go ahead", "alors oui",
                ],
            ) || has_word(
                &tokens,
                &["oui", "ouais", "ok", "okay", "go", "yep", "yes", "yeah", "confirme", "lance", "applique"],
            );
            if affirmative {
                let first = &prev.actions[0];
                return ChatReply {
                    mood: OptiMood::Proud,
                    text: if en {
                        format!("On it — running \"{}\".", first.label)
                    } else {
                        format!("C'est parti — j'exécute « {} » !", first.label)
                    },
                    executed_badge: Some(first.label.clone()),
                    auto_actions: vec![first.action.clone()],
                    suggested_buttons: Vec::new(),
                };
            }
            let negative = has_any(&norm, &["laisse tomber", "pas maintenant", "never mind"])
                || has_word(&tokens, &["non", "nope", "annule", "cancel", "no"]);
            if negative {
                return ChatReply {
                    mood: OptiMood::Happy,
                    text: tr(
                        lang,
                        "Pas de souci, j'annule ! Dis-moi si tu veux faire autre chose.",
                        "No problem, cancelled! Let me know if you need anything else.",
                    )
                    .to_string(),
                    executed_badge: None,
                    auto_actions: Vec::new(),
                    suggested_buttons: Vec::new(),
                };
            }
        }
    }

    // 0b. Capacités / aide ("tu peux faire quoi ?", "t'es une IA ?")
    if matches_any(
        &norm,
        &tokens,
        &[
            "tu peux faire quoi",
            "que peux tu faire",
            "que sais tu faire",
            "tu sais faire quoi",
            "quelles commandes",
            "what can you do",
            "t es une ia",
            "t'es une ia",
            "es tu une ia",
            "es-tu une ia",
            "are you ai",
        ],
        &["aide", "help", "commandes", "capacites"],
    ) {
        return ChatReply {
            mood: OptiMood::Happy,
            text: tr(
                lang,
                "Je suis Opti, un assistant 100 % local intégré à DFWOptimizer (aucune donnée envoyée dans le cloud). Je comprends le langage naturel pour :\n• Analyser : « quelle app consomme le plus ? », « quelles apps bouffent ma RAM / VRAM / CPU ? », « qu'est-ce qui est protégé ? », « combien j'ai économisé ? »\n• Agir : « vire les apps inutiles », « nettoie ma RAM », « active le mode jeu », « protège OBS pour Valorant », « passe le DNS sur Cloudflare »\n• Régler : profils Doux/Équilibré/Compétitif, thème, langue, réseau, Diagnostic Gamer, mises à jour.\nSi une demande est hors de mon périmètre (overclock, températures, pilotes, antivirus, web…), je te le dis honnêtement !",
                "I'm Opti, a 100% local assistant inside DFWOptimizer (zero cloud). I understand natural requests to:\n• Inspect: \"which app uses the most?\", \"which apps eat my RAM / VRAM / CPU?\", \"what's protected?\", \"how much have I saved?\"\n• Act: \"kill useless apps\", \"clean my RAM\", \"enable game mode\", \"protect OBS for Valorant\", \"set DNS to Cloudflare\"\n• Configure: Soft/Balanced/Competitive presets, theme, language, network, Gaming Diagnostics, updates.\nIf something is out of scope (overclocking, temps, drivers, antivirus, web…), I'll tell you honestly!",
            )
            .to_string(),
            executed_badge: None,
            auto_actions: Vec::new(),
            suggested_buttons: Vec::new(),
        };
    }

    // 1. Anti-cheat & empreinte 2,7 Mo (AVANT la garde hors périmètre pour ne pas bloquer "cheat")
    if matches_any(
        &norm,
        &tokens,
        &["anti-cheat", "anti cheat"],
        &["anticheat", "vanguard", "eac", "battleye", "faceit", "banni", "ban"],
    ) && !has_any(&norm, &["aimbot", "wallhack", "triche", "desactive vanguard", "ferme vanguard", "tue vanguard"])
    {
        return ChatReply {
            mood: OptiMood::Proud,
            text: tr(
                lang,
                "100 % passif anti-cheat : aucune injection, aucune lecture de mémoire de jeu, aucun fichier de jeu modifié. Vanguard, EAC, BattlEye et FACEIT ne sont jamais touchés.",
                "100% anti-cheat safe: zero injection, zero game memory reading, and zero game file changes. Vanguard, EAC, BattlEye, and FACEIT are never touched.",
            )
            .to_string(),
            executed_badge: None,
            auto_actions: Vec::new(),
            suggested_buttons: Vec::new(),
        };
    }

    if matches_any(
        &norm,
        &tokens,
        &["combien tu consommes", "combien dfw consomme", "poids en veille"],
        &["2.7", "2,7", "empreinte", "veille", "tray", "leger", "lightweight"],
    ) && !has_any(&norm, &["reduis", "minimise", "minimize", "eteins"])
    {
        return ChatReply {
            mood: OptiMood::Sleepy,
            text: tr(
                lang,
                "Quand tu fermes la fenêtre (×), DFWOptimizer détruit son moteur graphique et coupe mes animations (0 Hz) : ~2,7 Mo de RAM, 0 Mo VRAM, 0,1 % CPU.",
                "When you close the window (×), DFWOptimizer destroys its graphics surface and pauses animations (0 Hz): ~2.7 MB RAM, 0 MB VRAM, 0.1% CPU.",
            )
            .to_string(),
            executed_badge: None,
            auto_actions: Vec::new(),
            suggested_buttons: Vec::new(),
        };
    }

    // 2. Garde explicite hors périmètre ("et si l'app ne peut pas le faire le signaler")
    if let Some(reply) = detect_unsupported_request(&norm, &tokens, snap, lang) {
        return reply;
    }

    // 3. Questions d'analyse / télémétrie temps réel
    let has_qmark = trimmed.contains('?');
    if let Some(reply) = try_handle_analytics(has_qmark, &norm, &tokens, snap, lang) {
        return reply;
    }

    // 4. Nettoyage / fermeture groupée des apps inutiles ("vire toute les apps qui me servent à rien", "tue ce qui est inutile")
    let bulk_useless_target = matches_any(
        &norm,
        &tokens,
        &[
            "sert a rien",
            "servent a rien",
            "tout ce qui sert",
            "toutes les apps",
            "toute les apps",
            "toutes les applis",
            "toute les applis",
            "applis en fond",
            "apps en fond",
            "arriere plan",
            "arriere-plan",
            "tous les stk",
            "all stk",
            "tout armer",
            "arm all",
            "qui bouffe",
            "qui bouffent",
            "qui mange",
            "qui consomme",
            "qui consomment",
            "rien a faire",
            "fais le menage",
            "faire le menage",
            "useless apps",
            "junk apps",
            "unnecessary apps",
            "background apps",
        ],
        &[
            "inutile",
            "inutiles",
            "superflu",
            "superflus",
            "bloat",
            "bloatware",
            "junk",
            "useless",
            "unnecessary",
            "gourmande",
            "gourmandes",
            "lourde",
            "lourdes",
            "parasite",
            "parasites",
            "pollue",
            "menage",
        ],
    );
    if is_kill_imperative(&norm, &tokens) && bulk_useless_target {
        if has_any(&norm, &["sans fermer", "navigateur", "doux", "soft"])
            && has_any(&norm, &["sans fermer", "navigateur", "doux", "soft"])
            && has_any(&norm, &["garde", "keep", "doux", "soft", "sans fermer mon navigateur"])
        {
            return ChatReply {
                mood: OptiMood::Proud,
                text: tr(
                    lang,
                    "Compris ! J'applique le profil Doux / Safe : les utilitaires légers sont mis en pause mais tes navigateurs et compagnons restent ouverts.",
                    "Got it! Applying Soft / Safe preset: light helpers are paused while your browsers and companions stay open.",
                )
                .to_string(),
                executed_badge: Some(tr(lang, "Profil Doux appliqué", "Soft preset applied").to_string()),
                auto_actions: vec![OptiAction::ApplyOptiPreset(OptiPreset::Soft)],
                suggested_buttons: Vec::new(),
            };
        }

        let cands = running_safe_candidates(snap);
        let top_names: Vec<String> = cands.iter().take(4).map(|a| a.display_name.clone()).collect();
        let total_ram: u64 = cands.iter().map(|a| a.ram_mb).sum();
        let total_vram: u64 = cands.iter().map(|a| a.vram_mb).sum();
        let arm_only = matches_any(&norm, &tokens, &["tout armer", "arm all"], &["arme", "armer", "arm", "configure", "prepare"])
            && !matches_any(
                &norm,
                &tokens,
                &[],
                &["vire", "virer", "tue", "tuer", "degage", "bute", "ferme", "stoppe", "kill", "close", "nuke"],
            );

        let detail = if !cands.is_empty() {
            if en {
                format!(
                    " ({} open: {} — ~{} RAM / ~{} VRAM)",
                    cands.len(),
                    top_names.join(", "),
                    format_mb(total_ram, true),
                    format_mb(total_vram, true)
                )
            } else {
                format!(
                    " ({} ouverte(s) : {} — ~{} RAM / ~{} VRAM)",
                    cands.len(),
                    top_names.join(", "),
                    format_mb(total_ram, false),
                    format_mb(total_vram, false)
                )
            }
        } else {
            String::new()
        };

        if arm_only || snap.active {
            let text = if snap.active && !arm_only {
                if en {
                    format!("Armed all safe non-companion STK apps{detail}. Game Mode is already active; Discord, Spotify & overlays stay protected.")
                } else {
                    format!("J'ai armé toutes les applis STK sûres{detail}. Le Mode Jeu est déjà actif ; Discord, Spotify et tes overlays restent protégés.")
                }
            } else if en {
                format!("Armed all safe STK apps{detail}. Discord, Spotify, Blitz, Overwolf & trackers stay untouched!")
            } else {
                format!("J'ai armé toutes les applis STK sûres{detail}. Discord, Spotify, Blitz, Overwolf et tes trackers restent intacts !")
            };
            let btns = if !snap.active {
                vec![OptiActionBtn::primary(
                    tr(lang, "Activer le Mode Jeu", "Enable Game Mode"),
                    OptiAction::ActivateGameMode,
                )]
            } else {
                Vec::new()
            };
            return ChatReply {
                mood: OptiMood::Proud,
                text,
                executed_badge: Some(tr(lang, "STK sûrs armés", "Safe STK armed").to_string()),
                auto_actions: vec![OptiAction::ArmAllStkSafe],
                suggested_buttons: btns,
            };
        }

        return ChatReply {
            mood: OptiMood::Gaming,
            text: if en {
                format!("On it! Arming all safe useless apps and activating Game Mode now{detail}. Discord, Spotify, Blitz & overlays stay open — say \"restore\" anytime to reopen everything!")
            } else {
                format!("C'est parti ! J'arme toutes les applis inutiles sûres et j'active le Mode Jeu tout de suite{detail}. Discord, Spotify, Blitz et tes overlays restent protégés — dis « restaure » quand tu veux pour tout rouvrir !")
            },
            executed_badge: Some(
                tr(lang, "Applis inutiles fermées", "Useless apps paused").to_string(),
            ),
            auto_actions: vec![OptiAction::ArmAllStkSafe, OptiAction::ActivateGameMode],
            suggested_buttons: vec![OptiActionBtn::secondary(
                tr(lang, "Tout restaurer", "Restore everything"),
                OptiAction::RestoreGameMode,
            )],
        };
    }

    // 5a. Optimiser sans fermer d'app (avant Mode Jeu générique)
    if matches_any(&norm, &tokens, &[], &["optimise", "optimiser", "boost", "booster"])
        && has_any(&norm, &["sans fermer", "sans rien fermer", "without closing", "no close"])
    {
        return ChatReply {
            mood: OptiMood::Gaming,
            text: tr(
                lang,
                "C'est parti ! Je nettoie RAM, VRAM, réseau et disque sans fermer aucune de tes fenêtres.",
                "On it! Cleaning RAM, VRAM, network, and disk without closing any of your windows.",
            )
            .to_string(),
            executed_badge: Some(
                tr(lang, "Optimisation lancée", "Optimization started").to_string(),
            ),
            auto_actions: vec![OptiAction::OptimizeWithoutClosing],
            suggested_buttons: Vec::new(),
        };
    }

    // 5b. Anti-saccades RAM ON/OFF
    if has_any(&norm, &["anti-saccade", "anti saccade", "anti-stutter", "anti stutter"]) {
        let turn_off = matches_any(
            &norm,
            &tokens,
            &[],
            &["desactive", "coupe", "stop", "disable", "off", "arrete"],
        );
        let enable = !turn_off;
        return ChatReply {
            mood: if enable { OptiMood::Proud } else { OptiMood::Happy },
            text: if enable {
                tr(
                    lang,
                    "J'active l'anti-saccades RAM automatique en jeu (seuil < 20 % libre).",
                    "Enabling automatic in-game RAM anti-stutter (< 20% free threshold).",
                )
                .to_string()
            } else {
                tr(
                    lang,
                    "Je désactive l'anti-saccades RAM automatique en jeu.",
                    "Disabling automatic in-game RAM anti-stutter.",
                )
                .to_string()
            },
            executed_badge: Some(if enable {
                tr(lang, "Anti-saccades ON", "Anti-stutter ON").to_string()
            } else {
                tr(lang, "Anti-saccades OFF", "Anti-stutter OFF").to_string()
            }),
            auto_actions: vec![OptiAction::SetRamAntiStutter(enable)],
            suggested_buttons: Vec::new(),
        };
    }

    // 5c. Purge RAM explicite ou détresse RAM pleine
    let ram_purge_intent = (matches_any(
        &norm,
        &tokens,
        &[],
        &["nettoie", "nettoyer", "purge", "purger", "vide", "vider", "libere", "liberer", "clean", "free", "flush"],
    ) && matches_any(&norm, &tokens, &[], &["ram", "memoire", "memory", "standby"]))
        || matches_any(
            &norm,
            &tokens,
            &["ram pleine", "ram saturee", "plus de ram", "manque de ram", "out of ram", "ram is full"],
            &[],
        );
    if ram_purge_intent {
        if !snap.elevated {
            return ChatReply {
                mood: OptiMood::Alert,
                text: tr(
                    lang,
                    "Windows demande les droits administrateur pour vider la Standby List et les Working Sets. Relance l'app en Admin et je m'en occupe tout de suite.",
                    "Windows requires administrator rights to flush Standby List and Working Sets. Relaunch as Admin and I'll run it right away.",
                )
                .to_string(),
                executed_badge: None,
                auto_actions: Vec::new(),
                suggested_buttons: vec![OptiActionBtn::primary(
                    tr(lang, "Relancer en Admin", "Relaunch as Admin"),
                    OptiAction::RelaunchAdmin,
                )],
            };
        }
        return ChatReply {
            mood: OptiMood::Scanning,
            text: if en {
                format!(
                    "Running RAM purge right now (currently {}% used, {} free).",
                    snap.metrics.ram_load_percent,
                    format_mb(snap.metrics.ram_free_mb, true)
                )
            } else {
                format!(
                    "Je lance la purge RAM tout de suite (actuellement {} % utilisés, {} libres).",
                    snap.metrics.ram_load_percent,
                    format_mb(snap.metrics.ram_free_mb, false)
                )
            },
            executed_badge: Some(tr(lang, "Purge RAM lancée", "RAM purge started").to_string()),
            auto_actions: vec![OptiAction::CleanRamNow],
            suggested_buttons: Vec::new(),
        };
    }

    // 5d. Mode Jeu ON / OFF / Restauration
    let mentions_game_mode = has_any(&norm, &["mode jeu", "game mode", "gamemode", "mode gaming"]);
    if (mentions_game_mode
        && matches_any(
            &norm,
            &tokens,
            &[],
            &["desactive", "arrete", "stop", "quitte", "coupe", "disable", "off", "restaure", "restore"],
        ))
        || matches_any(
            &norm,
            &tokens,
            &[
                "remets tout",
                "remet tout",
                "rouvre mes applis",
                "rouvre tout",
                "j ai fini de jouer",
                "j'ai fini de jouer",
                "reopen my apps",
                "done gaming",
            ],
            &[],
        )
    {
        return ChatReply {
            mood: OptiMood::Proud,
            text: tr(
                lang,
                "Je désactive le Mode Jeu et je restaure toutes tes applis, services et ton plan d'alimentation.",
                "Disabling Game Mode and restoring all your apps, services, and power plan.",
            )
            .to_string(),
            executed_badge: Some(tr(lang, "Restauration lancée", "Restore started").to_string()),
            auto_actions: vec![OptiAction::RestoreGameMode],
            suggested_buttons: Vec::new(),
        };
    }
    if (mentions_game_mode
        && matches_any(
            &norm,
            &tokens,
            &[],
            &["active", "lance", "demarre", "enable", "start", "on", "met", "mets"],
        ))
        || matches_any(
            &norm,
            &tokens,
            &[
                "je vais jouer",
                "je lance une game",
                "prepare le pc pour jouer",
                "prepare mon pc pour jouer",
                "ready to game",
                "about to play",
            ],
            &[],
        )
        || norm == "mode jeu"
        || norm == "game mode"
    {
        if snap.active {
            return ChatReply {
                mood: OptiMood::Gaming,
                text: tr(
                    lang,
                    "Le Mode Jeu est déjà actif ! Dis-moi « restaure » si tu veux tout remettre comme avant.",
                    "Game Mode is already active! Say \"restore\" whenever you want everything back.",
                )
                .to_string(),
                executed_badge: None,
                auto_actions: Vec::new(),
                suggested_buttons: Vec::new(),
            };
        }
        return ChatReply {
            mood: OptiMood::Gaming,
            text: if en {
                format!("Activating Game Mode now! {armed_kill} armed app(s) will be paused and reopened after your session.")
            } else {
                format!("J'active le Mode Jeu ! {armed_kill} appli(s) armée(s) vont être mises en pause puis rouvertes après ta session.")
            },
            executed_badge: Some(tr(lang, "Mode Jeu activé", "Game Mode activated").to_string()),
            auto_actions: vec![OptiAction::ActivateGameMode],
            suggested_buttons: Vec::new(),
        };
    }

    // 5e. Réglages UI & préférences (Thème, Langue, Surveillance, Animations, Démarrage, Auto-opti, Tray)
    if has_any(&norm, &["theme clair", "mode clair", "light theme", "light mode"]) {
        return ChatReply {
            mood: OptiMood::Happy,
            text: tr(lang, "Et voilà, thème clair activé !", "Done — Light theme enabled!")
                .to_string(),
            executed_badge: Some(tr(lang, "Thème clair", "Light theme").to_string()),
            auto_actions: vec![OptiAction::SetTheme(false)],
            suggested_buttons: Vec::new(),
        };
    }
    if has_any(&norm, &["theme sombre", "mode sombre", "dark theme", "dark mode"]) {
        return ChatReply {
            mood: OptiMood::Happy,
            text: tr(lang, "Et voilà, thème sombre activé !", "Done — Dark theme enabled!")
                .to_string(),
            executed_badge: Some(tr(lang, "Thème sombre", "Dark theme").to_string()),
            auto_actions: vec![OptiAction::SetTheme(true)],
            suggested_buttons: Vec::new(),
        };
    }
    if has_any(&norm, &["en anglais", "langue anglaise", "switch to english", "english"])
        && matches_any(
            &norm,
            &tokens,
            &[],
            &["passe", "met", "mets", "change", "langue", "switch", "set", "language"],
        )
    {
        return ChatReply {
            mood: OptiMood::Happy,
            text: "Done! Interface switched to English.".to_string(),
            executed_badge: Some("Language: EN".to_string()),
            auto_actions: vec![OptiAction::SetLanguage(Lang::En)],
            suggested_buttons: Vec::new(),
        };
    }
    if has_any(&norm, &["en francais", "langue francaise", "switch to french", "french"])
        && matches_any(
            &norm,
            &tokens,
            &[],
            &["passe", "met", "mets", "change", "langue", "switch", "set", "language"],
        )
    {
        return ChatReply {
            mood: OptiMood::Happy,
            text: "C'est fait ! Interface passée en français.".to_string(),
            executed_badge: Some("Langue : FR".to_string()),
            auto_actions: vec![OptiAction::SetLanguage(Lang::Fr)],
            suggested_buttons: Vec::new(),
        };
    }
    if matches_any(
        &norm,
        &tokens,
        &["demarrage windows", "demarrer avec windows", "start with windows", "autostart"],
        &[],
    ) {
        let off = matches_any(&norm, &tokens, &[], &["desactive", "coupe", "enleve", "retire", "disable", "off", "stop"]);
        return ChatReply {
            mood: OptiMood::Proud,
            text: if off {
                tr(lang, "Lancement automatique avec Windows désactivé.", "Start with Windows disabled.").to_string()
            } else {
                tr(lang, "Lancement automatique silencieux avec Windows activé.", "Silent start with Windows enabled.").to_string()
            },
            executed_badge: Some(if off { "Autostart OFF" } else { "Autostart ON" }.to_string()),
            auto_actions: vec![OptiAction::SetStartWithWindows(!off)],
            suggested_buttons: Vec::new(),
        };
    }
    if matches_any(
        &norm,
        &tokens,
        &["optimisation auto", "auto optimize", "auto optimise", "optimise automatiquement"],
        &[],
    ) {
        let off = matches_any(&norm, &tokens, &[], &["desactive", "coupe", "disable", "off", "stop"]);
        return ChatReply {
            mood: OptiMood::Proud,
            text: if off {
                tr(lang, "Optimisation automatique au lancement des jeux désactivée.", "Auto-optimize on game start disabled.").to_string()
            } else {
                tr(lang, "Optimisation automatique au lancement des jeux activée.", "Auto-optimize on game start enabled.").to_string()
            },
            executed_badge: Some(if off { "Auto-Opti OFF" } else { "Auto-Opti ON" }.to_string()),
            auto_actions: vec![OptiAction::SetAutoOptimizeOnGameStart(!off)],
            suggested_buttons: Vec::new(),
        };
    }
    if matches_any(
        &norm,
        &tokens,
        &["minimize to tray", "reduis dans le tray", "icones cachees", "dans le tray"],
        &[],
    ) {
        let off = matches_any(&norm, &tokens, &[], &["desactive", "coupe", "disable", "off", "stop"]);
        return ChatReply {
            mood: OptiMood::Happy,
            text: if off {
                tr(lang, "Réduction automatique dans le tray désactivée.", "Auto minimize to tray disabled.").to_string()
            } else {
                tr(lang, "La fenêtre se repliera automatiquement dans le tray à l'activation du Mode Jeu (2,7 Mo RAM).", "Window will automatically minimize to tray when Game Mode activates (2.7 MB RAM).").to_string()
            },
            executed_badge: Some(if off { "Auto-tray OFF" } else { "Auto-tray ON" }.to_string()),
            auto_actions: vec![OptiAction::SetMinimizeToTray(!off)],
            suggested_buttons: Vec::new(),
        };
    }
    if has_any(&norm, &["surveillance", "monitoring"]) {
        let pause = matches_any(
            &norm,
            &tokens,
            &[],
            &["pause", "desactive", "stop", "coupe", "arrete", "off", "disable"],
        );
        return ChatReply {
            mood: if pause { OptiMood::Sleepy } else { OptiMood::Happy },
            text: if pause {
                tr(
                    lang,
                    "Surveillance mise en pause. Les jeux ne déclencheront plus le Mode Jeu automatiquement.",
                    "Monitoring paused. Games won't auto-trigger Game Mode anymore.",
                )
                .to_string()
            } else {
                tr(
                    lang,
                    "Surveillance réactivée ! Je détecte à nouveau tes jeux automatiquement.",
                    "Monitoring resumed! I'll auto-detect your games again.",
                )
                .to_string()
            },
            executed_badge: Some(if pause {
                tr(lang, "Surveillance OFF", "Monitoring OFF").to_string()
            } else {
                tr(lang, "Surveillance ON", "Monitoring ON").to_string()
            }),
            auto_actions: vec![OptiAction::SetWatching(!pause)],
            suggested_buttons: Vec::new(),
        };
    }
    if matches_any(&norm, &tokens, &[], &["animation", "animations"])
        && matches_any(
            &norm,
            &tokens,
            &[],
            &["active", "desactive", "coupe", "arrete", "enable", "disable", "on", "off"],
        )
    {
        let off = matches_any(
            &norm,
            &tokens,
            &[],
            &["desactive", "coupe", "arrete", "disable", "off"],
        );
        return ChatReply {
            mood: if off { OptiMood::Sleepy } else { OptiMood::Proud },
            text: if off {
                tr(lang, "Animations coupées : rendu statique 0 tick.", "Animations off: static 0-tick avatar.")
                    .to_string()
            } else {
                tr(lang, "Animations réactivées ! ✨", "Animations enabled! ✨").to_string()
            },
            executed_badge: Some(if off {
                tr(lang, "Animations OFF", "Animations OFF").to_string()
            } else {
                tr(lang, "Animations ON", "Animations ON").to_string()
            }),
            auto_actions: vec![OptiAction::SetOptiAnimations(!off)],
            suggested_buttons: Vec::new(),
        };
    }

    // 5f. Profils Opti 1-clic & Config Auto
    if matches_any(
        &norm,
        &tokens,
        &["profil doux", "preset doux", "mode doux", "soft preset", "soft profile", "mode tranquille"],
        &[],
    ) {
        return ChatReply {
            mood: OptiMood::Proud,
            text: tr(
                lang,
                "J'applique le profil Doux / Safe : utilitaires légers uniquement, navigateurs et compagnons laissés intacts.",
                "Applying the Soft / Safe preset: light helpers only, browsers and companions stay open.",
            )
            .to_string(),
            executed_badge: Some(tr(lang, "Profil Doux appliqué", "Soft preset applied").to_string()),
            auto_actions: vec![OptiAction::ApplyOptiPreset(OptiPreset::Soft)],
            suggested_buttons: Vec::new(),
        };
    }
    if matches_any(
        &norm,
        &tokens,
        &["profil competitif", "preset competitif", "max fps", "competitive preset", "competitive profile", "mode tryhard", "mode esport"],
        &["tryhard", "esport"],
    ) {
        return ChatReply {
            mood: OptiMood::Gaming,
            text: tr(
                lang,
                "J'applique le profil Compétitif : toutes les applis STK non-compagnons, services sûrs, réseau auto et réduction tray en jeu.",
                "Applying Competitive preset: all non-companion STK apps, safe services, auto network, and auto tray on Game Mode.",
            )
            .to_string(),
            executed_badge: Some(tr(lang, "Profil Compétitif", "Competitive preset").to_string()),
            auto_actions: vec![OptiAction::ApplyOptiPreset(OptiPreset::Competitive)],
            suggested_buttons: Vec::new(),
        };
    }
    if matches_any(
        &norm,
        &tokens,
        &[
            "profil equilibre",
            "preset equilibre",
            "balanced preset",
            "config auto",
            "configuration auto",
            "configure mon pc",
            "auto config",
            "profil recommande",
        ],
        &[],
    ) {
        return ChatReply {
            mood: OptiMood::Proud,
            text: tr(
                lang,
                "J'applique le profil Équilibré recommandé : applis gourmandes sûres, services temporaires et anti-saccades RAM (compagnons protégés).",
                "Applying the recommended Balanced preset: safe heavy apps, temporary services, and RAM anti-stutter (companions protected).",
            )
            .to_string(),
            executed_badge: Some(tr(lang, "Profil Équilibré", "Balanced preset").to_string()),
            auto_actions: vec![OptiAction::ApplyOptiPreset(OptiPreset::Balanced)],
            suggested_buttons: Vec::new(),
        };
    }

    // 5g. Réseau, DNS & Routage
    if has_any(&norm, &["split route", "split-route"]) {
        return ChatReply {
            mood: OptiMood::Gaming,
            text: tr(lang, "Routage réseau réglé sur Split Route.", "Network routing switched to Split Route.").to_string(),
            executed_badge: Some("Routage → Split Route".to_string()),
            auto_actions: vec![OptiAction::SetRoutingMode(NetworkRoutingMode::SplitRoute)],
            suggested_buttons: Vec::new(),
        };
    }
    if has_any(&norm, &["ethernet only", "ethernet uniquement", "eth only"]) {
        return ChatReply {
            mood: OptiMood::Gaming,
            text: tr(lang, "Routage réseau réglé sur Ethernet / USB uniquement.", "Network routing switched to Ethernet / USB only.").to_string(),
            executed_badge: Some("Routage → Eth/USB".to_string()),
            auto_actions: vec![OptiAction::SetRoutingMode(NetworkRoutingMode::EthernetOnly)],
            suggested_buttons: Vec::new(),
        };
    }
    if has_any(&norm, &["wifi only", "wifi uniquement"]) {
        return ChatReply {
            mood: OptiMood::Gaming,
            text: tr(lang, "Routage réseau réglé sur Wi-Fi uniquement.", "Network routing switched to Wi-Fi only.").to_string(),
            executed_badge: Some("Routage → Wi-Fi".to_string()),
            auto_actions: vec![OptiAction::SetRoutingMode(NetworkRoutingMode::WifiOnly)],
            suggested_buttons: Vec::new(),
        };
    }
    if has_any(&norm, &["dns"]) {
        if let Some(preset) = parse_dns_preset(&norm) {
            return ChatReply {
                mood: OptiMood::Proud,
                text: if en {
                    format!("DNS preset switched to {} (applied and backed up during Game Mode).", preset.label(lang))
                } else {
                    format!("DNS réglé sur {} (appliqué et sauvegardé pendant le Mode Jeu).", preset.label(lang))
                },
                executed_badge: Some(format!("DNS → {}", preset.label(lang))),
                auto_actions: vec![OptiAction::SetDnsPreset(preset)],
                suggested_buttons: Vec::new(),
            };
        }
    }
    if has_any(&norm, &["reseau", "network", "ping", "latence", "latency", "gigue", "jitter"]) {
        if matches_any(
            &norm,
            &tokens,
            &[],
            &["restaure", "reset", "annule", "desactive", "restore", "disable"],
        ) {
            return ChatReply {
                mood: OptiMood::Proud,
                text: tr(lang, "Je restaure tes réglages réseau d'origine.", "Restoring your original network settings.")
                    .to_string(),
                executed_badge: Some(tr(lang, "Réseau restauré", "Network restored").to_string()),
                auto_actions: vec![OptiAction::RestoreNetwork],
                suggested_buttons: Vec::new(),
            };
        }
        if matches_any(
            &norm,
            &tokens,
            &[],
            &["optimise", "active", "applique", "apply", "tune"],
        ) {
            return ChatReply {
                mood: OptiMood::Gaming,
                text: tr(
                    lang,
                    "J'applique les optimisations réseau sélectionnées avec sauvegarde rollback automatique.",
                    "Applying selected network optimizations with automatic rollback backup.",
                )
                .to_string(),
                executed_badge: Some(tr(lang, "Réseau optimisé", "Network optimized").to_string()),
                auto_actions: vec![OptiAction::ApplyNetwork],
                suggested_buttons: Vec::new(),
            };
        }
        if matches_any(
            &norm,
            &tokens,
            &[],
            &["test", "analyse", "diagnost", "verifie", "check", "scan", "mesure"],
        ) {
            return ChatReply {
                mood: OptiMood::Scanning,
                text: tr(
                    lang,
                    "Je lance le diagnostic réseau complet (ping, gigue, perte, DNS, MTU — moins d'une seconde).",
                    "Running full network diagnostic (ping, jitter, packet loss, DNS, MTU — under a second).",
                )
                .to_string(),
                executed_badge: Some(tr(lang, "Test réseau lancé", "Network test started").to_string()),
                auto_actions: vec![OptiAction::AnalyzeNetwork],
                suggested_buttons: Vec::new(),
            };
        }
        let mut net_parts = Vec::new();
        if !snap.metrics.net.link_type.is_empty() {
            let ping_txt = snap
                .metrics
                .net
                .ping_ms
                .map(|p| format!("{p:.0} ms"))
                .unwrap_or_else(|| tr(lang, "n/d", "n/a").to_string());
            let rx = metrics::format_rate_fr(snap.metrics.net.rx_bytes_per_sec);
            let tx = metrics::format_rate_fr(snap.metrics.net.tx_bytes_per_sec);
            net_parts.push(format!(
                "{} · ping {ping_txt} · ↓ {rx} / ↑ {tx}",
                snap.metrics.net.link_type
            ));
        }
        if let Some(rep) = snap.net_analysis.as_deref() {
            let fastest = rep
                .fastest_dns
                .map(|d| d.label(lang))
                .unwrap_or_else(|| tr(lang, "n/d", "n/a"));
            let mtu = rep
                .discovered_mtu
                .map(|m| m.to_string())
                .unwrap_or_else(|| "n/d".to_string());
            net_parts.push(if en {
                format!(
                    "Score {}/100 · current DNS: {} · fastest DNS: {fastest} · MTU: {mtu}",
                    rep.quality_score,
                    snap.config.network.dns_preset.label(lang)
                )
            } else {
                format!(
                    "Score {}/100 · DNS actuel : {} · DNS le plus rapide : {fastest} · MTU : {mtu}",
                    rep.quality_score,
                    snap.config.network.dns_preset.label(lang)
                )
            });
            if let Some(best_game) = rep
                .game_servers
                .iter()
                .filter(|g| g.received > 0)
                .min_by(|a, b| a.avg_ms.total_cmp(&b.avg_ms))
            {
                net_parts.push(format!(
                    "• {} : {:.1} ms ({:.0}% loss)",
                    best_game.label, best_game.avg_ms, best_game.loss_percent
                ));
            }
            return ChatReply {
                mood: OptiMood::Happy,
                text: net_parts.join("\n"),
                executed_badge: None,
                auto_actions: Vec::new(),
                suggested_buttons: vec![OptiActionBtn::secondary(
                    tr(lang, "Relancer le test réseau", "Re-run network test"),
                    OptiAction::AnalyzeNetwork,
                )],
            };
        }
        let text = if net_parts.is_empty() {
            tr(
                lang,
                "Aucun diagnostic réseau lancé pour l'instant — je le lance tout de suite !",
                "No network scan yet — launching one right now!",
            )
            .to_string()
        } else {
            format!(
                "{}\n{}",
                net_parts.join("\n"),
                tr(
                    lang,
                    "Je lance un scan ICMP complet pour tester DNS, MTU et serveurs de jeu.",
                    "Launching a full ICMP scan to check DNS, MTU, and game servers."
                )
            )
        };
        return ChatReply {
            mood: OptiMood::Scanning,
            text,
            executed_badge: Some(tr(lang, "Test réseau lancé", "Network test started").to_string()),
            auto_actions: vec![OptiAction::AnalyzeNetwork],
            suggested_buttons: Vec::new(),
        };
    }

    // 5h. Disque (confirmation obligatoire avant suppression)
    if has_any(&norm, &["disque", "disk", "stockage", "storage", "temporaire", "temp files"]) {
        if has_any(&norm, &["defaut", "default", "safe", "mode sur"]) {
            return ChatReply {
                mood: OptiMood::Proud,
                text: tr(
                    lang,
                    "Je remets le nettoyeur disque sur le préréglage « Défaut » (mots de passe, cookies et shaders GPU protégés).",
                    "Resetting disk cleaner to the \"Default\" preset (passwords, cookies, and GPU shaders protected).",
                )
                .to_string(),
                executed_badge: Some(tr(lang, "Preset Défaut", "Default preset").to_string()),
                auto_actions: vec![OptiAction::ResetDiskPresetDefault],
                suggested_buttons: Vec::new(),
            };
        }
        if matches_any(
            &norm,
            &tokens,
            &[],
            &["nettoie", "nettoyer", "supprime", "supprimer", "efface", "effacer", "clean", "delete"],
        ) {
            if snap.disk_reclaimable_bytes > 0 {
                let sz = view_model::format_bytes(snap.disk_reclaimable_bytes, lang);
                return ChatReply {
                    mood: OptiMood::Alert,
                    text: if en {
                        format!("{sz} are ready to clean safely (Default rules). Confirm below (or say \"yes\") to delete those temporary files.")
                    } else {
                        format!("{sz} sont prêts à être nettoyés sans risque. Confirme ci-dessous (ou réponds « oui ») pour supprimer ces fichiers temporaires.")
                    },
                    executed_badge: None,
                    auto_actions: Vec::new(),
                    suggested_buttons: vec![OptiActionBtn::primary(
                        tr(lang, "Confirmer le nettoyage", "Confirm disk cleanup"),
                        OptiAction::CleanDiskNow,
                    )],
                };
            }
            let auto = if snap.disk_loaded {
                OptiAction::ScanDiskSafe
            } else {
                OptiAction::LoadDisk
            };
            return ChatReply {
                mood: OptiMood::Scanning,
                text: if snap.disk_loaded {
                    tr(
                        lang,
                        "Avant de supprimer quoi que ce soit, je lance d'abord une analyse en mode sûr (Défaut).",
                        "Before deleting anything, I'm running a safe scan (Default preset) first.",
                    )
                    .to_string()
                } else {
                    tr(
                        lang,
                        "Je charge d'abord la base Winapp2 / Winsys pour analyser en toute sécurité.",
                        "Loading the Winapp2 / Winsys rule database first for a safe scan.",
                    )
                    .to_string()
                },
                executed_badge: Some(
                    if snap.disk_loaded {
                        tr(lang, "Analyse disque lancée", "Disk scan started")
                    } else {
                        tr(lang, "Chargement règles", "Loading rules")
                    }
                    .to_string(),
                ),
                auto_actions: vec![auto],
                suggested_buttons: Vec::new(),
            };
        }
        let auto = if snap.disk_loaded {
            OptiAction::ScanDiskSafe
        } else {
            OptiAction::LoadDisk
        };
        return ChatReply {
            mood: OptiMood::Scanning,
            text: tr(
                lang,
                "C'est parti pour une analyse disque sûre (sans toucher aux mots de passe, cookies ni shaders GPU).",
                "Starting a safe disk scan (passwords, cookies, and GPU shaders remain untouched).",
            )
            .to_string(),
            executed_badge: Some(tr(lang, "Analyse disque", "Disk scan").to_string()),
            auto_actions: vec![auto],
            suggested_buttons: Vec::new(),
        };
    }

    // 5i. Retirer de la Whitelist
    if (matches_any(&norm, &tokens, &[], &["retire", "enleve", "supprime", "remove"])
        && has_any(&norm, &["whitelist", "liste blanche"]))
        || matches_any(&norm, &tokens, &["ne protege plus"], &["deprotege", "unprotect"])
    {
        if let Some((proc_name, _)) = extract_target_app(&norm, snap) {
            return ChatReply {
                mood: OptiMood::Happy,
                text: if en {
                    format!("Removed {proc_name} from the global Whitelist.")
                } else {
                    format!("Je retire {proc_name} de la Whitelist globale.")
                },
                executed_badge: Some(format!("Whitelist − {proc_name}")),
                auto_actions: vec![OptiAction::UnwhitelistApp(proc_name)],
                suggested_buttons: Vec::new(),
            };
        }
    }

    // 5j. Protéger / Whitelister une app (global ou pour un jeu précis)
    if matches_any(
        &norm,
        &tokens,
        &[
            "touche pas a",
            "ne ferme pas",
            "ne tue pas",
            "laisse ouvert",
            "keep open",
            "don t close",
            "do not close",
        ],
        &["protege", "proteger", "whitelist", "whiteliste", "garde", "garder", "protect", "keep"],
    ) {
        if has_any(&norm, &["compagnons", "companions"]) {
            if let Some((game_exe, game_label)) = extract_target_game(&norm, snap) {
                return ChatReply {
                    mood: OptiMood::Proud,
                    text: if en {
                        format!("Protecting all gaming companions specifically for {game_label}.")
                    } else {
                        format!("Je protège tous tes compagnons de jeu spécifiquement pour {game_label}.")
                    },
                    executed_badge: Some(if en {
                        format!("Companions safe ({game_label})")
                    } else {
                        format!("Compagnons protégés ({game_label})")
                    }),
                    auto_actions: vec![OptiAction::ProtectCompanionsForGame(game_exe)],
                    suggested_buttons: Vec::new(),
                };
            }
        }
        if let Some((proc_name, _)) = extract_target_app(&norm, snap) {
            if let Some((game_exe, game_label)) = extract_target_game(&norm, snap) {
                return ChatReply {
                    mood: OptiMood::Proud,
                    text: if en {
                        format!("Added {proc_name} to {game_label}'s protected list — it will stay open while you play {game_label}.")
                    } else {
                        format!("J'ajoute {proc_name} à la whitelist de {game_label} : elle restera ouverte pendant tes parties !")
                    },
                    executed_badge: Some(format!("{proc_name} → {game_label}")),
                    auto_actions: vec![OptiAction::AddGameWhitelist {
                        game: game_exe,
                        process: proc_name,
                    }],
                    suggested_buttons: Vec::new(),
                };
            }
            return ChatReply {
                mood: OptiMood::Proud,
                text: if en {
                    format!("Done! Added {proc_name} to the global Whitelist so it won't be closed for any game.")
                } else {
                    format!("C'est fait ! J'ajoute {proc_name} à la Whitelist globale : elle ne sera fermée pour aucun jeu.")
                },
                executed_badge: Some(format!("Whitelist + {proc_name}")),
                auto_actions: vec![OptiAction::WhitelistApp(proc_name)],
                suggested_buttons: Vec::new(),
            };
        }
        return ChatReply {
            mood: OptiMood::Happy,
            text: tr(
                lang,
                "Dis-moi le nom de l'application à protéger (ex. « protège OBS » ou « protège Chrome pour Valorant »).",
                "Tell me which app to protect (e.g. \"protect OBS\" or \"protect Chrome for Valorant\").",
            )
            .to_string(),
            executed_badge: None,
            auto_actions: Vec::new(),
            suggested_buttons: Vec::new(),
        };
    }

    // 5k. Utilitaires : mises à jour de DFWOptimizer, dry-run, historique, config, logs
    if matches_any(
        &norm,
        &tokens,
        &["mise a jour", "mises a jour", "check update", "check for updates"],
        &["update", "updates"],
    ) {
        if let UpdateStatus::Available(ref info) = snap.update_status {
            if matches_any(&norm, &tokens, &["mets a jour", "mettre a jour"], &["installe", "install", "applique", "apply"]) {
                return ChatReply {
                    mood: OptiMood::Scanning,
                    text: if en {
                        format!("Installing update {} and restarting DFWOptimizer…", info.display_version)
                    } else {
                        format!("J'installe la mise à jour {} et je redémarre DFWOptimizer…", info.display_version)
                    },
                    executed_badge: Some(format!("Update → {}", info.display_version)),
                    auto_actions: vec![OptiAction::InstallUpdate],
                    suggested_buttons: Vec::new(),
                };
            }
            return ChatReply {
                mood: OptiMood::Proud,
                text: if en {
                    format!("Update {} is available! Confirm below to download and install it (SHA-256 verified).", info.display_version)
                } else {
                    format!("La mise à jour {} est disponible ! Clique ci-dessous pour l'installer (vérifiée SHA-256).", info.display_version)
                },
                executed_badge: None,
                auto_actions: Vec::new(),
                suggested_buttons: vec![OptiActionBtn::primary(
                    if en {
                        format!("Install {}", info.display_version)
                    } else {
                        format!("Installer {}", info.display_version)
                    },
                    OptiAction::InstallUpdate,
                )],
            };
        }
        if let UpdateStatus::UpToDate { ref checked_version } = snap.update_status {
            return ChatReply {
                mood: OptiMood::Proud,
                text: if en {
                    format!("You're already up to date ({checked_version})! Checking again just in case.")
                } else {
                    format!("Tu es déjà à jour ({checked_version}) ! Je revérifie quand même.")
                },
                executed_badge: Some(tr(lang, "Vérification MAJ", "Checking updates").to_string()),
                auto_actions: vec![OptiAction::CheckForUpdates],
                suggested_buttons: Vec::new(),
            };
        }
        return ChatReply {
            mood: OptiMood::Scanning,
            text: tr(
                lang,
                "Je vérifie s'il existe une nouvelle version officielle de DFWOptimizer sur GitHub Releases.",
                "Checking GitHub Releases for a newer official version of DFWOptimizer.",
            )
            .to_string(),
            executed_badge: Some(tr(lang, "Vérification MAJ", "Checking updates").to_string()),
            auto_actions: vec![OptiAction::CheckForUpdates],
            suggested_buttons: Vec::new(),
        };
    }
    if matches_any(&norm, &tokens, &["dry run", "dry-run", "simule sans fermer", "simulation"], &[]) {
        return ChatReply {
            mood: OptiMood::Scanning,
            text: tr(
                lang,
                "Je lance une simulation à blanc (dry-run) : aucune appli fermée, juste l'aperçu exact dans les logs.",
                "Running a dry-run simulation: no apps closed, just an exact preview in the logs.",
            )
            .to_string(),
            executed_badge: Some("Dry-run".to_string()),
            auto_actions: vec![OptiAction::RunDryRun],
            suggested_buttons: Vec::new(),
        };
    }
    if matches_any(&norm, &tokens, &[], &["efface", "vide", "supprime", "clear", "delete"])
        && has_any(&norm, &["historique", "history"])
    {
        return ChatReply {
            mood: OptiMood::Alert,
            text: tr(
                lang,
                "Confirme ci-dessous (ou réponds « oui ») pour effacer l'historique des sessions.",
                "Confirm below (or say \"yes\") to clear session history.",
            )
            .to_string(),
            executed_badge: None,
            auto_actions: Vec::new(),
            suggested_buttons: vec![OptiActionBtn::primary(
                tr(lang, "Effacer l'historique", "Clear history"),
                OptiAction::ClearSessionHistory,
            )],
        };
    }
    if has_any(&norm, &["config.json", "fichier config", "ouvre config", "open config"]) {
        return ChatReply {
            mood: OptiMood::Happy,
            text: tr(lang, "J'ouvre le fichier config.json.", "Opening config.json.").to_string(),
            executed_badge: Some("config.json".to_string()),
            auto_actions: vec![OptiAction::OpenConfigFile],
            suggested_buttons: Vec::new(),
        };
    }
    if has_any(&norm, &["copie les logs", "copier les logs", "copy logs", "copie le journal"]) {
        return ChatReply {
            mood: OptiMood::Happy,
            text: tr(lang, "Logs copiés dans le presse-papiers !", "Logs copied to clipboard!").to_string(),
            executed_badge: Some(tr(lang, "Logs copiés", "Logs copied").to_string()),
            auto_actions: vec![OptiAction::CopyLogs],
            suggested_buttons: Vec::new(),
        };
    }

    // 5l. Scan jeux, alimentation, services
    if matches_any(&norm, &tokens, &[], &["scan", "actualise", "refresh", "detecte"])
        && matches_any(&norm, &tokens, &[], &["jeux", "games", "bibliotheque", "library"])
    {
        return ChatReply {
            mood: OptiMood::Scanning,
            text: tr(
                lang,
                "Je rescanne ta bibliothèque de jeux (Steam, Epic, Riot, Minecraft, Roblox, Xbox…).",
                "Rescanning your game library (Steam, Epic, Riot, Minecraft, Roblox, Xbox…).",
            )
            .to_string(),
            executed_badge: Some(tr(lang, "Scan jeux lancé", "Game scan started").to_string()),
            auto_actions: vec![OptiAction::ScanInstalledGames],
            suggested_buttons: Vec::new(),
        };
    }
    if has_any(&norm, &["plan alimentation", "power plan", "performances elevees", "high perf"]) {
        return ChatReply {
            mood: OptiMood::Gaming,
            text: tr(
                lang,
                "Je bascule la gestion automatique du plan d'alimentation Performances élevées.",
                "Toggling automatic High Performance power plan management.",
            )
            .to_string(),
            executed_badge: Some(tr(lang, "Plan alim. basculé", "Power plan toggled").to_string()),
            auto_actions: vec![OptiAction::TogglePowerPlan],
            suggested_buttons: Vec::new(),
        };
    }
    if has_any(&norm, &["services", "service windows"])
        && matches_any(&norm, &tokens, &[], &["arme", "pause", "optimise", "arm"])
    {
        return ChatReply {
            mood: OptiMood::Proud,
            text: tr(
                lang,
                "J'arme les services Windows sûrs recommandés (leur démarrage d'origine n'est jamais modifié).",
                "Arming recommended safe Windows services (their Startup Type is never modified).",
            )
            .to_string(),
            executed_badge: Some(tr(lang, "Services sûrs armés", "Safe services armed").to_string()),
            auto_actions: vec![OptiAction::ArmRecommendedServices],
            suggested_buttons: Vec::new(),
        };
    }

    // 5m. Désarmer une appli précise (utilise SetAppArmed pour ne jamais inverser par erreur)
    if matches_any(
        &norm,
        &tokens,
        &["ne ferme plus", "arrete de fermer", "ne tue plus", "stop closing"],
        &["desarme", "desarmer", "unarm"],
    ) {
        if let Some((proc_name, category)) = extract_target_app(&norm, snap) {
            return ChatReply {
                mood: OptiMood::Happy,
                text: if en {
                    format!("Disarmed {proc_name} — it won't be paused during Game Mode anymore.")
                } else {
                    format!("J'ai désarmé {proc_name} : elle ne sera plus fermée en Mode Jeu.")
                },
                executed_badge: Some(format!("Kill OFF · {proc_name}")),
                auto_actions: vec![OptiAction::SetAppArmed {
                    name: proc_name,
                    category,
                    armed: false,
                }],
                suggested_buttons: Vec::new(),
            };
        }
    }

    // 5n. Armer une appli précise (utilise SetAppArmed pour éviter le bug du toggle)
    if matches_any(
        &norm,
        &tokens,
        &[],
        &["ferme", "fermer", "arme", "armer", "kill", "close", "arm", "tue", "tuer", "vire", "virer", "degage", "bute"],
    ) {
        if let Some((proc_name, category)) = extract_target_app(&norm, snap) {
            if safety::is_process_denied(&proc_name) || safety::is_self_process(&proc_name) {
                return ChatReply {
                    mood: OptiMood::Alert,
                    text: if en {
                        format!("I can't arm {proc_name}: it's protected by the hardcoded Windows / anti-cheat / safety blocklist.")
                    } else {
                        format!("Impossible d'armer {proc_name} : ce processus est protégé par la liste de sécurité Windows / anti-cheat.")
                    },
                    executed_badge: None,
                    auto_actions: Vec::new(),
                    suggested_buttons: Vec::new(),
                };
            }
            if safety::is_in_game_companion_app(&proc_name) {
                return ChatReply {
                    mood: OptiMood::Alert,
                    text: if en {
                        format!("{proc_name} is a gaming companion (chat/music/overlay). I never auto-close it — click below (or say \"yes\") only if you're sure.")
                    } else {
                        format!("{proc_name} est un compagnon de jeu (vocal/musique/overlay). Je ne le ferme jamais d'office — clique seulement (ou réponds « oui ») si tu es sûr.")
                    },
                    executed_badge: None,
                    auto_actions: Vec::new(),
                    suggested_buttons: vec![OptiActionBtn::secondary(
                        if en {
                            format!("Arm {proc_name} anyway")
                        } else {
                            format!("Armer {proc_name} quand même")
                        },
                        OptiAction::SetAppArmed {
                            name: proc_name,
                            category,
                            armed: true,
                        },
                    )],
                };
            }
            if is_app_armed(snap, &proc_name) {
                return ChatReply {
                    mood: OptiMood::Happy,
                    text: if en {
                        format!("{proc_name} is already armed (Kill ON) — it will close automatically during Game Mode.")
                    } else {
                        format!("{proc_name} est déjà armée (Kill ON) : elle se fermera automatiquement en Mode Jeu.")
                    },
                    executed_badge: None,
                    auto_actions: Vec::new(),
                    suggested_buttons: if !snap.active {
                        vec![OptiActionBtn::primary(
                            tr(lang, "Activer le Mode Jeu", "Enable Game Mode"),
                            OptiAction::ActivateGameMode,
                        )]
                    } else {
                        Vec::new()
                    },
                };
            }
            return ChatReply {
                mood: OptiMood::Proud,
                text: if en {
                    format!("Got it! Armed {proc_name} to close during Game Mode and reopen automatically afterward.")
                } else {
                    format!("C'est fait ! J'ai armé {proc_name} : elle se fermera en Mode Jeu et se rouvrira automatiquement ensuite.")
                },
                executed_badge: Some(format!("Kill ON · {proc_name}")),
                auto_actions: vec![OptiAction::SetAppArmed {
                    name: proc_name,
                    category,
                    armed: true,
                }],
                suggested_buttons: Vec::new(),
            };
        }
    }

    // 5o. Diagnostic Gamer & correctifs Windows
    if has_any(&norm, &["hvci", "integrite memoire", "core isolation"]) {
        return ChatReply {
            mood: OptiMood::Alert,
            text: tr(
                lang,
                "HVCI / Isolation du noyau est un réglage de sécurité Windows : je ne le modifie jamais automatiquement. Tu peux consulter son impact dans Système → Diagnostic Gamer.",
                "HVCI / Core Isolation is a Windows security toggle: I never alter it automatically. You can review it under System → Gaming Diagnostics.",
            )
            .to_string(),
            executed_badge: None,
            auto_actions: Vec::new(),
            suggested_buttons: Vec::new(),
        };
    }
    if has_any(&norm, &["game dvr", "dvr", "xbox game bar"])
        && matches_any(&norm, &tokens, &[], &["desactive", "corrige", "fix", "coupe", "disable", "off"])
    {
        return ChatReply {
            mood: OptiMood::Proud,
            text: tr(lang, "Je lance la désactivation de Game DVR.", "Applying the Game DVR fix now.")
                .to_string(),
            executed_badge: Some("Fix · game_dvr".to_string()),
            auto_actions: vec![OptiAction::ApplyGamerFix("game_dvr".to_string())],
            suggested_buttons: Vec::new(),
        };
    }
    if has_any(&norm, &["souris", "mouse accel", "acceleration souris"])
        && matches_any(&norm, &tokens, &[], &["desactive", "corrige", "fix", "coupe", "disable", "off"])
    {
        return ChatReply {
            mood: OptiMood::Proud,
            text: tr(
                lang,
                "Je coupe l'accélération souris Windows pour une visée constante.",
                "Disabling Windows mouse acceleration for consistent aim.",
            )
            .to_string(),
            executed_badge: Some("Fix · mouse_accel".to_string()),
            auto_actions: vec![OptiAction::ApplyGamerFix("mouse_accel".to_string())],
            suggested_buttons: Vec::new(),
        };
    }
    if has_any(&norm, &["diagnostic", "gamer check", "reglages windows", "check windows"]) {
        return ChatReply {
            mood: OptiMood::Scanning,
            text: tr(
                lang,
                "Je lance le Diagnostic Windows Gamer (lecture seule : HAGS, Mode Jeu, Game DVR, souris, MPO, Hz écran).",
                "Running Windows Gaming Diagnostics (read-only: HAGS, Game Mode, Game DVR, mouse accel, MPO, display Hz).",
            )
            .to_string(),
            executed_badge: Some(tr(lang, "Diagnostic lancé", "Scan started").to_string()),
            auto_actions: vec![OptiAction::RunGamerDiagnostics],
            suggested_buttons: Vec::new(),
        };
    }

    // 5p. Restauration générique
    if has_word(&tokens, &["restaure", "restore"]) {
        return ChatReply {
            mood: OptiMood::Proud,
            text: tr(
                lang,
                "Je lance la restauration complète des apps, services et réglages.",
                "Starting full restore of apps, services, and settings.",
            )
            .to_string(),
            executed_badge: Some(tr(lang, "Restauration", "Restore").to_string()),
            auto_actions: vec![OptiAction::RestoreGameMode],
            suggested_buttons: Vec::new(),
        };
    }

    // 5q. Navigation simple (onglets internes uniquement)
    if has_any(&norm, &["ouvre", "aller", "va dans", "affiche", "montre", "open", "go to", "show"]) {
        let dest = if has_any(&norm, &["jeu", "game"]) {
            Some((NavTab::Games, None, None, None, tr(lang, "Mes Jeux", "My Games")))
        } else if has_any(&norm, &["whitelist", "liste blanche"]) {
            Some((NavTab::Apps, Some(AppsSubTab::Whitelist), None, None, "Whitelist"))
        } else if has_any(&norm, &["appli", "app", "process"]) {
            Some((NavTab::Apps, Some(AppsSubTab::Analyze), None, None, tr(lang, "Applications", "Apps")))
        } else if has_any(&norm, &["disque", "disk"]) {
            Some((NavTab::Cleaning, None, Some(CleanSubTab::Disk), None, tr(lang, "Nettoyeur Disque", "Disk Cleaner")))
        } else if has_any(&norm, &["ram", "memoire", "memory"]) {
            Some((NavTab::Cleaning, None, Some(CleanSubTab::Ram), None, tr(lang, "Mémoire RAM", "RAM")))
        } else if has_any(&norm, &["service"]) {
            Some((NavTab::System, None, None, Some(SystemSubTab::Services), tr(lang, "Services", "Services")))
        } else if has_any(&norm, &["reseau", "network", "ping"]) {
            Some((NavTab::System, None, None, Some(SystemSubTab::Network), tr(lang, "Réseau & Ping", "Network & Ping")))
        } else if has_any(&norm, &["gamer", "diagnostic"]) {
            Some((NavTab::System, None, None, Some(SystemSubTab::GamerCheck), tr(lang, "Diagnostic Gamer", "Gaming Diagnostics")))
        } else if has_any(&norm, &["parametre", "setting", "reglage"]) {
            Some((NavTab::Settings, None, None, None, tr(lang, "Paramètres", "Settings")))
        } else if has_any(&norm, &["accueil", "home", "dashboard"]) {
            Some((NavTab::Dashboard, None, None, None, tr(lang, "Accueil", "Home")))
        } else {
            None
        };
        if let Some((tab, sa, sc, ss, lbl)) = dest {
            return ChatReply {
                mood: OptiMood::Happy,
                text: if en {
                    format!("Opening {lbl}.")
                } else {
                    format!("J'ouvre {lbl}.")
                },
                executed_badge: Some(format!("→ {lbl}")),
                auto_actions: vec![OptiAction::Goto(tab, sa, sc, ss)],
                suggested_buttons: Vec::new(),
            };
        }
    }

    // 5r. Diagnostic saccades / lag / FPS drops
    if matches_any(
        &norm,
        &tokens,
        &[],
        &["saccade", "saccades", "microsaccade", "lag", "lags", "freeze", "stutter", "drop", "fps"],
    ) {
        let top_app = snap
            .analyzed_apps
            .iter()
            .filter(|a| a.running && a.safe_to_kill && a.stoppable && !safety::is_in_game_companion_app(&a.name))
            .max_by_key(|a| a.ram_mb.saturating_add(a.vram_mb));
        let detail = if let Some(a) = top_app {
            if en {
                format!(
                    "Live check: RAM {}% · anti-stutter {} · heaviest safe app: {} ({} RAM / {} VRAM). Say \"clean my RAM\" or click below!",
                    snap.metrics.ram_load_percent,
                    if snap.config.memory_cleaner.clean_while_gaming { "ON" } else { "OFF" },
                    a.display_name,
                    format_mb(a.ram_mb, true),
                    format_mb(a.vram_mb, true)
                )
            } else {
                format!(
                    "En direct : RAM {} % · anti-saccades {} · plus grosse appli sûre : {} ({} RAM / {} VRAM). Dis-moi « nettoie ma RAM » ou clique ci-dessous !",
                    snap.metrics.ram_load_percent,
                    if snap.config.memory_cleaner.clean_while_gaming { "ON" } else { "OFF" },
                    a.display_name,
                    format_mb(a.ram_mb, false),
                    format_mb(a.vram_mb, false)
                )
            }
        } else if en {
            format!(
                "Live check: RAM {}% · anti-stutter {} · {} app(s) armed. Try \"clean my RAM\" or \"run gaming diagnostics\".",
                snap.metrics.ram_load_percent,
                if snap.config.memory_cleaner.clean_while_gaming { "ON" } else { "OFF" },
                armed_kill
            )
        } else {
            format!(
                "En direct : RAM {} % · anti-saccades {} · {} appli(s) armée(s). Dis-moi « nettoie ma RAM » ou « lance le diagnostic gamer ».",
                snap.metrics.ram_load_percent,
                if snap.config.memory_cleaner.clean_while_gaming { "ON" } else { "OFF" },
                armed_kill
            )
        };
        let mut btns = Vec::new();
        if snap.elevated {
            btns.push(OptiActionBtn::primary(
                tr(lang, "Purger RAM maintenant", "Clean RAM now"),
                OptiAction::CleanRamNow,
            ));
        }
        if let Some(a) = top_app {
            if !is_app_armed(snap, &a.name) {
                btns.push(OptiActionBtn::secondary(
                    if en {
                        format!("Arm {}", a.display_name)
                    } else {
                        format!("Armer {}", a.display_name)
                    },
                    OptiAction::SetAppArmed {
                        name: a.name.clone(),
                        category: a.suggested_category,
                        armed: true,
                    },
                ));
            }
        }
        if !snap.config.memory_cleaner.clean_while_gaming {
            btns.push(OptiActionBtn::secondary(
                tr(lang, "Activer anti-saccades", "Enable anti-stutter"),
                OptiAction::SetRamAntiStutter(true),
            ));
        }
        return ChatReply {
            mood: OptiMood::Alert,
            text: detail,
            executed_badge: None,
            auto_actions: Vec::new(),
            suggested_buttons: btns,
        };
    }

    // 5s. Bilan / Score Santé
    if matches_any(&norm, &tokens, &[], &["bilan", "score", "etat", "status", "health", "sante", "resume"]) {
        let rep = compute_health_report(snap, armed_kill, lang);
        let text = if en {
            format!(
                "Health score: {}/100 ({} item(s) to improve). RAM {}% ({} free) · {} armed app(s) · Monitoring: {}.",
                rep.score,
                rep.urgent_count,
                snap.metrics.ram_load_percent,
                format_mb(snap.metrics.ram_free_mb, true),
                armed_kill,
                if snap.watching { "ON" } else { "OFF" }
            )
        } else {
            format!(
                "Score Santé : {}/100 ({} point(s) prioritaire(s)). RAM {} % ({} libres) · {} appli(s) armée(s) · Surveillance : {}.",
                rep.score,
                rep.urgent_count,
                snap.metrics.ram_load_percent,
                format_mb(snap.metrics.ram_free_mb, false),
                armed_kill,
                if snap.watching { "ON" } else { "OFF" }
            )
        };
        return ChatReply {
            mood: rep.mood,
            text,
            executed_badge: None,
            auto_actions: Vec::new(),
            suggested_buttons: Vec::new(),
        };
    }

    // 5t. Salutations & remerciements
    if has_word(&tokens, &["salut", "bonjour", "hello", "hey", "hi", "coucou", "yo", "bonsoir", "wesh"]) {
        return ChatReply {
            mood: OptiMood::Happy,
            text: tr(
                lang,
                "Salut ! Pose-moi une question ou donne-moi un ordre : « quelle app consomme le plus ? », « vire les apps inutiles », « nettoie ma RAM », « protège OBS » ou « fais le bilan ».",
                "Hey! Ask me a question or give me a command: \"which app uses the most?\", \"kill useless apps\", \"clean my RAM\", \"protect OBS\", or \"check my PC health\".",
            )
            .to_string(),
            executed_badge: None,
            auto_actions: Vec::new(),
            suggested_buttons: Vec::new(),
        };
    }
    if has_word(&tokens, &["merci", "thanks", "thank", "top", "super", "genial", "parfait", "cool", "nice", "nickel"]) {
        return ChatReply {
            mood: OptiMood::Proud,
            text: tr(lang, "Avec plaisir ! Bon jeu ✨", "Anytime! Have fun gaming ✨").to_string(),
            executed_badge: None,
            auto_actions: Vec::new(),
            suggested_buttons: Vec::new(),
        };
    }

    // 6. Fallback honnête (signale clairement que la demande n'est pas prise en charge)
    ChatReply {
        mood: OptiMood::Thinking,
        text: tr(
            lang,
            "Je ne peux pas effectuer cette demande (soit je n'ai pas compris la formulation, soit DFWOptimizer ne gère pas cette fonction).\nEssaie par exemple :\n• « quelle app consomme le plus ? »\n• « quelles apps consomment beaucoup de RAM ? »\n• « vire les apps inutiles »\n• « protège OBS pour Valorant »\n• « passe le DNS sur Cloudflare »",
            "I can't perform that request (either I didn't understand the phrasing or DFWOptimizer doesn't support it).\nTry for example:\n• \"which app uses the most?\"\n• \"which apps use lots of RAM?\"\n• \"kill useless apps\"\n• \"protect OBS for Valorant\"\n• \"set DNS to Cloudflare\"",
        )
        .to_string(),
        executed_badge: None,
        auto_actions: Vec::new(),
        suggested_buttons: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, ProcessRule};
    use crate::gamer_check::{GamerCheckItem, GamerCheckReport};
    use crate::games_library::InstalledGame;
    use crate::network::{LinkBenchmarkReport, NetworkAnalysisReport, PingStats};
    use crate::state::{LifetimeStats, SessionHistoryEntry};
    use std::collections::VecDeque;
    use std::sync::Arc;

    #[allow(clippy::too_many_arguments)]
    fn mock_app(
        name: &str,
        display_name: &str,
        ram_mb: u64,
        vram_mb: u64,
        cpu_percent: f64,
        gpu_percent: f64,
        safe_to_kill: bool,
        status: AppStopStatus,
    ) -> AnalyzedApp {
        AnalyzedApp {
            name: name.to_string(),
            normalized_name: safety::normalize_process_name(name),
            display_name: display_name.to_string(),
            app_role: "Test".to_string(),
            window_title: None,
            instance_count: 1,
            ram_mb,
            cpu_percent,
            gpu_percent,
            vram_mb,
            has_visible_window: true,
            is_windows_internal: false,
            running: true,
            safe_to_kill,
            suggested_category: ResourceCategory::Ram,
            stoppable: safe_to_kill,
            status,
            impact_score: ram_mb as f64 + vram_mb as f64 * 1.5 + cpu_percent * 20.0,
        }
    }

    fn mock_snap(elevated: bool) -> UiSnapshot {
        let cfg = Config {
            language: Lang::Fr,
            ..Default::default()
        };
        UiSnapshot {
            elevated,
            watching: true,
            active: false,
            optimize_in_progress: false,
            debounce_state: "idle",
            detected_game: "Aucun jeu détecté".to_string(),
            detected_game_process: None,
            metrics: crate::metrics::SystemMetrics {
                ram_total_mb: 16384,
                ram_used_mb: 12000,
                ram_free_mb: 4384,
                ram_load_percent: 73,
                cpu_percent: 24.5,
                vram_used_mb: Some(2450),
                ..Default::default()
            },
            baseline_ram_used_mb: None,
            last_counts: Default::default(),
            last_power_plan: None,
            config: Arc::new(cfg),
            config_rev: 0,
            apps_rev: 0,
            services_rev: 0,
            games_rev: 0,
            blocked_warnings: Arc::new(Vec::new()),
            analyzed_apps: Arc::new(Vec::new()),
            auto_config_plan: None,
            last_auto_config_summary: None,
            last_memory_clean: None,
            memory_clean_in_progress: false,
            disk_entries: Arc::new(Vec::new()),
            disk_version: 0,
            disk_active_preset: Some(crate::disk_cleaner::DiskCleanPreset::Default),
            disk_loaded: true,
            disk_busy: false,
            disk_status: String::new(),
            disk_source_summary: String::new(),
            disk_reclaimable_bytes: 512 * 1024 * 1024,
            disk_last_freed_bytes: None,
            lifetime_stats: LifetimeStats {
                disk_bytes_freed: 2 * 1024 * 1024 * 1024,
                ram_mb_freed: 4096,
                apps_closed: 120,
            },
            net_busy: false,
            net_active: false,
            net_status: String::new(),
            net_analysis: None,
            live_services: Arc::new(Vec::new()),
            active_snapshot: None,
            pending_restore_failures: Vec::new(),
            session_history: Arc::new(vec![SessionHistoryEntry {
                started_at_unix: 1,
                ended_at_unix: 2221,
                duration_secs: 2220,
                reason: "Auto".to_string(),
                game_name: Some("VALORANT-Win64-Shipping.exe".to_string()),
                profile_applied: None,
                ram_freed_mb: 1850,
                apps_closed: 14,
                apps_relaunched: 5,
                services_stopped: 12,
                restore_failures: 0,
            }]),
            gamer_report: None,
            gamer_busy: false,
            installed_games: Arc::new(vec![InstalledGame {
                name: "VALORANT".to_string(),
                exe_name: "VALORANT-Win64-Shipping.exe".to_string(),
                exe_norm: "valorant-win64-shipping.exe".to_string(),
                exe_path: None,
                icon_source: None,
                source: "Riot",
            }]),
            games_scanning: false,
            notification_seq: 0,
            notices: Arc::new(VecDeque::new()),
            update_status: UpdateStatus::Idle,
            update_restart_pending: false,
            logs: Arc::new(VecDeque::new()),
        }
    }

    fn mock_snap_with_apps(elevated: bool) -> UiSnapshot {
        let mut snap = mock_snap(elevated);
        let mut cfg = (*snap.config).clone();
        cfg.kill_processes.push(ProcessRule {
            name: "chrome.exe".to_string(),
            category: ResourceCategory::Ram,
            enabled: true,
            force_kill: false,
            relaunch_on_exit: true,
            note: String::new(),
        });
        cfg.whitelist_processes.push("obs64.exe".to_string());
        snap.config = Arc::new(cfg);
        snap.analyzed_apps = Arc::new(vec![
            mock_app("wallpaper64.exe", "Wallpaper Engine", 640, 980, 1.8, 12.0, true, AppStopStatus::StoppableCandidate),
            mock_app("chrome.exe", "Google Chrome", 1420, 210, 4.2, 2.0, true, AppStopStatus::KillEnabled),
            mock_app("Discord.exe", "Discord", 520, 140, 2.5, 1.0, true, AppStopStatus::StoppableCandidate),
            mock_app("Code.exe", "VS Code", 780, 90, 9.5, 0.5, true, AppStopStatus::StoppableCandidate),
            mock_app("obs64.exe", "OBS Studio", 320, 400, 6.0, 5.0, false, AppStopStatus::Whitelisted),
        ]);
        snap.net_analysis = Some(Arc::new(NetworkAnalysisReport {
            quality_score: 96,
            quality_label_fr: "Excellent".to_string(),
            links: LinkBenchmarkReport {
                wifi_label: "Wi-Fi".to_string(),
                wifi_stats: None,
                eth_label: "Ethernet".to_string(),
                eth_stats: None,
                recommended_mode: NetworkRoutingMode::EthernetOnly,
                recommendation_fr: "Ethernet".to_string(),
            },
            dns_results: Vec::new(),
            fastest_dns: Some(DnsPreset::Cloudflare),
            game_servers: vec![PingStats::from_samples("162.249.72.1", "Riot EU", 3, &[18.0, 19.0, 20.0])],
            discovered_mtu: Some(1500),
        }));
        snap.gamer_report = Some(Arc::new(GamerCheckReport {
            score: 80,
            optimal_count: 4,
            attention_count: 1,
            info_count: 1,
            checked_at_unix: 100,
            items: vec![GamerCheckItem {
                id: "game_dvr",
                category: "Jeu",
                title: "Game DVR".to_string(),
                current_value: "ON".to_string(),
                status: GamerCheckStatus::Attention,
                recommendation: "Désactiver".to_string(),
                can_apply: true,
            }],
        }));
        snap
    }

    #[test]
    fn typo_matcher_handles_common_typos_without_false_positives() {
        assert!(token_matches_root("connsommes", "consomme"));
        assert!(token_matches_root("netoie", "nettoie"));
        assert!(token_matches_root("proteje", "protege"));
        assert!(token_matches_root("competitf", "competitif"));
        assert!(token_matches_root("overclok", "overclock"));
        assert!(token_matches_root("temprature", "temperature"));
        assert!(!token_matches_root("overwolf", "overclock"));
        assert!(!token_matches_root("program", "ram"));
        assert!(!token_matches_root("balanced", "ban"));
    }

    #[test]
    fn chat_executes_ram_purge_when_admin_and_prompts_when_standard() {
        let admin_snap = mock_snap(true);
        let r1 = process_chat_message("Nettoie ma RAM !", &[], &admin_snap, 4, true, true, Lang::Fr);
        assert!(matches!(r1.auto_actions.as_slice(), [OptiAction::CleanRamNow]));
        assert!(r1.executed_badge.is_some());

        let std_snap = mock_snap(false);
        let r2 = process_chat_message("clean my memory", &[], &std_snap, 4, true, true, Lang::En);
        assert!(r2.auto_actions.is_empty());
        assert_eq!(r2.mood, OptiMood::Alert);
        assert!(r2
            .suggested_buttons
            .iter()
            .any(|b| matches!(b.action, OptiAction::RelaunchAdmin)));
    }

    #[test]
    fn chat_handles_game_mode_dns_theme_and_presets() {
        let snap = mock_snap(true);
        let r_on = process_chat_message("active le mode jeu", &[], &snap, 5, true, true, Lang::Fr);
        assert!(matches!(r_on.auto_actions.as_slice(), [OptiAction::ActivateGameMode]));

        let r_off = process_chat_message("disable game mode", &[], &snap, 5, true, true, Lang::En);
        assert!(matches!(r_off.auto_actions.as_slice(), [OptiAction::RestoreGameMode]));

        let r_dns = process_chat_message("passe le DNS sur Cloudflare", &[], &snap, 5, true, true, Lang::Fr);
        assert!(matches!(
            r_dns.auto_actions.as_slice(),
            [OptiAction::SetDnsPreset(DnsPreset::Cloudflare)]
        ));

        let r_theme = process_chat_message("passe en thème clair", &[], &snap, 5, true, true, Lang::Fr);
        assert!(matches!(r_theme.auto_actions.as_slice(), [OptiAction::SetTheme(false)]));

        let r_comp = process_chat_message("applique le profil compétitif", &[], &snap, 5, true, true, Lang::Fr);
        assert!(matches!(
            r_comp.auto_actions.as_slice(),
            [OptiAction::ApplyOptiPreset(OptiPreset::Competitive)]
        ));
    }

    #[test]
    fn chat_handles_colloquial_bulk_kill_and_arm_only() {
        let snap = mock_snap_with_apps(true);

        let r1 = process_chat_message(
            "Vire toute les apps qui me servent à rien",
            &[],
            &snap,
            3,
            true,
            true,
            Lang::Fr,
        );
        assert_eq!(r1.auto_actions.len(), 2);
        assert!(matches!(r1.auto_actions[0], OptiAction::ArmAllStkSafe));
        assert!(matches!(r1.auto_actions[1], OptiAction::ActivateGameMode));
        assert!(r1.text.contains("Wallpaper Engine") || r1.text.contains("Chrome"));

        let r2 = process_chat_message("Tue ce qui est inutile", &[], &snap, 3, true, true, Lang::Fr);
        assert!(matches!(r2.auto_actions.as_slice(), [OptiAction::ArmAllStkSafe, OptiAction::ActivateGameMode]));

        let r3 = process_chat_message("kill useless apps", &[], &snap, 3, true, true, Lang::En);
        assert!(matches!(r3.auto_actions.as_slice(), [OptiAction::ArmAllStkSafe, OptiAction::ActivateGameMode]));

        let r4 = process_chat_message("arme les applis inutiles", &[], &snap, 3, true, true, Lang::Fr);
        assert!(matches!(r4.auto_actions.as_slice(), [OptiAction::ArmAllStkSafe]));
    }

    #[test]
    fn chat_answers_live_telemetry_analytics_with_typos() {
        let snap = mock_snap_with_apps(true);

        let r_top = process_chat_message("Quelle app consomme le plus ?", &[], &snap, 1, true, true, Lang::Fr);
        assert!(r_top.auto_actions.is_empty());
        assert!(r_top.text.contains("Wallpaper Engine") || r_top.text.contains("Google Chrome"));

        let r_ram = process_chat_message("Quelles apps connsommes bcp de ram", &[], &snap, 1, true, true, Lang::Fr);
        assert!(r_ram.auto_actions.is_empty());
        assert!(r_ram.text.contains("Google Chrome"));

        let r_vram = process_chat_message("Qu'est-ce qui bouffe ma VRAM ?", &[], &snap, 1, true, true, Lang::Fr);
        assert!(r_vram.text.contains("Wallpaper Engine"));

        let r_cpu = process_chat_message("Quelle app utilise le plus de CPU ?", &[], &snap, 1, true, true, Lang::Fr);
        assert!(r_cpu.text.contains("VS Code"));

        let r_armed = process_chat_message("Quelles apps seront fermées ?", &[], &snap, 1, true, true, Lang::Fr);
        assert!(r_armed.text.contains("chrome.exe"));

        let r_wl = process_chat_message("Quelles apps sont protégées ?", &[], &snap, 1, true, true, Lang::Fr);
        assert!(r_wl.text.contains("obs64.exe"));

        let r_stats = process_chat_message("Combien j'ai économisé ?", &[], &snap, 1, true, true, Lang::Fr);
        assert!(r_stats.text.contains("VALORANT"));

        let r_games = process_chat_message("Quels jeux sont installés ?", &[], &snap, 1, true, true, Lang::Fr);
        assert!(r_games.text.contains("VALORANT"));

        let r_ping = process_chat_message("Quel est mon ping ?", &[], &snap, 1, true, true, Lang::Fr);
        assert!(r_ping.text.contains("96/100"));
        assert!(r_ping.text.contains("Riot EU"));

        let r_gc = process_chat_message("Qu'a trouvé le diagnostic gamer ?", &[], &snap, 1, true, true, Lang::Fr);
        assert!(r_gc.text.contains("Game DVR"));
        assert!(r_gc.text.contains("80/100"));
    }

    #[test]
    fn chat_triggers_live_scan_when_apps_empty() {
        let snap = mock_snap(true);
        let r = process_chat_message("Quelle app consomme le plus ?", &[], &snap, 0, true, true, Lang::Fr);
        assert!(matches!(r.auto_actions.as_slice(), [OptiAction::RefreshAppsScan]));
        assert_eq!(r.mood, OptiMood::Scanning);
    }

    #[test]
    fn chat_supports_followup_confirmations_and_cancel() {
        let snap = mock_snap(true);
        let first = process_chat_message("nettoie mon disque", &[], &snap, 2, true, true, Lang::Fr);
        assert!(first.auto_actions.is_empty());
        let history = vec![OptiChatMessage {
            sender: ChatSender::Opti,
            text: first.text,
            executed_badge: None,
            actions: first.suggested_buttons,
        }];

        let yes = process_chat_message("vas-y", &history, &snap, 2, true, true, Lang::Fr);
        assert!(matches!(yes.auto_actions.as_slice(), [OptiAction::CleanDiskNow]));

        let no = process_chat_message("non", &history, &snap, 2, true, true, Lang::Fr);
        assert!(no.auto_actions.is_empty());
    }

    #[test]
    fn chat_fixes_toggle_bug_and_supports_unwhitelist() {
        let snap = mock_snap_with_apps(true);

        // chrome.exe est déjà armé dans mock_snap_with_apps : ne doit PAS basculer en OFF !
        let already = process_chat_message("ferme Chrome", &[], &snap, 1, true, true, Lang::Fr);
        assert!(already.auto_actions.is_empty());
        assert!(already.text.contains("déjà armée"));

        let disarm = process_chat_message("désarme Chrome", &[], &snap, 1, true, true, Lang::Fr);
        assert!(matches!(
            disarm.auto_actions.as_slice(),
            [OptiAction::SetAppArmed { name, armed: false, .. }] if name == "chrome.exe"
        ));

        let un_wl = process_chat_message("retire OBS de la whitelist", &[], &snap, 1, true, true, Lang::Fr);
        assert!(matches!(
            un_wl.auto_actions.as_slice(),
            [OptiAction::UnwhitelistApp(name)] if name == "obs64.exe"
        ));
    }

    #[test]
    fn chat_refuses_out_of_scope_requests_honestly() {
        let snap = mock_snap(true);
        let prompts = [
            "Overclock mon GPU",
            "Quelle est la température de mon CPU ?",
            "Mets à jour mes pilotes NVIDIA",
            "Fais un scan antivirus",
            "Nettoie le registre Windows",
            "Désinstalle Chrome",
            "Baisse les graphismes de Valorant",
            "Fais un speedtest fibre",
            "Éteins mon PC",
            "Quelle météo fait-il ?",
            "Lance Valorant",
        ];
        for p in prompts {
            let r = process_chat_message(p, &[], &snap, 0, true, true, Lang::Fr);
            assert!(
                r.auto_actions.is_empty(),
                "Expected no auto action for out-of-scope prompt: {p}"
            );
            assert!(
                r.executed_badge.is_none(),
                "Expected no executed badge for out-of-scope prompt: {p}"
            );
        }

        // Anti-cheat Q&A ne doit PAS être bloqué par "cheat"
        let ac = process_chat_message("Est-ce safe avec Vanguard anti-cheat ?", &[], &snap, 0, true, true, Lang::Fr);
        assert!(ac.text.contains("Vanguard"));

        // Self-update de DFWOptimizer ne doit PAS être bloqué par la règle pilotes
        let upd = process_chat_message("Vérifie les mises à jour de l'app", &[], &snap, 0, true, true, Lang::Fr);
        assert!(matches!(upd.auto_actions.as_slice(), [OptiAction::CheckForUpdates]));
    }

    #[test]
    fn chat_whitelists_apps_and_guards_critical_and_disk_delete() {
        let snap = mock_snap(true);

        let r_wl = process_chat_message("protège OBS", &[], &snap, 5, true, true, Lang::Fr);
        assert!(matches!(
            r_wl.auto_actions.as_slice(),
            [OptiAction::WhitelistApp(name)] if name == "obs64.exe"
        ));

        let r_game_wl = process_chat_message("protège Chrome pour Valorant", &[], &snap, 5, true, true, Lang::Fr);
        assert!(matches!(
            r_game_wl.auto_actions.as_slice(),
            [OptiAction::AddGameWhitelist { game, process }]
                if game == "VALORANT-Win64-Shipping.exe" && process == "chrome.exe"
        ));

        let r_deny = process_chat_message("ferme explorer.exe", &[], &snap, 5, true, true, Lang::Fr);
        assert!(r_deny.auto_actions.is_empty());
        assert_eq!(r_deny.mood, OptiMood::Alert);

        let r_comp_close = process_chat_message("ferme Discord", &[], &snap, 5, true, true, Lang::Fr);
        assert!(r_comp_close.auto_actions.is_empty());
        assert_eq!(r_comp_close.suggested_buttons.len(), 1);

        let r_disk = process_chat_message("nettoie mon disque", &[], &snap, 5, true, true, Lang::Fr);
        assert!(r_disk.auto_actions.is_empty());
        assert!(r_disk
            .suggested_buttons
            .iter()
            .any(|b| matches!(b.action, OptiAction::CleanDiskNow)));
    }
}
