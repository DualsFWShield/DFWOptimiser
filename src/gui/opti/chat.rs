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
use crate::gui::opti::{GamePresetKind, OptiAction, OptiMood};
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChatActionKind {
    RemoveWhitelist { game: Option<(String, String)> },
    AddWhitelist { game: Option<(String, String)> },
    AddKill { game: Option<(String, String)> },
    RemoveKill { game: Option<(String, String)> },
    AddRelaunchExclusion,
    RemoveRelaunchExclusion,
    InspectWhitelist { game: Option<(String, String)> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatTurnContext {
    pub kind: ChatActionKind,
    pub last_apps: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct OptiChatMessage {
    pub sender: ChatSender,
    pub text: String,
    pub executed_badge: Option<String>,
    pub actions: Vec<OptiActionBtn>,
    pub turn_ctx: Option<ChatTurnContext>,
}

#[derive(Debug, Clone)]
pub struct ChatReply {
    pub mood: OptiMood,
    pub text: String,
    pub executed_badge: Option<String>,
    pub auto_actions: Vec<OptiAction>,
    pub suggested_buttons: Vec<OptiActionBtn>,
    pub turn_ctx: Option<ChatTurnContext>,
}

pub fn welcome_message(snap: &UiSnapshot, lang: Lang) -> OptiChatMessage {
    let text = if lang == Lang::En {
        format!(
            "Hey! I'm Opti (local PC assistant, RAM at {}%). Ask me naturally — e.g. \"which app uses the most?\", \"kill useless apps\", \"optimize my RAM and clean disk\", \"protect OBS\", or \"set DNS to Cloudflare\". If DFWOptimizer can't do something, I'll tell you honestly!",
            snap.metrics.ram_load_percent
        )
    } else {
        format!(
            "Salut ! Je suis Opti (assistant PC 100 % local, RAM à {} %). Parle-moi naturellement : « quelle app consomme le plus ? », « vire les apps inutiles », « optimise ma RAM et nettoie le disque », « protège OBS » ou « passe le DNS sur Cloudflare ». Si DFWOptimizer ne peut pas faire une action, je te le dirai clairement !",
            snap.metrics.ram_load_percent
        )
    };
    OptiChatMessage {
        sender: ChatSender::Opti,
        text,
        executed_badge: None,
        actions: Vec::new(),
        turn_ctx: None,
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

fn is_optimize_or_clean_verb(norm: &str, tokens: &[String]) -> bool {
    matches_any(
        norm,
        tokens,
        &[
            "speed up",
            "plus vite",
            "plus fluide",
            "fais de la place",
            "faire de la place",
            "gagne des fps",
            "gagner des fps",
            "plus de fps",
        ],
        &[
            "optimise",
            "optimiser",
            "opti",
            "boost",
            "booster",
            "booste",
            "ameliore",
            "ameliorer",
            "accelere",
            "accelerer",
            "allege",
            "alleger",
            "soulage",
            "soulager",
            "rafraichis",
            "rafraichir",
            "nettoie",
            "nettoyer",
            "purge",
            "purger",
            "vide",
            "vider",
            "libere",
            "liberer",
            "clean",
            "flush",
            "free",
            "clear",
            "tune",
            "tweak",
            "fix",
            "corrige",
            "repare",
            "prepare",
            "configure",
            "regle",
            "baisse",
            "reduis",
            "diminue",
            "augmente",
            "gagne",
            "gagner",
            "optimize",
            "optimizes",
            "boosts",
        ],
    )
}

fn is_slow_or_lag_complaint(norm: &str, tokens: &[String]) -> bool {
    matches_any(
        norm,
        tokens,
        &[
            "chute de fps",
            "peu de fps",
            "low fps",
            "fps bas",
            "mon pc est lent",
            "ca rame",
            "c est lent",
            "c'est lent",
            "pc slow",
            "slow pc",
            "je lag",
            "mon jeu lag",
        ],
        &[
            "rame",
            "ramait",
            "lent",
            "lente",
            "lenteur",
            "ralenti",
            "ralentit",
            "ralentissement",
            "saccade",
            "saccades",
            "microsaccade",
            "lag",
            "lags",
            "lagge",
            "freeze",
            "freezes",
            "stutter",
            "stuttering",
            "drop",
            "drops",
            "sluggish",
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
    ("world of warcraft", "Wow.exe"),
    ("marvel rivals", "Marvel-Win64-Shipping.exe"),
    ("baldurs gate", "bg3.exe"),
    ("baldur's gate", "bg3.exe"),
    ("call of duty", "cod.exe"),
    ("rainbow six", "RainbowSix.exe"),
    ("elden ring", "eldenring.exe"),
    ("helldivers", "helldivers2.exe"),
    ("cyberpunk", "Cyberpunk2077.exe"),
    ("battlefield", "bf2042.exe"),
    ("valorant", "VALORANT-Win64-Shipping.exe"),
    ("fortnite", "FortniteClient-Win64-Shipping.exe"),
    ("minecraft", "javaw.exe"),
    ("roblox", "RobloxPlayerBeta.exe"),
    ("overwatch", "Overwatch.exe"),
    ("palworld", "Palworld-Win64-Shipping.exe"),
    ("deadlock", "project8.exe"),
    ("warzone", "cod.exe"),
    ("genshin", "GenshinImpact.exe"),
    ("destiny", "destiny2.exe"),
    ("tarkov", "EscapeFromTarkov.exe"),
    ("league", "League of Legends.exe"),
    ("siege", "RainbowSix.exe"),
    ("dota", "dota2.exe"),
    ("pubg", "TslGame.exe"),
    ("apex", "r5apex.exe"),
    ("rust", "RustClient.exe"),
    ("cs2", "cs2.exe"),
    ("lol", "League of Legends.exe"),
    ("cod", "cod.exe"),
    ("gta", "GTA5.exe"),
    ("wow", "Wow.exe"),
    ("r6", "RainbowSix.exe"),
];

fn text_contains_game_alias(text: &str, alias: &str) -> bool {
    if alias.len() <= 3 {
        text.split([' ', '-', '\'']).any(|t| t == alias)
    } else {
        text.contains(alias)
    }
}

fn find_game_in_area(search_area: &str, snap: &UiSnapshot) -> Option<(String, String)> {
    let matches_stored = |raw_game: &str| -> bool {
        let low_raw = normalize_text(raw_game);
        let stem = low_raw.trim_end_matches(".exe").trim();
        let pretty = normalize_text(&view_model::pretty_game_name(raw_game));
        (!low_raw.is_empty() && search_area.contains(&low_raw))
            || (stem.len() >= 3 && text_contains_game_alias(search_area, stem))
            || (pretty.len() >= 3 && text_contains_game_alias(search_area, &pretty))
    };

    // 1. Whitelists par jeu existantes (conserve exactement le nom stocké)
    for gw in &snap.config.game_whitelists {
        if matches_stored(&gw.game) {
            return Some((gw.game.clone(), view_model::pretty_game_name(&gw.game)));
        }
    }
    // 2. Profils par jeu existants
    for gp in &snap.config.game_profiles {
        if matches_stored(&gp.game) {
            return Some((gp.game.clone(), view_model::pretty_game_name(&gp.game)));
        }
    }
    // 3. Jeux installés scannés
    for game in snap.installed_games.iter() {
        let low_name = normalize_text(&game.name);
        let low_exe = normalize_text(&game.exe_name);
        let stem = low_exe.trim_end_matches(".exe").trim();
        if (!low_name.is_empty() && text_contains_game_alias(search_area, &low_name))
            || (!low_exe.is_empty() && search_area.contains(&low_exe))
            || (stem.len() >= 3 && text_contains_game_alias(search_area, stem))
        {
            return Some((game.exe_name.clone(), game.name.clone()));
        }
    }
    // 4. Jeux détectés historiquement
    for det in &snap.config.detected_games {
        if matches_stored(det) {
            return Some((det.clone(), view_model::pretty_game_name(det)));
        }
    }
    // 5. Alias connus
    for (alias, exe) in KNOWN_GAME_ALIASES {
        if text_contains_game_alias(search_area, alias) {
            return Some(((*exe).to_string(), view_model::pretty_game_name(exe)));
        }
    }
    None
}

fn extract_target_game(norm: &str, snap: &UiSnapshot) -> Option<(String, String)> {
    // Masque les noms d'applis contenant un nom de jeu (ex. "Valorant Tracker" ≠ jeu "VALORANT")
    let masked = norm.replace("valorant tracker", " ");
    let markers = [
        " du jeux ",
        " du jeu ",
        " de jeux ",
        " de jeu ",
        " le jeu ",
        " les jeux ",
        " for game ",
        " of game ",
        " pour le jeu ",
        " pour ",
        " for ",
        " sur le jeu ",
        " sur ",
        " on ",
        " dans ",
        " in ",
        " pendant ",
        " while ",
        " whitelist du ",
        " whitelist de la ",
        " whitelist de ",
        " whitelist d'",
        " whitelist ",
        " kills du ",
        " kills de ",
        " kills ",
        " from ",
        " de ",
        " du ",
        " of ",
    ];

    for m in markers {
        let mut rest = masked.as_str();
        while let Some((_, tail)) = rest.split_once(m) {
            let trimmed_tail = tail.trim();
            if let Some(found) = find_game_in_area(trimmed_tail, snap) {
                return Some(found);
            }
            rest = trimmed_tail;
        }
    }

    // Fallback ordre inversé si le message mentionne un contexte de règle / jeu
    if has_any(
        &masked,
        &["whitelist", "liste blanche", "jeu", "jeux", "game", "profil", "regle", "kill", "kills"],
    ) {
        return find_game_in_area(&masked, snap);
    }
    None
}

fn resolve_stored_process(query: &str, list: &[String]) -> Option<String> {
    let q_norm = safety::normalize_process_name(query);
    let q_stem = dedup_adjacent(q_norm.trim_end_matches(".exe"));
    if q_stem.is_empty() {
        return None;
    }
    // 1. Correspondance exacte normalisée
    if let Some(exact) = list
        .iter()
        .find(|item| safety::normalize_process_name(item) == q_norm)
    {
        return Some(exact.clone());
    }
    // 2. Correspondance préfixe / sous-chaîne sur les racines >= 4 car.
    if q_stem.len() >= 4 {
        if let Some(sub) = list.iter().find(|item| {
            let n = safety::normalize_process_name(item);
            let stem = dedup_adjacent(n.trim_end_matches(".exe"));
            stem.contains(&q_stem) || (stem.len() >= 4 && q_stem.contains(&stem))
        }) {
            return Some(sub.clone());
        }
    }
    // 3. Faute de frappe légère (Damerau-Levenshtein <= 1 sur >= 5 car.)
    if q_stem.len() >= 5 {
        if let Some(fuzzy) = list.iter().find(|item| {
            let n = safety::normalize_process_name(item);
            let stem = dedup_adjacent(n.trim_end_matches(".exe"));
            stem.len() >= 5
                && stem.len().abs_diff(q_stem.len()) <= 1
                && damerau_levenshtein(&stem, &q_stem) <= 1
        }) {
            return Some(fuzzy.clone());
        }
    }
    None
}

fn strip_game_mentions(text: &str, target_game: Option<&(String, String)>) -> String {
    let mut out = text.to_string();
    if let Some((exe, label)) = target_game {
        for cand in [
            normalize_text(exe),
            normalize_text(exe.trim_end_matches(".exe")),
            normalize_text(label),
        ] {
            if cand.len() >= 3 {
                out = out.replace(&cand, " ");
            }
        }
        let exe_norm = safety::normalize_process_name(exe);
        for (alias, known_exe) in KNOWN_GAME_ALIASES {
            if safety::normalize_process_name(known_exe) == exe_norm {
                if alias.len() <= 3 {
                    let tokens: Vec<&str> = out
                        .split(' ')
                        .filter(|t| *t != *alias)
                        .collect();
                    out = tokens.join(" ");
                } else {
                    out = out.replace(alias, " ");
                }
            }
        }
    }
    out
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

fn normalize_preserving_separators(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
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
            ',' | ';' | '+' | '&' | '/' => {
                out.push_str(" , ");
                continue;
            }
            c if c.is_ascii_alphanumeric() || c == '\'' || c == '.' || c == '-' => c,
            _ => ' ',
        };
        out.push(mapped);
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn resolve_single_app_token(
    tok: &str,
    snap: &UiSnapshot,
    target_game: Option<&(String, String)>,
) -> (String, ResourceCategory) {
    if let Some((game_exe, _)) = target_game {
        let gnorm = safety::normalize_process_name(game_exe);
        if let Some(gw) = snap
            .config
            .game_whitelists
            .iter()
            .find(|g| safety::normalize_process_name(&g.game) == gnorm)
        {
            if let Some(stored) = resolve_stored_process(tok, &gw.processes) {
                return (stored, ResourceCategory::Ram);
            }
        }
        if let Some(gp) = snap
            .config
            .game_profiles
            .iter()
            .find(|g| safety::normalize_process_name(&g.game) == gnorm)
        {
            if let Some(stored) = resolve_stored_process(tok, &gp.extra_kill_processes) {
                return (stored, ResourceCategory::Ram);
            }
        }
    }
    if let Some(stored) = resolve_stored_process(tok, &snap.config.whitelist_processes) {
        return (stored, ResourceCategory::Ram);
    }
    let kill_names: Vec<String> = snap
        .config
        .kill_processes
        .iter()
        .map(|r| r.name.clone())
        .collect();
    if let Some(stored) = resolve_stored_process(tok, &kill_names) {
        let cat = snap
            .config
            .kill_processes
            .iter()
            .find(|r| r.name == stored)
            .map(|r| r.category)
            .unwrap_or(ResourceCategory::Ram);
        return (stored, cat);
    }
    if let Some(stored) = resolve_stored_process(tok, &snap.config.relaunch_exclusions) {
        return (stored, ResourceCategory::Ram);
    }
    let analyzed_names: Vec<String> = snap
        .analyzed_apps
        .iter()
        .map(|a| a.name.clone())
        .collect();
    if let Some(stored) = resolve_stored_process(tok, &analyzed_names) {
        let cat = snap
            .analyzed_apps
            .iter()
            .find(|a| a.name == stored)
            .map(|a| a.suggested_category)
            .unwrap_or(ResourceCategory::Ram);
        return (stored, cat);
    }
    let proc_name = if tok.ends_with(".exe") {
        tok.to_string()
    } else {
        format!("{tok}.exe")
    };
    (proc_name, ResourceCategory::Ram)
}

const APP_EXTRACTION_STOPWORDS: &[&str] = &[
    "protege", "proteger", "deprotege", "whitelist", "whiteliste", "liste", "blanche",
    "garde", "garder", "protect", "unprotect", "keep", "ferme", "fermer", "arme",
    "armer", "desarme", "desarmer", "unarm", "kill", "kills", "close", "arm", "tue",
    "tuer", "vire", "virer", "degage", "bute", "retire", "retirer", "enleve", "enlever",
    "supprime", "supprimer", "remove", "touche", "ouvert", "ouverte", "relance",
    "relancer", "relaunch", "exclus", "exclure", "exclude", "exclusion", "exclusions",
    "apres", "after", "uniquement", "seulement", "only", "en", "jeu", "jeux", "game",
    "games", "mode", "l", "le", "la", "les", "mon", "ma", "mes", "un", "une", "de",
    "du", "des", "d", "ne", "pas", "plus", "never", "my", "the", "app", "appli",
    "applis", "apps", "application", "process", "processus", "please", "svp", "stp",
    "don", "t", "do", "not", "always", "toujours", "global", "globale", "ajoute",
    "ajouter", "add", "met", "mets", "mettre", "a", "au", "aux", "dans", "in", "into",
    "to", "for", "pour", "est", "ce", "que", "sera", "fermee", "protegee", "with",
    "from", "of", "sur", "on", "pendant", "while", "profil", "regle", "regles",
    "aussi", "egalement", "pareil", "meme", "chose", "also", "too", "same", "as",
    "well", "et", "and", "ainsi", "puis",
];

fn split_list_segments(text: &str) -> Vec<String> {
    let mut normalized = format!(" {} ", text);
    for sep in [" ainsi que ", " et ", " and ", " puis ", ";", "+", "&", "/"] {
        normalized = normalized.replace(sep, " , ");
    }
    normalized
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn push_unique_app(
    out: &mut Vec<(String, ResourceCategory)>,
    seen: &mut Vec<String>,
    item: (String, ResourceCategory),
) {
    let norm = safety::normalize_process_name(&item.0);
    if !norm.is_empty() && !seen.contains(&norm) {
        seen.push(norm);
        out.push(item);
    }
}

fn extract_target_apps(
    raw: &str,
    _norm: &str,
    snap: &UiSnapshot,
    target_game: Option<&(String, String)>,
) -> Vec<(String, ResourceCategory)> {
    let sep_norm = normalize_preserving_separators(raw);
    let clause_markers = [
        " de la whitelist",
        " dans la whitelist",
        " a la whitelist",
        " de ma whitelist",
        " dans ma whitelist",
        " from whitelist",
        " from the whitelist",
        " to whitelist",
        " to the whitelist",
        " de la liste blanche",
        " dans la liste blanche",
        " a la liste blanche",
        " aux kills",
        " des kills",
        " du kill",
        " de la relance",
        " des exclusions",
        " apres le jeu",
        " apres la partie",
        " du jeux",
        " du jeu",
        " de jeux",
        " de jeu",
        " pour ",
        " for ",
        " sur ",
        " on ",
        " pendant ",
        " while ",
        " from ",
    ];
    let head = clause_markers
        .iter()
        .fold(sep_norm.as_str(), |acc, m| acc.split_once(m).map(|(h, _)| h).unwrap_or(acc));

    let cleaned_area = strip_game_mentions(&sep_norm, target_game);

    for area in [head, cleaned_area.as_str()] {
        let mut results = Vec::new();
        let mut seen = Vec::new();
        for seg in split_list_segments(area) {
            let clean_seg = strip_game_mentions(&seg, target_game);
            let stripped_words: Vec<&str> = clean_seg
                .split([' ', '-'])
                .map(|w| w.trim_start_matches("l'").trim_start_matches("d'").trim_matches('\''))
                .filter(|w| !w.is_empty() && !APP_EXTRACTION_STOPWORDS.contains(w))
                .collect();
            if stripped_words.is_empty() {
                continue;
            }
            let joined = stripped_words.join(" ");
            if let Some(found) = find_known_app_in_text(&joined, snap) {
                push_unique_app(&mut results, &mut seen, found);
                // S'il reste d'autres mots non couverts dans le segment (sans virgule)
                if stripped_words.len() > 2 {
                    for w in &stripped_words {
                        if w.len() >= 3 {
                            let resolved = if let Some(known) = find_known_app_in_text(w, snap) {
                                known
                            } else {
                                resolve_single_app_token(w, snap, target_game)
                            };
                            push_unique_app(&mut results, &mut seen, resolved);
                        }
                    }
                }
                continue;
            }
            for w in &stripped_words {
                if w.len() >= 3 {
                    let resolved = resolve_single_app_token(w, snap, target_game);
                    push_unique_app(&mut results, &mut seen, resolved);
                }
            }
        }
        if !results.is_empty() {
            return results;
        }
    }
    Vec::new()
}

#[allow(dead_code)]
fn extract_target_app(
    norm: &str,
    snap: &UiSnapshot,
    target_game: Option<&(String, String)>,
) -> Option<(String, ResourceCategory)> {
    extract_target_apps(norm, norm, snap, target_game)
        .into_iter()
        .next()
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
        turn_ctx: None,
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
            turn_ctx: None,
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
        turn_ctx: None,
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
        turn_ctx: None,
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
        turn_ctx: None,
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
            turn_ctx: None,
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
                "les ombres",
                "des ombres",
                "qualite ombres",
            ],
            &[
                "graphismes",
                "graphics",
                "dlss",
                "fsr",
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
        turn_ctx: None,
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
            turn_ctx: None,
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
            turn_ctx: None,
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
        turn_ctx: None,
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
        turn_ctx: None,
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
        turn_ctx: None,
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
                turn_ctx: None,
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
        turn_ctx: None,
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
        turn_ctx: None,
            });
        }
    }

    // 3d. Liste des applis protégées / Whitelist (globale ou pour un jeu précis)
    if (is_q || has_word(tokens, &["ma", "mes", "my"]))
        && matches_any(
            norm,
            tokens,
            &["liste blanche", "en whitelist", "sont protegees", "are protected"],
            &["whitelist", "protegee", "protegees", "proteges", "protected", "regle", "regles"],
        )
    {
        if let Some((game_exe, game_label)) = extract_target_game(norm, snap) {
            let gnorm = safety::normalize_process_name(&game_exe);
            let wl_list = snap
                .config
                .game_whitelists
                .iter()
                .find(|g| safety::normalize_process_name(&g.game) == gnorm)
                .map(|g| g.processes.as_slice())
                .unwrap_or(&[]);
            let kill_list = snap
                .config
                .game_profiles
                .iter()
                .find(|g| safety::normalize_process_name(&g.game) == gnorm)
                .map(|g| g.extra_kill_processes.as_slice())
                .unwrap_or(&[]);
            let mut lines = Vec::new();
            if wl_list.is_empty() {
                lines.push(if en {
                    format!("No per-game whitelist entries for {game_label}.")
                } else {
                    format!("Aucune appli dans la whitelist spécifique de {game_label}.")
                });
            } else {
                lines.push(if en {
                    format!("Whitelist for {game_label} ({}): {}", wl_list.len(), wl_list.join(", "))
                } else {
                    format!("Whitelist de {game_label} ({}) : {}", wl_list.len(), wl_list.join(", "))
                });
            }
            if !kill_list.is_empty() {
                lines.push(if en {
                    format!("Extra kill rules for {game_label}: {}", kill_list.join(", "))
                } else {
                    format!("Fermetures spécifiques pour {game_label} : {}", kill_list.join(", "))
                });
            }
            return Some(ChatReply {
                mood: OptiMood::Happy,
                text: lines.join("\n"),
                executed_badge: None,
                auto_actions: Vec::new(),
                suggested_buttons: Vec::new(),
                turn_ctx: Some(ChatTurnContext {
                    kind: ChatActionKind::InspectWhitelist {
                        game: Some((game_exe, game_label)),
                    },
                    last_apps: wl_list.to_vec(),
                }),
            });
        }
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
        turn_ctx: None,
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
                turn_ctx: None,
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
            turn_ctx: None,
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
        turn_ctx: None,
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
        turn_ctx: None,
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
                turn_ctx: None,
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
        turn_ctx: None,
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
        turn_ctx: None,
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
        turn_ctx: None,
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
        turn_ctx: None,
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
        turn_ctx: None,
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
        turn_ctx: None,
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
        turn_ctx: None,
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
        turn_ctx: None,
        });
    }

    None
}

// -------- Gestionnaires par lot (1 ou N apps) & mémoire conversationnelle --------

fn handle_remove_whitelist(
    apps: &[(String, ResourceCategory)],
    target_game: Option<(String, String)>,
    snap: &UiSnapshot,
    lang: Lang,
) -> ChatReply {
    let en = lang == Lang::En;
    let last_apps: Vec<String> = apps.iter().map(|(p, _)| p.clone()).collect();
    let ctx = ChatTurnContext {
        kind: ChatActionKind::RemoveWhitelist {
            game: target_game.clone(),
        },
        last_apps,
    };

    if let Some((game_exe, game_label)) = target_game {
        let gnorm = safety::normalize_process_name(&game_exe);
        let game_entry = snap
            .config
            .game_whitelists
            .iter()
            .find(|g| safety::normalize_process_name(&g.game) == gnorm);
        let stored_game = game_entry
            .map(|g| g.game.clone())
            .unwrap_or_else(|| game_exe.clone());

        let mut removed = Vec::new();
        let mut auto_actions = Vec::new();
        let mut global_matches = Vec::new();
        let mut suggested_buttons = Vec::new();
        let mut missing = Vec::new();

        for (proc_name, _) in apps {
            if let Some(stored_proc) =
                game_entry.and_then(|gw| resolve_stored_process(proc_name, &gw.processes))
            {
                auto_actions.push(OptiAction::RemoveGameWhitelist {
                    game: stored_game.clone(),
                    process: stored_proc.clone(),
                });
                removed.push(stored_proc);
            } else if let Some(global_proc) =
                resolve_stored_process(proc_name, &snap.config.whitelist_processes)
            {
                suggested_buttons.push(OptiActionBtn::primary(
                    if en {
                        format!("Remove {global_proc} globally")
                    } else {
                        format!("Retirer {global_proc} de la Whitelist globale")
                    },
                    OptiAction::UnwhitelistApp(global_proc.clone()),
                ));
                global_matches.push(global_proc);
            } else {
                missing.push(proc_name.clone());
            }
        }

        let mut lines = Vec::new();
        if !removed.is_empty() {
            lines.push(if removed.len() == 1 {
                if en {
                    format!("Done! Removed {} from {game_label}'s whitelist.", removed[0])
                } else {
                    format!("C'est fait ! J'ai retiré {} de la whitelist de {game_label}.", removed[0])
                }
            } else if en {
                format!(
                    "Done! Removed {} app(s) from {game_label}'s whitelist: {}.",
                    removed.len(),
                    removed.join(", ")
                )
            } else {
                format!(
                    "C'est fait ! J'ai retiré {} appli(s) de la whitelist de {game_label} : {}.",
                    removed.len(),
                    removed.join(", ")
                )
            });
        }
        if !global_matches.is_empty() {
            lines.push(if en {
                format!(
                    "Found in global Whitelist instead of {game_label}: {}.",
                    global_matches.join(", ")
                )
            } else {
                format!(
                    "Présente(s) dans ta Whitelist globale (pas celle de {game_label}) : {}.",
                    global_matches.join(", ")
                )
            });
        }
        if !missing.is_empty() {
            let current = game_entry
                .filter(|g| !g.processes.is_empty())
                .map(|g| g.processes.join(", "));
            let detail = if removed.is_empty() && global_matches.is_empty() {
                if let Some(list) = current {
                    if en {
                        format!(" Current entries for {game_label}: {list}.")
                    } else {
                        format!(" Entrées actuelles pour {game_label} : {list}.")
                    }
                } else if en {
                    format!(" ({game_label}'s whitelist is currently empty.)")
                } else {
                    format!(" (La whitelist de {game_label} est vide actuellement.)")
                }
            } else {
                String::new()
            };
            lines.push(if en {
                format!(
                    "Not found in {game_label}'s whitelist: {}.{detail}",
                    missing.join(", ")
                )
            } else {
                format!(
                    "Non trouvée(s) dans la whitelist de {game_label} : {}.{detail}",
                    missing.join(", ")
                )
            });
        }

        let badge = match removed.len() {
            0 => None,
            1 => Some(format!("Whitelist {game_label} − {}", removed[0])),
            n => Some(if en {
                format!("Whitelist {game_label} − {n} apps")
            } else {
                format!("Whitelist {game_label} − {n} applis")
            }),
        };
        return ChatReply {
            mood: if removed.is_empty() {
                OptiMood::Thinking
            } else {
                OptiMood::Happy
            },
            text: lines.join("\n"),
            executed_badge: badge,
            auto_actions,
            suggested_buttons,
            turn_ctx: Some(ctx),
        };
    }

    // Suppression globale
    let mut removed = Vec::new();
    let mut auto_actions = Vec::new();
    let mut suggested_buttons = Vec::new();
    let mut found_in_games_notes = Vec::new();
    let mut missing = Vec::new();

    for (proc_name, _) in apps {
        if let Some(stored_proc) =
            resolve_stored_process(proc_name, &snap.config.whitelist_processes)
        {
            auto_actions.push(OptiAction::UnwhitelistApp(stored_proc.clone()));
            removed.push(stored_proc);
            continue;
        }
        let mut matched_games = Vec::new();
        for gw in &snap.config.game_whitelists {
            if let Some(sp) = resolve_stored_process(proc_name, &gw.processes) {
                let label = view_model::pretty_game_name(&gw.game);
                matched_games.push(label.clone());
                if suggested_buttons.len() < 4 {
                    suggested_buttons.push(OptiActionBtn::primary(
                        if en {
                            format!("Remove {sp} from {label}")
                        } else {
                            format!("Retirer {sp} de {label}")
                        },
                        OptiAction::RemoveGameWhitelist {
                            game: gw.game.clone(),
                            process: sp,
                        },
                    ));
                }
            }
        }
        if !matched_games.is_empty() {
            found_in_games_notes.push(format!("{proc_name} ({})", matched_games.join(", ")));
        } else {
            missing.push(proc_name.clone());
        }
    }

    let mut lines = Vec::new();
    if !removed.is_empty() {
        lines.push(if removed.len() == 1 {
            if en {
                format!("Removed {} from the global Whitelist.", removed[0])
            } else {
                format!("Je retire {} de la Whitelist globale.", removed[0])
            }
        } else if en {
            format!(
                "Removed {} app(s) from the global Whitelist: {}.",
                removed.len(),
                removed.join(", ")
            )
        } else {
            format!(
                "Je retire {} appli(s) de la Whitelist globale : {}.",
                removed.len(),
                removed.join(", ")
            )
        });
    }
    if !found_in_games_notes.is_empty() {
        lines.push(if en {
            format!(
                "Not in global Whitelist, found per-game: {}.",
                found_in_games_notes.join(", ")
            )
        } else {
            format!(
                "Pas dans la Whitelist globale, trouvée(s) par jeu : {}.",
                found_in_games_notes.join(", ")
            )
        });
    }
    if !missing.is_empty() {
        lines.push(if en {
            format!("Not found in any whitelist: {}.", missing.join(", "))
        } else {
            format!("Non présente(s) dans aucune whitelist : {}.", missing.join(", "))
        });
    }

    let badge = match removed.len() {
        0 => None,
        1 => Some(format!("Whitelist − {}", removed[0])),
        n => Some(if en {
            format!("Whitelist − {n} apps")
        } else {
            format!("Whitelist − {n} applis")
        }),
    };
    ChatReply {
        mood: if removed.is_empty() {
            OptiMood::Thinking
        } else {
            OptiMood::Happy
        },
        text: lines.join("\n"),
        executed_badge: badge,
        auto_actions,
        suggested_buttons,
        turn_ctx: Some(ctx),
    }
}

fn handle_add_whitelist(
    apps: &[(String, ResourceCategory)],
    target_game: Option<(String, String)>,
    lang: Lang,
) -> ChatReply {
    let en = lang == Lang::En;
    let names: Vec<String> = apps.iter().map(|(p, _)| p.clone()).collect();
    let ctx = ChatTurnContext {
        kind: ChatActionKind::AddWhitelist {
            game: target_game.clone(),
        },
        last_apps: names.clone(),
    };

    if let Some((game_exe, game_label)) = target_game {
        let auto_actions: Vec<OptiAction> = names
            .iter()
            .map(|p| OptiAction::AddGameWhitelist {
                game: game_exe.clone(),
                process: p.clone(),
            })
            .collect();
        let badge = if names.len() == 1 {
            format!("{} → {game_label}", names[0])
        } else {
            format!("Whitelist {game_label} + {}", names.len())
        };
        let text = if names.len() == 1 {
            if en {
                format!(
                    "Added {} to {game_label}'s protected list — it will stay open while you play {game_label}.",
                    names[0]
                )
            } else {
                format!(
                    "J'ajoute {} à la whitelist de {game_label} : elle restera ouverte pendant tes parties !",
                    names[0]
                )
            }
        } else if en {
            format!(
                "Added {} app(s) to {game_label}'s whitelist: {}.",
                names.len(),
                names.join(", ")
            )
        } else {
            format!(
                "J'ajoute {} appli(s) à la whitelist de {game_label} : {}.",
                names.len(),
                names.join(", ")
            )
        };
        return ChatReply {
            mood: OptiMood::Proud,
            text,
            executed_badge: Some(badge),
            auto_actions,
            suggested_buttons: Vec::new(),
            turn_ctx: Some(ctx),
        };
    }

    let auto_actions: Vec<OptiAction> = names
        .iter()
        .map(|p| OptiAction::WhitelistApp(p.clone()))
        .collect();
    let badge = if names.len() == 1 {
        format!("Whitelist + {}", names[0])
    } else {
        format!("Whitelist + {}", names.len())
    };
    let text = if names.len() == 1 {
        if en {
            format!(
                "Done! Added {} to the global Whitelist so it won't be closed for any game.",
                names[0]
            )
        } else {
            format!(
                "C'est fait ! J'ajoute {} à la Whitelist globale : elle ne sera fermée pour aucun jeu.",
                names[0]
            )
        }
    } else if en {
        format!(
            "Done! Added {} app(s) to the global Whitelist: {}.",
            names.len(),
            names.join(", ")
        )
    } else {
        format!(
            "C'est fait ! J'ajoute {} appli(s) à la Whitelist globale : {}.",
            names.len(),
            names.join(", ")
        )
    };
    ChatReply {
        mood: OptiMood::Proud,
        text,
        executed_badge: Some(badge),
        auto_actions,
        suggested_buttons: Vec::new(),
        turn_ctx: Some(ctx),
    }
}

fn handle_arm_apps(
    apps: &[(String, ResourceCategory)],
    target_game: Option<(String, String)>,
    snap: &UiSnapshot,
    lang: Lang,
) -> ChatReply {
    let en = lang == Lang::En;
    let names: Vec<String> = apps.iter().map(|(p, _)| p.clone()).collect();
    let ctx = ChatTurnContext {
        kind: ChatActionKind::AddKill {
            game: target_game.clone(),
        },
        last_apps: names,
    };

    let mut auto_actions = Vec::new();
    let mut suggested_buttons = Vec::new();
    let mut armed_now = Vec::new();
    let mut already_armed = Vec::new();
    let mut denied = Vec::new();
    let mut companions = Vec::new();

    for (proc_name, category) in apps {
        if safety::is_process_denied(proc_name) || safety::is_self_process(proc_name) {
            denied.push(proc_name.clone());
            continue;
        }
        if safety::is_in_game_companion_app(proc_name) {
            companions.push(proc_name.clone());
            if let Some((ref game_exe, ref game_label)) = target_game {
                suggested_buttons.push(OptiActionBtn::secondary(
                    if en {
                        format!("Close {proc_name} for {game_label}")
                    } else {
                        format!("Fermer {proc_name} pour {game_label}")
                    },
                    OptiAction::AddGameKill {
                        game: game_exe.clone(),
                        process: proc_name.clone(),
                    },
                ));
            } else {
                suggested_buttons.push(OptiActionBtn::secondary(
                    if en {
                        format!("Arm {proc_name} anyway")
                    } else {
                        format!("Armer {proc_name} quand même")
                    },
                    OptiAction::SetAppArmed {
                        name: proc_name.clone(),
                        category: *category,
                        armed: true,
                    },
                ));
            }
            continue;
        }
        if let Some((ref game_exe, _)) = target_game {
            auto_actions.push(OptiAction::AddGameKill {
                game: game_exe.clone(),
                process: proc_name.clone(),
            });
            armed_now.push(proc_name.clone());
        } else if is_app_armed(snap, proc_name) {
            already_armed.push(proc_name.clone());
        } else {
            auto_actions.push(OptiAction::SetAppArmed {
                name: proc_name.clone(),
                category: *category,
                armed: true,
            });
            armed_now.push(proc_name.clone());
        }
    }

    let mut lines = Vec::new();
    if !armed_now.is_empty() {
        if let Some((_, ref game_label)) = target_game {
            lines.push(if armed_now.len() == 1 {
                if en {
                    format!("Added {} to {game_label}'s extra kill rules — it will close only when playing {game_label}.", armed_now[0])
                } else {
                    format!("J'ajoute {} aux fermetures spécifiques de {game_label} : elle se fermera uniquement sur ce jeu.", armed_now[0])
                }
            } else if en {
                format!("Added {} app(s) to {game_label}'s extra kill rules: {}.", armed_now.len(), armed_now.join(", "))
            } else {
                format!("J'ajoute {} appli(s) aux fermetures spécifiques de {game_label} : {}.", armed_now.len(), armed_now.join(", "))
            });
        } else {
            lines.push(if armed_now.len() == 1 {
                if en {
                    format!("Got it! Armed {} to close during Game Mode and reopen automatically afterward.", armed_now[0])
                } else {
                    format!("C'est fait ! J'ai armé {} : elle se fermera en Mode Jeu et se rouvrira automatiquement ensuite.", armed_now[0])
                }
            } else if en {
                format!("Armed {} app(s) (Kill ON): {}.", armed_now.len(), armed_now.join(", "))
            } else {
                format!("J'ai armé {} appli(s) (Kill ON) : {}.", armed_now.len(), armed_now.join(", "))
            });
        }
    }
    if !already_armed.is_empty() {
        lines.push(if already_armed.len() == 1 {
            if en {
                format!("{} is already armed (Kill ON) — it will close automatically during Game Mode.", already_armed[0])
            } else {
                format!("{} est déjà armée (Kill ON) : elle se fermera automatiquement en Mode Jeu.", already_armed[0])
            }
        } else if en {
            format!("Already armed (Kill ON): {}.", already_armed.join(", "))
        } else {
            format!("Déjà armée(s) (Kill ON) : {}.", already_armed.join(", "))
        });
        if armed_now.is_empty() && companions.is_empty() && !snap.active {
            suggested_buttons.push(OptiActionBtn::primary(
                tr(lang, "Activer le Mode Jeu", "Enable Game Mode"),
                OptiAction::ActivateGameMode,
            ));
        }
    }
    if !companions.is_empty() {
        lines.push(if en {
            format!("Gaming companion(s) not auto-closed (confirm below): {}.", companions.join(", "))
        } else {
            format!("Compagnon(s) de jeu non fermé(s) d'office (confirme ci-dessous) : {}.", companions.join(", "))
        });
    }
    if !denied.is_empty() {
        lines.push(if en {
            format!("Protected by Windows / anti-cheat safety blocklist (cannot arm): {}.", denied.join(", "))
        } else {
            format!("Protégé(s) par la liste de sécurité Windows / anti-cheat (impossible d'armer) : {}.", denied.join(", "))
        });
    }

    let badge = match armed_now.len() {
        0 => None,
        1 => {
            if let Some((_, ref game_label)) = target_game {
                Some(format!("Kill {game_label} + {}", armed_now[0]))
            } else {
                Some(format!("Kill ON · {}", armed_now[0]))
            }
        }
        n => {
            if let Some((_, ref game_label)) = target_game {
                Some(format!("Kill {game_label} + {n}"))
            } else {
                Some(format!("Kill ON · {n}"))
            }
        }
    };
    let mood = if !denied.is_empty() || !companions.is_empty() {
        OptiMood::Alert
    } else if !armed_now.is_empty() {
        OptiMood::Proud
    } else {
        OptiMood::Happy
    };

    ChatReply {
        mood,
        text: lines.join("\n"),
        executed_badge: badge,
        auto_actions,
        suggested_buttons,
        turn_ctx: Some(ctx),
    }
}

fn handle_disarm_apps(
    apps: &[(String, ResourceCategory)],
    target_game: Option<(String, String)>,
    snap: &UiSnapshot,
    lang: Lang,
) -> ChatReply {
    let en = lang == Lang::En;
    let names: Vec<String> = apps.iter().map(|(p, _)| p.clone()).collect();
    let ctx = ChatTurnContext {
        kind: ChatActionKind::RemoveKill {
            game: target_game.clone(),
        },
        last_apps: names,
    };

    let armed_names: Vec<String> = snap
        .config
        .kill_processes
        .iter()
        .filter(|r| r.enabled)
        .map(|r| r.name.clone())
        .collect();

    let mut auto_actions = Vec::new();
    let mut suggested_buttons = Vec::new();
    let mut removed = Vec::new();
    let mut global_matches = Vec::new();
    let mut missing = Vec::new();

    if let Some((game_exe, game_label)) = target_game {
        let gnorm = safety::normalize_process_name(&game_exe);
        let gp_opt = snap
            .config
            .game_profiles
            .iter()
            .find(|g| safety::normalize_process_name(&g.game) == gnorm);
        for (proc_name, category) in apps {
            if let Some(gp) = gp_opt {
                if let Some(stored) = resolve_stored_process(proc_name, &gp.extra_kill_processes) {
                    auto_actions.push(OptiAction::RemoveGameKill {
                        game: gp.game.clone(),
                        process: stored.clone(),
                    });
                    removed.push(stored);
                    continue;
                }
            }
            if let Some(global_proc) = resolve_stored_process(proc_name, &armed_names) {
                let cat = snap
                    .config
                    .kill_processes
                    .iter()
                    .find(|r| r.name == global_proc)
                    .map(|r| r.category)
                    .unwrap_or(*category);
                suggested_buttons.push(OptiActionBtn::primary(
                    if en {
                        format!("Disarm {global_proc} globally")
                    } else {
                        format!("Désarmer {global_proc} globalement")
                    },
                    OptiAction::SetAppArmed {
                        name: global_proc.clone(),
                        category: cat,
                        armed: false,
                    },
                ));
                global_matches.push(global_proc);
            } else {
                missing.push(proc_name.clone());
            }
        }
        let mut lines = Vec::new();
        if !removed.is_empty() {
            lines.push(if removed.len() == 1 {
                if en {
                    format!("Removed {} from {game_label}'s extra kill rules.", removed[0])
                } else {
                    format!("J'ai retiré {} des fermetures spécifiques de {game_label}.", removed[0])
                }
            } else if en {
                format!("Removed {} app(s) from {game_label}'s extra kill rules: {}.", removed.len(), removed.join(", "))
            } else {
                format!("J'ai retiré {} appli(s) des fermetures spécifiques de {game_label} : {}.", removed.len(), removed.join(", "))
            });
        }
        if !global_matches.is_empty() {
            lines.push(if en {
                format!("Not in {game_label}'s extra kills, armed globally instead: {}.", global_matches.join(", "))
            } else {
                format!("Pas dans les kills de {game_label}, mais armée(s) globalement : {}.", global_matches.join(", "))
            });
        }
        if !missing.is_empty() {
            lines.push(if en {
                format!("Not in {game_label}'s kill rules: {}.", missing.join(", "))
            } else {
                format!("Pas dans les règles de fermeture de {game_label} : {}.", missing.join(", "))
            });
        }
        let badge = match removed.len() {
            0 => None,
            1 => Some(format!("Kill {game_label} − {}", removed[0])),
            n => Some(format!("Kill {game_label} − {n}")),
        };
        return ChatReply {
            mood: if removed.is_empty() {
                OptiMood::Thinking
            } else {
                OptiMood::Happy
            },
            text: lines.join("\n"),
            executed_badge: badge,
            auto_actions,
            suggested_buttons,
            turn_ctx: Some(ctx),
        };
    }

    for (proc_name, category) in apps {
        if let Some(stored) = resolve_stored_process(proc_name, &armed_names) {
            let stored_cat = snap
                .config
                .kill_processes
                .iter()
                .find(|r| r.name == stored)
                .map(|r| r.category)
                .unwrap_or(*category);
            auto_actions.push(OptiAction::SetAppArmed {
                name: stored.clone(),
                category: stored_cat,
                armed: false,
            });
            removed.push(stored);
        } else {
            missing.push(proc_name.clone());
        }
    }

    let mut lines = Vec::new();
    if !removed.is_empty() {
        lines.push(if removed.len() == 1 {
            if en {
                format!("Disarmed {} — it won't be paused during Game Mode anymore.", removed[0])
            } else {
                format!("J'ai désarmé {} : elle ne sera plus fermée en Mode Jeu.", removed[0])
            }
        } else if en {
            format!("Disarmed {} app(s): {}.", removed.len(), removed.join(", "))
        } else {
            format!("J'ai désarmé {} appli(s) : {}.", removed.len(), removed.join(", "))
        });
    }
    if !missing.is_empty() {
        lines.push(if en {
            format!("Not currently armed (Kill ON): {}.", missing.join(", "))
        } else {
            format!("Non armée(s) actuellement (Kill ON) : {}.", missing.join(", "))
        });
    }
    let badge = match removed.len() {
        0 => None,
        1 => Some(format!("Kill OFF · {}", removed[0])),
        n => Some(format!("Kill OFF · {n}")),
    };
    ChatReply {
        mood: if removed.is_empty() {
            OptiMood::Thinking
        } else {
            OptiMood::Happy
        },
        text: lines.join("\n"),
        executed_badge: badge,
        auto_actions,
        suggested_buttons: Vec::new(),
        turn_ctx: Some(ctx),
    }
}

fn handle_relaunch_exclusions(
    apps: &[(String, ResourceCategory)],
    add: bool,
    snap: &UiSnapshot,
    lang: Lang,
) -> ChatReply {
    let en = lang == Lang::En;
    let names: Vec<String> = apps.iter().map(|(p, _)| p.clone()).collect();
    let ctx = ChatTurnContext {
        kind: if add {
            ChatActionKind::AddRelaunchExclusion
        } else {
            ChatActionKind::RemoveRelaunchExclusion
        },
        last_apps: names.clone(),
    };

    if add {
        let auto_actions: Vec<OptiAction> = names
            .iter()
            .map(|p| OptiAction::AddRelaunchExclusion(p.clone()))
            .collect();
        let text = if names.len() == 1 {
            if en {
                format!("{} won't be automatically relaunched after your gaming session.", names[0])
            } else {
                format!("{} ne sera plus relancée automatiquement après tes sessions de jeu.", names[0])
            }
        } else if en {
            format!("Excluded {} app(s) from auto-relaunch: {}.", names.len(), names.join(", "))
        } else {
            format!("Exclus de la relance automatique ({}) : {}.", names.len(), names.join(", "))
        };
        let badge = if names.len() == 1 {
            format!("No relaunch · {}", names[0])
        } else {
            format!("No relaunch · {}", names.len())
        };
        return ChatReply {
            mood: OptiMood::Happy,
            text,
            executed_badge: Some(badge),
            auto_actions,
            suggested_buttons: Vec::new(),
            turn_ctx: Some(ctx),
        };
    }

    let mut auto_actions = Vec::new();
    let mut removed = Vec::new();
    let mut missing = Vec::new();
    for (proc_name, _) in apps {
        if let Some(stored) = resolve_stored_process(proc_name, &snap.config.relaunch_exclusions) {
            auto_actions.push(OptiAction::RemoveRelaunchExclusion(stored.clone()));
            removed.push(stored);
        } else {
            missing.push(proc_name.clone());
        }
    }
    let mut lines = Vec::new();
    if !removed.is_empty() {
        lines.push(if removed.len() == 1 {
            if en {
                format!("{} will be relaunched automatically after your games again.", removed[0])
            } else {
                format!("{} sera de nouveau relancée automatiquement à la fin de tes jeux.", removed[0])
            }
        } else if en {
            format!("Re-enabled auto-relaunch for: {}.", removed.join(", "))
        } else {
            format!("Relance automatique réactivée pour : {}.", removed.join(", "))
        });
    }
    if !missing.is_empty() {
        lines.push(if en {
            format!("Not in relaunch exclusions: {}.", missing.join(", "))
        } else {
            format!("Pas dans les exclusions de relance : {}.", missing.join(", "))
        });
    }
    let badge = match removed.len() {
        0 => None,
        1 => Some(format!("Relaunch ON · {}", removed[0])),
        n => Some(format!("Relaunch ON · {n}")),
    };
    ChatReply {
        mood: if removed.is_empty() {
            OptiMood::Thinking
        } else {
            OptiMood::Happy
        },
        text: lines.join("\n"),
        executed_badge: badge,
        auto_actions,
        suggested_buttons: Vec::new(),
        turn_ctx: Some(ctx),
    }
}

fn try_handle_context_followup(
    raw: &str,
    norm: &str,
    tokens: &[String],
    history: &[OptiChatMessage],
    snap: &UiSnapshot,
    lang: Lang,
) -> Option<ChatReply> {
    let prev_ctx = history
        .iter()
        .rev()
        .find(|m| m.sender == ChatSender::Opti && m.turn_ctx.is_some())
        .and_then(|m| m.turn_ctx.as_ref())?;

    // Si l'utilisateur précise déjà un domaine système/liste explicite, laisse le routeur normal gérer
    if has_any(
        norm,
        &[
            "whitelist",
            "liste blanche",
            "ram",
            "vram",
            "disque",
            "disk",
            "reseau",
            "network",
            "ping",
            "dns",
            "service",
            "services",
            "mode jeu",
            "game mode",
            "theme",
            "langue",
            "language",
            "diagnostic",
            "bilan",
            "score",
            "historique",
            "cache",
            "espace",
            "mises a jour",
            "mise a jour",
            "update",
        ],
    ) {
        return None;
    }

    let has_continuation_cue = matches_any(
        norm,
        tokens,
        &["meme chose", "et en plus", "as well"],
        &["aussi", "egalement", "pareil", "also", "too", "same"],
    ) || norm.starts_with("et ")
        || norm.starts_with("and ")
        || norm.starts_with("plus ");

    let verb_remove = matches_any(
        norm,
        tokens,
        &[],
        &["retire", "retirer", "enleve", "enlever", "supprime", "supprimer", "remove"],
    );
    let verb_add = matches_any(
        norm,
        tokens,
        &[],
        &["ajoute", "ajouter", "add", "protege", "proteger", "protect", "garde", "garder", "keep"],
    );
    let verb_arm = matches_any(
        norm,
        tokens,
        &[],
        &["ferme", "fermer", "arme", "armer", "kill", "close", "arm", "tue", "tuer", "vire", "degage"],
    );
    let verb_disarm = matches_any(
        norm,
        tokens,
        &["ne ferme plus", "arrete de fermer", "ne tue plus", "stop closing"],
        &["desarme", "desarmer", "unarm"],
    );

    let has_elliptic_verb = verb_remove || verb_add || verb_arm || verb_disarm;
    if !has_continuation_cue && !has_elliptic_verb {
        return None;
    }

    let prev_game = match &prev_ctx.kind {
        ChatActionKind::RemoveWhitelist { game }
        | ChatActionKind::AddWhitelist { game }
        | ChatActionKind::AddKill { game }
        | ChatActionKind::RemoveKill { game }
        | ChatActionKind::InspectWhitelist { game } => game.clone(),
        ChatActionKind::AddRelaunchExclusion | ChatActionKind::RemoveRelaunchExclusion => None,
    };

    // Si l'utilisateur ne donne qu'un autre jeu ("Et pour CS2 ?" / "Pareil pour CS2")
    let explicit_new_game = extract_target_game(norm, snap);
    let effective_game = explicit_new_game.clone().or(prev_game);
    let apps = extract_target_apps(raw, norm, snap, effective_game.as_ref());

    if apps.is_empty() && explicit_new_game.is_some() && !prev_ctx.last_apps.is_empty() {
        let replay_apps: Vec<(String, ResourceCategory)> = prev_ctx
            .last_apps
            .iter()
            .map(|p| (p.clone(), ResourceCategory::Ram))
            .collect();
        return match prev_ctx.kind {
            ChatActionKind::RemoveWhitelist { .. } => {
                Some(handle_remove_whitelist(&replay_apps, effective_game, snap, lang))
            }
            ChatActionKind::AddWhitelist { .. } => {
                Some(handle_add_whitelist(&replay_apps, effective_game, lang))
            }
            ChatActionKind::AddKill { .. } => {
                Some(handle_arm_apps(&replay_apps, effective_game, snap, lang))
            }
            ChatActionKind::RemoveKill { .. } => {
                Some(handle_disarm_apps(&replay_apps, effective_game, snap, lang))
            }
            _ => None,
        };
    }

    if apps.is_empty() {
        return None;
    }

    // Ne détourne pas "Ferme Discord" vers la whitelist si le tour précédent n'avait rien de whitelist ET pas de mot de continuation
    match &prev_ctx.kind {
        ChatActionKind::RemoveWhitelist { .. } => {
            if verb_add {
                Some(handle_add_whitelist(&apps, effective_game, lang))
            } else if verb_remove || has_continuation_cue {
                Some(handle_remove_whitelist(&apps, effective_game, snap, lang))
            } else {
                None
            }
        }
        ChatActionKind::AddWhitelist { .. } => {
            if verb_remove {
                Some(handle_remove_whitelist(&apps, effective_game, snap, lang))
            } else if verb_add || has_continuation_cue {
                Some(handle_add_whitelist(&apps, effective_game, lang))
            } else {
                None
            }
        }
        ChatActionKind::InspectWhitelist { .. } => {
            if verb_remove {
                Some(handle_remove_whitelist(&apps, effective_game, snap, lang))
            } else if verb_add {
                Some(handle_add_whitelist(&apps, effective_game, lang))
            } else {
                None
            }
        }
        ChatActionKind::AddKill { .. } => {
            if verb_disarm || verb_remove {
                Some(handle_disarm_apps(&apps, effective_game, snap, lang))
            } else if verb_arm || has_continuation_cue {
                Some(handle_arm_apps(&apps, effective_game, snap, lang))
            } else {
                None
            }
        }
        ChatActionKind::RemoveKill { .. } => {
            if verb_arm || verb_add {
                Some(handle_arm_apps(&apps, effective_game, snap, lang))
            } else if verb_disarm || has_continuation_cue {
                Some(handle_disarm_apps(&apps, effective_game, snap, lang))
            } else {
                None
            }
        }
        ChatActionKind::AddRelaunchExclusion => {
            if has_continuation_cue {
                Some(handle_relaunch_exclusions(&apps, true, snap, lang))
            } else if verb_remove {
                Some(handle_relaunch_exclusions(&apps, false, snap, lang))
            } else {
                None
            }
        }
        ChatActionKind::RemoveRelaunchExclusion => {
            if has_continuation_cue || verb_remove {
                Some(handle_relaunch_exclusions(&apps, false, snap, lang))
            } else {
                None
            }
        }
    }
}

// -------- Découpage de phrases composées & fusion de réponses --------

fn starts_with_intent_starter(clause: &str) -> bool {
    let norm = normalize_text(clause);
    let tokens = tokenize_words(&norm);
    let Some(first) = tokens.first().map(|s| s.as_str()) else {
        return false;
    };
    const STARTERS: &[&str] = &[
        "optimise", "optimiser", "optimize", "nettoie", "nettoyer", "clean", "purge",
        "purger", "vide", "vider", "libere", "liberer", "free", "flush", "boost",
        "booster", "booste", "active", "activer", "enable", "desactive", "desactiver",
        "disable", "arrete", "arreter", "stop", "coupe", "couper", "baisse", "reduis",
        "diminue", "passe", "passer", "met", "mets", "mettre", "set", "switch", "change",
        "teste", "tester", "test", "analyse", "analyser", "scanne", "scanner", "scan",
        "verifie", "verifier", "check", "lance", "lancer", "run", "start", "ouvre",
        "ouvrir", "open", "restaure", "restaurer", "restore", "remets", "remet", "rouvre",
        "protege", "proteger", "protect", "whitelist", "whiteliste", "retire", "retirer",
        "enleve", "enlever", "supprime", "supprimer", "remove", "ajoute", "ajouter", "add",
        "ferme", "fermer", "close", "tue", "tuer", "kill", "vire", "virer", "degage",
        "arme", "armer", "arm", "desarme", "desarmer", "disarm", "unarm", "applique",
        "appliquer", "apply", "fais", "faire", "copie", "copier", "copy", "ne", "montre",
        "affiche", "show", "list", "liste", "quel", "quelle", "quels", "quelles",
        "combien", "qui", "quoi", "qu", "what", "which", "how", "who", "regle", "prepare",
        "configure", "actualise", "refresh", "efface", "clear", "garde", "garder", "keep",
    ];
    STARTERS.contains(&first)
}

fn is_domain_noun_phrase(clause: &str) -> bool {
    let norm = normalize_text(clause);
    let tokens = tokenize_words(&norm);
    if tokens.is_empty() || tokens.len() > 3 {
        return false;
    }
    const DOMAINS: &[&str] = &[
        "ram", "memoire", "memory", "disque", "disk", "stockage", "storage", "cache",
        "caches", "espace", "vram", "reseau", "network", "ping", "connexion", "connection",
        "service", "services", "dns",
    ];
    let dets = ["ma", "mon", "mes", "la", "le", "les", "l", "my", "the", "de", "du", "un", "une"];
    let mut has_domain = false;
    for tok in &tokens {
        if DOMAINS.contains(&tok.as_str()) {
            has_domain = true;
        } else if !dets.contains(&tok.as_str()) {
            return false;
        }
    }
    has_domain
}

fn leading_verb_word(clause: &str) -> Option<String> {
    let norm = normalize_text(clause);
    let tokens = tokenize_words(&norm);
    let first = tokens.first()?;
    if is_optimize_or_clean_verb(first, std::slice::from_ref(first)) {
        Some(first.clone())
    } else {
        None
    }
}

fn split_compound_clauses(raw: &str) -> Vec<String> {
    // 1. Séparateurs forts
    let mut hard_parts = vec![raw.replace('\n', ";")];
    for sep in [";", " et puis ", " puis ", " ensuite ", " and then ", " then "] {
        let mut next = Vec::new();
        for part in hard_parts {
            for piece in split_case_insensitive_ascii(&part, sep) {
                let t = piece.trim();
                if !t.is_empty() {
                    next.push(t.to_string());
                }
            }
        }
        hard_parts = next;
    }

    // 2. Séparateurs faibles uniquement si la droite est un vrai début d'ordre/question
    //    ou un nom de domaine court partageant le verbe d'optimisation/nettoyage de gauche.
    let mut final_clauses = Vec::new();
    for part in hard_parts {
        let mut current = part;
        loop {
            if final_clauses.len() >= 4 {
                break;
            }
            let Some((left, right, split_kind)) = find_soft_clause_split(&current) else {
                break;
            };
            let left_trimmed = left.trim();
            let right_trimmed = right.trim();
            if left_trimmed.is_empty() || right_trimmed.is_empty() {
                break;
            }
            final_clauses.push(left_trimmed.to_string());
            current = if split_kind == SoftSplitKind::SharedVerb {
                if let Some(verb) = leading_verb_word(left_trimmed) {
                    format!("{verb} {right_trimmed}")
                } else {
                    right_trimmed.to_string()
                }
            } else {
                right_trimmed.to_string()
            };
        }
        let rem = current.trim();
        if !rem.is_empty() {
            final_clauses.push(rem.to_string());
        }
        if final_clauses.len() >= 5 {
            break;
        }
    }
    final_clauses.truncate(5);
    final_clauses
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SoftSplitKind {
    Independent,
    SharedVerb,
}

fn split_case_insensitive_ascii(text: &str, needle: &str) -> Vec<String> {
    let lower = text.to_ascii_lowercase();
    let needle_low = needle.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut start = 0;
    while let Some(rel) = lower[start..].find(&needle_low) {
        let idx = start + rel;
        out.push(text[start..idx].to_string());
        start = idx + needle_low.len();
    }
    out.push(text[start..].to_string());
    out
}

fn find_soft_clause_split(text: &str) -> Option<(&str, &str, SoftSplitKind)> {
    let lower = text.to_ascii_lowercase();
    let seps = [" et ", " and ", " + ", ", "];
    let mut best: Option<(usize, usize, SoftSplitKind)> = None;

    for sep in seps {
        let mut search_from = 0;
        while let Some(rel) = lower[search_from..].find(sep) {
            let idx = search_from + rel;
            let left = text[..idx].trim();
            let right = text[idx + sep.len()..].trim();
            let left_norm = normalize_text(left);
            let left_tokens = tokenize_words(&left_norm);
            let left_ok = left_tokens.len() >= 2
                || (left_tokens.len() == 1 && starts_with_intent_starter(left));
            if left_ok && !right.is_empty() {
                if starts_with_intent_starter(right) {
                    if best.is_none_or(|(pos, _, _)| idx < pos) {
                        best = Some((idx, sep.len(), SoftSplitKind::Independent));
                    }
                    break;
                }
                if is_optimize_or_clean_verb(&left_norm, &left_tokens)
                    && is_domain_noun_phrase(right)
                    && !left_norm.contains("whitelist")
                    && !left_norm.contains("liste blanche")
                {
                    if best.is_none_or(|(pos, _, _)| idx < pos) {
                        best = Some((idx, sep.len(), SoftSplitKind::SharedVerb));
                    }
                    break;
                }
            }
            search_from = idx + sep.len();
        }
    }

    best.map(|(idx, sep_len, kind)| (&text[..idx], &text[idx + sep_len..], kind))
}

fn mood_priority(mood: OptiMood) -> u8 {
    match mood {
        OptiMood::Alert => 6,
        OptiMood::Gaming => 5,
        OptiMood::Scanning => 4,
        OptiMood::Proud => 3,
        OptiMood::Happy => 2,
        OptiMood::Thinking => 1,
        OptiMood::Sleepy => 0,
    }
}

fn merge_chat_replies(replies: Vec<ChatReply>) -> ChatReply {
    let mut mood = OptiMood::Sleepy;
    let mut text_parts = Vec::new();
    let mut badges = Vec::new();
    let mut auto_actions: Vec<OptiAction> = Vec::new();
    let mut suggested_buttons: Vec<OptiActionBtn> = Vec::new();
    let mut turn_ctx: Option<ChatTurnContext> = None;

    let any_multiline = replies.iter().any(|r| r.text.contains('\n'));

    for r in replies {
        if mood_priority(r.mood) >= mood_priority(mood) {
            mood = r.mood;
        }
        if let Some(b) = r.executed_badge {
            if !b.is_empty() && !badges.contains(&b) {
                badges.push(b);
            }
        }
        if !r.text.trim().is_empty() {
            if any_multiline {
                text_parts.push(r.text);
            } else {
                text_parts.push(format!("• {}", r.text));
            }
        }
        for act in r.auto_actions {
            if !auto_actions.contains(&act) {
                auto_actions.push(act);
            }
        }
        for btn in r.suggested_buttons {
            if !suggested_buttons.iter().any(|b| b.action == btn.action) {
                suggested_buttons.push(btn);
            }
        }
        if r.turn_ctx.is_some() {
            turn_ctx = r.turn_ctx;
        }
    }

    let text = if any_multiline {
        text_parts.join("\n\n")
    } else {
        text_parts.join("\n")
    };
    ChatReply {
        mood,
        text,
        executed_badge: (!badges.is_empty()).then(|| badges.join(" · ")),
        auto_actions,
        suggested_buttons,
        turn_ctx,
    }
}

// -------- Routeur principal --------

pub fn process_chat_message(
    input: &str,
    history: &[OptiChatMessage],
    snap: &UiSnapshot,
    armed_kill: usize,
    dark: bool,
    animations: bool,
    lang: Lang,
) -> ChatReply {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return process_single_clause(trimmed, history, snap, armed_kill, dark, animations, lang);
    }
    let clauses = split_compound_clauses(trimmed);
    if clauses.len() <= 1 {
        return process_single_clause(trimmed, history, snap, armed_kill, dark, animations, lang);
    }

    let mut rolling_history = history.to_vec();
    let mut replies = Vec::with_capacity(clauses.len());
    for clause in &clauses {
        let reply = process_single_clause(
            clause,
            &rolling_history,
            snap,
            armed_kill,
            dark,
            animations,
            lang,
        );
        if reply.turn_ctx.is_some() || !reply.suggested_buttons.is_empty() {
            rolling_history.push(OptiChatMessage {
                sender: ChatSender::Opti,
                text: String::new(),
                executed_badge: None,
                actions: reply.suggested_buttons.clone(),
                turn_ctx: reply.turn_ctx.clone(),
            });
        }
        replies.push(reply);
    }
    merge_chat_replies(replies)
}

fn process_single_clause(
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
        turn_ctx: None,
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
        turn_ctx: None,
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
        turn_ctx: None,
                };
            }
        }
    }

    // 0a-bis. Suivi anaphorique : "Retire Antigravity aussi", "Et OBS aussi", "Et pour CS2 ?"
    if let Some(reply) = try_handle_context_followup(trimmed, &norm, &tokens, history, snap, lang) {
        return reply;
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
        turn_ctx: None,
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
        turn_ctx: None,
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
        turn_ctx: None,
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
    if is_kill_imperative(&norm, &tokens)
        && bulk_useless_target
        && !has_any(&norm, &["service", "services"])
    {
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
        turn_ctx: None,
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
        turn_ctx: None,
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
            turn_ctx: None,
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
        turn_ctx: None,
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
        turn_ctx: None,
        };
    }

    // 5c. Optimisation / Purge RAM explicite ou détresse RAM pleine
    let ram_purge_intent = (is_optimize_or_clean_verb(&norm, &tokens)
        && matches_any(&norm, &tokens, &[], &["ram", "memoire", "memory", "standby"]))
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
                turn_ctx: None,
            };
        }
        return ChatReply {
            mood: OptiMood::Scanning,
            text: if en {
                format!(
                    "Optimizing RAM right now (flushing Standby List & Working Sets — currently {}% used, {} free).",
                    snap.metrics.ram_load_percent,
                    format_mb(snap.metrics.ram_free_mb, true)
                )
            } else {
                format!(
                    "J'optimise et je purge la RAM tout de suite (Standby List & Working Sets — actuellement {} % utilisés, {} libres).",
                    snap.metrics.ram_load_percent,
                    format_mb(snap.metrics.ram_free_mb, false)
                )
            },
            executed_badge: Some(tr(lang, "Purge RAM lancée", "RAM purge started").to_string()),
            auto_actions: vec![OptiAction::CleanRamNow],
            suggested_buttons: Vec::new(),
        turn_ctx: None,
        };
    }

    // 5c-bis. Optimisation / libération VRAM
    if is_optimize_or_clean_verb(&norm, &tokens)
        && matches_any(&norm, &tokens, &["memoire video"], &["vram"])
    {
        let mut vram_apps: Vec<&AnalyzedApp> = snap
            .analyzed_apps
            .iter()
            .filter(|a| a.running && !a.is_windows_internal && a.vram_mb > 0)
            .collect();
        vram_apps.sort_by_key(|a| std::cmp::Reverse(a.vram_mb));
        let top_safe = find_safe_unarmed_top(&vram_apps);
        let detail = if let Some(top) = vram_apps.first() {
            if en {
                format!(
                    "Running live optimization (including VRAM cleanup) without closing windows. Top VRAM app right now: {} ({}).",
                    top.display_name,
                    format_mb(top.vram_mb, true)
                )
            } else {
                format!(
                    "Je lance l'optimisation en direct (dont nettoyage VRAM) sans fermer tes fenêtres. Plus grosse appli VRAM actuelle : {} ({}).",
                    top.display_name,
                    format_mb(top.vram_mb, false)
                )
            }
        } else {
            tr(
                lang,
                "Je lance l'optimisation en direct (dont nettoyage VRAM) sans fermer tes fenêtres.",
                "Running live optimization (including VRAM cleanup) without closing your windows.",
            )
            .to_string()
        };
        let mut btns = Vec::new();
        if let Some(a) = top_safe {
            btns.push(OptiActionBtn::primary(
                if en {
                    format!("Arm {} ({} VRAM)", a.display_name, format_mb(a.vram_mb, true))
                } else {
                    format!("Armer {} ({} VRAM)", a.display_name, format_mb(a.vram_mb, false))
                },
                OptiAction::SetAppArmed {
                    name: a.name.clone(),
                    category: a.suggested_category,
                    armed: true,
                },
            ));
        }
        if !snap.active {
            btns.push(OptiActionBtn::secondary(
                tr(lang, "Activer le Mode Jeu", "Enable Game Mode"),
                OptiAction::ActivateGameMode,
            ));
        }
        return ChatReply {
            mood: OptiMood::Gaming,
            text: detail,
            executed_badge: Some(tr(lang, "Optimisation VRAM lancée", "VRAM optimization started").to_string()),
            auto_actions: vec![OptiAction::OptimizeWithoutClosing],
            suggested_buttons: btns,
        turn_ctx: None,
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
        turn_ctx: None,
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
        turn_ctx: None,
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
        turn_ctx: None,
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
        turn_ctx: None,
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
        turn_ctx: None,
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
        turn_ctx: None,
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
        turn_ctx: None,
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
        turn_ctx: None,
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
        turn_ctx: None,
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
        turn_ctx: None,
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
        turn_ctx: None,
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
        turn_ctx: None,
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
        turn_ctx: None,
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
        turn_ctx: None,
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
        turn_ctx: None,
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
        turn_ctx: None,
        };
    }
    if has_any(&norm, &["ethernet only", "ethernet uniquement", "eth only"]) {
        return ChatReply {
            mood: OptiMood::Gaming,
            text: tr(lang, "Routage réseau réglé sur Ethernet / USB uniquement.", "Network routing switched to Ethernet / USB only.").to_string(),
            executed_badge: Some("Routage → Eth/USB".to_string()),
            auto_actions: vec![OptiAction::SetRoutingMode(NetworkRoutingMode::EthernetOnly)],
            suggested_buttons: Vec::new(),
        turn_ctx: None,
        };
    }
    if has_any(&norm, &["wifi only", "wifi uniquement"]) {
        return ChatReply {
            mood: OptiMood::Gaming,
            text: tr(lang, "Routage réseau réglé sur Wi-Fi uniquement.", "Network routing switched to Wi-Fi only.").to_string(),
            executed_badge: Some("Routage → Wi-Fi".to_string()),
            auto_actions: vec![OptiAction::SetRoutingMode(NetworkRoutingMode::WifiOnly)],
            suggested_buttons: Vec::new(),
        turn_ctx: None,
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
        turn_ctx: None,
            };
        }
        if has_any(&norm, &["meilleur", "best", "rapide", "fastest"]) {
            if let Some(rep) = snap.net_analysis.as_deref() {
                if let Some(fastest) = rep.fastest_dns {
                    return ChatReply {
                        mood: OptiMood::Proud,
                        text: if en {
                            format!("Fastest DNS from your last scan: {}. Apply it now?", fastest.label(lang))
                        } else {
                            format!("Meilleur DNS selon ton dernier scan : {}. Je l'applique ?", fastest.label(lang))
                        },
                        executed_badge: None,
                        auto_actions: Vec::new(),
                        suggested_buttons: vec![OptiActionBtn::primary(
                            format!("DNS → {}", fastest.label(lang)),
                            OptiAction::SetDnsPreset(fastest),
                        )],
                        turn_ctx: None,
                    };
                }
            }
            return ChatReply {
                mood: OptiMood::Scanning,
                text: tr(
                    lang,
                    "Je lance le scan DNS / ICMP pour trouver le serveur le plus rapide pour ta ligne !",
                    "Running DNS / ICMP scan to find the fastest server for your connection!",
                )
                .to_string(),
                executed_badge: Some(tr(lang, "Test réseau lancé", "Network test started").to_string()),
                auto_actions: vec![OptiAction::AnalyzeNetwork],
                suggested_buttons: Vec::new(),
        turn_ctx: None,
            };
        }
    }
    let mentions_network = has_any(
        &norm,
        &[
            "reseau",
            "network",
            "ping",
            "latence",
            "latency",
            "gigue",
            "jitter",
            "connexion",
            "connection",
            "wifi",
            "wi-fi",
            "ethernet",
            "internet",
        ],
    ) || has_word(&tokens, &["co"]);
    if mentions_network {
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
        turn_ctx: None,
            };
        }
        if (is_optimize_or_clean_verb(&norm, &tokens)
            || matches_any(&norm, &tokens, &[], &["active", "applique", "apply", "tune"]))
            && !matches_any(&norm, &tokens, &[], &["test", "analyse", "diagnost", "verifie", "check", "scan", "mesure"])
        {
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
        turn_ctx: None,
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
        turn_ctx: None,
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
                turn_ctx: None,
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
        turn_ctx: None,
        };
    }

    // 5h. Disque / Espace / Cache (confirmation obligatoire avant suppression)
    let mentions_disk = has_any(
        &norm,
        &[
            "disque",
            "disk",
            "stockage",
            "storage",
            "temporaire",
            "temp files",
            "espace",
            "free space",
            "disk space",
            "cache",
            "caches",
            "fichiers inutiles",
            "junk files",
            "de la place",
        ],
    );
    if mentions_disk && !has_any(&norm, &["ram", "vram"]) {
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
        turn_ctx: None,
            };
        }
        if is_optimize_or_clean_verb(&norm, &tokens)
            || matches_any(&norm, &tokens, &[], &["supprime", "supprimer", "efface", "effacer", "delete"])
        {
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
                    turn_ctx: None,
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
        turn_ctx: None,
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
        turn_ctx: None,
        };
    }

    // 5i. Retirer de la Whitelist (1 ou N applis, par jeu ou globale, avec vérification réelle)
    if (matches_any(&norm, &tokens, &[], &["retire", "retirer", "enleve", "enlever", "supprime", "supprimer", "remove"])
        && has_any(&norm, &["whitelist", "liste blanche"]))
        || matches_any(&norm, &tokens, &["ne protege plus"], &["deprotege", "unprotect"])
    {
        let target_game = extract_target_game(&norm, snap);
        let apps = extract_target_apps(trimmed, &norm, snap, target_game.as_ref());
        if !apps.is_empty() {
            return handle_remove_whitelist(&apps, target_game, snap, lang);
        }
    }

    // 5j. Protéger / Whitelister une ou plusieurs apps (global ou pour un jeu précis)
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
        let target_game = extract_target_game(&norm, snap);
        if has_any(&norm, &["compagnons", "companions"]) {
            if let Some((game_exe, game_label)) = target_game {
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
                    turn_ctx: None,
                };
            }
        }
        let apps = extract_target_apps(trimmed, &norm, snap, target_game.as_ref());
        if !apps.is_empty() {
            return handle_add_whitelist(&apps, target_game, lang);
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
            turn_ctx: None,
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
        turn_ctx: None,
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
                turn_ctx: None,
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
        turn_ctx: None,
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
        turn_ctx: None,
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
        turn_ctx: None,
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
            turn_ctx: None,
        };
    }
    if has_any(&norm, &["config.json", "fichier config", "ouvre config", "open config"]) {
        return ChatReply {
            mood: OptiMood::Happy,
            text: tr(lang, "J'ouvre le fichier config.json.", "Opening config.json.").to_string(),
            executed_badge: Some("config.json".to_string()),
            auto_actions: vec![OptiAction::OpenConfigFile],
            suggested_buttons: Vec::new(),
        turn_ctx: None,
        };
    }
    if has_any(&norm, &["copie les logs", "copier les logs", "copy logs", "copie le journal"]) {
        return ChatReply {
            mood: OptiMood::Happy,
            text: tr(lang, "Logs copiés dans le presse-papiers !", "Logs copied to clipboard!").to_string(),
            executed_badge: Some(tr(lang, "Logs copiés", "Logs copied").to_string()),
            auto_actions: vec![OptiAction::CopyLogs],
            suggested_buttons: Vec::new(),
        turn_ctx: None,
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
        turn_ctx: None,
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
        turn_ctx: None,
        };
    }
    if has_any(&norm, &["services", "service windows", "service inutile"])
        && (is_optimize_or_clean_verb(&norm, &tokens)
            || is_kill_imperative(&norm, &tokens)
            || matches_any(&norm, &tokens, &[], &["pause", "desactive", "disable"]))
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
        turn_ctx: None,
        };
    }

    // 5l-bis. Exclusions de relance automatique (1 ou N apps)
    if matches_any(
        &norm,
        &tokens,
        &[
            "ne relance pas",
            "exclus de la relance",
            "exclu de la relance",
            "don t relaunch",
            "do not relaunch",
            "no relaunch",
        ],
        &[],
    ) {
        let apps = extract_target_apps(trimmed, &norm, snap, None);
        if !apps.is_empty() {
            return handle_relaunch_exclusions(&apps, true, snap, lang);
        }
    }
    if matches_any(
        &norm,
        &tokens,
        &[
            "des exclusions de relance",
            "de la liste de relance",
            "relance a nouveau",
            "relaunch again",
            "relaunch after",
            "apres le jeu",
        ],
        &["relance", "relaunch"],
    ) && matches_any(&norm, &tokens, &[], &["retire", "enleve", "relance", "remove", "relaunch"])
    {
        let apps = extract_target_apps(trimmed, &norm, snap, None);
        if !apps.is_empty() {
            return handle_relaunch_exclusions(&apps, false, snap, lang);
        }
    }

    // 5m. Désarmer une ou plusieurs applis (par jeu ou globales, avec vérification réelle)
    if matches_any(
        &norm,
        &tokens,
        &["ne ferme plus", "arrete de fermer", "ne tue plus", "stop closing", "des kills", "du kill"],
        &["desarme", "desarmer", "unarm"],
    ) || (matches_any(&norm, &tokens, &[], &["retire", "enleve", "supprime", "remove"])
        && has_any(&norm, &["kill", "kills"]))
    {
        let target_game = extract_target_game(&norm, snap);
        let apps = extract_target_apps(trimmed, &norm, snap, target_game.as_ref());
        if !apps.is_empty() {
            return handle_disarm_apps(&apps, target_game, snap, lang);
        }
    }

    // 5n. Armer une ou plusieurs applis (par jeu ou globales, utilise SetAppArmed / AddGameKill)
    if matches_any(
        &norm,
        &tokens,
        &["aux kills", "au kill"],
        &["ferme", "fermer", "arme", "armer", "kill", "close", "arm", "tue", "tuer", "vire", "virer", "degage", "bute"],
    ) {
        let target_game = extract_target_game(&norm, snap);
        let apps = extract_target_apps(trimmed, &norm, snap, target_game.as_ref());
        if !apps.is_empty() {
            return handle_arm_apps(&apps, target_game, snap, lang);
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
        turn_ctx: None,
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
        turn_ctx: None,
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
        turn_ctx: None,
        };
    }
    // 5o-bis. Optimisation Windows / réglages système
    if has_any(&norm, &["diagnostic", "gamer check", "reglages windows", "check windows"])
        || (is_optimize_or_clean_verb(&norm, &tokens) && has_word(&tokens, &["windows"]))
    {
        if let Some(rep) = snap.gamer_report.as_deref() {
            if let Some(first_fix) = rep
                .items
                .iter()
                .find(|i| i.status == GamerCheckStatus::Attention && i.can_apply)
            {
                return ChatReply {
                    mood: OptiMood::Alert,
                    text: if en {
                        format!(
                            "Gaming Diagnostics score: {}/100 ({} to check). First automatic fix available: {}.",
                            rep.score, rep.attention_count, first_fix.title
                        )
                    } else {
                        format!(
                            "Score Diagnostic Gamer : {}/100 ({} à vérifier). Premier correctif disponible : {}.",
                            rep.score, rep.attention_count, first_fix.title
                        )
                    },
                    executed_badge: None,
                    auto_actions: Vec::new(),
                    suggested_buttons: vec![OptiActionBtn::primary(
                        if en {
                            format!("Fix: {}", first_fix.title)
                        } else {
                            format!("Corriger : {}", first_fix.title)
                        },
                        OptiAction::ApplyGamerFix(first_fix.id.to_string()),
                    )],
                    turn_ctx: None,
                };
            }
        }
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
        turn_ctx: None,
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
        turn_ctx: None,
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
        turn_ctx: None,
            };
        }
    }

    // 5r. Plainte lenteur / PC qui rame / saccades / lag / FPS drops
    if is_slow_or_lag_complaint(&norm, &tokens) {
        let top_app = snap
            .analyzed_apps
            .iter()
            .filter(|a| a.running && a.safe_to_kill && a.stoppable && !safety::is_in_game_companion_app(&a.name))
            .max_by_key(|a| a.ram_mb.saturating_add(a.vram_mb));
        let detail = if let Some(a) = top_app {
            if en {
                format!(
                    "Live check: RAM {}% · CPU {:.1}% · anti-stutter {} · heaviest safe app: {} ({} RAM / {} VRAM). Say \"optimize my PC\" or click below!",
                    snap.metrics.ram_load_percent,
                    snap.metrics.cpu_percent,
                    if snap.config.memory_cleaner.clean_while_gaming { "ON" } else { "OFF" },
                    a.display_name,
                    format_mb(a.ram_mb, true),
                    format_mb(a.vram_mb, true)
                )
            } else {
                format!(
                    "En direct : RAM {} % · CPU {:.1} % · anti-saccades {} · plus grosse appli sûre : {} ({} RAM / {} VRAM). Dis « optimise le PC » ou clique ci-dessous !",
                    snap.metrics.ram_load_percent,
                    snap.metrics.cpu_percent,
                    if snap.config.memory_cleaner.clean_while_gaming { "ON" } else { "OFF" },
                    a.display_name,
                    format_mb(a.ram_mb, false),
                    format_mb(a.vram_mb, false)
                )
            }
        } else if en {
            format!(
                "Live check: RAM {}% · CPU {:.1}% · anti-stutter {} · {} app(s) armed. Click below to optimize now!",
                snap.metrics.ram_load_percent,
                snap.metrics.cpu_percent,
                if snap.config.memory_cleaner.clean_while_gaming { "ON" } else { "OFF" },
                armed_kill
            )
        } else {
            format!(
                "En direct : RAM {} % · CPU {:.1} % · anti-saccades {} · {} appli(s) armée(s). Clique ci-dessous pour optimiser tout de suite !",
                snap.metrics.ram_load_percent,
                snap.metrics.cpu_percent,
                if snap.config.memory_cleaner.clean_while_gaming { "ON" } else { "OFF" },
                armed_kill
            )
        };
        let mut btns = vec![OptiActionBtn::primary(
            tr(lang, "Optimiser le PC", "Optimize PC"),
            OptiAction::OptimizeWithoutClosing,
        )];
        if snap.elevated {
            btns.push(OptiActionBtn::secondary(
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
        turn_ctx: None,
        };
    }

    // 5r-bis. Optimisation par jeu ("Optimise pour Valorant", "Prépare mon PC pour CS2")
    if is_optimize_or_clean_verb(&norm, &tokens)
        && !has_any(
            &norm,
            &["whitelist", "liste blanche", "kill", "kills", "ram", "vram", "disque", "disk", "dns", "reseau", "network", "ping", "service", "services"],
        )
    {
        if let Some((game_exe, game_label)) = extract_target_game(&norm, snap) {
            let kind = if matches_any(
                &norm,
                &tokens,
                &["max fps", "mode tryhard"],
                &["competitif", "competitive", "tryhard", "esport"],
            ) {
                GamePresetKind::Competitive
            } else {
                GamePresetKind::Balanced
            };
            let kind_lbl = match kind {
                GamePresetKind::Competitive => tr(lang, "Compétitif", "Competitive"),
                GamePresetKind::Balanced => tr(lang, "Équilibré", "Balanced"),
            };
            return ChatReply {
                mood: OptiMood::Gaming,
                text: if en {
                    format!("Configured {game_label} with the {kind_lbl} profile (power plan, RAM clean on start, companions protected)!")
                } else {
                    format!("J'ai configuré {game_label} avec le profil {kind_lbl} (plan alim., purge RAM au lancement, compagnons protégés) !")
                },
                executed_badge: Some(format!("{game_label} · {kind_lbl}")),
                auto_actions: vec![
                    OptiAction::ApplyGamePreset {
                        game: game_exe.clone(),
                        kind,
                    },
                    OptiAction::ProtectCompanionsForGame(game_exe),
                ],
                suggested_buttons: if !snap.active {
                    vec![OptiActionBtn::primary(
                        tr(lang, "Activer le Mode Jeu", "Enable Game Mode"),
                        OptiAction::ActivateGameMode,
                    )]
                } else {
                    Vec::new()
                },
                turn_ctx: None,
            };
        }
    }

    // 5r-ter. Optimisation / nettoyage global du PC ("Optimise le pc", "Boost mes FPS", "Nettoie mon PC", "Optimise tout")
    if is_optimize_or_clean_verb(&norm, &tokens)
        && (tokens.len() <= 2
            || has_any(
                &norm,
                &[
                    "pc",
                    "ordi",
                    "ordinateur",
                    "machine",
                    "tout",
                    "systeme",
                    "system",
                    "fps",
                    "perf",
                    "perfs",
                    "performance",
                    "performances",
                    "jeu",
                    "gaming",
                    "fluide",
                    "rapide",
                    "computer",
                    "everything",
                    "all",
                ],
            ))
    {
        let clean_only = matches_any(&norm, &tokens, &[], &["nettoie", "nettoyer", "clean"])
            && !matches_any(
                &norm,
                &tokens,
                &[],
                &["optimise", "optimiser", "optimize", "boost", "booster", "booste", "accelere", "accelerer", "ameliore", "fps"],
            );
        if clean_only {
            let mut auto = Vec::new();
            let mut btns = Vec::new();
            if snap.elevated {
                auto.push(OptiAction::CleanRamNow);
            } else {
                btns.push(OptiActionBtn::primary(
                    tr(lang, "Relancer en Admin (RAM)", "Relaunch as Admin (RAM)"),
                    OptiAction::RelaunchAdmin,
                ));
            }
            if snap.disk_loaded {
                auto.push(OptiAction::ScanDiskSafe);
            } else {
                auto.push(OptiAction::LoadDisk);
            }
            if !snap.active {
                btns.push(OptiActionBtn::secondary(
                    tr(lang, "Armer les applis inutiles", "Arm useless apps"),
                    OptiAction::ArmAllStkSafe,
                ));
            }
            return ChatReply {
                mood: OptiMood::Scanning,
                text: if snap.elevated {
                    tr(
                        lang,
                        "C'est parti ! Je purge ta RAM et je lance une analyse disque sûre (Défaut — mots de passe et shaders GPU protégés). Tu veux aussi que j'arme les applis inutiles ?",
                        "On it! Purging RAM and running a safe disk scan (Default — passwords and GPU shaders protected). Want me to arm useless apps too?",
                    )
                    .to_string()
                } else {
                    tr(
                        lang,
                        "Je lance une analyse disque sûre tout de suite ! Pour purger aussi la RAM, relance DFWOptimizer en Admin via le bouton ci-dessous.",
                        "Running a safe disk scan right away! To purge RAM too, relaunch DFWOptimizer as Admin below.",
                    )
                    .to_string()
                },
                executed_badge: Some(tr(lang, "Nettoyage PC lancé", "PC cleanup started").to_string()),
                auto_actions: auto,
                suggested_buttons: btns,
        turn_ctx: None,
            };
        }

        let mut btns = Vec::new();
        if armed_kill == 0 {
            btns.push(OptiActionBtn::primary(
                tr(lang, "Appliquer le profil Équilibré", "Apply Balanced preset"),
                OptiAction::ApplyOptiPreset(OptiPreset::Balanced),
            ));
            btns.push(OptiActionBtn::secondary(
                tr(lang, "Armer les applis inutiles", "Arm useless apps"),
                OptiAction::ArmAllStkSafe,
            ));
        } else if !snap.active {
            btns.push(OptiActionBtn::primary(
                if en {
                    format!("Enable Game Mode ({armed_kill} apps)")
                } else {
                    format!("Activer le Mode Jeu ({armed_kill} applis)")
                },
                OptiAction::ActivateGameMode,
            ));
        }
        return ChatReply {
            mood: OptiMood::Gaming,
            text: if armed_kill == 0 {
                tr(
                    lang,
                    "C'est parti ! J'optimise ton PC tout de suite (RAM, VRAM, services armés, alimentation et réseau sans fermer aucune de tes fenêtres).\nAstuce : clique ci-dessous pour armer aussi les applis inutiles et libérer encore plus de mémoire.",
                    "On it! Optimizing your PC right now (RAM, VRAM, armed services, power plan, and network without closing any windows).\nTip: click below to also arm useless apps and free even more memory.",
                )
                .to_string()
            } else if !snap.active {
                if en {
                    format!(
                        "On it! Optimizing your PC right now (RAM, VRAM, power plan, services & network without closing any windows).\nWant even more FPS? Say \"yes\" to enable Game Mode and pause your {armed_kill} armed app(s)."
                    )
                } else {
                    format!(
                        "C'est parti ! J'optimise ton PC tout de suite (RAM, VRAM, alimentation, services et réseau sans fermer aucune de tes fenêtres).\nTu veux encore plus de FPS ? Réponds « oui » pour activer le Mode Jeu et mettre en pause tes {armed_kill} appli(s) armée(s)."
                    )
                }
            } else {
                tr(
                    lang,
                    "C'est parti ! Je relance une passe d'optimisation complète (RAM, VRAM, services et réseau) pendant ton Mode Jeu.",
                    "On it! Running a fresh full optimization pass (RAM, VRAM, services, and network) during Game Mode.",
                )
                .to_string()
            },
            executed_badge: Some(tr(lang, "Optimisation PC lancée", "PC optimization started").to_string()),
            auto_actions: vec![OptiAction::OptimizeWithoutClosing],
            suggested_buttons: btns,
        turn_ctx: None,
        };
    }

    // 5r-quater. Raccourcis très courts (1–2 mots naturels)
    if tokens.len() <= 2 {
        if has_word(&tokens, &["ram", "memoire", "memory"]) {
            let btns = if snap.elevated {
                vec![OptiActionBtn::primary(
                    tr(lang, "Purger la RAM", "Clean RAM"),
                    OptiAction::CleanRamNow,
                )]
            } else {
                vec![OptiActionBtn::primary(
                    tr(lang, "Relancer en Admin", "Relaunch as Admin"),
                    OptiAction::RelaunchAdmin,
                )]
            };
            return ChatReply {
                mood: OptiMood::Happy,
                text: if en {
                    format!(
                        "RAM: {} / {} ({}% · {} free).",
                        format_mb(snap.metrics.ram_used_mb, true),
                        format_mb(snap.metrics.ram_total_mb, true),
                        snap.metrics.ram_load_percent,
                        format_mb(snap.metrics.ram_free_mb, true)
                    )
                } else {
                    format!(
                        "RAM : {} / {} ({} % · {} libres).",
                        format_mb(snap.metrics.ram_used_mb, false),
                        format_mb(snap.metrics.ram_total_mb, false),
                        snap.metrics.ram_load_percent,
                        format_mb(snap.metrics.ram_free_mb, false)
                    )
                },
                executed_badge: None,
                auto_actions: Vec::new(),
                suggested_buttons: btns,
        turn_ctx: None,
            };
        }
        if has_word(&tokens, &["vram", "gpu"]) {
            let vram = snap
                .metrics
                .vram_used_mb
                .map(|v| format_mb(v, en))
                .unwrap_or_else(|| tr(lang, "n/d", "n/a").to_string());
            return ChatReply {
                mood: OptiMood::Happy,
                text: if en {
                    format!("VRAM used right now: {vram}. Say \"which app uses the most VRAM?\" or \"optimize VRAM\".")
                } else {
                    format!("VRAM utilisée actuellement : {vram}. Dis « quelle app bouffe ma VRAM ? » ou « optimise ma VRAM ».")
                },
                executed_badge: None,
                auto_actions: Vec::new(),
                suggested_buttons: Vec::new(),
        turn_ctx: None,
            };
        }
        if has_word(&tokens, &["cpu", "proc", "processeur"]) {
            return ChatReply {
                mood: OptiMood::Happy,
                text: if en {
                    format!("Global CPU: {:.1}%. Say \"which app uses the most CPU?\" for details.", snap.metrics.cpu_percent)
                } else {
                    format!("CPU global : {:.1} %. Dis « quelle app utilise le plus de CPU ? » pour le détail.", snap.metrics.cpu_percent)
                },
                executed_badge: None,
                auto_actions: Vec::new(),
                suggested_buttons: Vec::new(),
        turn_ctx: None,
            };
        }
        if has_word(&tokens, &["doux", "soft"]) {
            return ChatReply {
                mood: OptiMood::Proud,
                text: tr(lang, "Profil Doux / Safe appliqué !", "Soft / Safe preset applied!").to_string(),
                executed_badge: Some(tr(lang, "Profil Doux", "Soft preset").to_string()),
                auto_actions: vec![OptiAction::ApplyOptiPreset(OptiPreset::Soft)],
                suggested_buttons: Vec::new(),
        turn_ctx: None,
            };
        }
        if has_word(&tokens, &["equilibre", "balanced"]) {
            return ChatReply {
                mood: OptiMood::Proud,
                text: tr(lang, "Profil Équilibré appliqué !", "Balanced preset applied!").to_string(),
                executed_badge: Some(tr(lang, "Profil Équilibré", "Balanced preset").to_string()),
                auto_actions: vec![OptiAction::ApplyOptiPreset(OptiPreset::Balanced)],
                suggested_buttons: Vec::new(),
        turn_ctx: None,
            };
        }
        if has_word(&tokens, &["competitif", "competitive"]) {
            return ChatReply {
                mood: OptiMood::Gaming,
                text: tr(lang, "Profil Compétitif appliqué !", "Competitive preset applied!").to_string(),
                executed_badge: Some(tr(lang, "Profil Compétitif", "Competitive preset").to_string()),
                auto_actions: vec![OptiAction::ApplyOptiPreset(OptiPreset::Competitive)],
                suggested_buttons: Vec::new(),
        turn_ctx: None,
            };
        }
        if has_word(&tokens, &["clair", "light"]) {
            return ChatReply {
                mood: OptiMood::Happy,
                text: tr(lang, "Thème clair activé !", "Light theme enabled!").to_string(),
                executed_badge: Some(tr(lang, "Thème clair", "Light theme").to_string()),
                auto_actions: vec![OptiAction::SetTheme(false)],
                suggested_buttons: Vec::new(),
        turn_ctx: None,
            };
        }
        if has_word(&tokens, &["sombre", "dark"]) {
            return ChatReply {
                mood: OptiMood::Happy,
                text: tr(lang, "Thème sombre activé !", "Dark theme enabled!").to_string(),
                executed_badge: Some(tr(lang, "Thème sombre", "Dark theme").to_string()),
                auto_actions: vec![OptiAction::SetTheme(true)],
                suggested_buttons: Vec::new(),
        turn_ctx: None,
            };
        }
        if has_word(&tokens, &["anglais", "english"]) {
            return ChatReply {
                mood: OptiMood::Happy,
                text: "Done! Interface switched to English.".to_string(),
                executed_badge: Some("Language: EN".to_string()),
                auto_actions: vec![OptiAction::SetLanguage(Lang::En)],
                suggested_buttons: Vec::new(),
        turn_ctx: None,
            };
        }
        if has_word(&tokens, &["francais", "french"]) {
            return ChatReply {
                mood: OptiMood::Happy,
                text: "C'est fait ! Interface passée en français.".to_string(),
                executed_badge: Some("Langue : FR".to_string()),
                auto_actions: vec![OptiAction::SetLanguage(Lang::Fr)],
                suggested_buttons: Vec::new(),
        turn_ctx: None,
            };
        }
        if has_word(&tokens, &["logs", "journal"]) {
            return ChatReply {
                mood: OptiMood::Happy,
                text: tr(lang, "Logs copiés dans le presse-papiers !", "Logs copied to clipboard!").to_string(),
                executed_badge: Some(tr(lang, "Logs copiés", "Logs copied").to_string()),
                auto_actions: vec![OptiAction::CopyLogs],
                suggested_buttons: Vec::new(),
        turn_ctx: None,
            };
        }
        if has_word(&tokens, &["configuration"]) {
            return ChatReply {
                mood: OptiMood::Happy,
                text: tr(lang, "J'ouvre config.json.", "Opening config.json.").to_string(),
                executed_badge: Some("config.json".to_string()),
                auto_actions: vec![OptiAction::OpenConfigFile],
                suggested_buttons: Vec::new(),
        turn_ctx: None,
            };
        }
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
        turn_ctx: None,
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
        turn_ctx: None,
        };
    }
    if has_word(&tokens, &["merci", "thanks", "thank", "top", "super", "genial", "parfait", "cool", "nice", "nickel"]) {
        return ChatReply {
            mood: OptiMood::Proud,
            text: tr(lang, "Avec plaisir ! Bon jeu ✨", "Anytime! Have fun gaming ✨").to_string(),
            executed_badge: None,
            auto_actions: Vec::new(),
            suggested_buttons: Vec::new(),
        turn_ctx: None,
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
        turn_ctx: None,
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
            turn_ctx: first.turn_ctx,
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

    #[test]
    fn chat_handles_per_game_whitelist_kill_relaunch_and_honest_missing_checks() {
        use crate::config::{GameProfile, GameWhitelist};

        let mut snap = mock_snap_with_apps(true);
        let mut cfg = (*snap.config).clone();
        cfg.game_whitelists.push(GameWhitelist {
            game: "VALORANT-Win64-Shipping.exe".to_string(),
            processes: vec!["FreeCode.exe".to_string(), "Valorant Tracker.exe".to_string()],
        });
        cfg.game_profiles.push(GameProfile {
            game: "VALORANT-Win64-Shipping.exe".to_string(),
            manage_power_plan: None,
            clean_ram_on_start: None,
            optimize_network: None,
            dns_preset: None,
            routing_mode: None,
            extra_kill_processes: vec!["slack.exe".to_string()],
        });
        snap.config = Arc::new(cfg);

        // Cas exact de la capture utilisateur
        let r_rm = process_chat_message(
            "Retire Freecode de la whitelist du jeux valorant",
            &[],
            &snap,
            1,
            true,
            true,
            Lang::Fr,
        );
        assert!(matches!(
            r_rm.auto_actions.as_slice(),
            [OptiAction::RemoveGameWhitelist { game, process }]
                if game == "VALORANT-Win64-Shipping.exe" && process == "FreeCode.exe"
        ));
        assert!(r_rm.text.to_lowercase().contains("valorant"));
        assert!(!r_rm.text.to_lowercase().contains("globale"));

        // Cas "Valorant Tracker" dans la whitelist du jeu "Valorant"
        let r_vt = process_chat_message(
            "Retire Valorant Tracker de la whitelist du jeu Valorant",
            &[],
            &snap,
            1,
            true,
            true,
            Lang::Fr,
        );
        assert!(matches!(
            r_vt.auto_actions.as_slice(),
            [OptiAction::RemoveGameWhitelist { game, process }]
                if game == "VALORANT-Win64-Shipping.exe" && process == "Valorant Tracker.exe"
        ));

        // Ordre inversé EN
        let r_en = process_chat_message(
            "Remove Freecode from Valorant whitelist",
            &[],
            &snap,
            1,
            true,
            true,
            Lang::En,
        );
        assert!(matches!(
            r_en.auto_actions.as_slice(),
            [OptiAction::RemoveGameWhitelist { game, process }]
                if game == "VALORANT-Win64-Shipping.exe" && process == "FreeCode.exe"
        ));

        // Honnêteté : entrée absente → zéro badge de succès, zéro action auto
        let r_missing = process_chat_message(
            "Retire Inconnu de la whitelist du jeux valorant",
            &[],
            &snap,
            1,
            true,
            true,
            Lang::Fr,
        );
        assert!(r_missing.auto_actions.is_empty());
        assert!(r_missing.executed_badge.is_none());

        // Cross-suggestion : OBS est dans la whitelist globale, pas celle de Valorant
        let r_cross_global = process_chat_message(
            "Retire OBS de la whitelist de Valorant",
            &[],
            &snap,
            1,
            true,
            true,
            Lang::Fr,
        );
        assert!(r_cross_global.auto_actions.is_empty());
        assert!(r_cross_global
            .suggested_buttons
            .iter()
            .any(|b| matches!(&b.action, OptiAction::UnwhitelistApp(p) if p == "obs64.exe")));

        // Cross-suggestion inverse : FreeCode est uniquement dans la whitelist de Valorant
        let r_cross_game = process_chat_message(
            "Retire Freecode de la whitelist",
            &[],
            &snap,
            1,
            true,
            true,
            Lang::Fr,
        );
        assert!(r_cross_game.auto_actions.is_empty());
        assert!(r_cross_game.suggested_buttons.iter().any(|b| matches!(
            &b.action,
            OptiAction::RemoveGameWhitelist { game, process }
                if game == "VALORANT-Win64-Shipping.exe" && process == "FreeCode.exe"
        )));

        // Ajout whitelist par jeu
        let r_add_gw = process_chat_message(
            "Ajoute Discord à la whitelist du jeu Valorant",
            &[],
            &snap,
            1,
            true,
            true,
            Lang::Fr,
        );
        assert!(matches!(
            r_add_gw.auto_actions.as_slice(),
            [OptiAction::AddGameWhitelist { game, process }]
                if game == "VALORANT-Win64-Shipping.exe" && process == "Discord.exe"
        ));

        // Inspection whitelist par jeu
        let r_inspect = process_chat_message(
            "Qu'est-ce qui est dans la whitelist de Valorant ?",
            &[],
            &snap,
            1,
            true,
            true,
            Lang::Fr,
        );
        assert!(r_inspect.text.contains("FreeCode.exe"));
        assert!(r_inspect.text.contains("slack.exe"));

        // Extra kill par jeu (ajout & suppression)
        let r_gk_add = process_chat_message(
            "Ferme Chrome pour Valorant",
            &[],
            &snap,
            1,
            true,
            true,
            Lang::Fr,
        );
        assert!(matches!(
            r_gk_add.auto_actions.as_slice(),
            [OptiAction::AddGameKill { game, process }]
                if game == "VALORANT-Win64-Shipping.exe" && process == "chrome.exe"
        ));
        let r_gk_rm = process_chat_message(
            "Retire Slack des kills de Valorant",
            &[],
            &snap,
            1,
            true,
            true,
            Lang::Fr,
        );
        assert!(matches!(
            r_gk_rm.auto_actions.as_slice(),
            [OptiAction::RemoveGameKill { game, process }]
                if game == "VALORANT-Win64-Shipping.exe" && process == "slack.exe"
        ));

        // Exclusion de relance
        let r_no_rel = process_chat_message(
            "Ne relance pas Chrome après le jeu",
            &[],
            &snap,
            1,
            true,
            true,
            Lang::Fr,
        );
        assert!(matches!(
            r_no_rel.auto_actions.as_slice(),
            [OptiAction::AddRelaunchExclusion(name)] if name == "chrome.exe"
        ));
    }

    #[test]
    fn chat_handles_obvious_natural_commands() {
        let snap = mock_snap_with_apps(true);

        for p in ["Optimise ma ram", "Boost ma RAM", "Allège ma mémoire", "Optimize my RAM"] {
            let r = process_chat_message(p, &[], &snap, 1, true, true, Lang::Fr);
            assert!(
                matches!(r.auto_actions.as_slice(), [OptiAction::CleanRamNow]),
                "Failed for RAM command: {p} -> {:?}",
                r.auto_actions
            );
        }

        for p in ["Optimise le pc", "Optimise mon PC", "Booste mes FPS", "Optimise tout", "optimise"] {
            let r = process_chat_message(p, &[], &snap, 1, true, true, Lang::Fr);
            assert!(
                matches!(r.auto_actions.as_slice(), [OptiAction::OptimizeWithoutClosing]),
                "Failed for PC optimize command: {p} -> {:?}",
                r.auto_actions
            );
        }

        let r_clean = process_chat_message("Nettoie mon PC", &[], &snap, 1, true, true, Lang::Fr);
        assert!(matches!(
            r_clean.auto_actions.as_slice(),
            [OptiAction::CleanRamNow, OptiAction::ScanDiskSafe]
        ));

        let r_slow = process_chat_message("Mon PC rame", &[], &snap, 1, true, true, Lang::Fr);
        assert_eq!(r_slow.mood, OptiMood::Alert);
        assert!(r_slow
            .suggested_buttons
            .iter()
            .any(|b| matches!(b.action, OptiAction::OptimizeWithoutClosing)));

        for p in ["Baisse mon ping", "Optimise ma connexion"] {
            let r = process_chat_message(p, &[], &snap, 1, true, true, Lang::Fr);
            assert!(
                matches!(r.auto_actions.as_slice(), [OptiAction::ApplyNetwork]),
                "Failed for network command: {p} -> {:?}",
                r.auto_actions
            );
        }

        for p in ["Libère de l'espace", "Vide le cache"] {
            let r = process_chat_message(p, &[], &snap, 1, true, true, Lang::Fr);
            assert!(
                r.suggested_buttons
                    .iter()
                    .any(|b| matches!(b.action, OptiAction::CleanDiskNow)),
                "Failed for disk command: {p}"
            );
        }

        let r_svc = process_chat_message("Coupe les services inutiles", &[], &snap, 1, true, true, Lang::Fr);
        assert!(matches!(r_svc.auto_actions.as_slice(), [OptiAction::ArmRecommendedServices]));

        let r_vram = process_chat_message("Optimise ma VRAM", &[], &snap, 1, true, true, Lang::Fr);
        assert!(matches!(r_vram.auto_actions.as_slice(), [OptiAction::OptimizeWithoutClosing]));
        assert!(r_vram.text.contains("Wallpaper Engine"));

        let r_val = process_chat_message("Optimise pour Valorant", &[], &snap, 1, true, true, Lang::Fr);
        assert!(matches!(
            r_val.auto_actions.as_slice(),
            [OptiAction::ApplyGamePreset { .. }, OptiAction::ProtectCompanionsForGame(..)]
        ));

        // Raccourcis courts 1 mot
        let r_ram_short = process_chat_message("ram", &[], &snap, 1, true, true, Lang::Fr);
        assert!(r_ram_short.text.contains("RAM"));
        assert!(matches!(
            process_chat_message("sombre", &[], &snap, 1, true, true, Lang::Fr).auto_actions.as_slice(),
            [OptiAction::SetTheme(true)]
        ));
        assert!(matches!(
            process_chat_message("clair", &[], &snap, 1, true, true, Lang::Fr).auto_actions.as_slice(),
            [OptiAction::SetTheme(false)]
        ));
        assert!(matches!(
            process_chat_message("competitif", &[], &snap, 1, true, true, Lang::Fr).auto_actions.as_slice(),
            [OptiAction::ApplyOptiPreset(OptiPreset::Competitive)]
        ));
    }

    #[test]
    fn chat_handles_followups_multi_items_and_compound_actions() {
        use crate::config::GameWhitelist;

        let mut snap = mock_snap_with_apps(true);
        let mut cfg = (*snap.config).clone();
        cfg.game_whitelists.push(GameWhitelist {
            game: "VALORANT-Win64-Shipping.exe".to_string(),
            processes: vec!["FreeCode.exe".to_string(), "Antigravity.exe".to_string()],
        });
        snap.config = Arc::new(cfg);

        // 1. Suivi anaphorique exact de la capture utilisateur
        let turn1 = process_chat_message(
            "Retire Freecode de la whitelist valorant",
            &[],
            &snap,
            1,
            true,
            true,
            Lang::Fr,
        );
        assert!(matches!(
            turn1.auto_actions.as_slice(),
            [OptiAction::RemoveGameWhitelist { game, process }]
                if game == "VALORANT-Win64-Shipping.exe" && process == "FreeCode.exe"
        ));
        assert!(turn1.turn_ctx.is_some());

        let hist = vec![OptiChatMessage {
            sender: ChatSender::Opti,
            text: turn1.text,
            executed_badge: turn1.executed_badge,
            actions: turn1.suggested_buttons,
            turn_ctx: turn1.turn_ctx,
        }];

        let turn2 = process_chat_message(
            "Retire Antigravity aussi",
            &hist,
            &snap,
            1,
            true,
            true,
            Lang::Fr,
        );
        assert!(
            matches!(
                turn2.auto_actions.as_slice(),
                [OptiAction::RemoveGameWhitelist { game, process }]
                    if game == "VALORANT-Win64-Shipping.exe" && process == "Antigravity.exe"
            ),
            "Unexpected turn2: {:?}",
            turn2.auto_actions
        );

        // Inversion de verbe dans un suivi ("Ajoute Chrome aussi")
        let turn3 = process_chat_message(
            "Ajoute Chrome aussi",
            &hist,
            &snap,
            1,
            true,
            true,
            Lang::Fr,
        );
        assert!(matches!(
            turn3.auto_actions.as_slice(),
            [OptiAction::AddGameWhitelist { game, process }]
                if game == "VALORANT-Win64-Shipping.exe" && process == "chrome.exe"
        ));

        // 2. Multi-éléments dans une même demande
        let multi_rm = process_chat_message(
            "Retire Freecode, Antigravity et OBS de la whitelist valorant",
            &[],
            &snap,
            1,
            true,
            true,
            Lang::Fr,
        );
        assert_eq!(multi_rm.auto_actions.len(), 2);
        assert!(multi_rm.auto_actions.contains(&OptiAction::RemoveGameWhitelist {
            game: "VALORANT-Win64-Shipping.exe".to_string(),
            process: "FreeCode.exe".to_string(),
        }));
        assert!(multi_rm.auto_actions.contains(&OptiAction::RemoveGameWhitelist {
            game: "VALORANT-Win64-Shipping.exe".to_string(),
            process: "Antigravity.exe".to_string(),
        }));
        assert!(multi_rm.text.contains("obs64.exe"));

        let multi_add = process_chat_message(
            "Ajoute Discord, Spotify et OBS à la whitelist",
            &[],
            &snap,
            1,
            true,
            true,
            Lang::Fr,
        );
        assert_eq!(multi_add.auto_actions.len(), 3);
        assert!(multi_add.auto_actions.contains(&OptiAction::WhitelistApp("Discord.exe".to_string())));
        assert!(multi_add.auto_actions.contains(&OptiAction::WhitelistApp("Spotify.exe".to_string())));
        assert!(multi_add.auto_actions.contains(&OptiAction::WhitelistApp("obs64.exe".to_string())));

        let multi_game_add = process_chat_message(
            "Protège Chrome, VS Code et OBS pour Valorant",
            &[],
            &snap,
            1,
            true,
            true,
            Lang::Fr,
        );
        assert_eq!(multi_game_add.auto_actions.len(), 3);

        let multi_arm = process_chat_message(
            "Ferme Chrome, VS Code et Discord",
            &[],
            &snap,
            1,
            true,
            true,
            Lang::Fr,
        );
        assert!(matches!(
            multi_arm.auto_actions.as_slice(),
            [OptiAction::SetAppArmed { name, armed: true, .. }] if name == "Code.exe"
        ));
        assert!(multi_arm
            .suggested_buttons
            .iter()
            .any(|b| matches!(&b.action, OptiAction::SetAppArmed { name, armed: true, .. } if name == "Discord.exe")));

        // 3. Actions composées (phrases multiples)
        let comp1 = process_chat_message(
            "Optimise ma ram et nettoie le disque",
            &[],
            &snap,
            1,
            true,
            true,
            Lang::Fr,
        );
        assert!(comp1.auto_actions.contains(&OptiAction::CleanRamNow));
        assert!(comp1
            .suggested_buttons
            .iter()
            .any(|b| matches!(b.action, OptiAction::CleanDiskNow)));

        let comp2 = process_chat_message(
            "Nettoie ma RAM et mon disque",
            &[],
            &snap,
            1,
            true,
            true,
            Lang::Fr,
        );
        assert!(comp2.auto_actions.contains(&OptiAction::CleanRamNow));
        assert!(comp2
            .suggested_buttons
            .iter()
            .any(|b| matches!(b.action, OptiAction::CleanDiskNow)));

        let comp3 = process_chat_message(
            "Passe le DNS sur Cloudflare, active le mode jeu et coupe les services inutiles",
            &[],
            &snap,
            1,
            true,
            true,
            Lang::Fr,
        );
        assert_eq!(
            comp3.auto_actions,
            vec![
                OptiAction::SetDnsPreset(DnsPreset::Cloudflare),
                OptiAction::ActivateGameMode,
                OptiAction::ArmRecommendedServices,
            ]
        );

        let comp4 = process_chat_message(
            "Ajoute Discord, Spotify et OBS à la whitelist et active le mode jeu",
            &[],
            &snap,
            1,
            true,
            true,
            Lang::Fr,
        );
        assert_eq!(comp4.auto_actions.len(), 4);
        assert!(comp4.auto_actions.contains(&OptiAction::ActivateGameMode));

        let comp5 = process_chat_message(
            "Passe en thème clair et mets en anglais",
            &[],
            &snap,
            1,
            true,
            true,
            Lang::Fr,
        );
        assert_eq!(
            comp5.auto_actions,
            vec![OptiAction::SetTheme(false), OptiAction::SetLanguage(Lang::En)]
        );
    }
}
