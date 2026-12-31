//! Moteur de conversation local **Chat Opti** capable d'exécuter des actions réelles.
//!
//! 100 % local (zéro cloud, zéro latence réseau), bilingue FR/EN, avec normalisation
//! d'accents et garde-fous de sécurité (confirmation explicite avant suppression disque
//! ou fermeture d'une application compagnon, refus sur les processus critiques Windows).

use crate::auto_config::OptiPreset;
use crate::config::ResourceCategory;
use crate::gui::controller::UiSnapshot;
use crate::gui::opti::advisor::{compute_health_report, OptiActionBtn};
use crate::gui::opti::{OptiAction, OptiMood};
use crate::gui::view_model::{self, AppsSubTab, CleanSubTab, NavTab, SystemSubTab};
use crate::i18n::{tr, Lang};
use crate::network::DnsPreset;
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
            "Hey! I'm Opti. Ask me anything or give me a direct command (RAM is currently {}%) — e.g. \"clean my RAM\", \"protect OBS\", \"set DNS to Cloudflare\", \"run network test\", or \"my game is stuttering\".",
            snap.metrics.ram_load_percent
        )
    } else {
        format!(
            "Salut ! Je suis Opti. Donne-moi un ordre direct ou pose-moi une question (RAM actuelle : {} %) — ex. « nettoie ma RAM », « protège OBS », « passe le DNS sur Cloudflare », « teste mon réseau » ou « j'ai des micro-saccades ».",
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
            "Clean my RAM",
            "Check my PC health",
            "Test my network",
            "My game is stuttering",
        ]
    } else {
        [
            "Nettoie ma RAM",
            "Fais le bilan de mon PC",
            "Teste mon réseau",
            "J'ai des micro-saccades",
        ]
    }
}

fn normalize_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        let lower = ch.to_ascii_lowercase();
        let mapped = match lower {
            'à' | 'â' | 'ä' | 'á' | 'ã' | 'À' | 'Â' | 'Ä' | 'Á' => 'a',
            'é' | 'è' | 'ê' | 'ë' | 'É' | 'È' | 'Ê' | 'Ë' => 'e',
            'î' | 'ï' | 'í' | 'ì' | 'Î' | 'Ï' | 'Í' => 'i',
            'ô' | 'ö' | 'ó' | 'ò' | 'õ' | 'Ô' | 'Ö' | 'Ó' => 'o',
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

fn has_any(text: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| text.contains(n))
}

fn has_word(text: &str, words: &[&str]) -> bool {
    text.split(' ').any(|tok| words.contains(&tok))
}

const KNOWN_APP_ALIASES: &[(&str, &str)] = &[
    ("discord", "Discord.exe"),
    ("spotify", "Spotify.exe"),
    ("obs", "obs64.exe"),
    ("obs64", "obs64.exe"),
    ("chrome", "chrome.exe"),
    ("google chrome", "chrome.exe"),
    ("brave", "brave.exe"),
    ("firefox", "firefox.exe"),
    ("edge", "msedge.exe"),
    ("msedge", "msedge.exe"),
    ("opera", "opera.exe"),
    ("vivaldi", "vivaldi.exe"),
    ("blitz", "Blitz.exe"),
    ("overwolf", "Overwolf.exe"),
    ("medal", "Medal.exe"),
    ("valorant tracker", "Valorant Tracker.exe"),
    ("steam", "steam.exe"),
    ("wallpaper engine", "wallpaper64.exe"),
    ("wallpaper", "wallpaper64.exe"),
    ("onedrive", "OneDrive.exe"),
    ("vscode", "Code.exe"),
    ("vs code", "Code.exe"),
    ("cursor", "Cursor.exe"),
    ("widgets", "Widgets.exe"),
    ("teams", "ms-teams.exe"),
    ("slack", "slack.exe"),
    ("telegram", "Telegram.exe"),
    ("vlc", "vlc.exe"),
    ("rustdesk", "RustDesk.exe"),
    ("epic", "EpicGamesLauncher.exe"),
    ("explorer", "explorer.exe"),
];

const KNOWN_GAME_ALIASES: &[(&str, &str)] = &[
    ("valorant", "VALORANT-Win64-Shipping.exe"),
    ("league of legends", "League of Legends.exe"),
    ("league", "League of Legends.exe"),
    ("lol", "League of Legends.exe"),
    ("cs2", "cs2.exe"),
    ("counter strike", "cs2.exe"),
    ("fortnite", "FortniteClient-Win64-Shipping.exe"),
    ("minecraft", "javaw.exe"),
    ("roblox", "RobloxPlayerBeta.exe"),
    ("apex", "r5apex.exe"),
    ("rocket league", "RocketLeague.exe"),
    ("overwatch", "Overwatch.exe"),
];

fn extract_target_game(norm: &str, snap: &UiSnapshot) -> Option<(String, String)> {
    // Cherche après "pour "/"for "/"sur "/"on "/"dans "/"in "
    let marker_tail = [" pour ", " for ", " sur ", " on ", " dans ", " in "]
        .iter()
        .find_map(|m| norm.split_once(m).map(|(_, tail)| tail.trim()));
    let search_area = marker_tail?;

    for (alias, exe) in KNOWN_GAME_ALIASES {
        if has_word(search_area, &[alias]) || search_area.contains(alias) {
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

fn extract_target_app(norm: &str, snap: &UiSnapshot) -> Option<(String, ResourceCategory)> {
    // Coupe la partie "pour <jeu>" / "for <game>" pour ne pas confondre app et jeu
    let head = [" pour ", " for ", " sur ", " on ", " pendant ", " while "]
        .iter()
        .fold(norm, |acc, m| acc.split_once(m).map(|(h, _)| h).unwrap_or(acc));

    // 1. Alias connus (du plus long au plus court pour "valorant tracker" avant "valorant")
    for (alias, exe) in KNOWN_APP_ALIASES {
        if head.contains(alias) {
            let cat = snap
                .analyzed_apps
                .iter()
                .find(|a| safety::normalize_process_name(&a.name) == safety::normalize_process_name(exe))
                .map(|a| a.suggested_category)
                .unwrap_or(ResourceCategory::Ram);
            return Some(((*exe).to_string(), cat));
        }
    }

    // 2. Apps actives dans snapshot
    for app in snap.analyzed_apps.iter() {
        let dn = normalize_text(&app.display_name);
        let nm = normalize_text(&app.name);
        let stem = nm.trim_end_matches(".exe");
        if (dn.len() >= 3 && head.contains(&dn))
            || (stem.len() >= 3 && head.contains(stem))
        {
            return Some((app.name.clone(), app.suggested_category));
        }
    }

    // 3. Token explicite *.exe ou mot après le verbe d'action
    for tok in head.split(' ') {
        if tok.ends_with(".exe") && tok.len() > 4 {
            return Some((tok.to_string(), ResourceCategory::Ram));
        }
    }
    let stopwords = [
        "protege", "proteger", "whitelist", "whiteliste", "garde", "garder", "protect", "keep",
        "ferme", "fermer", "arme", "armer", "kill", "close", "arm", "en", "jeu", "game", "mode",
        "l", "le", "la", "les", "mon", "ma", "mes", "un", "une", "de", "du", "d", "ne", "pas",
        "never", "my", "the", "app", "appli", "application", "process", "processus", "please",
        "svp", "stp", "don", "t", "do", "not", "always", "toujours", "global", "globale",
        "ajoute", "add", "a", "au", "aux", "dans", "in", "to", "for", "pour",
    ];
    head.split(' ')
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

pub fn process_chat_message(
    input: &str,
    snap: &UiSnapshot,
    armed_kill: usize,
    _dark: bool,
    _animations: bool,
    lang: Lang,
) -> ChatReply {
    let trimmed = input.trim();
    let norm = normalize_text(trimmed);
    let en = lang == Lang::En;

    if norm.is_empty() {
        return ChatReply {
            mood: OptiMood::Happy,
            text: tr(
                lang,
                "Dis-moi ce que je peux faire pour toi (ex. « nettoie ma RAM », « protège OBS », « teste mon réseau »).",
                "Tell me what I can do for you (e.g. \"clean my RAM\", \"protect OBS\", \"test my network\").",
            )
            .to_string(),
            executed_badge: None,
            auto_actions: Vec::new(),
            suggested_buttons: Vec::new(),
        };
    }

    // 1. Optimiser sans fermer d'app (avant Mode Jeu générique)
    if has_any(&norm, &["optimis", "boost"])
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

    // 2. Anti-saccades RAM ON/OFF
    if has_any(&norm, &["anti-saccade", "anti saccade", "anti-stutter", "anti stutter"]) {
        let turn_off = has_any(&norm, &["desactiv", "coupe", "stop", "disable", "off", "arret"]);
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

    // 3. Purge RAM explicite
    if has_any(&norm, &["nettoie", "purge", "vide", "libere", "clean", "free", "flush"])
        && has_any(&norm, &["ram", "memoire", "memory", "standby"])
    {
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
                    "Running RAM purge right now (currently {}% used, {} MB free).",
                    snap.metrics.ram_load_percent, snap.metrics.ram_free_mb
                )
            } else {
                format!(
                    "Je lance la purge RAM tout de suite (actuellement {} % utilisés, {} Mo libres).",
                    snap.metrics.ram_load_percent, snap.metrics.ram_free_mb
                )
            },
            executed_badge: Some(tr(lang, "Purge RAM lancée", "RAM purge started").to_string()),
            auto_actions: vec![OptiAction::CleanRamNow],
            suggested_buttons: Vec::new(),
        };
    }

    // 4. Mode Jeu ON / OFF / Restauration
    let mentions_game_mode = has_any(&norm, &["mode jeu", "game mode", "gamemode"]);
    if mentions_game_mode
        && has_any(&norm, &["desactiv", "arret", "stop", "quitte", "coupe", "disable", "off", "restaure", "restore"])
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
    if (mentions_game_mode && has_any(&norm, &["active", "lance", "demarre", "enable", "start", "on", "met"]))
        || (norm == "mode jeu" || norm == "game mode")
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

    // 5. Réglages UI : Thème, Langue, Surveillance, Animations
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
        && has_any(&norm, &["passe", "met", "change", "langue", "switch", "set", "language"])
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
        && has_any(&norm, &["passe", "met", "change", "langue", "switch", "set", "language"])
    {
        return ChatReply {
            mood: OptiMood::Happy,
            text: "C'est fait ! Interface passée en français.".to_string(),
            executed_badge: Some("Langue : FR".to_string()),
            auto_actions: vec![OptiAction::SetLanguage(Lang::Fr)],
            suggested_buttons: Vec::new(),
        };
    }
    if has_any(&norm, &["surveillance", "monitoring"]) {
        let pause = has_any(&norm, &["pause", "desactiv", "stop", "coupe", "arret", "off", "disable"]);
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
    if has_any(&norm, &["animation", "animations"])
        && has_any(&norm, &["active", "desactive", "coupe", "arret", "enable", "disable", "on", "off"])
    {
        let off = has_any(&norm, &["desactiv", "coupe", "arret", "disable", "off"]);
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

    // 6. Profils Opti 1-clic & Config Auto
    if has_any(&norm, &["profil doux", "preset doux", "mode doux", "soft preset", "soft profile"]) {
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
    if has_any(&norm, &["profil competitif", "preset competitif", "max fps", "competitive preset", "competitive profile"]) {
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
    if has_any(&norm, &["profil equilibre", "preset equilibre", "balanced preset", "config auto", "configure mon pc", "auto config"]) {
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

    // 7. Réseau & DNS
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
    if has_any(&norm, &["reseau", "network", "ping", "latence", "latency"]) {
        if has_any(&norm, &["restaure", "reset", "annule", "desactiv", "restore", "disable"]) {
            return ChatReply {
                mood: OptiMood::Proud,
                text: tr(lang, "Je restaure tes réglages réseau d'origine.", "Restoring your original network settings.")
                    .to_string(),
                executed_badge: Some(tr(lang, "Réseau restauré", "Network restored").to_string()),
                auto_actions: vec![OptiAction::RestoreNetwork],
                suggested_buttons: Vec::new(),
            };
        }
        if has_any(&norm, &["optimis", "active", "appliqu", "apply", "tune"]) {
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
        if has_any(&norm, &["test", "analyse", "diagnost", "verifie", "check", "scan", "mesure"]) {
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
        let live = if let Some(rep) = snap.net_analysis.as_deref() {
            if en {
                format!(
                    "Last network score: {}/100 · current DNS preset: {}. Say \"test my network\" or \"set DNS to Cloudflare\".",
                    rep.quality_score,
                    snap.config.network.dns_preset.label(lang)
                )
            } else {
                format!(
                    "Dernier score réseau : {}/100 · DNS actuel : {}. Dis-moi « teste mon réseau » ou « passe le DNS sur Cloudflare ».",
                    rep.quality_score,
                    snap.config.network.dns_preset.label(lang)
                )
            }
        } else {
            tr(
                lang,
                "Aucun diagnostic réseau lancé pour l'instant. Je le lance tout de suite !",
                "No network scan yet. Launching one right now!",
            )
            .to_string()
        };
        let auto = if snap.net_analysis.is_none() {
            vec![OptiAction::AnalyzeNetwork]
        } else {
            Vec::new()
        };
        return ChatReply {
            mood: if auto.is_empty() { OptiMood::Happy } else { OptiMood::Scanning },
            text: live,
            executed_badge: (!auto.is_empty())
                .then(|| tr(lang, "Test réseau lancé", "Network test started").to_string()),
            auto_actions: auto,
            suggested_buttons: Vec::new(),
        };
    }

    // 8. Disque (confirmation obligatoire avant suppression)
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
        if has_any(&norm, &["nettoie", "supprime", "efface", "clean", "delete"]) {
            if snap.disk_reclaimable_bytes > 0 {
                let sz = view_model::format_bytes(snap.disk_reclaimable_bytes, lang);
                return ChatReply {
                    mood: OptiMood::Alert,
                    text: if en {
                        format!("{sz} are ready to clean safely (Default rules). Confirm below to delete those temporary files.")
                    } else {
                        format!("{sz} sont prêts à être nettoyés sans risque. Confirme ci-dessous pour supprimer ces fichiers temporaires.")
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
                vec![OptiAction::ScanDiskSafe]
            } else {
                vec![OptiAction::LoadDisk]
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
                auto_actions: auto,
                suggested_buttons: Vec::new(),
            };
        }
        let auto = if snap.disk_loaded {
            vec![OptiAction::ScanDiskSafe]
        } else {
            vec![OptiAction::LoadDisk]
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
            auto_actions: auto,
            suggested_buttons: Vec::new(),
        };
    }

    // 9. Protéger / Whitelister une app (global ou pour un jeu précis)
    if has_any(&norm, &["protege", "proteger", "whitelist", "garde", "garder", "protect", "keep"]) {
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

    // 10. Fermer / Armer une app en jeu, services, alimentation, scan jeux
    if has_any(&norm, &["scan", "actualis", "refresh", "detect"])
        && has_any(&norm, &["jeux", "games", "bibliotheque", "library"])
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
    if has_any(&norm, &["tous les stk", "all stk", "tout armer", "arm all"]) {
        return ChatReply {
            mood: OptiMood::Proud,
            text: tr(
                lang,
                "J'arme toutes les applis STK sûres tout en gardant Discord, Spotify, Blitz, Overwolf et tes trackers protégés.",
                "Arming all safe STK apps while keeping Discord, Spotify, Blitz, Overwolf, and trackers safe.",
            )
            .to_string(),
            executed_badge: Some(tr(lang, "STK sûrs armés", "Safe STK armed").to_string()),
            auto_actions: vec![OptiAction::ArmAllStkSafe],
            suggested_buttons: Vec::new(),
        };
    }
    if has_any(&norm, &["services", "service windows"]) && has_any(&norm, &["arme", "pause", "optimis", "arm"]) {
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
    if has_any(&norm, &["ferme", "fermer", "arme", "armer", "kill", "close", "arm"]) {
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
                        format!("{proc_name} is a gaming companion (chat/music/overlay). I never auto-close it — click below only if you're sure.")
                    } else {
                        format!("{proc_name} est un compagnon de jeu (vocal/musique/overlay). Je ne le ferme jamais d'office — clique seulement si tu es sûr.")
                    },
                    executed_badge: None,
                    auto_actions: Vec::new(),
                    suggested_buttons: vec![OptiActionBtn::secondary(
                        if en {
                            format!("Arm {proc_name} anyway")
                        } else {
                            format!("Armer {proc_name} quand même")
                        },
                        OptiAction::ArmApp {
                            name: proc_name,
                            category,
                        },
                    )],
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
                auto_actions: vec![OptiAction::ArmApp {
                    name: proc_name,
                    category,
                }],
                suggested_buttons: Vec::new(),
            };
        }
    }

    // 11. Diagnostic Gamer & correctifs Windows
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
        && has_any(&norm, &["desactiv", "corrige", "fix", "coupe", "disable", "off"])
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
        && has_any(&norm, &["desactiv", "corrige", "fix", "coupe", "disable", "off"])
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

    // 12. Restauration générique
    if has_word(&norm, &["restaure", "restore"]) {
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

    // 13. Navigation simple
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

    // 14. Diagnostics / questions sans action destructive automatique
    if has_any(&norm, &["saccade", "lag", "freeze", "stutter", "fps", "drop"]) {
        let top_app = snap
            .analyzed_apps
            .iter()
            .filter(|a| a.running && a.safe_to_kill && a.stoppable)
            .max_by_key(|a| a.ram_mb.saturating_add(a.vram_mb));
        let detail = if let Some(a) = top_app {
            if en {
                format!(
                    "Live check: RAM {}% · anti-stutter {} · heaviest safe app: {} ({} MB RAM / {} MB VRAM). Tell me \"clean my RAM\" or \"arm {}\" and I'll handle it!",
                    snap.metrics.ram_load_percent,
                    if snap.config.memory_cleaner.clean_while_gaming { "ON" } else { "OFF" },
                    a.display_name, a.ram_mb, a.vram_mb, a.display_name
                )
            } else {
                format!(
                    "En direct : RAM {} % · anti-saccades {} · plus grosse appli sûre : {} ({} Mo RAM / {} Mo VRAM). Dis-moi « nettoie ma RAM » ou « arme {} » et je m'en occupe !",
                    snap.metrics.ram_load_percent,
                    if snap.config.memory_cleaner.clean_while_gaming { "ON" } else { "OFF" },
                    a.display_name, a.ram_mb, a.vram_mb, a.display_name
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

    if has_any(&norm, &["bilan", "score", "etat", "status", "health", "sante", "resume"]) {
        let rep = compute_health_report(snap, armed_kill, lang);
        let text = if en {
            format!(
                "Health score: {}/100 ({} item(s) to improve). RAM {}% ({} MB free) · {} armed app(s) · Monitoring: {}.",
                rep.score,
                rep.urgent_count,
                snap.metrics.ram_load_percent,
                snap.metrics.ram_free_mb,
                armed_kill,
                if snap.watching { "ON" } else { "OFF" }
            )
        } else {
            format!(
                "Score Santé : {}/100 ({} point(s) prioritaire(s)). RAM {} % ({} Mo libres) · {} appli(s) armée(s) · Surveillance : {}.",
                rep.score,
                rep.urgent_count,
                snap.metrics.ram_load_percent,
                snap.metrics.ram_free_mb,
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

    if has_any(&norm, &["cheat", "vanguard", "eac", "battleye", "ban", "faceit"]) {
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

    if has_any(&norm, &["2.7", "2,7", "veille", "tray", "leger", "lightweight"]) {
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

    if has_word(&norm, &["salut", "bonjour", "hello", "hey", "hi", "coucou", "yo"]) {
        return ChatReply {
            mood: OptiMood::Happy,
            text: tr(
                lang,
                "Salut ! Dis-moi ce que tu veux que je fasse : « nettoie ma RAM », « active le mode jeu », « protège OBS », « passe le DNS sur Cloudflare » ou « fais le bilan ».",
                "Hey! Tell me what to do: \"clean my RAM\", \"enable game mode\", \"protect OBS\", \"set DNS to Cloudflare\", or \"check my PC health\".",
            )
            .to_string(),
            executed_badge: None,
            auto_actions: Vec::new(),
            suggested_buttons: Vec::new(),
        };
    }

    if has_word(&norm, &["merci", "thanks", "thank", "top", "super", "genial", "parfait"]) {
        return ChatReply {
            mood: OptiMood::Proud,
            text: tr(lang, "Avec plaisir ! Bon jeu ✨", "Anytime! Have fun gaming ✨").to_string(),
            executed_badge: None,
            auto_actions: Vec::new(),
            suggested_buttons: Vec::new(),
        };
    }

    // Fallback utile avec exemples de commandes exécutables
    ChatReply {
        mood: OptiMood::Thinking,
        text: tr(
            lang,
            "Je n'ai pas reconnu cette commande. Essaie par exemple :\n• « nettoie ma RAM »\n• « protège OBS pour Valorant »\n• « passe le DNS sur Cloudflare »\n• « active le profil compétitif »\n• « passe en thème clair »",
            "I didn't recognize that command. Try for example:\n• \"clean my RAM\"\n• \"protect OBS for Valorant\"\n• \"set DNS to Cloudflare\"\n• \"apply competitive preset\"\n• \"switch to light theme\"",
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
    use crate::config::Config;
    use std::collections::VecDeque;
    use std::sync::Arc;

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
            lifetime_stats: Default::default(),
            net_busy: false,
            net_active: false,
            net_status: String::new(),
            net_analysis: None,
            live_services: Arc::new(Vec::new()),
            active_snapshot: None,
            pending_restore_failures: Vec::new(),
            session_history: Arc::new(Vec::new()),
            gamer_report: None,
            gamer_busy: false,
            installed_games: Arc::new(Vec::new()),
            games_scanning: false,
            notification_seq: 0,
            notices: Arc::new(VecDeque::new()),
            update_status: crate::gui::controller::UpdateStatus::Idle,
            update_restart_pending: false,
            logs: Arc::new(VecDeque::new()),
        }
    }

    #[test]
    fn chat_executes_ram_purge_when_admin_and_prompts_when_standard() {
        let admin_snap = mock_snap(true);
        let r1 = process_chat_message("Nettoie ma RAM !", &admin_snap, 4, true, true, Lang::Fr);
        assert!(matches!(r1.auto_actions.as_slice(), [OptiAction::CleanRamNow]));
        assert!(r1.executed_badge.is_some());

        let std_snap = mock_snap(false);
        let r2 = process_chat_message("clean my memory", &std_snap, 4, true, true, Lang::En);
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
        let r_on = process_chat_message("active le mode jeu", &snap, 5, true, true, Lang::Fr);
        assert!(matches!(r_on.auto_actions.as_slice(), [OptiAction::ActivateGameMode]));

        let r_off = process_chat_message("disable game mode", &snap, 5, true, true, Lang::En);
        assert!(matches!(r_off.auto_actions.as_slice(), [OptiAction::RestoreGameMode]));

        let r_dns = process_chat_message("passe le DNS sur Cloudflare", &snap, 5, true, true, Lang::Fr);
        assert!(matches!(
            r_dns.auto_actions.as_slice(),
            [OptiAction::SetDnsPreset(DnsPreset::Cloudflare)]
        ));

        let r_theme = process_chat_message("passe en thème clair", &snap, 5, true, true, Lang::Fr);
        assert!(matches!(r_theme.auto_actions.as_slice(), [OptiAction::SetTheme(false)]));

        let r_comp = process_chat_message("applique le profil compétitif", &snap, 5, true, true, Lang::Fr);
        assert!(matches!(
            r_comp.auto_actions.as_slice(),
            [OptiAction::ApplyOptiPreset(OptiPreset::Competitive)]
        ));
    }

    #[test]
    fn chat_whitelists_apps_and_guards_critical_and_disk_delete() {
        let snap = mock_snap(true);

        let r_wl = process_chat_message("protège OBS", &snap, 5, true, true, Lang::Fr);
        assert!(matches!(
            r_wl.auto_actions.as_slice(),
            [OptiAction::WhitelistApp(name)] if name == "obs64.exe"
        ));

        let r_game_wl = process_chat_message("protège Chrome pour Valorant", &snap, 5, true, true, Lang::Fr);
        assert!(matches!(
            r_game_wl.auto_actions.as_slice(),
            [OptiAction::AddGameWhitelist { game, process }]
                if game == "VALORANT-Win64-Shipping.exe" && process == "chrome.exe"
        ));

        let r_deny = process_chat_message("ferme explorer.exe", &snap, 5, true, true, Lang::Fr);
        assert!(r_deny.auto_actions.is_empty());
        assert_eq!(r_deny.mood, OptiMood::Alert);

        let r_comp_close = process_chat_message("ferme Discord", &snap, 5, true, true, Lang::Fr);
        assert!(r_comp_close.auto_actions.is_empty());
        assert_eq!(r_comp_close.suggested_buttons.len(), 1);

        let r_disk = process_chat_message("nettoie mon disque", &snap, 5, true, true, Lang::Fr);
        assert!(r_disk.auto_actions.is_empty());
        assert!(r_disk
            .suggested_buttons
            .iter()
            .any(|b| matches!(b.action, OptiAction::CleanDiskNow)));
    }
}
