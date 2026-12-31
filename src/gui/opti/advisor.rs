//! Moteur de conseil contextuel pure-Rust d'**Opti**.
//!
//! Calcule le score de Santé Gaming, génère les bandeaux contextuels pour les 6 onglets
//! (et tous leurs sous-onglets), les mini-guides, et répond aux requêtes « Demander à Opti ».

use crate::analyzer::AppStopStatus;
use crate::auto_config::OptiPreset;
use crate::disk_cleaner::DiskCleanPreset;
use crate::gui::controller::UiSnapshot;
use crate::gui::opti::{home_tip, GamePresetKind, OptiAction, OptiHubTab, OptiMood, OptiSymptom};
use crate::gui::view_model::{self, AppsSubTab, CleanSubTab, GameEntry, NavTab, SystemSubTab};
use crate::i18n::{tr, Lang};
use crate::network::DnsPreset;
use crate::safety;
use crate::win_utils;

#[derive(Debug, Clone)]
pub struct OptiActionBtn {
    pub label: String,
    pub action: OptiAction,
    pub primary: bool,
}

impl OptiActionBtn {
    pub fn primary(label: impl Into<String>, action: OptiAction) -> Self {
        Self {
            label: label.into(),
            action,
            primary: true,
        }
    }

    pub fn secondary(label: impl Into<String>, action: OptiAction) -> Self {
        Self {
            label: label.into(),
            action,
            primary: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct OptiContextBanner {
    pub mood: OptiMood,
    pub badge: String,
    pub title: String,
    pub message: String,
    pub actions: Vec<OptiActionBtn>,
}

#[derive(Debug, Clone)]
pub struct OptiTabGuide {
    pub title: String,
    pub bullets: Vec<(&'static str, &'static str)>,
}

#[derive(Debug, Clone)]
pub struct OptiCheckItem {
    pub ok: bool,
    pub title: String,
    pub detail: String,
    pub action: Option<OptiActionBtn>,
}

#[derive(Debug, Clone)]
pub struct OptiHealthReport {
    pub score: u8,
    pub mood: OptiMood,
    pub summary: String,
    pub urgent_count: usize,
    pub items: Vec<OptiCheckItem>,
}

#[derive(Debug, Clone)]
pub struct OptiHelpAnswer {
    pub title: String,
    pub body: String,
    pub live_note: Option<String>,
    pub actions: Vec<OptiActionBtn>,
}

pub struct OptiAdvisorContext<'a> {
    pub snap: &'a UiSnapshot,
    pub armed_kill: usize,
    pub selected_game: Option<&'a GameEntry>,
    pub tip_index: usize,
    pub busy: bool,
}

pub fn symptom_label(symptom: OptiSymptom, lang: Lang) -> &'static str {
    match symptom {
        OptiSymptom::Stutters => tr(lang, "Micro-saccades / freezes", "Stutters / freezes"),
        OptiSymptom::HighPing => tr(lang, "Ping instable", "High / unstable ping"),
        OptiSymptom::HighRam => tr(lang, "RAM saturée", "High RAM usage"),
        OptiSymptom::CompanionClosed => {
            tr(lang, "Discord/Spotify fermé ?", "Discord/Spotify closed?")
        }
        OptiSymptom::DiskSpace => tr(lang, "Disque sans risque", "Safe disk cleanup"),
        OptiSymptom::RelaunchIssue => tr(lang, "Appli non relancée", "App not relaunched"),
        OptiSymptom::AntiCheat => tr(lang, "Risque anti-cheat ?", "Anti-cheat safety?"),
        OptiSymptom::TrayFootprint => tr(lang, "Mode veille 2,7 Mo", "2.7 MB tray mode"),
    }
}

fn best_dns_preset_from_label(label: &str) -> Option<DnsPreset> {
    let low = label.to_ascii_lowercase();
    if low.contains("cloudflare") || low.contains("1.1.1.1") {
        Some(DnsPreset::Cloudflare)
    } else if low.contains("google") || low.contains("8.8.8.8") {
        Some(DnsPreset::Google)
    } else if low.contains("quad9") || low.contains("9.9.9.9") {
        Some(DnsPreset::Quad9)
    } else if low.contains("opendns") || low.contains("208.67") {
        Some(DnsPreset::OpenDns)
    } else {
        None
    }
}

pub fn preflight_savings(snap: &UiSnapshot) -> (usize, u64, u64) {
    let mut count = 0usize;
    let mut ram = 0u64;
    let mut vram = 0u64;
    for app in snap.analyzed_apps.iter() {
        if app.running && matches!(app.status, AppStopStatus::KillEnabled) {
            count += 1;
            ram = ram.saturating_add(app.ram_mb);
            vram = vram.saturating_add(app.vram_mb);
        }
    }
    (count, ram, vram)
}

pub fn compute_health_report(
    snap: &UiSnapshot,
    armed_kill: usize,
    lang: Lang,
) -> OptiHealthReport {
    let mut score: u32 = 0;
    let mut urgent_count: usize = 0;
    let mut items = Vec::with_capacity(7);

    // 1. Privilèges Administrateur (15 pts)
    if snap.elevated {
        score += 15;
        items.push(OptiCheckItem {
            ok: true,
            title: tr(lang, "Droits administrateur", "Administrator privileges").to_string(),
            detail: tr(
                lang,
                "RAM, services Windows et réseau complets.",
                "RAM, Windows services, and network modules ready.",
            )
            .to_string(),
            action: None,
        });
    } else {
        urgent_count += 1;
        items.push(OptiCheckItem {
            ok: false,
            title: tr(lang, "Droits administrateur manquants", "Missing admin privileges")
                .to_string(),
            detail: tr(
                lang,
                "Requis pour la purge RAM et l'arrêt temporaire des services.",
                "Required for RAM cleaning and pausing Windows services.",
            )
            .to_string(),
            action: Some(OptiActionBtn::primary(
                tr(lang, "Relancer en Admin", "Relaunch as Admin"),
                OptiAction::RelaunchAdmin,
            )),
        });
    }

    // 2. Surveillance automatique (10 pts)
    if snap.watching {
        score += 10;
        items.push(OptiCheckItem {
            ok: true,
            title: tr(lang, "Surveillance des jeux", "Game monitoring").to_string(),
            detail: tr(
                lang,
                "Détection automatique active (0,1 % CPU).",
                "Automatic detection active (~0.1% CPU).",
            )
            .to_string(),
            action: None,
        });
    } else {
        urgent_count += 1;
        items.push(OptiCheckItem {
            ok: false,
            title: tr(lang, "Surveillance en pause", "Monitoring paused").to_string(),
            detail: tr(
                lang,
                "Les jeux ne déclencheront pas le mode jeu automatiquement.",
                "Games won't trigger Game Mode automatically.",
            )
            .to_string(),
            action: Some(OptiActionBtn::primary(
                tr(lang, "Activer", "Enable"),
                OptiAction::EnableWatching,
            )),
        });
    }

    // 3. Apps armées (20 pts)
    if armed_kill >= 3 {
        score += 20;
        items.push(OptiCheckItem {
            ok: true,
            title: if lang == Lang::En {
                format!("{armed_kill} background apps armed")
            } else {
                format!("{armed_kill} applis armées")
            },
            detail: tr(
                lang,
                "Fermées en jeu puis rouvertes à la sortie (compagnons protégés).",
                "Closed while gaming and reopened after exit (companions safe).",
            )
            .to_string(),
            action: Some(OptiActionBtn::secondary(
                tr(lang, "Ajuster", "Adjust"),
                OptiAction::OpenOnboarding(2),
            )),
        });
    } else {
        urgent_count += 1;
        items.push(OptiCheckItem {
            ok: false,
            title: tr(lang, "Peu d'applications armées", "Few apps armed").to_string(),
            detail: tr(
                lang,
                "Laisse Opti armer tes applis sûres sans toucher à Discord/Spotify.",
                "Let Opti arm safe background apps while keeping Discord/Spotify open.",
            )
            .to_string(),
            action: Some(OptiActionBtn::primary(
                tr(lang, "Config auto", "Auto config"),
                OptiAction::ApplyOptiPreset(OptiPreset::Balanced),
            )),
        });
    }

    // 4. Mémoire RAM & anti-saccades (20 pts)
    let ram_load = snap.metrics.ram_load_percent;
    let anti_stutter = snap.config.memory_cleaner.clean_while_gaming;
    if ram_load < 80 && anti_stutter {
        score += 20;
        items.push(OptiCheckItem {
            ok: true,
            title: tr(lang, "Mémoire & anti-saccades", "Memory & anti-stutter").to_string(),
            detail: if lang == Lang::En {
                format!("RAM at {ram_load}% · auto anti-stutter active.")
            } else {
                format!("RAM à {ram_load} % · anti-saccades auto actif.")
            },
            action: None,
        });
    } else if ram_load >= 80 {
        urgent_count += 1;
        if anti_stutter {
            score += 8;
        }
        items.push(OptiCheckItem {
            ok: false,
            title: if lang == Lang::En {
                format!("High RAM usage ({ram_load}%)")
            } else {
                format!("RAM très sollicitée ({ram_load} %)")
            },
            detail: tr(
                lang,
                "Une purge mémoire immédiate peut réduire les saccades.",
                "An instant RAM purge can help reduce stutters.",
            )
            .to_string(),
            action: Some(OptiActionBtn::primary(
                tr(lang, "Purger la RAM", "Clean RAM"),
                OptiAction::CleanRamNow,
            )),
        });
    } else {
        score += 10;
        items.push(OptiCheckItem {
            ok: false,
            title: tr(
                lang,
                "Anti-saccades RAM désactivé",
                "RAM anti-stutter disabled",
            )
            .to_string(),
            detail: tr(
                lang,
                "Active le nettoyage auto en jeu quand la RAM libre passe sous 20 %.",
                "Enable auto cleanup in game when free RAM drops below 20%.",
            )
            .to_string(),
            action: Some(OptiActionBtn::primary(
                tr(lang, "Activer", "Enable"),
                OptiAction::EnableRamAntiStutter,
            )),
        });
    }

    // 5. Services Windows sûrs (10 pts)
    let armed_svcs = snap
        .config
        .stop_services
        .iter()
        .filter(|s| s.enabled)
        .count();
    if armed_svcs >= 2 {
        score += 10;
        items.push(OptiCheckItem {
            ok: true,
            title: if lang == Lang::En {
                format!("{armed_svcs} safe Windows services armed")
            } else {
                format!("{armed_svcs} services Windows sûrs armés")
            },
            detail: tr(
                lang,
                "Mis en pause temporairement pendant tes parties.",
                "Temporarily paused while you play.",
            )
            .to_string(),
            action: None,
        });
    } else {
        items.push(OptiCheckItem {
            ok: false,
            title: tr(lang, "Services Windows à optimiser", "Windows services to tune")
                .to_string(),
            detail: tr(
                lang,
                "Arme les services sûrs (DiagTrack, WSearch, SysMain…).",
                "Arm safe temporary services (DiagTrack, WSearch, SysMain…).",
            )
            .to_string(),
            action: Some(OptiActionBtn::secondary(
                tr(lang, "Armer services sûrs", "Arm safe services"),
                OptiAction::ArmRecommendedServices,
            )),
        });
    }

    // 6. Diagnostic Windows Gamer (15 pts)
    match snap.gamer_report.as_deref() {
        Some(rep) if rep.score >= 80 => {
            score += 15;
            items.push(OptiCheckItem {
                ok: true,
                title: if lang == Lang::En {
                    format!("Windows Gaming Diagnostics ({}/100)", rep.score)
                } else {
                    format!("Diagnostic Windows Gamer ({}/100)", rep.score)
                },
                detail: tr(
                    lang,
                    "Réglages Windows principaux optimaux.",
                    "Core Windows gaming settings look optimal.",
                )
                .to_string(),
                action: None,
            });
        }
        Some(rep) => {
            score += ((rep.score as u32) * 15) / 100;
            let first_fix = rep
                .items
                .iter()
                .find(|i| i.can_apply && i.status == crate::gamer_check::GamerCheckStatus::Attention);
            if first_fix.is_some() {
                urgent_count += 1;
            }
            let action = if let Some(fix) = first_fix {
                OptiActionBtn::primary(
                    tr(lang, "Corriger 1 point", "Fix 1 item"),
                    OptiAction::ApplyGamerFix(fix.id.to_string()),
                )
            } else {
                OptiActionBtn::secondary(
                    tr(lang, "Voir détails", "View details"),
                    OptiAction::Goto(NavTab::System, None, None, Some(SystemSubTab::GamerCheck)),
                )
            };
            items.push(OptiCheckItem {
                ok: false,
                title: if lang == Lang::En {
                    format!("Windows Gaming Diagnostics ({}/100)", rep.score)
                } else {
                    format!("Diagnostic Windows Gamer ({}/100)", rep.score)
                },
                detail: if lang == Lang::En {
                    format!("{} item(s) to check.", rep.attention_count)
                } else {
                    format!("{} point(s) à vérifier.", rep.attention_count)
                },
                action: Some(action),
            });
        }
        None => {
            score += 5;
            items.push(OptiCheckItem {
                ok: false,
                title: tr(lang, "Diagnostic Gamer non lancé", "Gaming Diagnostics not run")
                    .to_string(),
                detail: tr(
                    lang,
                    "Vérifie HAGS, Mode Jeu, Game DVR, souris et fréquence écran.",
                    "Check HAGS, Game Mode, Game DVR, mouse accel, and display Hz.",
                )
                .to_string(),
                action: Some(OptiActionBtn::secondary(
                    tr(lang, "Scanner", "Scan"),
                    OptiAction::RunGamerDiagnostics,
                )),
            });
        }
    }

    // 7. Réseau & Ping (10 pts)
    match snap.net_analysis.as_deref() {
        Some(net) if net.quality_score >= 80 => {
            score += 10;
            items.push(OptiCheckItem {
                ok: true,
                title: if lang == Lang::En {
                    format!("Network diagnostic ({}/100)", net.quality_score)
                } else {
                    format!("Diagnostic réseau ({}/100)", net.quality_score)
                },
                detail: tr(lang, "Connexion saine et réactive.", "Healthy, responsive connection.")
                    .to_string(),
                action: None,
            });
        }
        Some(net) => {
            score += ((net.quality_score as u32) * 10) / 100;
            items.push(OptiCheckItem {
                ok: false,
                title: if lang == Lang::En {
                    format!("Network diagnostic ({}/100)", net.quality_score)
                } else {
                    format!("Diagnostic réseau ({}/100)", net.quality_score)
                },
                detail: tr(
                    lang,
                    "Teste le meilleur DNS et les tweaks réversibles.",
                    "Try the fastest DNS and reversible network tweaks.",
                )
                .to_string(),
                action: Some(OptiActionBtn::secondary(
                    tr(lang, "Ouvrir Réseau", "Open Network"),
                    OptiAction::Goto(NavTab::System, None, None, Some(SystemSubTab::Network)),
                )),
            });
        }
        None => {
            score += 3;
            items.push(OptiCheckItem {
                ok: false,
                title: tr(lang, "Réseau non diagnostiqué", "Network not analyzed").to_string(),
                detail: tr(
                    lang,
                    "Mesure ping, gigue, perte de paquets, DNS et MTU (< 1 s).",
                    "Measure ping, jitter, packet loss, DNS, and MTU (< 1 s).",
                )
                .to_string(),
                action: Some(OptiActionBtn::secondary(
                    tr(lang, "Tester réseau", "Test network"),
                    OptiAction::AnalyzeNetwork,
                )),
            });
        }
    }

    if !snap.active && !snap.pending_restore_failures.is_empty() {
        urgent_count += 1;
    }

    let final_score = score.min(100) as u8;
    let mood = if snap.active {
        OptiMood::Gaming
    } else if !snap.watching {
        OptiMood::Sleepy
    } else if urgent_count > 0 && final_score < 70 {
        OptiMood::Alert
    } else if final_score >= 82 {
        OptiMood::Proud
    } else {
        OptiMood::Happy
    };

    let summary = if final_score >= 85 {
        tr(
            lang,
            "Ton PC est super bien réglé pour jouer sereinement !",
            "Your PC is tuned really well for smooth gaming!",
        )
        .to_string()
    } else if final_score >= 60 {
        tr(
            lang,
            "Bonne base ! Quelques actions rapides peuvent encore gagner en fluidité.",
            "Solid setup! A few quick tweaks can make it even smoother.",
        )
        .to_string()
    } else {
        tr(
            lang,
            "Plusieurs optimisations sûres sont disponibles en 1 clic.",
            "Several safe 1-click optimizations are ready to apply.",
        )
        .to_string()
    };

    OptiHealthReport {
        score: final_score,
        mood,
        summary,
        urgent_count,
        items,
    }
}

pub fn build_context_banner(
    tab: NavTab,
    sub_apps: AppsSubTab,
    sub_clean: CleanSubTab,
    sub_system: SystemSubTab,
    ctx: &OptiAdvisorContext<'_>,
) -> OptiContextBanner {
    let snap = ctx.snap;
    let lang = snap.config.language;
    let assistant_badge = tr(lang, "Assistant Opti", "Opti Assistant").to_string();

    if !snap.watching && tab == NavTab::Dashboard && !snap.active {
        return OptiContextBanner {
            mood: OptiMood::Sleepy,
            badge: assistant_badge,
            title: tr(lang, "Surveillance en pause", "Monitoring paused").to_string(),
            message: tr(
                lang,
                "Je fais une pause : tes jeux ne déclencheront pas le mode jeu automatiquement tant que Surveillance est sur OFF.",
                "I'm taking a nap: games won't auto-enable Game Mode while Monitoring is OFF.",
            )
            .to_string(),
            actions: vec![
                OptiActionBtn::primary(
                    tr(lang, "Réactiver", "Resume"),
                    OptiAction::EnableWatching,
                ),
                OptiActionBtn::secondary(
                    tr(lang, "Bilan Opti", "Opti Checkup"),
                    OptiAction::OpenHub(OptiHubTab::Checkup),
                ),
            ],
        };
    }

    match tab {
        NavTab::Dashboard => build_dashboard_banner(ctx),
        NavTab::Games => build_games_banner(ctx),
        NavTab::Apps => match sub_apps {
            AppsSubTab::Analyze => build_apps_analyze_banner(ctx),
            AppsSubTab::Kill => build_apps_kill_banner(ctx),
            AppsSubTab::Whitelist => build_apps_whitelist_banner(ctx),
        },
        NavTab::Cleaning => match sub_clean {
            CleanSubTab::Ram => build_clean_ram_banner(ctx),
            CleanSubTab::Disk => build_clean_disk_banner(ctx),
        },
        NavTab::System => match sub_system {
            SystemSubTab::Services => build_system_services_banner(ctx),
            SystemSubTab::Network => build_system_network_banner(ctx),
            SystemSubTab::GamerCheck => build_system_gamer_banner(ctx),
        },
        NavTab::Settings => build_settings_banner(ctx),
    }
}

fn build_dashboard_banner(ctx: &OptiAdvisorContext<'_>) -> OptiContextBanner {
    let snap = ctx.snap;
    let lang = snap.config.language;
    let badge = tr(lang, "Assistant Opti", "Opti Assistant").to_string();

    if ctx.busy {
        return OptiContextBanner {
            mood: OptiMood::Scanning,
            badge,
            title: tr(lang, "Opération en cours…", "Operation in progress…").to_string(),
            message: tr(
                lang,
                "Je surveille l'action pour tout garder propre et réversible.",
                "I'm keeping an eye on this action so everything stays safe and reversible.",
            )
            .to_string(),
            actions: vec![OptiActionBtn::secondary(
                tr(lang, "Centre d'aide", "Help Center"),
                OptiAction::OpenHub(OptiHubTab::Ask),
            )],
        };
    }
    if !snap.elevated {
        return OptiContextBanner {
            mood: OptiMood::Alert,
            badge,
            title: tr(lang, "Mode standard actif", "Standard mode active").to_string(),
            message: tr(
                lang,
                "Relance DFWOptimizer en administrateur pour activer le nettoyeur RAM et la pause temporaire des services Windows.",
                "Relaunch DFWOptimizer as Administrator to unlock RAM cleaning and temporary Windows service pausing.",
            )
            .to_string(),
            actions: vec![
                OptiActionBtn::primary(
                    tr(lang, "Relancer en Admin", "Relaunch as Admin"),
                    OptiAction::RelaunchAdmin,
                ),
                OptiActionBtn::secondary(
                    tr(lang, "Config auto", "Auto config"),
                    OptiAction::OpenOnboarding(2),
                ),
            ],
        };
    }
    if !snap.active && !snap.pending_restore_failures.is_empty() {
        let count = snap.pending_restore_failures.len();
        return OptiContextBanner {
            mood: OptiMood::Alert,
            badge,
            title: tr(lang, "Restauration à finaliser", "Restore needs attention").to_string(),
            message: if lang == Lang::En {
                format!("{count} item(s) could not be restored automatically after your last session.")
            } else {
                format!("{count} élément(s) n'ont pas pu être restaurés automatiquement après la dernière session.")
            },
            actions: vec![
                OptiActionBtn::primary(
                    tr(lang, "Réessayer", "Retry"),
                    OptiAction::RestoreGameMode,
                ),
                OptiActionBtn::secondary(
                    tr(lang, "Demander à Opti", "Ask Opti"),
                    OptiAction::OpenHub(OptiHubTab::Ask),
                ),
            ],
        };
    }
    if snap.active {
        return OptiContextBanner {
            mood: OptiMood::Gaming,
            badge,
            title: tr(
                lang,
                "Mode jeu actif — performances maximales !",
                "Game Mode active — peak performance!",
            )
            .to_string(),
            message: tr(
                lang,
                "Tes applis compagnon (Discord, Spotify, Blitz, Overwolf, Valorant Tracker) restent protégées. Je restaure tout dès que tu quittes.",
                "Your in-game companions (Discord, Spotify, Blitz, Overwolf, Valorant Tracker) stay protected. Everything restores when you exit.",
            )
            .to_string(),
            actions: vec![OptiActionBtn::secondary(
                tr(lang, "Bilan Opti", "Opti Checkup"),
                OptiAction::OpenHub(OptiHubTab::Checkup),
            )],
        };
    }
    if snap.metrics.ram_load_percent > 80 {
        let load = snap.metrics.ram_load_percent;
        return OptiContextBanner {
            mood: OptiMood::Alert,
            badge,
            title: tr(lang, "Mémoire bien chargée !", "Memory usage is high!").to_string(),
            message: if lang == Lang::En {
                format!("RAM is at {load}%. Purging memory now can prevent stutters before launching a game.")
            } else {
                format!("La RAM est à {load} %. Une purge maintenant peut éviter les micro-saccades avant de lancer un jeu.")
            },
            actions: vec![
                OptiActionBtn::primary(
                    tr(lang, "Purger RAM", "Clean RAM"),
                    OptiAction::CleanRamNow,
                ),
                OptiActionBtn::secondary(
                    tr(lang, "Config auto", "Auto config"),
                    OptiAction::OpenOnboarding(2),
                ),
            ],
        };
    }
    if snap.detected_game_process.is_some() {
        let (cnt, ram, vram) = preflight_savings(snap);
        let msg = if cnt > 0 {
            if lang == Lang::En {
                format!("{} is running! {cnt} armed app(s) ready to pause (+{ram} MB RAM / +{vram} MB VRAM).", snap.detected_game)
            } else {
                format!("{} est ouvert ! {cnt} appli(s) armée(s) prête(s) à être fermée(s) (+{ram} Mo RAM / +{vram} Mo VRAM).", snap.detected_game)
            }
        } else if lang == Lang::En {
            format!("{} is running. Enable Game Mode or let auto mode handle it.", snap.detected_game)
        } else {
            format!("{} est ouvert. Active le mode jeu ou laisse le mode auto s'en occuper.", snap.detected_game)
        };
        return OptiContextBanner {
            mood: OptiMood::Gaming,
            badge,
            title: tr(lang, "Jeu détecté !", "Game detected!").to_string(),
            message: msg,
            actions: vec![OptiActionBtn::primary(
                tr(lang, "Activer mode jeu", "Enable Game Mode"),
                OptiAction::ActivateGameMode,
            )],
        };
    }
    // Bilan de fin de session si récente (< 15 min)
    let now = win_utils::unix_timestamp_secs();
    if let Some(last) = snap.session_history.first() {
        if last.ended_at_unix > 0 && now.saturating_sub(last.ended_at_unix) < 900 {
            let game_lbl = last
                .game_name
                .as_deref()
                .map(view_model::pretty_game_name)
                .unwrap_or_else(|| last.reason.clone());
            return OptiContextBanner {
                mood: OptiMood::Proud,
                badge,
                title: tr(lang, "Session restaurée avec succès !", "Session restored cleanly!")
                    .to_string(),
                message: if lang == Lang::En {
                    format!(
                        "{game_lbl}: +{} MB RAM freed · {} app(s) closed · {} relaunched.",
                        last.ram_freed_mb, last.apps_closed, last.apps_relaunched
                    )
                } else {
                    format!(
                        "{game_lbl} : +{} Mo RAM libérés · {} fermée(s) · {} relancée(s).",
                        last.ram_freed_mb, last.apps_closed, last.apps_relaunched
                    )
                },
                actions: vec![
                    OptiActionBtn::secondary(
                        tr(lang, "Bilan Opti", "Opti Checkup"),
                        OptiAction::OpenHub(OptiHubTab::Checkup),
                    ),
                    OptiActionBtn::secondary(
                        tr(lang, "Autre conseil", "Next tip"),
                        OptiAction::NextTip,
                    ),
                ],
            };
        }
    }
    if ctx.armed_kill <= 2 {
        return OptiContextBanner {
            mood: OptiMood::Happy,
            badge,
            title: tr(
                lang,
                "Envie d'une configuration rapide ?",
                "Want a quick automatic setup?",
            )
            .to_string(),
            message: tr(
                lang,
                "Clique sur « Config auto » : je détecte tes applis gourmandes sûres à fermer tout en protégeant tous tes outils en jeu.",
                "Click \"Auto config\": I'll detect safe background apps to close while protecting all your in-game tools.",
            )
            .to_string(),
            actions: vec![
                OptiActionBtn::primary(
                    tr(lang, "Config auto", "Auto config"),
                    OptiAction::OpenOnboarding(2),
                ),
                OptiActionBtn::secondary(
                    tr(lang, "Profils 1-clic", "1-click presets"),
                    OptiAction::OpenHub(OptiHubTab::Presets),
                ),
            ],
        };
    }

    let (pf_count, pf_ram, pf_vram) = preflight_savings(snap);
    let mut msg = home_tip(lang, ctx.tip_index).to_string();
    if pf_count > 0 && pf_ram > 0 {
        let extra = if lang == Lang::En {
            format!(" (Preflight: +{pf_ram} MB RAM / +{pf_vram} MB VRAM ready from {pf_count} app(s).)")
        } else {
            format!(" (Pré-vol : +{pf_ram} Mo RAM / +{pf_vram} Mo VRAM prêts via {pf_count} appli(s).)")
        };
        msg.push_str(&extra);
    }

    OptiContextBanner {
        mood: if snap.metrics.ram_load_percent < 75 {
            OptiMood::Proud
        } else {
            OptiMood::Happy
        },
        badge,
        title: tr(lang, "Le saviez-vous ?", "Did you know?").to_string(),
        message: msg,
        actions: vec![
            OptiActionBtn::primary(
                tr(lang, "Config auto", "Auto config"),
                OptiAction::OpenOnboarding(2),
            ),
            OptiActionBtn::secondary(
                tr(lang, "Guide", "Guide"),
                OptiAction::OpenOnboarding(0),
            ),
            OptiActionBtn::secondary(
                tr(lang, "Autre conseil", "Next tip"),
                OptiAction::NextTip,
            ),
        ],
    }
}

fn build_games_banner(ctx: &OptiAdvisorContext<'_>) -> OptiContextBanner {
    let snap = ctx.snap;
    let lang = snap.config.language;
    let badge = tr(lang, "Opti · Mes Jeux", "Opti · My Games").to_string();

    let Some(game) = ctx.selected_game else {
        return OptiContextBanner {
            mood: OptiMood::Scanning,
            badge,
            title: tr(lang, "Aucun jeu sélectionné", "No game selected").to_string(),
            message: tr(
                lang,
                "Lance un scan pour détecter tes jeux Steam, Epic, Riot, Minecraft, Roblox et Xbox.",
                "Run a scan to detect your Steam, Epic, Riot, Minecraft, Roblox, and Xbox games.",
            )
            .to_string(),
            actions: vec![OptiActionBtn::primary(
                tr(lang, "Scanner mes jeux", "Scan my games"),
                OptiAction::ScanInstalledGames,
            )],
        };
    };

    let prof = snap.config.find_game_profile(&game.name);
    let wl = snap
        .config
        .game_whitelists
        .iter()
        .find(|w| safety::normalize_process_name(&w.game) == game.norm);
    let unprotected_running_companions = snap
        .analyzed_apps
        .iter()
        .filter(|a| {
            a.running
                && safety::is_in_game_companion_app(&a.name)
                && !wl
                    .map(|w| {
                        w.processes
                            .iter()
                            .any(|p| safety::normalize_process_name(p) == a.normalized_name)
                    })
                    .unwrap_or(false)
        })
        .count();

    if unprotected_running_companions > 0 {
        return OptiContextBanner {
            mood: OptiMood::Happy,
            badge,
            title: if lang == Lang::En {
                format!("Protect companions for {}", game.label)
            } else {
                format!("Protéger les compagnons pour {}", game.label)
            },
            message: if lang == Lang::En {
                format!("{unprotected_running_companions} active gaming companion(s) aren't explicitly pinned to {}'s whitelist yet.", game.label)
            } else {
                format!("{unprotected_running_companions} compagnon(s) actif(s) (Discord, Spotify, Blitz, etc.) ne sont pas encore épinglés pour {}.", game.label)
            },
            actions: vec![
                OptiActionBtn::primary(
                    tr(lang, "Protéger compagnons", "Protect companions"),
                    OptiAction::ProtectCompanionsForGame(game.name.clone()),
                ),
                OptiActionBtn::secondary(
                    tr(lang, "Profil Compétitif", "Competitive profile"),
                    OptiAction::ApplyGamePreset {
                        game: game.name.clone(),
                        kind: GamePresetKind::Competitive,
                    },
                ),
            ],
        };
    }

    if prof.map(|p| p.is_empty()).unwrap_or(true) {
        return OptiContextBanner {
            mood: OptiMood::Happy,
            badge,
            title: if lang == Lang::En {
                format!("Customize {}", game.label)
            } else {
                format!("Créer un profil pour {}", game.label)
            },
            message: tr(
                lang,
                "Ce jeu utilise les réglages globaux. Applique un preset dédié en 1 clic (alimentation, RAM, réseau).",
                "This game uses global settings. Apply a dedicated 1-click preset (power plan, RAM, network).",
            )
            .to_string(),
            actions: vec![
                OptiActionBtn::primary(
                    tr(lang, "Profil Compétitif", "Competitive profile"),
                    OptiAction::ApplyGamePreset {
                        game: game.name.clone(),
                        kind: GamePresetKind::Competitive,
                    },
                ),
                OptiActionBtn::secondary(
                    tr(lang, "Profil Équilibré", "Balanced profile"),
                    OptiAction::ApplyGamePreset {
                        game: game.name.clone(),
                        kind: GamePresetKind::Balanced,
                    },
                ),
            ],
        };
    }

    let wl_count = wl.map(|w| w.processes.len()).unwrap_or(0);
    let kill_count = prof.map(|p| p.extra_kill_processes.len()).unwrap_or(0);
    OptiContextBanner {
        mood: OptiMood::Proud,
        badge,
        title: if lang == Lang::En {
            format!("{} profile active", game.label)
        } else {
            format!("Profil {} actif", game.label)
        },
        message: if lang == Lang::En {
            format!("{wl_count} protected app(s) and {kill_count} extra close rule(s) applied automatically when this game starts.")
        } else {
            format!("{wl_count} appli(s) protégée(s) et {kill_count} fermeture(s) spécifique(s) appliquées dès le lancement de ce jeu.")
        },
        actions: vec![OptiActionBtn::secondary(
            tr(lang, "Scanner mes jeux", "Scan games"),
            OptiAction::ScanInstalledGames,
        )],
    }
}

fn build_apps_analyze_banner(ctx: &OptiAdvisorContext<'_>) -> OptiContextBanner {
    let snap = ctx.snap;
    let lang = snap.config.language;
    let badge = tr(lang, "Opti · Analyse", "Opti · Analyze").to_string();

    let biggest = snap
        .analyzed_apps
        .iter()
        .filter(|a| {
            a.running
                && a.safe_to_kill
                && a.stoppable
                && !matches!(
                    a.status,
                    AppStopStatus::KillEnabled | AppStopStatus::Protected(_) | AppStopStatus::Whitelisted
                )
        })
        .max_by_key(|a| a.ram_mb.saturating_add(a.vram_mb));

    if let Some(app) = biggest {
        let ram = app.ram_mb;
        let vram = app.vram_mb;
        let btn_lbl = if lang == Lang::En {
            format!("Arm {}", view_model::truncate_ellipsis(&app.display_name, 16))
        } else {
            format!("Armer {}", view_model::truncate_ellipsis(&app.display_name, 16))
        };
        return OptiContextBanner {
            mood: OptiMood::Scanning,
            badge,
            title: if lang == Lang::En {
                format!("Biggest safe gain: {}", app.display_name)
            } else {
                format!("Plus gros gain sûr : {}", app.display_name)
            },
            message: if lang == Lang::En {
                format!("Uses {ram} MB RAM and {vram} MB VRAM right now. Arm it to auto-close during games and reopen afterward.")
            } else {
                format!("Consomme {ram} Mo RAM et {vram} Mo VRAM en ce moment. Arme-la pour la fermer en jeu puis la rouvrir.")
            },
            actions: vec![
                OptiActionBtn::primary(
                    btn_lbl,
                    OptiAction::ArmApp {
                        name: app.name.clone(),
                        category: app.suggested_category,
                    },
                ),
                OptiActionBtn::secondary(
                    tr(lang, "Armer tous les STK sûrs", "Arm all safe STK"),
                    OptiAction::ArmAllStkSafe,
                ),
            ],
        };
    }

    OptiContextBanner {
        mood: OptiMood::Proud,
        badge,
        title: tr(lang, "Tout ce qui est sûr est déjà réglé !", "All safe heavy apps are handled!")
            .to_string(),
        message: tr(
            lang,
            "Aucune grosse appli sûre non armée détectée en ce moment. Tu peux toujours utiliser le filtre « Non ess. » ou lancer un profil Opti.",
            "No heavy unarmed safe app is running right now. Check the \"Non-ess.\" filter or open Opti presets anytime.",
        )
        .to_string(),
        actions: vec![OptiActionBtn::secondary(
            tr(lang, "Profils Opti", "Opti presets"),
            OptiAction::OpenHub(OptiHubTab::Presets),
        )],
    }
}

fn build_apps_kill_banner(ctx: &OptiAdvisorContext<'_>) -> OptiContextBanner {
    let snap = ctx.snap;
    let lang = snap.config.language;
    let badge = tr(lang, "Opti · À fermer", "Opti · To close").to_string();
    let (cnt, ram, vram) = preflight_savings(snap);

    if ctx.armed_kill <= 2 {
        return OptiContextBanner {
            mood: OptiMood::Happy,
            badge,
            title: tr(lang, "Liste encore légère", "Your close list is light").to_string(),
            message: tr(
                lang,
                "Utilise le Configurateur Auto pour armer d'un coup tes applis sûres tout en protégeant Discord, Spotify et tes trackers.",
                "Use Auto Config to arm safe background apps in one click while keeping Discord, Spotify, and trackers safe.",
            )
            .to_string(),
            actions: vec![OptiActionBtn::primary(
                tr(lang, "Config auto", "Auto config"),
                OptiAction::OpenOnboarding(2),
            )],
        };
    }

    OptiContextBanner {
        mood: OptiMood::Happy,
        badge,
        title: if cnt > 0 {
            if lang == Lang::En {
                format!("+{ram} MB RAM / +{vram} MB VRAM ready right now")
            } else {
                format!("+{ram} Mo RAM / +{vram} Mo VRAM prêts à libérer")
            }
        } else {
            tr(lang, "Règles armées prêtes pour ta prochaine partie", "Armed rules ready for your next game")
                .to_string()
        },
        message: if lang == Lang::En {
            format!("{} rules armed overall ({cnt} currently open). Everything closed is automatically reopened after your session.", ctx.armed_kill)
        } else {
            format!("{} règle(s) armée(s) ({cnt} ouverte(s) maintenant). Toutes les applis fermées sont rouvertes à la fin du jeu.", ctx.armed_kill)
        },
        actions: vec![
            OptiActionBtn::secondary(
                tr(lang, "Voir Analyse", "Open Analyze"),
                OptiAction::Goto(NavTab::Apps, Some(AppsSubTab::Analyze), None, None),
            ),
            OptiActionBtn::secondary(
                tr(lang, "Config auto", "Auto config"),
                OptiAction::OpenOnboarding(2),
            ),
        ],
    }
}

fn build_apps_whitelist_banner(ctx: &OptiAdvisorContext<'_>) -> OptiContextBanner {
    let snap = ctx.snap;
    let lang = snap.config.language;
    let badge = tr(lang, "Opti · Whitelist", "Opti · Whitelist").to_string();

    let suggestion = snap.analyzed_apps.iter().find(|a| {
        a.running
            && !a.safe_to_kill
            && !a.is_windows_internal
            && !safety::is_process_denied(&a.name)
            && !safety::is_whitelisted_process(&a.name, &snap.config.whitelist_processes)
            && !matches!(a.status, AppStopStatus::Protected(_))
    });

    if let Some(app) = suggestion {
        let lbl = if lang == Lang::En {
            format!("Protect {}", view_model::truncate_ellipsis(&app.display_name, 16))
        } else {
            format!("Protéger {}", view_model::truncate_ellipsis(&app.display_name, 16))
        };
        return OptiContextBanner {
            mood: OptiMood::Happy,
            badge,
            title: tr(lang, "Garde tes essentiels toujours ouverts", "Keep your essentials always open")
                .to_string(),
            message: if lang == Lang::En {
                format!("Discord, Spotify, Blitz, Overwolf and Valorant Tracker are already shielded by Auto Config. Want to lock {} globally too?", app.display_name)
            } else {
                format!("Discord, Spotify, Blitz, Overwolf et Valorant Tracker sont déjà protégés par la Config Auto. Veux-tu aussi protéger {} partout ?", app.display_name)
            },
            actions: vec![OptiActionBtn::primary(
                lbl,
                OptiAction::WhitelistApp(app.name.clone()),
            )],
        };
    }

    OptiContextBanner {
        mood: OptiMood::Proud,
        badge,
        title: tr(lang, "Tes compagnons sont à l'abri", "Your companions are shielded")
            .to_string(),
        message: tr(
            lang,
            "Ajoute ici n'importe quel programme que tu ne veux jamais voir fermé pendant une session de jeu.",
            "Add any app here that you never want closed during a gaming session.",
        )
        .to_string(),
        actions: vec![OptiActionBtn::secondary(
            tr(lang, "Aide compagnons", "Companion help"),
            OptiAction::OpenHub(OptiHubTab::Ask),
        )],
    }
}

fn build_clean_ram_banner(ctx: &OptiAdvisorContext<'_>) -> OptiContextBanner {
    let snap = ctx.snap;
    let lang = snap.config.language;
    let badge = tr(lang, "Opti · RAM", "Opti · RAM").to_string();

    if !snap.elevated {
        return OptiContextBanner {
            mood: OptiMood::Alert,
            badge,
            title: tr(lang, "Admin requis pour purger la RAM", "Admin required to purge RAM")
                .to_string(),
            message: tr(
                lang,
                "Windows exige les droits administrateur pour vider la Standby List et les Working Sets.",
                "Windows requires administrator rights to flush Standby List and Working Sets.",
            )
            .to_string(),
            actions: vec![OptiActionBtn::primary(
                tr(lang, "Relancer en Admin", "Relaunch as Admin"),
                OptiAction::RelaunchAdmin,
            )],
        };
    }
    if snap.metrics.ram_load_percent >= 75 {
        return OptiContextBanner {
            mood: OptiMood::Alert,
            badge,
            title: if lang == Lang::En {
                format!("RAM pressure at {}%", snap.metrics.ram_load_percent)
            } else {
                format!("Pression RAM élevée ({} %)", snap.metrics.ram_load_percent)
            },
            message: tr(
                lang,
                "Lance une purge maintenant pour libérer la mémoire en cache avant ton prochain match.",
                "Run a purge now to reclaim cached memory before your next match.",
            )
            .to_string(),
            actions: vec![OptiActionBtn::primary(
                tr(lang, "Purger maintenant", "Clean now"),
                OptiAction::CleanRamNow,
            )],
        };
    }
    if !snap.config.memory_cleaner.clean_while_gaming {
        return OptiContextBanner {
            mood: OptiMood::Happy,
            badge,
            title: tr(lang, "Active l'anti-saccades auto", "Enable auto anti-stutter")
                .to_string(),
            message: tr(
                lang,
                "Active le nettoyage RAM automatique en jeu dès que la mémoire libre descend sous 20 %.",
                "Automatically clean standby memory in game whenever free RAM drops below 20%.",
            )
            .to_string(),
            actions: vec![OptiActionBtn::primary(
                tr(lang, "Activer anti-saccades", "Enable anti-stutter"),
                OptiAction::EnableRamAntiStutter,
            )],
        };
    }

    OptiContextBanner {
        mood: OptiMood::Proud,
        badge,
        title: tr(lang, "RAM & anti-saccades prêts", "RAM & anti-stutter ready").to_string(),
        message: tr(
            lang,
            "Astuce : utilise Ctrl+Shift+M n'importe quand, même en plein écran, pour une purge instantanée.",
            "Tip: press Ctrl+Shift+M anytime, even fullscreen, for an instant purge.",
        )
        .to_string(),
        actions: vec![OptiActionBtn::secondary(
            tr(lang, "Purger RAM", "Clean RAM"),
            OptiAction::CleanRamNow,
        )],
    }
}

fn build_clean_disk_banner(ctx: &OptiAdvisorContext<'_>) -> OptiContextBanner {
    let snap = ctx.snap;
    let lang = snap.config.language;
    let badge = tr(lang, "Opti · Disque", "Opti · Disk").to_string();

    if !snap.disk_loaded {
        return OptiContextBanner {
            mood: OptiMood::Scanning,
            badge,
            title: tr(lang, "Base de règles en attente", "Rule database not loaded yet")
                .to_string(),
            message: tr(
                lang,
                "Charge les règles Winapp2 / Winsys pour repérer les temporaires sans toucher à tes mots de passe ni aux shaders GPU.",
                "Load Winapp2 / Winsys rules to spot temp files without touching passwords or GPU shaders.",
            )
            .to_string(),
            actions: vec![OptiActionBtn::primary(
                tr(lang, "Charger les règles", "Load rules"),
                OptiAction::LoadDisk,
            )],
        };
    }

    if matches!(
        snap.disk_active_preset,
        Some(DiskCleanPreset::LogoffRisk | DiskCleanPreset::Aggressive | DiskCleanPreset::All)
    ) {
        return OptiContextBanner {
            mood: OptiMood::Alert,
            badge,
            title: tr(lang, "Preset avancé actif — prudence !", "Advanced preset active — caution!")
                .to_string(),
            message: tr(
                lang,
                "Ce préréglage peut cocher des cookies, sessions ou règles à avertissement. Reviens au mode « Défaut » pour un nettoyage 100 % serein.",
                "This preset may select cookies, sessions, or warned rules. Switch back to \"Default\" for a 100% safe cleanup.",
            )
            .to_string(),
            actions: vec![OptiActionBtn::primary(
                tr(lang, "Revenir à Défaut", "Reset to Default"),
                OptiAction::ResetDiskPresetDefault,
            )],
        };
    }

    if snap.disk_reclaimable_bytes > 0 {
        let size_str = view_model::format_bytes(snap.disk_reclaimable_bytes, lang);
        return OptiContextBanner {
            mood: OptiMood::Proud,
            badge,
            title: if lang == Lang::En {
                format!("{size_str} ready to clean safely")
            } else {
                format!("{size_str} récupérables sans risque")
            },
            message: tr(
                lang,
                "Tes mots de passe, cookies, téléchargements et caches shaders GPU restent protégés par défaut.",
                "Your passwords, cookies, downloads, and GPU shader caches remain protected by default.",
            )
            .to_string(),
            actions: vec![OptiActionBtn::primary(
                tr(lang, "Nettoyer maintenant", "Clean now"),
                OptiAction::CleanDiskNow,
            )],
        };
    }

    OptiContextBanner {
        mood: OptiMood::Happy,
        badge,
        title: tr(lang, "Prêt pour une analyse sûre", "Ready for a safe scan").to_string(),
        message: tr(
            lang,
            "Lance « Analyser » pour estimer l'espace récupérable en quelques secondes avant de supprimer quoi que ce soit.",
            "Click \"Scan\" to estimate reclaimable space in seconds before deleting anything.",
        )
        .to_string(),
        actions: vec![OptiActionBtn::primary(
            tr(lang, "Analyser", "Scan"),
            OptiAction::ScanDiskSafe,
        )],
    }
}

fn build_system_services_banner(ctx: &OptiAdvisorContext<'_>) -> OptiContextBanner {
    let snap = ctx.snap;
    let lang = snap.config.language;
    let badge = tr(lang, "Opti · Services", "Opti · Services").to_string();

    let live_unarmed_safe = safety::SAFE_TO_KILL_SERVICES
        .iter()
        .filter(|stk| {
            let norm = safety::normalize_service_name(stk.name);
            let running = snap
                .live_services
                .iter()
                .any(|ls| safety::normalize_service_name(&ls.name) == norm && ls.running);
            let armed = snap
                .config
                .stop_services
                .iter()
                .any(|s| safety::normalize_service_name(&s.name) == norm && s.enabled);
            running && !armed && norm != "spooler"
        })
        .count();

    if live_unarmed_safe > 0 || !snap.config.manage_power_plan {
        let mut actions = Vec::new();
        if live_unarmed_safe > 0 {
            actions.push(OptiActionBtn::primary(
                tr(lang, "Armer services sûrs", "Arm safe services"),
                OptiAction::ArmRecommendedServices,
            ));
        }
        if !snap.config.manage_power_plan {
            actions.push(OptiActionBtn::secondary(
                tr(lang, "Activer plan Perf", "Enable High Perf"),
                OptiAction::TogglePowerPlan,
            ));
        }
        return OptiContextBanner {
            mood: OptiMood::Happy,
            badge,
            title: if lang == Lang::En {
                format!("{live_unarmed_safe} safe running service(s) can be paused in game")
            } else {
                format!("{live_unarmed_safe} service(s) sûr(s) actifs à mettre en pause")
            },
            message: tr(
                lang,
                "Leur type de démarrage Windows n'est jamais modifié : ils redémarrent automatiquement à la sortie du jeu.",
                "Their Windows Startup Type is never changed: they restart automatically when you exit your game.",
            )
            .to_string(),
            actions,
        };
    }

    OptiContextBanner {
        mood: OptiMood::Proud,
        badge,
        title: tr(lang, "Services & alimentation optimaux", "Services & power plan ready")
            .to_string(),
        message: tr(
            lang,
            "Tous les services Windows sûrs recommandés sont armés et le mode Performances élevées est géré automatiquement.",
            "All recommended safe Windows services are armed and High Performance power switching is automatic.",
        )
        .to_string(),
        actions: vec![OptiActionBtn::secondary(
            tr(lang, "Diagnostic Gamer", "Gaming Diagnostics"),
            OptiAction::Goto(NavTab::System, None, None, Some(SystemSubTab::GamerCheck)),
        )],
    }
}

fn build_system_network_banner(ctx: &OptiAdvisorContext<'_>) -> OptiContextBanner {
    let snap = ctx.snap;
    let lang = snap.config.language;
    let badge = tr(lang, "Opti · Réseau", "Opti · Network").to_string();

    let Some(rep) = snap.net_analysis.as_deref() else {
        return OptiContextBanner {
            mood: OptiMood::Scanning,
            badge,
            title: tr(lang, "Teste ta connexion en < 1 seconde", "Test your connection in < 1 second")
                .to_string(),
            message: tr(
                lang,
                "Je mesure ping, gigue, perte de paquets, MTU et les serveurs DNS les plus rapides pour ton jeu.",
                "I measure ping, jitter, packet loss, MTU, and the fastest DNS servers for your connection.",
            )
            .to_string(),
            actions: vec![OptiActionBtn::primary(
                tr(lang, "Diagnostiquer", "Analyze"),
                OptiAction::AnalyzeNetwork,
            )],
        };
    };

    let has_loss = rep
        .links
        .eth_stats
        .as_ref()
        .is_some_and(|s| s.loss_percent > 0.0)
        || rep
            .links
            .wifi_stats
            .as_ref()
            .is_some_and(|s| s.loss_percent > 0.0);

    let best_dns = rep
        .fastest_dns
        .or_else(|| {
            rep.dns_results
                .iter()
                .filter(|d| d.loss_percent == 0.0 && d.received > 0)
                .min_by(|a, b| {
                    a.avg_ms
                        .partial_cmp(&b.avg_ms)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .and_then(|d| best_dns_preset_from_label(&d.label))
        });

    let mut actions = Vec::new();
    if let Some(best) = best_dns {
        if best != snap.config.network.dns_preset {
            actions.push(OptiActionBtn::primary(
                format!("DNS {}", best.label(lang)),
                OptiAction::SetDnsPreset(best),
            ));
        }
    }
    if snap.net_active {
        actions.push(OptiActionBtn::secondary(
            tr(lang, "Restaurer réseau", "Restore network"),
            OptiAction::RestoreNetwork,
        ));
    } else {
        actions.push(OptiActionBtn::secondary(
            tr(lang, "Optimiser réseau", "Optimize network"),
            OptiAction::ApplyNetwork,
        ));
    }

    if has_loss {
        return OptiContextBanner {
            mood: OptiMood::Alert,
            badge,
            title: tr(lang, "Perte de paquets détectée !", "Packet loss detected!").to_string(),
            message: tr(
                lang,
                "Privilégie Ethernet si disponible et vérifie les téléchargements en fond. Score actuel affiché ci-dessous.",
                "Prefer Ethernet if available and check background downloads. Full scores are listed below.",
            )
            .to_string(),
            actions,
        };
    }

    OptiContextBanner {
        mood: if rep.quality_score >= 80 {
            OptiMood::Proud
        } else {
            OptiMood::Happy
        },
        badge,
        title: if lang == Lang::En {
            format!("Network score: {}/100", rep.quality_score)
        } else {
            format!("Score réseau : {}/100", rep.quality_score)
        },
        message: if let Some(best) = best_dns {
            if lang == Lang::En {
                format!("Fastest measured DNS: {}. All network tweaks are backed up and 100% reversible.", best.label(lang))
            } else {
                format!("Meilleur DNS mesuré : {}. Toutes les optimisations réseau sont sauvegardées et 100 % réversibles.", best.label(lang))
            }
        } else {
            tr(
                lang,
                "Toutes les optimisations réseau sont sauvegardées et 100 % réversibles.",
                "All network optimizations are backed up and 100% reversible.",
            )
            .to_string()
        },
        actions,
    }
}

fn build_system_gamer_banner(ctx: &OptiAdvisorContext<'_>) -> OptiContextBanner {
    let snap = ctx.snap;
    let lang = snap.config.language;
    let badge = tr(lang, "Opti · Diagnostic Gamer", "Opti · Gaming Diagnostics").to_string();

    let Some(rep) = snap.gamer_report.as_deref() else {
        return OptiContextBanner {
            mood: OptiMood::Scanning,
            badge,
            title: tr(lang, "Vérifie tes réglages Windows Gamer", "Check your Windows gaming settings")
                .to_string(),
            message: tr(
                lang,
                "Lecture seule : je vérifie HAGS, Mode Jeu, Game DVR, accélération souris, MPO et fréquence d'écran.",
                "Read-only scan: I check HAGS, Game Mode, Game DVR, mouse acceleration, MPO, and display refresh rate.",
            )
            .to_string(),
            actions: vec![OptiActionBtn::primary(
                tr(lang, "Lancer le scan", "Run scan"),
                OptiAction::RunGamerDiagnostics,
            )],
        };
    };

    let fixable: Vec<_> = rep
        .items
        .iter()
        .filter(|i| i.can_apply && i.status == crate::gamer_check::GamerCheckStatus::Attention)
        .collect();
    let manual = rep.attention_count.saturating_sub(fixable.len());

    if let Some(first) = fixable.first() {
        return OptiContextBanner {
            mood: OptiMood::Alert,
            badge,
            title: if lang == Lang::En {
                format!("{} auto-fixable item(s) found", fixable.len())
            } else {
                format!("{} réglage(s) corrigeable(s) en 1 clic", fixable.len())
            },
            message: if lang == Lang::En {
                format!("Next suggestion: {} ({manual} manual check(s) also listed).", first.title)
            } else {
                format!("Prochaine suggestion : {} ({manual} point(s) manuel(s) à vérifier aussi).", first.title)
            },
            actions: vec![
                OptiActionBtn::primary(
                    tr(lang, "Appliquer ce correctif", "Apply this fix"),
                    OptiAction::ApplyGamerFix(first.id.to_string()),
                ),
                OptiActionBtn::secondary(
                    tr(lang, "Rescanner", "Rescan"),
                    OptiAction::RunGamerDiagnostics,
                ),
            ],
        };
    }

    OptiContextBanner {
        mood: if manual == 0 {
            OptiMood::Proud
        } else {
            OptiMood::Happy
        },
        badge,
        title: if lang == Lang::En {
            format!("Windows Gaming Score: {}/100", rep.score)
        } else {
            format!("Score Windows Gamer : {}/100", rep.score)
        },
        message: if manual == 0 {
            tr(
                lang,
                "Tous les réglages automatiques vérifiés sont optimaux !",
                "All checked Windows gaming settings look optimal!",
            )
            .to_string()
        } else if lang == Lang::En {
            format!("{manual} manual item(s) remain (such as display Hz or HVCI). I never alter sensitive security toggles automatically.")
        } else {
            format!("{manual} point(s) manuel(s) restent (ex. Hz écran ou HVCI). Je ne touche jamais aux réglages sensibles sans toi.")
        },
        actions: vec![OptiActionBtn::secondary(
            tr(lang, "Rescanner", "Rescan"),
            OptiAction::RunGamerDiagnostics,
        )],
    }
}

fn build_settings_banner(ctx: &OptiAdvisorContext<'_>) -> OptiContextBanner {
    let snap = ctx.snap;
    let lang = snap.config.language;
    let badge = tr(lang, "Opti · Paramètres", "Opti · Settings").to_string();

    if matches!(
        snap.update_status,
        crate::gui::controller::UpdateStatus::Available(_)
    ) {
        return OptiContextBanner {
            mood: OptiMood::Proud,
            badge,
            title: tr(lang, "Une mise à jour est disponible !", "An update is available!")
                .to_string(),
            message: tr(
                lang,
                "Installe la dernière version vérifiée en SHA-256 directement depuis GitHub Releases.",
                "Install the latest SHA-256 verified release straight from GitHub Releases.",
            )
            .to_string(),
            actions: vec![OptiActionBtn::primary(
                tr(lang, "Installer la MAJ", "Install update"),
                OptiAction::InstallUpdate,
            )],
        };
    }

    OptiContextBanner {
        mood: OptiMood::Happy,
        badge,
        title: tr(lang, "Personnalise Opti à ta façon", "Customize Opti your way").to_string(),
        message: tr(
            lang,
            "Active ou désactive mes animations, choisis mon affichage dans les onglets (Complet / Compact / Masqué), ou ouvre mon Centre d'aide.",
            "Toggle my animations, choose my banner style across tabs (Full / Compact / Hidden), or open my Help Center.",
        )
        .to_string(),
        actions: vec![
            OptiActionBtn::primary(
                tr(lang, "Centre d'aide Opti", "Opti Help Center"),
                OptiAction::OpenHub(OptiHubTab::Checkup),
            ),
            OptiActionBtn::secondary(
                tr(lang, "Config auto", "Auto config"),
                OptiAction::OpenOnboarding(2),
            ),
            OptiActionBtn::secondary(
                tr(lang, "Vérifier MAJ", "Check updates"),
                OptiAction::CheckUpdates,
            ),
        ],
    }
}

pub fn tab_mini_guide(
    tab: NavTab,
    sub_apps: AppsSubTab,
    sub_clean: CleanSubTab,
    sub_system: SystemSubTab,
    lang: Lang,
) -> OptiTabGuide {
    type GuideSpec = (
        &'static str,
        &'static str,
        (&'static str, &'static str),
        (&'static str, &'static str),
        (&'static str, &'static str),
    );
    let (title_fr, title_en, b1, b2, b3): GuideSpec = match (tab, sub_apps, sub_clean, sub_system) {
        (NavTab::Games, _, _, _) => (
            "Comment fonctionne « Mes Jeux » ?",
            "How does \"My Games\" work?",
            (
                "Chaque jeu peut avoir ses propres applis protégées (ex. garder Blitz sur LoL).",
                "Each game can keep its own protected apps (e.g. keep Blitz running for LoL).",
            ),
            (
                "Un profil dédié peut surcharger le plan d'alimentation, le nettoyage RAM et le DNS.",
                "A dedicated profile can override power plan, RAM cleaning, and DNS preset.",
            ),
            (
                "Les trackers et outils de vocal sont protégés automatiquement par Opti.",
                "Trackers and voice tools are automatically protected by Opti.",
            ),
        ),
        (NavTab::Apps, AppsSubTab::Analyze, _, _) => (
            "Lire l'onglet Analyse en 5 secondes",
            "Reading the Analyze tab in 5 seconds",
            (
                "Trie par Impact ou GPU pour trouver ce qui consomme le plus de RAM/VRAM.",
                "Sort by Impact or GPU to spot the heaviest RAM/VRAM apps.",
            ),
            (
                "Les applis marquées « STK » peuvent être fermées sans risque puis rouvertes après la partie.",
                "Apps marked \"STK\" are safe to close while gaming and reopen afterward.",
            ),
            (
                "L'ordre reste figé pour éviter que les lignes ne sautent pendant que tu cliques.",
                "Row order stays pinned so items don't jump around while you click.",
            ),
        ),
        (NavTab::Apps, AppsSubTab::Kill, _, _) => (
            "Comprendre la liste « À fermer »",
            "Understanding the \"To close\" list",
            (
                "Seules les règles activées ici sont fermées lors du passage en Mode Jeu.",
                "Only rules enabled here are closed when Game Mode activates.",
            ),
            (
                "Active « Relance » pour que l'application se rouvre toute seule dès que tu quittes ton jeu.",
                "Keep \"Relaunch\" on so the app reopens automatically when you exit your game.",
            ),
            (
                "Les processus critiques Windows, pilotes GPU et anti-cheats sont toujours bloqués.",
                "Critical Windows processes, GPU drivers, and anti-cheats are always blocked.",
            ),
        ),
        (NavTab::Apps, AppsSubTab::Whitelist, _, _) => (
            "À quoi sert la Whitelist globale ?",
            "What is the global Whitelist for?",
            (
                "Tout programme ajouté ici ne sera fermé pour AUCUN jeu.",
                "Any program added here will never be closed for ANY game.",
            ),
            (
                "Parfait pour OBS, ton client VPN, un logiciel d'audio ou tes périphériques.",
                "Ideal for OBS, your VPN client, audio mixers, or peripheral suites.",
            ),
            (
                "Pour ne protéger une appli que sur un seul jeu, passe plutôt par « Mes Jeux ».",
                "To protect an app for just one game, use \"My Games\" instead.",
            ),
        ),
        (NavTab::Cleaning, _, CleanSubTab::Ram, _) => (
            "Nettoyage RAM sans perte de données",
            "Safe RAM cleaning",
            (
                "Purge uniquement la mémoire en cache/inactive (Standby List, Working Set).",
                "Only clears cached/inactive memory (Standby List, Working Set).",
            ),
            (
                "Ne ferme aucune fenêtre et ne touche jamais aux jeux protégés.",
                "Never closes any window and skips protected games.",
            ),
            (
                "Le raccourci global Ctrl+Shift+M fonctionne même en plein écran.",
                "The global Ctrl+Shift+M shortcut works even while fullscreen.",
            ),
        ),
        (NavTab::Cleaning, _, CleanSubTab::Disk, _) => (
            "Nettoyeur disque en toute sécurité",
            "Safe disk cleaning",
            (
                "Le préréglage « Défaut » exclut mots de passe, cookies, Corbeille et caches shaders GPU.",
                "The \"Default\" preset excludes passwords, cookies, Recycle Bin, and GPU shader caches.",
            ),
            (
                "Utilise « Analyser » d'abord : rien n'est supprimé avant que tu cliques sur « Nettoyer ».",
                "Run \"Scan\" first: nothing is deleted until you click \"Clean\".",
            ),
            (
                "Les anti-cheats (Vanguard, EAC, BattlEye) ne sont jamais touchés.",
                "Anti-cheats (Vanguard, EAC, BattlEye) are never touched.",
            ),
        ),
        (NavTab::System, _, _, SystemSubTab::Services) => (
            "Services Windows temporaires",
            "Temporary Windows services",
            (
                "Seuls des services non critiques sont mis en pause pendant la partie.",
                "Only non-critical services are paused during your game.",
            ),
            (
                "Leur mode de démarrage Windows n'est jamais modifié et ils repartent dès la fermeture du jeu.",
                "Their Windows Startup Type is never changed and they restart on game exit.",
            ),
            (
                "Le plan d'alimentation revient lui aussi exactement à son état d'origine.",
                "Your power plan also returns to its exact previous state.",
            ),
        ),
        (NavTab::System, _, _, SystemSubTab::Network) => (
            "Diagnostic & optimisation réseau",
            "Network diagnostic & tuning",
            (
                "Le test ICMP mesure ta vraie latence, la gigue, la perte de paquets et le MTU en < 1 s.",
                "The ICMP check measures real latency, jitter, packet loss, and MTU in < 1 s.",
            ),
            (
                "Chaque réglage (Nagle, MMCSS, QoS, DNS) est sauvegardé dans state.json pour rollback.",
                "Every tweak (Nagle, MMCSS, QoS, DNS) is backed up in state.json for rollback.",
            ),
            (
                "Split Route aide si tu as à la fois Ethernet/USB et Wi-Fi connectés.",
                "Split Route helps when both Ethernet/USB and Wi-Fi are active.",
            ),
        ),
        (NavTab::System, _, _, SystemSubTab::GamerCheck) => (
            "Diagnostic Windows Gamer",
            "Windows Gaming Diagnostics",
            (
                "Contrôle en lecture seule : rien n'est changé sans clic sur « Appliquer ».",
                "Read-only scan: nothing changes unless you click \"Apply\".",
            ),
            (
                "Les éléments « Info » (comme la plateforme) ne pénalisent pas ton score.",
                "\"Info\" items (like platform details) never penalize your score.",
            ),
            (
                "Les réglages sensibles (HVCI, Hz écran) restent toujours sous ton contrôle manuel.",
                "Sensitive settings (HVCI, display Hz) always stay under your manual control.",
            ),
        ),
        (NavTab::Settings, _, _, _) => (
            "Gérer Opti et DFWOptimizer",
            "Managing Opti and DFWOptimizer",
            (
                "Ferme la fenêtre (×) : l'app passe en veille à ~2,7 Mo dans les icônes cachées.",
                "Close the window (×): the app idles at ~2.7 MB RAM in your system tray.",
            ),
            (
                "L'export/import JSON permet de sauvegarder toute ta configuration en 1 fichier.",
                "JSON export/import backs up your entire configuration to a single file.",
            ),
            (
                "Toutes les mises à jour intégrées sont vérifiées par empreinte SHA-256.",
                "Built-in updates are verified via SHA-256 checksum.",
            ),
        ),
        _ => (
            "Tableau de bord Accueil",
            "Home dashboard",
            (
                "« Activer le mode jeu » ferme tes applis armées puis les rouvre à la sortie.",
                "\"Enable Game Mode\" closes armed apps and reopens them when you exit.",
            ),
            (
                "« Optimiser sans fermer d'app » nettoie RAM/VRAM/réseau/disque sans toucher à tes fenêtres.",
                "\"Optimize without closing apps\" cleans RAM/VRAM/network/disk while keeping windows open.",
            ),
            (
                "Tout est restauré automatiquement même après un crash ou un redémarrage.",
                "Everything restores automatically even after a crash or reboot.",
            ),
        ),
    };

    OptiTabGuide {
        title: tr(lang, title_fr, title_en).to_string(),
        bullets: vec![b1, b2, b3],
    }
}

fn answer_for_symptom(
    symptom: OptiSymptom,
    snap: &UiSnapshot,
    armed_kill: usize,
    lang: Lang,
) -> OptiHelpAnswer {
    match symptom {
        OptiSymptom::Stutters => {
            let live_note = Some(if lang == Lang::En {
                format!(
                    "Live: RAM {}% · auto anti-stutter {} · {} app(s) armed.",
                    snap.metrics.ram_load_percent,
                    if snap.config.memory_cleaner.clean_while_gaming { "ON" } else { "OFF" },
                    armed_kill
                )
            } else {
                format!(
                    "En direct : RAM {} % · anti-saccades {} · {} appli(s) armée(s).",
                    snap.metrics.ram_load_percent,
                    if snap.config.memory_cleaner.clean_while_gaming { "ON" } else { "OFF" },
                    armed_kill
                )
            });
            let mut actions = vec![OptiActionBtn::primary(
                tr(lang, "Purger RAM", "Clean RAM"),
                OptiAction::CleanRamNow,
            )];
            if !snap.config.memory_cleaner.clean_while_gaming {
                actions.push(OptiActionBtn::secondary(
                    tr(lang, "Activer anti-saccades", "Enable anti-stutter"),
                    OptiAction::EnableRamAntiStutter,
                ));
            }
            actions.push(OptiActionBtn::secondary(
                tr(lang, "Diagnostic Gamer", "Gaming Diagnostics"),
                OptiAction::Goto(NavTab::System, None, None, Some(SystemSubTab::GamerCheck)),
            ));
            OptiHelpAnswer {
                title: tr(lang, "Réduire les micro-saccades & freezes", "Fix micro-stutters & freezes")
                    .to_string(),
                body: tr(
                    lang,
                    "Les micro-saccades viennent souvent d'une RAM saturée, de Wallpaper Engine/navigateurs utilisant la VRAM, ou d'un réglage Windows (Game DVR, HAGS). Commence par activer l'anti-saccades RAM et armer tes applis sûres.",
                    "Stutters usually come from full RAM, Wallpaper Engine/browsers holding VRAM, or Windows settings (Game DVR, HAGS). Start by enabling RAM anti-stutter and arming safe background apps.",
                )
                .to_string(),
                live_note,
                actions,
            }
        }
        OptiSymptom::HighPing => {
            let live_note = snap.net_analysis.as_ref().map(|r| {
                if lang == Lang::En {
                    format!("Live: last network score {}/100 · current DNS preset: {}.", r.quality_score, snap.config.network.dns_preset.label(lang))
                } else {
                    format!("En direct : dernier score réseau {}/100 · DNS actuel : {}.", r.quality_score, snap.config.network.dns_preset.label(lang))
                }
            });
            OptiHelpAnswer {
                title: tr(lang, "Stabiliser le ping et la latence", "Stabilize ping & latency")
                    .to_string(),
                body: tr(
                    lang,
                    "Lance un diagnostic réseau (< 1 s) pour comparer Ethernet/Wi-Fi, détecter les pertes de paquets et choisir le DNS le plus rapide. Tous les tweaks réseau sont 100 % réversibles.",
                    "Run a quick network check (< 1 s) to compare Ethernet/Wi-Fi, spot packet loss, and pick the fastest DNS. All network tweaks are 100% reversible.",
                )
                .to_string(),
                live_note,
                actions: vec![
                    OptiActionBtn::primary(
                        tr(lang, "Diagnostiquer réseau", "Analyze network"),
                        OptiAction::AnalyzeNetwork,
                    ),
                    OptiActionBtn::secondary(
                        tr(lang, "Ouvrir Réseau", "Open Network"),
                        OptiAction::Goto(NavTab::System, None, None, Some(SystemSubTab::Network)),
                    ),
                ],
            }
        }
        OptiSymptom::HighRam => {
            let live_note = Some(if lang == Lang::En {
                format!(
                    "Live: {} MB free / {} MB total ({}% used).",
                    snap.metrics.ram_free_mb,
                    snap.metrics.ram_total_mb,
                    snap.metrics.ram_load_percent
                )
            } else {
                format!(
                    "En direct : {} Mo libres / {} Mo total ({} % utilisés).",
                    snap.metrics.ram_free_mb,
                    snap.metrics.ram_total_mb,
                    snap.metrics.ram_load_percent
                )
            });
            OptiHelpAnswer {
                title: tr(lang, "Libérer de la RAM immédiatement", "Free RAM immediately")
                    .to_string(),
                body: tr(
                    lang,
                    "Tu peux purger la RAM en 1 clic ici ou avec Ctrl+Shift+M en plein jeu. Pour un gain encore plus net, ferme automatiquement les navigateurs et widgets via le profil Équilibré.",
                    "Purge RAM in 1 click here or with Ctrl+Shift+M mid-game. For bigger gains, auto-pause browsers and widgets with the Balanced preset.",
                )
                .to_string(),
                live_note,
                actions: vec![
                    OptiActionBtn::primary(
                        tr(lang, "Purger RAM", "Clean RAM"),
                        OptiAction::CleanRamNow,
                    ),
                    OptiActionBtn::secondary(
                        tr(lang, "Profils Opti", "Opti presets"),
                        OptiAction::OpenHub(OptiHubTab::Presets),
                    ),
                ],
            }
        }
        OptiSymptom::CompanionClosed => {
            let running_comp = snap
                .analyzed_apps
                .iter()
                .filter(|a| a.running && safety::is_in_game_companion_app(&a.name))
                .count();
            OptiHelpAnswer {
                title: tr(
                    lang,
                    "Protéger Discord, Spotify, Blitz, Overwolf…",
                    "Protect Discord, Spotify, Blitz, Overwolf…",
                )
                .to_string(),
                body: tr(
                    lang,
                    "La Config Auto d'Opti n'arme JAMAIS ces compagnons. Si une appli personnelle a quand même été fermée, ajoute-la dans la Whitelist globale ou dans la whitelist dédiée du jeu.",
                    "Opti's Auto Config NEVER arms these companions. If another personal app was closed, add it to the global Whitelist or the game's dedicated whitelist.",
                )
                .to_string(),
                live_note: Some(if lang == Lang::En {
                    format!("Live: {running_comp} gaming companion(s) detected running right now.")
                } else {
                    format!("En direct : {running_comp} compagnon(s) de jeu détecté(s) actuellement.")
                }),
                actions: vec![
                    OptiActionBtn::primary(
                        tr(lang, "Ouvrir Whitelist", "Open Whitelist"),
                        OptiAction::Goto(NavTab::Apps, Some(AppsSubTab::Whitelist), None, None),
                    ),
                    OptiActionBtn::secondary(
                        tr(lang, "Mes Jeux", "My Games"),
                        OptiAction::Goto(NavTab::Games, None, None, None),
                    ),
                ],
            }
        }
        OptiSymptom::DiskSpace => {
            let live_note = (snap.disk_reclaimable_bytes > 0).then(|| {
                if lang == Lang::En {
                    format!(
                        "Live: {} reclaimable from the last scan.",
                        view_model::format_bytes(snap.disk_reclaimable_bytes, lang)
                    )
                } else {
                    format!(
                        "En direct : {} récupérables depuis le dernier scan.",
                        view_model::format_bytes(snap.disk_reclaimable_bytes, lang)
                    )
                }
            });
            OptiHelpAnswer {
                title: tr(
                    lang,
                    "Gagner de l'espace sans perdre tes données",
                    "Free disk space without losing data",
                )
                .to_string(),
                body: tr(
                    lang,
                    "Le preset « Défaut » du nettoyeur disque garde intacts tes mots de passe, cookies, téléchargements, Corbeille et caches shaders GPU. Scanne d'abord pour vérifier avant de nettoyer.",
                    "The disk cleaner's \"Default\" preset keeps passwords, cookies, downloads, Recycle Bin, and GPU shader caches intact. Scan first to verify before cleaning.",
                )
                .to_string(),
                live_note,
                actions: vec![
                    OptiActionBtn::primary(
                        tr(lang, "Ouvrir Disque", "Open Disk Cleaner"),
                        OptiAction::Goto(NavTab::Cleaning, None, Some(CleanSubTab::Disk), None),
                    ),
                    OptiActionBtn::secondary(
                        tr(lang, "Remettre Défaut", "Reset Default"),
                        OptiAction::ResetDiskPresetDefault,
                    ),
                ],
            }
        }
        OptiSymptom::RelaunchIssue => {
            let pending = snap.pending_restore_failures.len();
            OptiHelpAnswer {
                title: tr(
                    lang,
                    "Une appli ne s'est pas relancée ?",
                    "An app didn't relaunch?",
                )
                .to_string(),
                body: tr(
                    lang,
                    "Vérifie qu'elle ne figure pas dans les « Exclusions de relance » (Paramètres). Si la dernière session signale une restauration partielle, clique sur « Réessayer ».",
                    "Check that it isn't listed in \"Relaunch exclusions\" (Settings). If the last session shows a partial restore, click \"Retry\".",
                )
                .to_string(),
                live_note: Some(if lang == Lang::En {
                    format!(
                        "Live: auto-relaunch is {} · {pending} pending failure(s).",
                        if snap.config.relaunch_all_closed_apps { "ON" } else { "OFF" }
                    )
                } else {
                    format!(
                        "En direct : relance auto {} · {pending} échec(s) en attente.",
                        if snap.config.relaunch_all_closed_apps { "ON" } else { "OFF" }
                    )
                }),
                actions: vec![
                    OptiActionBtn::primary(
                        tr(lang, "Ouvrir Paramètres", "Open Settings"),
                        OptiAction::Goto(NavTab::Settings, None, None, None),
                    ),
                    OptiActionBtn::secondary(
                        tr(lang, "Restaurer maintenant", "Restore now"),
                        OptiAction::RestoreGameMode,
                    ),
                ],
            }
        }
        OptiSymptom::AntiCheat => OptiHelpAnswer {
            title: tr(
                lang,
                "DFWOptimizer est 100 % passif anti-cheat",
                "DFWOptimizer is 100% anti-cheat safe",
            )
            .to_string(),
            body: tr(
                lang,
                "Aucune injection, aucune lecture mémoire de jeu, aucune modification de fichier de jeu. Vanguard, EasyAntiCheat, BattlEye et FACEIT ne sont jamais touchés et sont protégés par une liste de blocage codée en dur.",
                "No injection, no game memory reading, and no game file edits. Vanguard, EasyAntiCheat, BattlEye, and FACEIT are never touched and are shielded by a hardcoded blocklist.",
            )
            .to_string(),
            live_note: None,
            actions: vec![OptiActionBtn::secondary(
                tr(lang, "Voir Diagnostic Gamer", "Gaming Diagnostics"),
                OptiAction::Goto(NavTab::System, None, None, Some(SystemSubTab::GamerCheck)),
            )],
        },
        OptiSymptom::TrayFootprint => OptiHelpAnswer {
            title: tr(
                lang,
                "Veille ultra-légère (~2,7 Mo RAM, 0 Mo VRAM)",
                "Ultra-light tray mode (~2.7 MB RAM, 0 MB VRAM)",
            )
            .to_string(),
            body: tr(
                lang,
                "Quand tu fermes la fenêtre (×), DFWOptimizer détruit son rendu graphique et mes animations s'arrêtent totalement (0 Hz). Il reste discret près de l'horloge et se réveille dès qu'un jeu se lance.",
                "When you close the window (×), DFWOptimizer destroys its graphics surface and pauses my animations completely (0 Hz). It waits quietly near the clock until a game launches.",
            )
            .to_string(),
            live_note: Some(if lang == Lang::En {
                format!(
                    "Live: auto-minimize on Game Mode is {}.",
                    if snap.config.minimize_to_tray_on_game_mode { "ON" } else { "OFF" }
                )
            } else {
                format!(
                    "En direct : réduction auto en mode jeu {}.",
                    if snap.config.minimize_to_tray_on_game_mode { "ON" } else { "OFF" }
                )
            }),
            actions: vec![OptiActionBtn::secondary(
                tr(lang, "Régler dans Paramètres", "Tune in Settings"),
                OptiAction::Goto(NavTab::Settings, None, None, None),
            )],
        },
    }
}

pub fn answer_help_query(
    query: &str,
    symptom: Option<OptiSymptom>,
    snap: &UiSnapshot,
    armed_kill: usize,
    lang: Lang,
) -> Vec<OptiHelpAnswer> {
    if let Some(sym) = symptom {
        return vec![answer_for_symptom(sym, snap, armed_kill, lang)];
    }

    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        let mut defaults = Vec::new();
        if snap.metrics.ram_load_percent >= 75 {
            defaults.push(OptiSymptom::HighRam);
        }
        if !snap.pending_restore_failures.is_empty() {
            defaults.push(OptiSymptom::RelaunchIssue);
        }
        for sym in [
            OptiSymptom::Stutters,
            OptiSymptom::HighPing,
            OptiSymptom::CompanionClosed,
            OptiSymptom::TrayFootprint,
        ] {
            if defaults.len() >= 3 {
                break;
            }
            if !defaults.contains(&sym) {
                defaults.push(sym);
            }
        }
        return defaults
            .into_iter()
            .map(|s| answer_for_symptom(s, snap, armed_kill, lang))
            .collect();
    }

    let keywords: &[(OptiSymptom, &[&str])] = &[
        (
            OptiSymptom::Stutters,
            &["lag", "stutter", "freeze", "fps", "saccade", "drop", "fluid", "frame"],
        ),
        (
            OptiSymptom::HighPing,
            &["ping", "reseau", "réseau", "network", "dns", "wifi", "wi-fi", "packet", "perte", "mtu", "gigue", "jitter"],
        ),
        (
            OptiSymptom::HighRam,
            &["ram", "memoire", "mémoire", "memory", "vram", "purge", "satur", "standby"],
        ),
        (
            OptiSymptom::CompanionClosed,
            &["discord", "spotify", "blitz", "overwolf", "medal", "obs", "tracker", "ferme", "close", "whitelist", "proteg", "protég"],
        ),
        (
            OptiSymptom::DiskSpace,
            &["disque", "disk", "espace", "space", "cookie", "shader", "password", "mot de passe", "temp", "winapp"],
        ),
        (
            OptiSymptom::RelaunchIssue,
            &["relance", "relaunch", "restaure", "restore", "reopen", "rouvr", "crash", "ech", "échec"],
        ),
        (
            OptiSymptom::AntiCheat,
            &["cheat", "vanguard", "eac", "easyanticheat", "battleye", "ban", "faceit", "risque", "safe"],
        ),
        (
            OptiSymptom::TrayFootprint,
            &["veille", "tray", "2,7", "2.7", "cpu", "leger", "léger", "anim", "fermer fenetre", "icône", "icone"],
        ),
    ];

    let mut matches = Vec::new();
    for (sym, words) in keywords {
        if words.iter().any(|w| q.contains(w)) {
            matches.push(answer_for_symptom(*sym, snap, armed_kill, lang));
        }
    }

    if matches.is_empty() {
        vec![OptiHelpAnswer {
            title: tr(lang, "Je n'ai pas trouvé de correspondance exacte", "No exact match found")
                .to_string(),
            body: tr(
                lang,
                "Essaie un mot-clé (RAM, ping, saccades, Discord, disque, anti-cheat) ou clique sur un symptôme ci-dessus.",
                "Try a keyword (RAM, ping, stutter, Discord, disk, anti-cheat) or pick one of the symptom pills above.",
            )
            .to_string(),
            live_note: None,
            actions: vec![OptiActionBtn::primary(
                tr(lang, "Voir Bilan Santé", "View Health Checkup"),
                OptiAction::OpenHub(OptiHubTab::Checkup),
            )],
        }]
    } else {
        matches
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn test_snap() -> UiSnapshot {
        // Test helper sans spawn de thread worker : sérialise via serde/public fields
        use std::collections::VecDeque;
        use std::sync::Arc;
        let cfg = Config::default();
        UiSnapshot {
            elevated: true,
            watching: true,
            active: false,
            optimize_in_progress: false,
            debounce_state: "idle",
            detected_game: "Aucun jeu détecté".to_string(),
            detected_game_process: None,
            metrics: crate::metrics::SystemMetrics {
                ram_total_mb: 16384,
                ram_used_mb: 8000,
                ram_free_mb: 8384,
                ram_load_percent: 49,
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
            disk_active_preset: Some(DiskCleanPreset::Default),
            disk_loaded: false,
            disk_busy: false,
            disk_status: String::new(),
            disk_source_summary: String::new(),
            disk_reclaimable_bytes: 0,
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
    fn health_report_reacts_to_admin_and_ram_pressure() {
        let mut snap = test_snap();
        let good = compute_health_report(&snap, 5, Lang::Fr);
        assert!(good.score >= 55);

        snap.elevated = false;
        snap.metrics.ram_load_percent = 91;
        let bad = compute_health_report(&snap, 1, Lang::Fr);
        assert!(bad.score < good.score);
        assert!(bad.urgent_count >= 3);
        assert_eq!(bad.mood, OptiMood::Alert);
    }

    #[test]
    fn context_banners_and_guides_exist_for_every_tab_in_fr_and_en() {
        let routes = [
            (NavTab::Dashboard, AppsSubTab::Analyze, CleanSubTab::Ram, SystemSubTab::Services),
            (NavTab::Games, AppsSubTab::Analyze, CleanSubTab::Ram, SystemSubTab::Services),
            (NavTab::Apps, AppsSubTab::Analyze, CleanSubTab::Ram, SystemSubTab::Services),
            (NavTab::Apps, AppsSubTab::Kill, CleanSubTab::Ram, SystemSubTab::Services),
            (NavTab::Apps, AppsSubTab::Whitelist, CleanSubTab::Ram, SystemSubTab::Services),
            (NavTab::Cleaning, AppsSubTab::Analyze, CleanSubTab::Ram, SystemSubTab::Services),
            (NavTab::Cleaning, AppsSubTab::Analyze, CleanSubTab::Disk, SystemSubTab::Services),
            (NavTab::System, AppsSubTab::Analyze, CleanSubTab::Ram, SystemSubTab::Services),
            (NavTab::System, AppsSubTab::Analyze, CleanSubTab::Ram, SystemSubTab::Network),
            (NavTab::System, AppsSubTab::Analyze, CleanSubTab::Ram, SystemSubTab::GamerCheck),
            (NavTab::Settings, AppsSubTab::Analyze, CleanSubTab::Ram, SystemSubTab::Services),
        ];

        for lang in [Lang::Fr, Lang::En] {
            let mut snap = test_snap();
            let mut cfg = (*snap.config).clone();
            cfg.language = lang;
            snap.config = std::sync::Arc::new(cfg);
            let ctx = OptiAdvisorContext {
                snap: &snap,
                armed_kill: 4,
                selected_game: None,
                tip_index: 0,
                busy: false,
            };
            for (tab, sa, sc, ss) in routes {
                let b = build_context_banner(tab, sa, sc, ss, &ctx);
                assert!(!b.title.is_empty());
                assert!(!b.message.is_empty());
                assert!(!b.actions.is_empty());
                let g = tab_mini_guide(tab, sa, sc, ss, lang);
                assert!(!g.title.is_empty());
                assert_eq!(g.bullets.len(), 3);
            }
        }
    }

    #[test]
    fn help_query_answers_every_symptom_and_keywords() {
        let snap = test_snap();
        for sym in OptiSymptom::ALL {
            let ans = answer_help_query("", Some(*sym), &snap, 3, Lang::Fr);
            assert_eq!(ans.len(), 1);
            assert!(!ans[0].title.is_empty());
            assert!(!ans[0].body.is_empty());
        }
        let kw = answer_help_query("ping dns wifi", None, &snap, 3, Lang::En);
        assert!(kw.iter().any(|a| a.title.to_ascii_lowercase().contains("ping")));
        let empty = answer_help_query("", None, &snap, 3, Lang::Fr);
        assert_eq!(empty.len(), 3);
    }
}
