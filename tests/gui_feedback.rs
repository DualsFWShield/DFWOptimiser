//! Tests d'intégration du contrôleur GUI : démarrage du worker, chargement des règles
//! disque, notifications de début/fin pour chaque action manuelle.

use dfw_optimizer::config::Config;
use dfw_optimizer::gui::controller::{GuiController, NoticeTone, UiNotice, UiSnapshot, WorkerCommand};
use dfw_optimizer::gui::GuiOptions;
use dfw_optimizer::i18n::Lang;
use std::path::PathBuf;
use std::time::{Duration, Instant};

struct Harness {
    dir: PathBuf,
    ctrl: GuiController,
}

impl Harness {
    fn new(name: &str, tweak: impl FnOnce(&mut Config)) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "dfw_gui_feedback_{name}_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("config.json");
        let mut cfg = Config::default();
        tweak(&mut cfg);
        cfg.save_to_path(&config_path).unwrap();
        let opts = GuiOptions {
            config_path,
            state_path: dir.join("state.json"),
            start_minimized: true,
            sync_os_startup: false,
            updated_to: None,
        };
        let ctrl = GuiController::spawn(opts, Box::new(|| {}));
        Self { dir, ctrl }
    }

    fn snapshot(&self) -> UiSnapshot {
        self.ctrl.snapshot()
    }

    fn wait_until(
        &self,
        what: &str,
        timeout: Duration,
        mut pred: impl FnMut(&UiSnapshot) -> bool,
    ) -> UiSnapshot {
        let deadline = Instant::now() + timeout;
        loop {
            let snap = self.snapshot();
            if pred(&snap) {
                return snap;
            }
            if Instant::now() >= deadline {
                panic!(
                    "Timeout en attendant : {what}\nlogs récents:\n{}",
                    snap.logs
                        .iter()
                        .rev()
                        .take(12)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join("\n")
                );
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn wait_ready(&self) {
        self.wait_until("démarrage du worker", Duration::from_secs(20), |s| {
            s.logs
                .iter()
                .any(|l| l.contains("Surveillance passive") || l.contains("zone de notification"))
        });
    }

    /// Notifications dont la séquence est strictement supérieure à `after_seq`.
    fn notices_since(snap: &UiSnapshot, after_seq: u64) -> Vec<UiNotice> {
        snap.notices
            .iter()
            .filter(|n| n.seq > after_seq)
            .cloned()
            .collect()
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.ctrl.shutdown();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn disk_load_shows_rules_and_empty_selection_is_reported() {
    let h = Harness::new("disk", |_| {});
    h.wait_ready();

    let seq0 = h.snapshot().notification_seq;
    h.ctrl.send(WorkerCommand::LoadDiskEntries);
    let snap = h.wait_until("chargement des règles disque", Duration::from_secs(30), |s| {
        s.disk_loaded && !s.disk_busy
    });
    assert_eq!(snap.disk_version, 1, "la version disque doit être incrémentée");
    assert!(
        !snap.disk_entries.is_empty(),
        "les règles Winapp2/Winsys du dépôt doivent être chargées"
    );
    let notices = Harness::notices_since(&snap, seq0);
    let load_notice = notices
        .iter()
        .find(|n| n.title == "DFWOptimizer — Nettoyeur disque")
        .expect("notification de fin de chargement attendue");
    assert_eq!(load_notice.tone, NoticeTone::Success);
    assert!(load_notice.body.contains("règle(s) détectée(s)"), "corps: {}", load_notice.body);

    // Tout décocher puis lancer analyse et nettoyage : avertissement clair, pas de blocage.
    h.ctrl.send(WorkerCommand::DeselectAllDiskEntries);
    let snap = h.wait_until("décochage global", Duration::from_secs(10), |s| {
        s.disk_version >= 2 && s.disk_entries.iter().all(|e| !e.selected)
    });

    let seq2 = snap.notification_seq;
    h.ctrl.send(WorkerCommand::ScanDiskNow);
    let snap = h.wait_until("analyse sans sélection", Duration::from_secs(10), |s| {
        !s.disk_busy
            && Harness::notices_since(s, seq2)
                .iter()
                .any(|n| n.title == "DFWOptimizer — Analyse disque" && n.tone == NoticeTone::Warning)
    });
    assert!(snap.disk_entries.iter().all(|e| !e.selected));
    let scan_notices = Harness::notices_since(&snap, seq2);
    assert!(
        scan_notices.iter().any(|n| n.tone == NoticeTone::Info && n.body.contains("en cours")),
        "notification de début d'analyse attendue: {scan_notices:?}"
    );

    let seq3 = snap.notification_seq;
    h.ctrl.send(WorkerCommand::CleanDiskNow);
    let snap = h.wait_until("nettoyage sans sélection", Duration::from_secs(10), |s| {
        !s.disk_busy
            && Harness::notices_since(s, seq3)
                .iter()
                .any(|n| n.title == "DFWOptimizer — Nettoyage disque" && n.tone == NoticeTone::Warning)
    });
    let clean_notices = Harness::notices_since(&snap, seq3);
    assert!(
        clean_notices.iter().any(|n| n.tone == NoticeTone::Info && n.body.contains("en cours")),
        "notification de début de nettoyage attendue: {clean_notices:?}"
    );
}

#[test]
fn manual_memory_clean_notifies_even_when_auto_notifications_are_disabled() {
    let h = Harness::new("ram", |cfg| {
        cfg.memory_cleaner.show_notifications = false;
    });
    h.wait_ready();
    assert!(!h.snapshot().config.memory_cleaner.show_notifications);

    let seq0 = h.snapshot().notification_seq;
    h.ctrl.send(WorkerCommand::CleanMemoryNow("test manuel".to_string()));
    let snap = h.wait_until("nettoyage RAM manuel", Duration::from_secs(30), |s| {
        !s.memory_clean_in_progress
            && s.notices.iter().filter(|n| n.seq > seq0).count() >= 2
    });
    let notices = Harness::notices_since(&snap, seq0);
    assert_eq!(notices[0].tone, NoticeTone::Info, "début: {:?}", notices[0]);
    assert_eq!(notices[0].title, "DFWOptimizer — Nettoyage RAM");
    assert!(notices[0].body.contains("en cours"));
    let last = notices.last().unwrap();
    assert!(
        matches!(last.tone, NoticeTone::Success | NoticeTone::Error),
        "fin: {last:?}"
    );
    assert!(
        last.title == "DFWOptimizer — RAM nettoyée" || last.title == "DFWOptimizer — Nettoyage RAM",
        "titre fin: {}",
        last.title
    );
    assert!(!last.body.is_empty());
    assert_eq!(last.seq, snap.notification_seq);
}

#[test]
fn dry_run_and_restore_without_state_report_back_to_user() {
    let h = Harness::new("dryrun", |cfg| {
        cfg.memory_cleaner.show_notifications = false;
    });
    h.wait_ready();

    let seq0 = h.snapshot().notification_seq;
    h.ctrl.send(WorkerCommand::RunDryRun);
    let snap = h.wait_until("simulation", Duration::from_secs(15), |s| {
        Harness::notices_since(s, seq0)
            .iter()
            .any(|n| n.title == "DFWOptimizer — Simulation")
    });
    let sim = Harness::notices_since(&snap, seq0)
        .into_iter()
        .find(|n| n.title == "DFWOptimizer — Simulation")
        .unwrap();
    assert_eq!(sim.tone, NoticeTone::Info);
    assert!(sim.body.contains("journal"));

    let seq1 = snap.notification_seq;
    h.ctrl.send(WorkerCommand::RestoreNow);
    let snap = h.wait_until("restauration sans état", Duration::from_secs(15), |s| {
        Harness::notices_since(s, seq1)
            .iter()
            .any(|n| n.title == "DFWOptimizer — Restauration")
    });
    let restore = Harness::notices_since(&snap, seq1)
        .into_iter()
        .find(|n| n.title == "DFWOptimizer — Restauration")
        .unwrap();
    assert_eq!(restore.tone, NoticeTone::Info);
    assert!(restore.body.contains("aucun état actif"), "corps: {}", restore.body);
    assert!(!snap.active);
    assert!(!std::path::Path::new(&h.dir.join("state.json")).exists());
}

#[test]
fn shutdown_command_stops_worker_quickly() {
    let mut h = Harness::new("shutdown", |_| {});
    h.wait_ready();
    let start = Instant::now();
    h.ctrl.shutdown();
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "l'arrêt du worker a pris {:?}",
        start.elapsed()
    );
    // Le worker ne doit plus répondre après l'arrêt (canal déconnecté).
    h.ctrl.send(WorkerCommand::LoadDiskEntries);
    std::thread::sleep(Duration::from_millis(300));
    assert!(!h.snapshot().disk_busy && !h.snapshot().disk_loaded);
}

#[test]
fn new_features_gamer_check_stk_test_relaunch_and_config_export_import() {
    let h = Harness::new("new_features", |cfg| {
        cfg.whitelist_processes.push("brave.exe".to_string());
    });
    h.wait_ready();

    // 1. Diagnostic Gamer (lecture seule)
    let seq0 = h.snapshot().notification_seq;
    h.ctrl.send(WorkerCommand::RunGamerDiagnostics);
    let snap = h.wait_until("diagnostic gamer", Duration::from_secs(20), |s| {
        !s.gamer_busy && s.gamer_report.is_some()
    });
    let rep = snap.gamer_report.as_ref().unwrap();
    assert!(!rep.items.is_empty());
    assert!(rep.score <= 100);
    assert!(rep.items.iter().all(|i| i.category != "Apps"));
    assert!(Harness::notices_since(&snap, seq0)
        .iter()
        .any(|n| n.title == "Diagnostic Gamer" || n.title == "Gaming Diagnostics"));

    // 2. Armer tous les STK (skip vocal / overlays + respect whitelist)
    let seq1 = snap.notification_seq;
    h.ctrl.send(WorkerCommand::ArmAllStk {
        skip_voice_and_overlays: true,
    });
    let snap = h.wait_until("armement STK", Duration::from_secs(10), |s| {
        Harness::notices_since(s, seq1)
            .iter()
            .any(|n| n.title == "DFWOptimizer — STK armés")
    });
    assert!(snap
        .config
        .kill_processes
        .iter()
        .any(|r| r.name == "RustDesk.exe" && r.enabled));
    assert!(!snap
        .config
        .kill_processes
        .iter()
        .any(|r| r.name.eq_ignore_ascii_case("SearchIndexer.exe")));
    assert!(!snap
        .config
        .kill_processes
        .iter()
        .find(|r| r.name == "Discord.exe")
        .map(|r| r.enabled)
        .unwrap_or(false));
    assert!(!snap
        .config
        .kill_processes
        .iter()
        .find(|r| r.name == "brave.exe")
        .map(|r| r.enabled)
        .unwrap_or(false));

    // 3. Test relance sur helper CLI (refusé proprement avec toast + journal)
    let seq2 = snap.notification_seq;
    h.ctrl.send(WorkerCommand::TestRelaunch("python.exe".to_string()));
    let snap = h.wait_until("test relance", Duration::from_secs(10), |s| {
        Harness::notices_since(s, seq2)
            .iter()
            .any(|n| n.title == "Test relance — python.exe")
    });
    let test_notice = Harness::notices_since(&snap, seq2)
        .into_iter()
        .find(|n| n.title == "Test relance — python.exe")
        .unwrap();
    assert_eq!(test_notice.tone, NoticeTone::Warning);
    assert!(snap.logs.iter().any(|l| l.contains("[TEST RELANCE]")));

    // 4. Export / Import config.json (valide + invalide)
    let export_path = h.dir.join("exported_config.json");
    let seq3 = snap.notification_seq;
    h.ctrl
        .send(WorkerCommand::ExportConfigToPath(export_path.clone()));
    let snap = h.wait_until("export config", Duration::from_secs(10), |s| {
        Harness::notices_since(s, seq3)
            .iter()
            .any(|n| n.title == "DFWOptimizer — Export config" && n.tone == NoticeTone::Success)
    });
    assert!(export_path.exists());

    // Import invalide : doit échouer sans altérer la config active
    let bad_path = h.dir.join("bad_config.json");
    std::fs::write(&bad_path, b"{ not valid json").unwrap();
    let seq4 = snap.notification_seq;
    h.ctrl.send(WorkerCommand::ImportConfigFromPath(bad_path));
    let snap = h.wait_until("import invalide", Duration::from_secs(10), |s| {
        Harness::notices_since(s, seq4)
            .iter()
            .any(|n| n.title == "DFWOptimizer — Import invalide" && n.tone == NoticeTone::Error)
    });
    assert!(snap
        .config
        .kill_processes
        .iter()
        .any(|r| r.name == "RustDesk.exe" && r.enabled));
    assert!(!snap
        .config
        .kill_processes
        .iter()
        .any(|r| r.name.eq_ignore_ascii_case("SearchIndexer.exe")));

    // Import valide : doit remplacer la config proprement
    let seq5 = snap.notification_seq;
    h.ctrl.send(WorkerCommand::ImportConfigFromPath(export_path));
    let _snap = h.wait_until("import valide", Duration::from_secs(10), |s| {
        Harness::notices_since(s, seq5)
            .iter()
            .any(|n| n.title == "DFWOptimizer — Import config" && n.tone == NoticeTone::Success)
    });
}

#[test]
fn language_minimize_to_tray_game_kill_scan_and_manual_gamer_fix_rejection() {
    let h = Harness::new("bilingual_and_games", |_| {});
    h.wait_ready();

    // 1. Langue EN + minimisation auto dans le tray
    h.ctrl.send(WorkerCommand::SetLanguage(Lang::En));
    h.ctrl.send(WorkerCommand::ToggleMinimizeToTrayOnGameMode);
    let _snap = h.wait_until("settings updated", Duration::from_secs(10), |s| {
        s.config.language == Lang::En && s.config.minimize_to_tray_on_game_mode
    });

    // 2. Règle per-game "fermer pour ce jeu" vs whitelist
    h.ctrl.send(WorkerCommand::AddGameWhitelist {
        game: "test-game.exe".to_string(),
        process: "dfw-audio.exe".to_string(),
    });
    let _snap = h.wait_until("game wl added", Duration::from_secs(10), |s| {
        s.config
            .game_whitelists
            .iter()
            .any(|g| g.game == "test-game.exe" && g.processes.iter().any(|p| p == "dfw-audio.exe"))
    });
    h.ctrl.send(WorkerCommand::AddGameKill {
        game: "test-game.exe".to_string(),
        process: "dfw-audio.exe".to_string(),
    });
    let _snap = h.wait_until("game kill overrides game wl", Duration::from_secs(10), |s| {
        let wl_cleared = s
            .config
            .game_whitelists
            .iter()
            .find(|g| g.game == "test-game.exe")
            .map(|g| g.processes.is_empty())
            .unwrap_or(true);
        let kill_added = s
            .config
            .game_profiles
            .iter()
            .any(|p| p.game == "test-game.exe" && p.extra_kill_processes.iter().any(|x| x == "dfw-audio.exe"));
        wl_cleared && kill_added
    });
    h.ctrl.send(WorkerCommand::RemoveGameKill {
        game: "test-game.exe".to_string(),
        process: "dfw-audio.exe".to_string(),
    });
    let snap = h.wait_until("game kill removed", Duration::from_secs(10), |s| {
        s.config
            .game_profiles
            .iter()
            .all(|p| p.game != "test-game.exe" || p.extra_kill_processes.is_empty())
    });

    // 3. Scan de la bibliothèque de jeux installés (sans panic ni blocage)
    h.ctrl.send(WorkerCommand::ScanInstalledGames);
    let snap = h.wait_until("games scan finished", Duration::from_secs(30), |s| {
        !s.games_scanning && s.notification_seq >= snap.notification_seq
    });
    let _ = snap.installed_games.len();

    // 4. Correctif Diagnostic Gamer manuel (hvci) : refusé proprement sans toucher à l'OS
    let seq_fix = snap.notification_seq;
    h.ctrl
        .send(WorkerCommand::ApplyGamerCheckFix("hvci".to_string()));
    let _snap = h.wait_until("hvci fix rejected safely", Duration::from_secs(15), |s| {
        Harness::notices_since(s, seq_fix)
            .iter()
            .any(|n| n.tone == NoticeTone::Warning)
    });
}

#[test]
fn partial_restore_deactivates_ui_and_dismiss_clears_state() {
    let h = Harness::new("partial_restore_ui", |_| {});
    h.wait_ready();

    let st = dfw_optimizer::state::SessionState {
        created_at_unix: 100,
        updated_at_unix: 100,
        reason: "test partial".to_string(),
        stopped_services: Vec::new(),
        original_power_plan_guid: None,
        relaunch_processes: vec![dfw_optimizer::state::RelaunchEntry {
            name: "MissingTestApp.exe".to_string(),
            executable_path: r"Z:\nonexistent_dfw_test_xyz\missing.exe".to_string(),
            aumid: None,
            args: Vec::new(),
        }],
        network_rollback: None,
        snapshot: Some(dfw_optimizer::state::SessionSnapshot::default()),
    };
    let state_path = h.dir.join("state.json");
    dfw_optimizer::state::save_atomic(&state_path, &st).unwrap();

    let seq0 = h.snapshot().notification_seq;
    h.ctrl.send(WorkerCommand::RestoreNow);
    let snap = h.wait_until("partial restore reported", Duration::from_secs(15), |s| {
        !s.pending_restore_failures.is_empty()
            && Harness::notices_since(s, seq0)
                .iter()
                .any(|n| n.title == "DFWOptimizer — Restauration partielle")
    });
    assert!(!snap.active, "Game Mode must be inactive after restore");
    assert!(snap.active_snapshot.is_none());
    assert!(snap.baseline_ram_used_mb.is_none());
    assert!(state_path.exists());

    h.ctrl.send(WorkerCommand::DismissPendingRestore);
    let snap = h.wait_until("pending restore dismissed", Duration::from_secs(10), |s| {
        s.pending_restore_failures.is_empty()
    });
    assert!(!snap.active);
    assert!(!state_path.exists(), "DismissPendingRestore must remove state.json");
}

#[test]
fn start_with_windows_defaults_true_and_toggles_cleanly() {
    let h = Harness::new("start_with_windows", |_| {});
    h.wait_ready();

    assert!(h.snapshot().config.start_with_windows);

    h.ctrl.send(WorkerCommand::ToggleStartWithWindows);
    let _snap = h.wait_until("start_with_windows disabled", Duration::from_secs(10), |s| {
        !s.config.start_with_windows
    });
    let (disk_cfg, _) = Config::load_from_path(&h.dir.join("config.json")).unwrap();
    assert!(!disk_cfg.start_with_windows);

    h.ctrl.send(WorkerCommand::ToggleStartWithWindows);
    let _snap = h.wait_until("start_with_windows re-enabled", Duration::from_secs(10), |s| {
        s.config.start_with_windows
    });
    let (disk_cfg, _) = Config::load_from_path(&h.dir.join("config.json")).unwrap();
    assert!(disk_cfg.start_with_windows);
}

#[test]
fn opti_preview_apply_auto_configure_and_onboarding_completed() {
    let h = Harness::new("opti_auto_config", |_| {});
    h.wait_ready();

    assert!(!h.snapshot().config.onboarding_completed);

    // 1. PreviewAutoConfigure
    h.ctrl.send(WorkerCommand::PreviewAutoConfigure);
    let snap = h.wait_until("opti preview ready", Duration::from_secs(20), |s| {
        s.auto_config_plan.is_some()
    });
    let plan = snap.auto_config_plan.as_ref().unwrap();
    for expected in ["Discord", "Spotify", "Blitz.gg", "Overwolf", "Valorant Tracker"] {
        assert!(
            plan.preserved_companions
                .iter()
                .any(|c| c.display_name == expected),
            "Compagnon protégé attendu : {expected}"
        );
    }

    // 2. ApplyAutoConfigure with injected companion apps -> double guard must protect them
    let seq0 = snap.notification_seq;
    h.ctrl.send(WorkerCommand::ApplyAutoConfigure(
        dfw_optimizer::auto_config::AutoConfigureRequest {
            selected_apps: vec![
                "Discord.exe".to_string(),
                "Spotify.exe".to_string(),
                "Blitz.exe".to_string(),
                "Overwolf.exe".to_string(),
                "Valorant Tracker.exe".to_string(),
                "RustDesk.exe".to_string(),
            ],
            selected_services: vec!["DiagTrack".to_string(), "UsoSvc".to_string()],
            apply_recommended_settings: true,
        },
    ));
    let snap = h.wait_until("opti apply finished", Duration::from_secs(20), |s| {
        s.last_auto_config_summary.is_some()
            && Harness::notices_since(s, seq0)
                .iter()
                .any(|n| n.title.starts_with("Opti —"))
    });
    for protected in ["discord", "spotify", "blitz", "overwolf", "valoranttracker"] {
        assert!(
            !snap.config.kill_processes.iter().any(|r| {
                dfw_optimizer::safety::normalize_process_name(&r.name) == protected && r.enabled
            }),
            "{protected} ne doit jamais être armée par ApplyAutoConfigure"
        );
    }
    assert!(snap
        .config
        .kill_processes
        .iter()
        .any(|r| r.name == "RustDesk.exe" && r.enabled));
    assert!(snap
        .config
        .stop_services
        .iter()
        .any(|s| s.name == "UsoSvc" && s.enabled));
    assert!(snap.config.minimize_to_tray_on_game_mode);

    // 3. SetOnboardingCompleted(true) persists to disk
    h.ctrl.send(WorkerCommand::SetOnboardingCompleted(true));
    let _snap = h.wait_until("onboarding persisted", Duration::from_secs(10), |s| {
        s.config.onboarding_completed
    });
    let (disk_cfg, _) = Config::load_from_path(&h.dir.join("config.json")).unwrap();
    assert!(disk_cfg.onboarding_completed);
}

#[test]
fn opti_presets_services_and_protect_companions_commands_work() {
    let h = Harness::new("opti_presets_and_companions", |_| {});
    h.wait_ready();

    // 1. ApplyOptiPreset(Soft) : arme les utilitaires légers sans fermer chrome/brave ni compagnons
    let seq0 = h.snapshot().notification_seq;
    h.ctrl
        .send(WorkerCommand::ApplyOptiPreset(dfw_optimizer::auto_config::OptiPreset::Soft));
    let snap = h.wait_until("soft preset applied", Duration::from_secs(20), |s| {
        Harness::notices_since(s, seq0)
            .iter()
            .any(|n| n.title.starts_with("Opti —") && n.tone == NoticeTone::Success)
    });
    for protected in ["discord", "spotify", "blitz", "overwolf", "valoranttracker"] {
        assert!(
            !snap.config.kill_processes.iter().any(|r| {
                dfw_optimizer::safety::normalize_process_name(&r.name) == protected && r.enabled
            }),
            "{protected} ne doit jamais être armée par Soft"
        );
    }
    assert!(
        !snap.config.kill_processes.iter().any(|r| {
            let n = dfw_optimizer::safety::normalize_process_name(&r.name);
            (n == "chrome" || n == "brave") && r.enabled
        }),
        "Soft ne doit pas activer la fermeture des navigateurs"
    );

    // 2. ApplyOptiPreset(Competitive) : active network on game start & tray, protège compagnons et Spooler
    let seq1 = snap.notification_seq;
    h.ctrl.send(WorkerCommand::ApplyOptiPreset(
        dfw_optimizer::auto_config::OptiPreset::Competitive,
    ));
    let snap = h.wait_until("competitive preset applied", Duration::from_secs(20), |s| {
        Harness::notices_since(s, seq1)
            .iter()
            .any(|n| n.title.starts_with("Opti —") && n.tone == NoticeTone::Success)
    });
    assert!(snap.config.network.optimize_on_game_start);
    assert!(snap.config.minimize_to_tray_on_game_mode);
    assert!(!snap
        .config
        .stop_services
        .iter()
        .any(|svc| svc.name.eq_ignore_ascii_case("Spooler") && svc.enabled));

    // 3. ArmRecommendedServices
    let seq2 = snap.notification_seq;
    h.ctrl.send(WorkerCommand::ArmRecommendedServices);
    let snap = h.wait_until("recommended services armed", Duration::from_secs(20), |s| {
        Harness::notices_since(s, seq2)
            .iter()
            .any(|n| n.title.starts_with("Opti —") && n.tone == NoticeTone::Success)
    });
    assert!(snap.config.stop_services.iter().any(|s| s.enabled));

    // 4. ProtectCompanionsForGame
    let seq3 = snap.notification_seq;
    h.ctrl.send(WorkerCommand::ProtectCompanionsForGame(
        "VALORANT-Win64-Shipping.exe".to_string(),
    ));
    let snap = h.wait_until("companions protected for game", Duration::from_secs(20), |s| {
        Harness::notices_since(s, seq3)
            .iter()
            .any(|n| n.title.starts_with("Opti —") && n.tone == NoticeTone::Success)
    });
    let gw = snap
        .config
        .game_whitelists
        .iter()
        .find(|e| e.game.eq_ignore_ascii_case("VALORANT-Win64-Shipping.exe"))
        .expect("whitelist VALORANT créée");
    assert!(!gw.processes.is_empty());

    // Vérifier persistance disque
    let (disk_cfg, _) = Config::load_from_path(&h.dir.join("config.json")).unwrap();
    assert!(disk_cfg.network.optimize_on_game_start);
    assert!(disk_cfg
        .game_whitelists
        .iter()
        .any(|e| e.game.eq_ignore_ascii_case("VALORANT-Win64-Shipping.exe")));
}
