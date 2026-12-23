use clap::Parser;
use gamemode_rs::analyzer::{self, ProcessAnalyzer};
use gamemode_rs::cli::{Cli, Mode};
use gamemode_rs::config::{self, Config};
use gamemode_rs::detect::{self, DebounceAction, DebounceMachine};
use gamemode_rs::metrics;
use gamemode_rs::optimizer::{self, WindowsSystemRestorer};
use gamemode_rs::state;
use gamemode_rs::win_utils;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

fn main() {
    if let Err(err) = run() {
        eprintln!("[ERREUR] {err}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let cli = Cli::parse();
    if cli.hidden {
        win_utils::hide_console_window();
    }
    let config_path = cli.config_path();
    let state_path = cli.state_path();

    let shutdown = Arc::new(AtomicBool::new(false));
    {
        let flag = Arc::clone(&shutdown);
        ctrlc::set_handler(move || {
            flag.store(true, Ordering::SeqCst);
        })
        .map_err(|e| format!("Impossible d'installer le gestionnaire Ctrl+C : {e}"))?;
    }

    match cli.resolved_mode() {
        Mode::InitConfig => {
            config::init_config_file(&config_path, cli.force)?;
            println!("Configuration générée : {}", config_path.display());
            Ok(())
        }
        Mode::Status => run_status(&config_path, &state_path),
        Mode::Analyze => run_analyze(&config_path),
        Mode::Restore => run_restore(&state_path, cli.verbose),
        Mode::On => run_on(&config_path, &state_path, cli.dry_run, cli.verbose),
        Mode::Watch => run_watch(&config_path, &state_path, cli.dry_run, cli.verbose, &shutdown),
    }
}

fn run_analyze(config_path: &Path) -> Result<(), String> {
    let config = Config::load_from_path(config_path)
        .map(|(cfg, _)| cfg)
        .unwrap_or_default();
    let mut analyzer = ProcessAnalyzer::new();
    thread::sleep(Duration::from_millis(600));
    let apps = analyzer.sample(&config);
    print!("{}", analyzer::format_analysis_table(&apps, 25));
    Ok(())
}

fn run_status(config_path: &Path, state_path: &Path) -> Result<(), String> {
    let elevated = win_utils::is_elevated();
    let watch_processes = Config::load_from_path(config_path)
        .map(|(cfg, _)| cfg.watch_processes)
        .unwrap_or_else(|_| vec!["VALORANT-Win64-Shipping.exe".to_string()]);
    let detection = detect::detect_game(&watch_processes);
    let active_state = state::load(state_path)?;

    println!("=== État gamemode-rs ===");
    println!(
        "Élévation administrateur : {}",
        if elevated { "oui" } else { "non" }
    );
    println!("Config : {}", config_path.display());
    println!("Jeu détecté : {}", detection.describe());
    match active_state {
        Some(s) => println!(
            "state.json actif : oui (raison: '{}', {} service(s), plan d'alim: {}, {} relance(s))",
            s.reason,
            s.stopped_services.len(),
            s.original_power_plan_guid.as_deref().unwrap_or("aucun"),
            s.relaunch_processes.len()
        ),
        None => println!("state.json actif : non"),
    }

    let snapshot = metrics::capture_metrics();
    metrics::print_single_snapshot(&snapshot);
    Ok(())
}

fn run_restore(state_path: &Path, verbose: bool) -> Result<(), String> {
    let restorer = WindowsSystemRestorer;
    match state::restore_from_state(state_path, &restorer, verbose)? {
        Some(report) => {
            report.print_summary();
            let after = metrics::capture_metrics();
            metrics::print_single_snapshot(&after);
            if !report.failures.is_empty() {
                return Err(format!(
                    "{} élément(s) n'ont pas pu être restaurés.",
                    report.failures.len()
                ));
            }
            Ok(())
        }
        None => {
            println!("Aucun state.json actif à restaurer ({}).", state_path.display());
            Ok(())
        }
    }
}

fn run_on(
    config_path: &Path,
    state_path: &Path,
    dry_run: bool,
    verbose: bool,
) -> Result<(), String> {
    let (config, report) = Config::load_from_path(config_path)?;
    report.print_warnings();

    if dry_run {
        let sim = optimizer::simulate_dry_run(&config, verbose);
        sim.print();
        let snapshot = metrics::capture_metrics();
        metrics::print_single_snapshot(&snapshot);
        return Ok(());
    }

    if state_path.exists() {
        eprintln!(
            "[AVERTISSEMENT] Un state.json actif existe déjà ({}). Restauration préalable recommandée (--restore).",
            state_path.display()
        );
    }

    println!("Mesure initiale avant activation...");
    let before = metrics::capture_metrics();
    let summary = optimizer::apply_optimization(&config, state_path, "manuel (--on)", verbose)?;
    let after = metrics::capture_metrics();
    metrics::print_comparison_table(
        &before,
        &after,
        &summary.counts,
        summary.power_plan_summary.as_deref(),
    );
    Ok(())
}

fn sleep_interruptible(duration: Duration, shutdown: &AtomicBool) {
    let step = Duration::from_millis(200);
    let deadline = Instant::now() + duration;
    while !shutdown.load(Ordering::SeqCst) {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let remaining = deadline.saturating_duration_since(now);
        thread::sleep(remaining.min(step));
    }
}

fn run_watch(
    config_path: &Path,
    state_path: &Path,
    dry_run: bool,
    verbose: bool,
    shutdown: &AtomicBool,
) -> Result<(), String> {
    let (config, report) = Config::load_from_path(config_path)?;
    report.print_warnings();

    let restorer = WindowsSystemRestorer;
    if state_path.exists() {
        if dry_run {
            println!(
                "[DRY-RUN] state.json orphelin détecté ({}) : serait restauré au démarrage.",
                state_path.display()
            );
        } else {
            println!(
                "[RECUPERATION] state.json orphelin détecté ({}) : restauration préalable...",
                state_path.display()
            );
            if let Some(restore_report) =
                state::restore_from_state(state_path, &restorer, verbose)?
            {
                restore_report.print_summary();
            }
        }
    }

    if !win_utils::is_elevated() {
        eprintln!(
            "[AVERTISSEMENT] Lancé sans privilèges administrateur : seuls les processus user-space seront gérés (services et plan d'alimentation ignorés)."
        );
    }

    println!(
        "gamemode-rs en surveillance passive{} (intervalle: {}s, start_delay: {}s, stop_grace: {}s). Ctrl+C pour quitter.",
        if dry_run { " [DRY-RUN]" } else { "" },
        config.poll_interval_secs,
        config.start_delay_secs,
        config.stop_grace_secs
    );

    let mut debounce = DebounceMachine::new(config.start_delay_secs, config.stop_grace_secs);
    let poll_interval = Duration::from_secs(config.poll_interval_secs);

    while !shutdown.load(Ordering::SeqCst) {
        let snapshot = detect::detect_game(&config.watch_processes);
        let signal = if snapshot.is_detected() {
            Some(snapshot)
        } else {
            None
        };

        if verbose {
            let desc = signal
                .as_ref()
                .map(|s| s.describe())
                .unwrap_or_else(|| "aucun jeu".to_string());
            println!("[VERBOSE] État={} | Détection={desc}", debounce.state_label());
        }

        match debounce.update(signal, Instant::now()) {
            DebounceAction::None => {}
            DebounceAction::Activate(sig) => {
                let reason = sig.describe();
                println!("\n[ACTIVATION] Jeu détecté : {reason}");
                if dry_run {
                    let sim = optimizer::simulate_dry_run(&config, verbose);
                    sim.print();
                } else {
                    let before = metrics::capture_metrics();
                    match optimizer::apply_optimization(&config, state_path, &reason, verbose) {
                        Ok(summary) => {
                            let after = metrics::capture_metrics();
                            metrics::print_comparison_table(
                                &before,
                                &after,
                                &summary.counts,
                                summary.power_plan_summary.as_deref(),
                            );
                        }
                        Err(e) => eprintln!("[ERREUR] Activation incomplète : {e}"),
                    }
                }
            }
            DebounceAction::Deactivate(sig) => {
                println!("\n[FIN DE SESSION] Jeu fermé : {}", sig.describe());
                if dry_run {
                    println!("[DRY-RUN] Restauration simulée (services, plan d'alimentation, relances).");
                } else {
                    match state::restore_from_state(state_path, &restorer, verbose) {
                        Ok(Some(restore_report)) => {
                            restore_report.print_summary();
                            let after = metrics::capture_metrics();
                            metrics::print_single_snapshot(&after);
                        }
                        Ok(None) => println!("[RESTAURATION] Aucune action à restaurer."),
                        Err(e) => eprintln!("[ERREUR] Restauration : {e}"),
                    }
                }
            }
        }

        sleep_interruptible(poll_interval, shutdown);
    }

    println!("\n[ARRET] Signal d'arrêt reçu (Ctrl+C).");
    if !dry_run && (debounce.is_active() || state_path.exists()) {
        println!("[ARRET] Restauration de l'état système avant fermeture...");
        if let Some(restore_report) = state::restore_from_state(state_path, &restorer, verbose)? {
            restore_report.print_summary();
        }
    }

    Ok(())
}
