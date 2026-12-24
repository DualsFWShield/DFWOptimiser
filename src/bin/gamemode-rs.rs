use clap::Parser;
use gamemode_rs::analyzer::{self, ProcessAnalyzer};
use gamemode_rs::cli::{Cli, Mode};
use gamemode_rs::config::{self, Config};
use gamemode_rs::detect::{self, DebounceAction, DebounceMachine};
use gamemode_rs::disk_cleaner;
use gamemode_rs::memory_cleaner::{self, MemoryAreasConfig};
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
        Mode::CleanMemory => run_clean_memory(&config_path, cli.areas.as_deref()),
        Mode::ScanDisk => run_disk_cleaner(
            &config_path,
            false,
            cli.dry_run,
            cli.category.as_deref(),
            &shutdown,
        ),
        Mode::CleanDisk => run_disk_cleaner(
            &config_path,
            true,
            cli.dry_run,
            cli.category.as_deref(),
            &shutdown,
        ),
        Mode::Restore => run_restore(&state_path, cli.verbose),
        Mode::On => run_on(&config_path, &state_path, cli.dry_run, cli.verbose),
        Mode::Watch => run_watch(&config_path, &state_path, cli.dry_run, cli.verbose, &shutdown),
    }
}

fn run_clean_memory(config_path: &Path, areas_arg: Option<&str>) -> Result<(), String> {
    let config = Config::load_from_path(config_path)
        .map(|(cfg, _)| cfg)
        .unwrap_or_default();
    let areas = match areas_arg {
        Some(spec) => MemoryAreasConfig::from_cli_spec(spec)?,
        None => config.memory_cleaner.areas.clone(),
    };
    let report = memory_cleaner::clean_memory(&areas, &config, false, "manuel (--clean-memory)");
    print!("{}", report.format_cli_report());
    if !win_utils::is_elevated() {
        return Err("Droits administrateur requis pour nettoyer la mémoire Windows.".to_string());
    }
    Ok(())
}

fn run_disk_cleaner(
    config_path: &Path,
    clean: bool,
    dry_run: bool,
    category_filter: Option<&str>,
    shutdown: &AtomicBool,
) -> Result<(), String> {
    let config = Config::load_from_path(config_path)
        .map(|(cfg, _)| cfg)
        .unwrap_or_default();
    let elevated = win_utils::is_elevated();
    let t0 = Instant::now();
    let db = disk_cleaner::load_installed_entries(&config.disk_cleaner, elevated);
    println!(
        "Base disque chargée en {:.2}s : {} ({} règle(s) installée(s) / {})",
        t0.elapsed().as_secs_f64(),
        db.source_summary,
        db.entries.len(),
        db.total_rules_parsed
    );

    let filter_lower = category_filter.map(|c| c.trim().to_ascii_lowercase());
    let mut found_entries = 0usize;
    let mut total_reclaimable = 0u64;
    let mut total_freed = 0u64;
    let mut total_files = 0usize;
    let mut total_regs = 0usize;

    for entry in &db.entries {
        if shutdown.load(Ordering::SeqCst) {
            println!("[ANNULÉ] Opération interrompue par l'utilisateur.");
            break;
        }
        let (cat, _) = disk_cleaner::resolve_category(entry);
        if let Some(ref f) = filter_lower {
            if !cat.to_ascii_lowercase().contains(f) {
                continue;
            }
        }
        if !config.disk_cleaner.is_selected(entry) && filter_lower.is_none() {
            continue;
        }
        let scan = disk_cleaner::analyze_entry(
            entry,
            &config.disk_cleaner.global_exclusions,
            shutdown,
        );
        if scan.total_bytes == 0 && scan.item_count() == 0 {
            continue;
        }
        found_entries += 1;
        total_reclaimable = total_reclaimable.saturating_add(scan.total_bytes);
        if clean && !dry_run {
            let outcome = disk_cleaner::clean_entry(
                &scan,
                entry,
                &config.disk_cleaner.global_exclusions,
                &config.disk_cleaner.cookie_domains_to_keep,
                shutdown,
            );
            total_freed = total_freed.saturating_add(outcome.bytes_freed);
            total_files += outcome.files_deleted;
            total_regs += outcome.registry_deleted;
            println!(
                "  [NETTOYÉ] {:<42} [{:<20}] {:>10} ({} fich., {} rég.)",
                entry.name,
                cat,
                disk_cleaner::format_bytes(outcome.bytes_freed),
                outcome.files_deleted,
                outcome.registry_deleted
            );
        } else {
            let desc = disk_cleaner::describe_entry(entry);
            println!(
                "  [TROUVÉ]  {:<42} [{:<20}] {:>10} ({} fich., {} rég.) — {}",
                entry.name,
                cat,
                disk_cleaner::format_bytes(scan.total_bytes),
                scan.files_to_delete.len(),
                scan.registry_to_delete.len(),
                desc.summary_fr
            );
        }
    }

    if clean && !dry_run {
        println!(
            "Total nettoyé : {} ({found_entries} règle(s), {total_files} élément(s), {total_regs} clé(s) rég.)",
            disk_cleaner::format_bytes(total_freed)
        );
    } else {
        println!(
            "Total récupérable : {} ({found_entries} règle(s))",
            disk_cleaner::format_bytes(total_reclaimable)
        );
    }
    Ok(())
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
    let cfg = Config::load_from_path(config_path)
        .map(|(c, _)| c)
        .unwrap_or_default();
    let detection = detect::detect_game_with_options(
        &cfg.watch_processes,
        cfg.detect_known_games,
        cfg.detect_fullscreen_d3d,
    );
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
    for note in &summary.notes {
        println!("[INFO] {note}");
    }
    if let Some(ref mc) = summary.memory_clean_report {
        println!("[RAM] {}", mc.format_compact_summary());
    }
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
    let mut last_auto_clean_interval = Instant::now();
    let mut last_auto_clean_low_ram: Option<Instant> = None;
    let mut last_in_game_standby_clean: Option<Instant> = None;
    let mut last_cleaned_game_key: Option<String> = None;

    while !shutdown.load(Ordering::SeqCst) {
        let snapshot = detect::detect_game_with_options(
            &config.watch_processes,
            config.detect_known_games,
            config.detect_fullscreen_d3d,
        );
        let current_session_key = if snapshot.is_detected() {
            Some(snapshot.session_key())
        } else {
            None
        };
        let current_desc = snapshot.describe();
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
            DebounceAction::None => {
                // Bascule rapide Jeu A -> Jeu B pendant une session déjà active
                if debounce.is_active() {
                    if let Some(ref key) = current_session_key {
                        if last_cleaned_game_key.as_deref() != Some(key.as_str()) {
                            last_cleaned_game_key = Some(key.clone());
                            if !dry_run
                                && win_utils::is_elevated()
                                && config.memory_cleaner.clean_on_game_start
                                && config.memory_cleaner.areas.any_enabled()
                            {
                                let report = memory_cleaner::clean_memory(
                                    &config.memory_cleaner.areas,
                                    &config,
                                    true,
                                    &format!("lancement jeu : {current_desc}"),
                                );
                                println!("[RAM] {}", report.format_compact_summary());
                            }
                        }
                    }
                }
            }
            DebounceAction::Activate(sig) => {
                let reason = sig.describe();
                last_cleaned_game_key = Some(sig.session_key());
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
                            for note in &summary.notes {
                                println!("[INFO] {note}");
                            }
                            if let Some(ref mc) = summary.memory_clean_report {
                                println!("[RAM] {}", mc.format_compact_summary());
                            }
                        }
                        Err(e) => eprintln!("[ERREUR] Activation incomplète : {e}"),
                    }
                }
            }
            DebounceAction::Deactivate(sig) => {
                last_cleaned_game_key = None;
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

        if !dry_run && win_utils::is_elevated() && config.memory_cleaner.areas.any_enabled() {
            let now = Instant::now();
            let in_game = debounce.is_active();
            let mem_snapshot = metrics::read_memory_snapshot();
            let free_pct = if mem_snapshot.ram_total_mb > 0 {
                (mem_snapshot.ram_free_mb as f64 / mem_snapshot.ram_total_mb as f64) * 100.0
            } else {
                100.0
            };

            // Anti-stutter léger pendant le jeu (Standby List / cache noyau, zéro OpenProcess)
            let in_game_cooldown_ok = last_in_game_standby_clean
                .map(|t| now.saturating_duration_since(t) >= Duration::from_secs(180))
                .unwrap_or(true);
            if in_game
                && config.memory_cleaner.clean_while_gaming
                && free_pct < 20.0
                && in_game_cooldown_ok
            {
                let report = memory_cleaner::clean_memory_in_game_standby(
                    &config,
                    &format!("anti-stutter en jeu (RAM libre {free_pct:.0}%)"),
                );
                println!("[RAM] {}", report.format_compact_summary());
                last_in_game_standby_clean = Some(now);
            } else {
                let interval_mins = config.memory_cleaner.auto_clean_interval_mins;
                if interval_mins > 0
                    && now.saturating_duration_since(last_auto_clean_interval)
                        >= Duration::from_secs(interval_mins as u64 * 60)
                {
                    let report = memory_cleaner::clean_memory(
                        &config.memory_cleaner.areas,
                        &config,
                        in_game,
                        "auto (intervalle)",
                    );
                    println!("[RAM] {}", report.format_compact_summary());
                    last_auto_clean_interval = now;
                } else {
                    let threshold = config.memory_cleaner.auto_clean_below_free_percent;
                    let cooldown = Duration::from_secs(
                        config.memory_cleaner.low_memory_cooldown_mins.max(1) as u64 * 60,
                    );
                    let cooldown_ok = last_auto_clean_low_ram
                        .map(|t| now.saturating_duration_since(t) >= cooldown)
                        .unwrap_or(true);
                    if threshold > 0 && cooldown_ok && free_pct < threshold as f64 {
                        let report = memory_cleaner::clean_memory(
                            &config.memory_cleaner.areas,
                            &config,
                            in_game,
                            &format!("auto (RAM libre {free_pct:.0}% < {threshold}%)"),
                        );
                        println!("[RAM] {}", report.format_compact_summary());
                        last_auto_clean_low_ram = Some(now);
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
