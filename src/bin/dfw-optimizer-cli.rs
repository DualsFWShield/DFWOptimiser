use clap::Parser;
use dfw_optimizer::analyzer::{self, ProcessAnalyzer};
use dfw_optimizer::cli::{Cli, Mode};
use dfw_optimizer::config::{self, Config};
use dfw_optimizer::detect::{self, DebounceAction, DebounceMachine};
use dfw_optimizer::disk_cleaner;
use dfw_optimizer::memory_cleaner::{self, MemoryAreasConfig};
use dfw_optimizer::metrics;
use dfw_optimizer::network::{self, DnsPreset, NetworkRoutingMode};
use dfw_optimizer::optimizer::{self, WindowsSystemRestorer};
use dfw_optimizer::state;
use dfw_optimizer::updater::{self, UpdateCheckResult};
use dfw_optimizer::win_utils;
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
        Mode::NetAnalyze => run_net_analyze(),
        Mode::NetOptimize => run_net_optimize(
            &config_path,
            &state_path,
            cli.dns.as_deref(),
            cli.route.as_deref(),
        ),
        Mode::NetRestore => run_net_restore(&state_path),
        Mode::SetRelay => run_set_relay(
            &config_path,
            cli.render_url.as_deref(),
            cli.worker_url.as_deref(),
            cli.tunnel_key.as_deref(),
        ),
        Mode::CheckUpdate => run_check_update(),
        Mode::Restore => run_restore(&state_path, cli.verbose),
        Mode::On => run_on(&config_path, &state_path, cli.dry_run, cli.verbose),
        Mode::Watch => run_watch(&config_path, &state_path, cli.dry_run, cli.verbose, &shutdown),
    }
}

fn run_check_update() -> Result<(), String> {
    println!("Version installée : {}", updater::current_display_version());
    println!("Recherche de mise à jour sur GitHub Releases...");
    match updater::check_for_updates()? {
        UpdateCheckResult::UpToDate { latest } => {
            println!(
                "À jour — dernière version : {} (SHA-256 : {}…)",
                latest.display_version,
                &latest.gui_sha256[..12.min(latest.gui_sha256.len())]
            );
        }
        UpdateCheckResult::UpdateAvailable(rel) => {
            println!(
                "Mise à jour disponible : {} ({:.2} Mo)",
                rel.display_version,
                rel.gui_size as f64 / (1024.0 * 1024.0)
            );
            if !rel.notes_summary.is_empty() {
                println!("Notes : {}", rel.notes_summary);
            }
            println!(
                "SHA-256 attendu : {}",
                rel.gui_sha256
            );
            println!("Ouvrez DFWOptimizer → Paramètres → « Installer et redémarrer » pour mettre à jour.");
        }
    }
    Ok(())
}

fn run_net_analyze() -> Result<(), String> {
    println!("Analyse réseau native (ICMP Win32, DNS, serveurs de jeu, Path MTU)...");
    let report = network::run_full_network_analysis();
    println!(
        "\n=== Diagnostic réseau : {}/100 ({}) ===",
        report.quality_score, report.quality_label_fr
    );
    match &report.links.wifi_stats {
        Some(w) if w.received > 0 => println!(
            "  Wi-Fi ({:<18}) : {:>5.1} ms moy. (min {:.0} / max {:.0} / jitter {:.1}) · perte {:.0}%",
            report.links.wifi_label, w.avg_ms, w.min_ms, w.max_ms, w.jitter_ms, w.loss_percent
        ),
        _ => println!("  Wi-Fi ({:<18}) : hors ligne / timeout", report.links.wifi_label),
    }
    match &report.links.eth_stats {
        Some(e) if e.received > 0 => println!(
            "  Eth/USB ({:<16}) : {:>5.1} ms moy. (min {:.0} / max {:.0} / jitter {:.1}) · perte {:.0}%",
            report.links.eth_label, e.avg_ms, e.min_ms, e.max_ms, e.jitter_ms, e.loss_percent
        ),
        _ => println!("  Eth/USB ({:<16}) : hors ligne / timeout", report.links.eth_label),
    }
    println!("  → {}", report.links.recommendation_fr);
    if let Some(mtu) = report.discovered_mtu {
        println!("  MTU optimal découvert   : {mtu} octets");
    }
    println!("\nDNS :");
    for s in &report.dns_results {
        if s.received > 0 {
            println!("  {:<16} ({:<15}) : {:>5.1} ms · perte {:.0}%", s.label, s.target, s.avg_ms, s.loss_percent);
        } else {
            println!("  {:<16} ({:<15}) : timeout", s.label, s.target);
        }
    }
    if let Some(best) = report.fastest_dns {
        println!("  → DNS le plus rapide : {} ({})", best.label_fr(), best.cli_key());
    }
    println!("\nServeurs de jeu :");
    for s in &report.game_servers {
        if s.received > 0 {
            println!("  {:<16} ({:<15}) : {:>5.1} ms · perte {:.0}%", s.label, s.target, s.avg_ms, s.loss_percent);
        } else {
            println!("  {:<16} ({:<15}) : timeout / ICMP filtré", s.label, s.target);
        }
    }
    Ok(())
}

fn run_net_optimize(
    config_path: &Path,
    state_path: &Path,
    dns_arg: Option<&str>,
    route_arg: Option<&str>,
) -> Result<(), String> {
    if !win_utils::is_elevated() {
        return Err("Droits administrateur requis pour --net-optimize.".to_string());
    }
    let (mut cfg, _) = Config::load_from_path(config_path)?;
    if let Some(d) = dns_arg {
        cfg.network.dns_preset = DnsPreset::from_cli_str(d)?;
    }
    if let Some(r) = route_arg {
        cfg.network.routing_mode = NetworkRoutingMode::from_cli_str(r)?;
    }
    let outcome = network::apply_network_optimization(
        &cfg.network,
        &cfg.watch_processes,
        |msg| println!("{msg}"),
        None,
    )?;
    if !outcome.rollback.is_empty() {
        network::persist_network_rollback_in_state(
            state_path,
            &outcome.rollback,
            "manuel (--net-optimize)",
        )?;
    }
    for note in outcome.notes {
        println!("{note}");
    }
    println!("État réseau sauvegardé dans '{}'. Utilisez --net-restore ou --restore pour annuler.", state_path.display());
    Ok(())
}

fn run_net_restore(state_path: &Path) -> Result<(), String> {
    if !win_utils::is_elevated() {
        return Err("Droits administrateur requis pour --net-restore.".to_string());
    }
    let mut runtime = network::NetworkRuntime::default();
    let notes = optimizer::restore_network_with_runtime(&mut runtime, state_path)?;
    for note in notes {
        println!("[RÉSEAU] {note}");
    }
    Ok(())
}

fn run_set_relay(
    config_path: &Path,
    render_url: Option<&str>,
    worker_url: Option<&str>,
    tunnel_key: Option<&str>,
) -> Result<(), String> {
    let render = render_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Paramètre --render-url requis avec --set-relay.".to_string())?;
    let key = tunnel_key
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Paramètre --tunnel-key requis avec --set-relay.".to_string())?;

    network::validate_relay_url(render)?;
    network::validate_tunnel_key(key)?;
    if let Some(w) = worker_url.map(str::trim).filter(|s| !s.is_empty()) {
        network::validate_relay_url(w)?;
        println!("Vérification Cloudflare Worker...");
        network::verify_relay_endpoint(w, key, 10_000)?;
    }
    println!("Vérification relais Render...");
    network::verify_relay_endpoint(render, key, 90_000)?;

    let encrypted = network::protect_secret_hex(key)?;
    let (mut cfg, _) = Config::load_from_path(config_path)?;
    cfg.network.relay.enabled = true;
    cfg.network.relay.render_url = render.to_string();
    cfg.network.relay.worker_url = worker_url.unwrap_or("").trim().to_string();
    cfg.network.relay.protected_key_hex = encrypted;
    cfg.save_to_path(config_path)?;
    println!("Relais AetherRoute vérifié, chiffré via DPAPI et enregistré dans '{}'.", config_path.display());
    Ok(())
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
    let selected_entries: Vec<disk_cleaner::CleanerEntry> = db
        .entries
        .into_iter()
        .filter(|entry| {
            let (cat, _) = disk_cleaner::resolve_category(entry);
            if let Some(ref f) = filter_lower {
                if !cat.to_ascii_lowercase().contains(f) {
                    return false;
                }
            }
            config.disk_cleaner.is_selected(entry) || filter_lower.is_some()
        })
        .collect();

    let scan_pairs = disk_cleaner::analyze_entries_parallel(
        &selected_entries,
        &config.disk_cleaner.global_exclusions,
        shutdown,
        |_done, _total, _name| {},
    );
    let mut scan_map: std::collections::HashMap<String, disk_cleaner::ScanResult> = scan_pairs
        .into_iter()
        .collect();

    let mut found_entries = 0usize;
    let mut total_reclaimable = 0u64;
    let mut targets: Vec<(disk_cleaner::CleanerEntry, Option<disk_cleaner::ScanResult>)> =
        Vec::new();

    for entry in selected_entries {
        let key = entry.name.to_ascii_lowercase();
        let Some(scan) = scan_map.remove(&key) else {
            continue;
        };
        if scan.total_bytes == 0 && scan.item_count() == 0 {
            continue;
        }
        found_entries += 1;
        total_reclaimable = total_reclaimable.saturating_add(scan.total_bytes);
        if clean && !dry_run {
            targets.push((entry, Some(scan)));
        } else {
            let (cat, _) = disk_cleaner::resolve_category(&entry);
            let desc = disk_cleaner::describe_entry(&entry);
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

    if shutdown.load(Ordering::SeqCst) {
        println!("[ANNULÉ] Opération interrompue par l'utilisateur.");
    }

    if clean && !dry_run {
        let (outcome, cleaned_names) = disk_cleaner::clean_entries_parallel(
            &targets,
            &config.disk_cleaner.global_exclusions,
            &config.disk_cleaner.cookie_domains_to_keep,
            shutdown,
            |_done, _total, _name| {},
        );
        let cleaned_set: std::collections::HashSet<String> = cleaned_names.into_iter().collect();
        for (entry, scan) in &targets {
            let key = entry.name.to_ascii_lowercase();
            if cleaned_set.contains(&key) {
                let (cat, _) = disk_cleaner::resolve_category(entry);
                let (files, regs, bytes) = match scan {
                    Some(s) => (
                        s.files_to_delete.len(),
                        s.registry_to_delete.len(),
                        s.total_bytes,
                    ),
                    None => (0, 0, 0),
                };
                println!(
                    "  [NETTOYÉ] {:<42} [{:<20}] {:>10} ({} fich., {} rég.)",
                    entry.name,
                    cat,
                    disk_cleaner::format_bytes(bytes),
                    files,
                    regs
                );
            }
        }
        println!(
            "Total nettoyé : {} ({found_entries} règle(s), {} élément(s), {} clé(s) rég.)",
            disk_cleaner::format_bytes(outcome.bytes_freed),
            outcome.files_deleted,
            outcome.registry_deleted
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

    println!("=== État DFWOptimizer ===");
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
    let restorer = WindowsSystemRestorer::default();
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

    let restorer = WindowsSystemRestorer::default();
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
        "DFWOptimizer en surveillance passive{} (intervalle: {}s, start_delay: {}s, stop_grace: {}s). Ctrl+C pour quitter.",
        if dry_run { " [DRY-RUN]" } else { "" },
        config.poll_interval_secs,
        config.start_delay_secs,
        config.stop_grace_secs
    );

    let mut debounce = DebounceMachine::new(config.start_delay_secs, config.stop_grace_secs);
    let mut live_sampler = metrics::LiveMetricsSampler::new();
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
                    let before = live_sampler.sample_live();
                    match optimizer::apply_optimization(&config, state_path, &reason, verbose) {
                        Ok(summary) => {
                            let after = live_sampler.sample_live();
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
                            let after = live_sampler.sample_live();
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
