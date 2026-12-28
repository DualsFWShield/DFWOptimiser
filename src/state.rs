//! Persistance atomique de `state.json` et mécanisme de rollback partiel/complet.

use crate::network::NetworkRollbackState;
use crate::win_utils;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Processus à relancer automatiquement lors de la restauration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelaunchEntry {
    pub name: String,
    pub executable_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aumid: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
}

/// Application capturée dans le snapshot exact au lancement du mode jeu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotApp {
    pub name: String,
    pub display_name: String,
    pub executable_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aumid: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(default)]
    pub had_visible_window: bool,
    #[serde(default)]
    pub pid_count: usize,
    #[serde(default)]
    pub excluded_from_relaunch: bool,
    #[serde(default)]
    pub closed: bool,
}

/// Snapshot figé de tout ce qui tournait juste avant l'activation du mode jeu.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSnapshot {
    pub captured_at_unix: u64,
    pub reason: String,
    #[serde(default)]
    pub apps: Vec<SnapshotApp>,
    #[serde(default)]
    pub services: Vec<String>,
}

/// État persistant d'une session d'optimisation active.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionState {
    pub created_at_unix: u64,
    pub updated_at_unix: u64,
    pub reason: String,
    #[serde(default)]
    pub stopped_services: Vec<String>,
    #[serde(default)]
    pub original_power_plan_guid: Option<String>,
    #[serde(default)]
    pub relaunch_processes: Vec<RelaunchEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_rollback: Option<NetworkRollbackState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<SessionSnapshot>,
}

impl SessionState {
    pub fn new(reason: impl Into<String>) -> Self {
        let now = win_utils::unix_timestamp_secs();
        Self {
            created_at_unix: now,
            updated_at_unix: now,
            reason: reason.into(),
            stopped_services: Vec::new(),
            original_power_plan_guid: None,
            relaunch_processes: Vec::new(),
            network_rollback: None,
            snapshot: None,
        }
    }

    pub fn touch(&mut self) {
        self.updated_at_unix = win_utils::unix_timestamp_secs();
    }

    pub fn is_empty(&self) -> bool {
        self.stopped_services.is_empty()
            && self.original_power_plan_guid.is_none()
            && self.relaunch_processes.is_empty()
            && self
                .network_rollback
                .as_ref()
                .map(|r| r.is_empty())
                .unwrap_or(true)
    }
}

/// Détail d'un échec lors de la restauration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreFailure {
    pub kind: &'static str,
    pub target: String,
    pub error: String,
}

/// Résumé d'une opération de restauration depuis `state.json`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RestoreReport {
    pub services_restored: usize,
    pub power_plan_restored: bool,
    pub processes_relaunched: usize,
    pub relaunched_names: Vec<String>,
    pub network_restored: bool,
    pub failures: Vec<RestoreFailure>,
    pub state_file_removed: bool,
}

impl RestoreReport {
    pub fn format_summary(&self) -> String {
        let mut lines = vec![format!(
            "[RESTAURATION] Services relancés : {}, Plan d'alimentation restauré : {}, Processus relancés : {}, Réseau restauré : {}.",
            self.services_restored,
            if self.power_plan_restored { "oui" } else { "non" },
            self.processes_relaunched,
            if self.network_restored { "oui" } else { "non" }
        )];
        if self.failures.is_empty() {
            if self.state_file_removed {
                lines.push("[RESTAURATION] État complet restauré ; state.json supprimé.".to_string());
            }
        } else {
            lines.push(format!(
                "[RESTAURATION] {} échec(s) ; les éléments restants sont conservés dans state.json :",
                self.failures.len()
            ));
            for failure in &self.failures {
                lines.push(format!(
                    "  - [{}] {} : {}",
                    failure.kind, failure.target, failure.error
                ));
            }
        }
        lines.join("\n")
    }

    pub fn print_summary(&self) {
        let text = self.format_summary();
        if self.failures.is_empty() {
            println!("{text}");
        } else {
            let mut lines = text.lines();
            if let Some(first) = lines.next() {
                println!("{first}");
            }
            for line in lines {
                eprintln!("{line}");
            }
        }
    }
}

/// Abstraction de restauration système permettant de tester le rollback sans modifier l'OS.
pub trait SystemRestorer: Sync {
    fn start_service(&self, service_name: &str) -> Result<(), String>;
    fn set_power_plan(&self, guid: &str) -> Result<(), String>;
    fn relaunch_process(&self, entry: &RelaunchEntry) -> Result<(), String>;
    fn restore_network(&self, _state: &NetworkRollbackState) -> Result<(), String> {
        Ok(())
    }

    fn start_services_batch(&self, service_names: &[String]) -> Vec<(String, Result<(), String>)> {
        service_names
            .iter()
            .map(|service| (service.clone(), self.start_service(service)))
            .collect()
    }

    fn relaunch_processes_batch(
        &self,
        entries: &[RelaunchEntry],
    ) -> Vec<(RelaunchEntry, Result<(), String>)> {
        entries
            .iter()
            .map(|entry| (entry.clone(), self.relaunch_process(entry)))
            .collect()
    }
}

fn temp_path_for(path: &Path) -> PathBuf {
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "state.json".to_string());
    let temp_name = format!("{file_name}.tmp.{}", std::process::id());
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(temp_name),
        _ => PathBuf::from(temp_name),
    }
}

/// Écrit `state.json` de manière atomique : fichier temporaire + `sync_all()` + `rename()`.
pub fn save_atomic(path: &Path, state: &SessionState) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "Impossible de créer le dossier '{}' : {e}",
                    parent.display()
                )
            })?;
        }
    }

    let json = serde_json::to_string_pretty(state)
        .map_err(|e| format!("Erreur de sérialisation de state.json : {e}"))?;
    let tmp_path = temp_path_for(path);

    let write_res = (|| -> std::io::Result<()> {
        let mut file = File::create(&tmp_path)?;
        file.write_all(json.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "Impossible d'écrire le fichier temporaire '{}' : {e}",
            tmp_path.display()
        ));
    }

    // Sous Windows, fs::rename remplace déjà un fichier existant via MoveFileExW(REPLACE_EXISTING)
    // depuis Rust 1.x sur NTFS ; on nettoie le fichier temporaire en cas d'échec.
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "Impossible de renommer '{}' vers '{}' : {e}",
            tmp_path.display(),
            path.display()
        ));
    }

    Ok(())
}

/// Charge `state.json` s'il existe.
pub fn load(path: &Path) -> Result<Option<SessionState>, String> {
    if !path.exists() {
        return Ok(None);
    }
    let content = fs::read_to_string(path)
        .map_err(|e| format!("Impossible de lire '{}' : {e}", path.display()))?;
    let state: SessionState = serde_json::from_str(&content)
        .map_err(|e| format!("JSON invalide dans '{}' : {e}", path.display()))?;
    Ok(Some(state))
}

/// Statistiques cumulées affichées sur le dashboard (« depuis le début »).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LifetimeStats {
    pub disk_bytes_freed: u64,
    pub ram_mb_freed: u64,
    pub apps_closed: u64,
}

/// Charge les statistiques cumulées (valeurs par défaut si le fichier est absent ou corrompu).
pub fn load_lifetime(path: &Path) -> LifetimeStats {
    fs::read_to_string(path)
        .ok()
        .and_then(|content| serde_json::from_str(&content).ok())
        .unwrap_or_default()
}

/// Écrit les statistiques cumulées de manière atomique (fichier temporaire + `sync_all` + `rename`).
pub fn save_lifetime_atomic(path: &Path, stats: &LifetimeStats) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "Impossible de créer le dossier '{}' : {e}",
                    parent.display()
                )
            })?;
        }
    }
    let json = serde_json::to_string_pretty(stats)
        .map_err(|e| format!("Erreur de sérialisation des statistiques : {e}"))?;
    let tmp_path = temp_path_for(path);
    let write_res = (|| -> std::io::Result<()> {
        let mut file = File::create(&tmp_path)?;
        file.write_all(json.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "Impossible d'écrire le fichier temporaire '{}' : {e}",
            tmp_path.display()
        ));
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "Impossible de renommer '{}' vers '{}' : {e}",
            tmp_path.display(),
            path.display()
        ));
    }
    Ok(())
}

/// Nombre maximal de sessions conservées dans `session_history.json`.
pub const MAX_SESSION_HISTORY: usize = 50;

/// Entrée d'historique d'une session de mode jeu terminée/restaurée.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionHistoryEntry {
    pub started_at_unix: u64,
    pub ended_at_unix: u64,
    pub duration_secs: u64,
    pub reason: String,
    pub game_name: Option<String>,
    pub profile_applied: Option<String>,
    pub ram_freed_mb: u64,
    pub apps_closed: usize,
    pub apps_relaunched: usize,
    pub services_stopped: usize,
    pub restore_failures: usize,
}

/// Charge l'historique des sessions (liste vide si absent ou invalide).
pub fn load_session_history(path: &Path) -> Vec<SessionHistoryEntry> {
    fs::read_to_string(path)
        .ok()
        .and_then(|content| serde_json::from_str(&content).ok())
        .unwrap_or_default()
}

/// Sauvegarde atomique de l'historique des sessions (plafonné à [`MAX_SESSION_HISTORY`]).
pub fn save_session_history_atomic(
    path: &Path,
    entries: &[SessionHistoryEntry],
) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "Impossible de créer le dossier '{}' : {e}",
                    parent.display()
                )
            })?;
        }
    }
    let slice = if entries.len() > MAX_SESSION_HISTORY {
        &entries[..MAX_SESSION_HISTORY]
    } else {
        entries
    };
    let json = serde_json::to_string_pretty(slice)
        .map_err(|e| format!("Erreur de sérialisation de session_history.json : {e}"))?;
    let tmp_path = temp_path_for(path);
    let write_res = (|| -> std::io::Result<()> {
        let mut file = File::create(&tmp_path)?;
        file.write_all(json.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "Impossible d'écrire le fichier temporaire '{}' : {e}",
            tmp_path.display()
        ));
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "Impossible de renommer '{}' vers '{}' : {e}",
            tmp_path.display(),
            path.display()
        ));
    }
    Ok(())
}

/// Ajoute une session en tête de l'historique (plafonné à 50) et persiste atomiquement.
pub fn append_session_history_atomic(
    path: &Path,
    entry: SessionHistoryEntry,
) -> Result<Vec<SessionHistoryEntry>, String> {
    let mut entries = load_session_history(path);
    entries.insert(0, entry);
    entries.truncate(MAX_SESSION_HISTORY);
    save_session_history_atomic(path, &entries)?;
    Ok(entries)
}

/// Supprime `session_history.json` s'il existe.
pub fn clear_session_history(path: &Path) -> Result<(), String> {
    remove_if_exists(path)
}

/// Supprime `state.json` s'il existe.
pub fn remove_if_exists(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("Impossible de supprimer '{}' : {e}", path.display())),
    }
}

/// Restaure tous les éléments enregistrés dans `state.json`.
///
/// - Si toutes les restaurations réussissent, supprime `state.json`.
/// - Sinon, ne conserve dans `state.json` que les éléments en échec et retourne les erreurs.
pub fn restore_from_state(
    state_path: &Path,
    restorer: &dyn SystemRestorer,
    verbose: bool,
) -> Result<Option<RestoreReport>, String> {
    let Some(state) = load(state_path)? else {
        return Ok(None);
    };

    let mut report = RestoreReport::default();
    let mut remaining = SessionState {
        created_at_unix: state.created_at_unix,
        updated_at_unix: win_utils::unix_timestamp_secs(),
        reason: state.reason,
        stopped_services: Vec::new(),
        original_power_plan_guid: None,
        relaunch_processes: Vec::new(),
        network_rollback: None,
        snapshot: None,
    };

    // Exécute en parallèle : (1) plan d'alimentation, (2) services, (3) processus, (4) réseau.
    let power_plan_guid = state.original_power_plan_guid.as_deref();
    let stopped_services = &state.stopped_services;
    let relaunch_processes = &state.relaunch_processes;
    let network_rollback = state
        .network_rollback
        .as_ref()
        .filter(|net_rb| !net_rb.is_empty());

    if verbose {
        if let Some(guid) = power_plan_guid {
            println!("[VERBOSE] Restauration du plan d'alimentation : {guid}");
        }
        if !stopped_services.is_empty() {
            println!(
                "[VERBOSE] Redémarrage parallèle de {} service(s)...",
                stopped_services.len()
            );
        }
        if !relaunch_processes.is_empty() {
            println!(
                "[VERBOSE] Relance parallèle de {} processus...",
                relaunch_processes.len()
            );
        }
        if network_rollback.is_some() {
            println!("[VERBOSE] Restauration de la configuration réseau...");
        }
    }

    let (power_res, services_res, processes_res, network_res) = std::thread::scope(|s| {
        let power_handle = s.spawn(|| power_plan_guid.map(|guid| restorer.set_power_plan(guid)));
        let services_handle = s.spawn(|| {
            if stopped_services.is_empty() {
                Vec::new()
            } else {
                restorer.start_services_batch(stopped_services)
            }
        });
        let processes_handle = s.spawn(|| {
            if relaunch_processes.is_empty() {
                Vec::new()
            } else {
                restorer.relaunch_processes_batch(relaunch_processes)
            }
        });
        let network_handle =
            s.spawn(|| network_rollback.map(|net_rb| restorer.restore_network(net_rb)));

        (
            power_handle.join().unwrap_or_else(|_| {
                power_plan_guid.map(|_| Err("Thread restauration plan d'alimentation interrompu".to_string()))
            }),
            services_handle.join().unwrap_or_else(|_| {
                stopped_services
                    .iter()
                    .map(|svc| {
                        (
                            svc.clone(),
                            Err("Thread restauration services interrompu".to_string()),
                        )
                    })
                    .collect()
            }),
            processes_handle.join().unwrap_or_else(|_| {
                relaunch_processes
                    .iter()
                    .map(|entry| {
                        (
                            entry.clone(),
                            Err("Thread relance processus interrompu".to_string()),
                        )
                    })
                    .collect()
            }),
            network_handle.join().unwrap_or_else(|_| {
                network_rollback.map(|_| Err("Thread restauration réseau interrompu".to_string()))
            }),
        )
    });

    // 1. Plan d'alimentation
    if let (Some(guid), Some(res)) = (state.original_power_plan_guid, power_res) {
        match res {
            Ok(()) => report.power_plan_restored = true,
            Err(error) => {
                report.failures.push(RestoreFailure {
                    kind: "power_plan",
                    target: guid.clone(),
                    error,
                });
                remaining.original_power_plan_guid = Some(guid);
            }
        }
    }

    // 2. Services arrêtés par l'outil
    for (service, res) in services_res {
        match res {
            Ok(()) => report.services_restored += 1,
            Err(error) => {
                report.failures.push(RestoreFailure {
                    kind: "service",
                    target: service.clone(),
                    error,
                });
                remaining.stopped_services.push(service);
            }
        }
    }

    // 3. Processus à relancer
    for (entry, res) in processes_res {
        match res {
            Ok(()) => {
                report.processes_relaunched += 1;
                report.relaunched_names.push(entry.name);
            }
            Err(error) => {
                report.failures.push(RestoreFailure {
                    kind: "process",
                    target: entry.name.clone(),
                    error,
                });
                remaining.relaunch_processes.push(entry);
            }
        }
    }

    // 4. Restauration réseau (routes, DNS, Nagle, MMCSS, QoS, MTU, WLAN)
    if let (Some(net_rb), Some(res)) = (state.network_rollback, network_res) {
        if !net_rb.is_empty() {
            match res {
                Ok(()) => report.network_restored = true,
                Err(error) => {
                    report.failures.push(RestoreFailure {
                        kind: "network",
                        target: "réseau".to_string(),
                        error,
                    });
                    remaining.network_rollback = Some(net_rb);
                }
            }
        }
    }

    if remaining.is_empty() {
        remove_if_exists(state_path)?;
        report.state_file_removed = true;
    } else {
        save_atomic(state_path, &remaining)?;
        report.state_file_removed = false;
    }

    Ok(Some(report))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    struct MockRestorer {
        fail_services: HashSet<String>,
        fail_power: bool,
        fail_processes: HashSet<String>,
    }

    impl SystemRestorer for MockRestorer {
        fn start_service(&self, service_name: &str) -> Result<(), String> {
            if self.fail_services.contains(service_name) {
                Err("accès refusé simulé".to_string())
            } else {
                Ok(())
            }
        }

        fn set_power_plan(&self, _guid: &str) -> Result<(), String> {
            if self.fail_power {
                Err("powercfg erreur simulée".to_string())
            } else {
                Ok(())
            }
        }

        fn relaunch_process(&self, entry: &RelaunchEntry) -> Result<(), String> {
            if self.fail_processes.contains(&entry.name) {
                Err("binaire introuvable simulé".to_string())
            } else {
                Ok(())
            }
        }
    }

    fn temp_state_path(label: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "dfw_optimizer_state_{label}_{}_{nanos}.json",
            std::process::id()
        ))
    }

    #[test]
    fn atomic_save_and_load_round_trip() {
        let path = temp_state_path("roundtrip");
        let tmp_path = temp_path_for(&path);
        let mut state = SessionState::new("test");
        state.stopped_services = vec!["DiagTrack".to_string(), "SysMain".to_string()];
        state.original_power_plan_guid =
            Some("381b4222-f694-41f0-9685-ff5bb260df2e".to_string());
        state.relaunch_processes = vec![RelaunchEntry {
            name: "Spotify.exe".to_string(),
            executable_path: r"C:\Apps\Spotify.exe".to_string(),
            aumid: None,
            args: Vec::new(),
        }];

        save_atomic(&path, &state).unwrap();
        assert!(path.exists());
        assert!(!tmp_path.exists(), "le fichier temporaire doit être renommé");

        let loaded = load(&path).unwrap().unwrap();
        assert_eq!(loaded, state);

        remove_if_exists(&path).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn full_restore_deletes_state_file() {
        let path = temp_state_path("full");
        let mut state = SessionState::new("Steam 730");
        state.stopped_services = vec!["DiagTrack".to_string()];
        state.original_power_plan_guid =
            Some("381b4222-f694-41f0-9685-ff5bb260df2e".to_string());
        state.relaunch_processes = vec![RelaunchEntry {
            name: "Discord.exe".to_string(),
            executable_path: r"C:\Apps\Discord.exe".to_string(),
            aumid: None,
            args: Vec::new(),
        }];
        save_atomic(&path, &state).unwrap();

        let restorer = MockRestorer {
            fail_services: HashSet::new(),
            fail_power: false,
            fail_processes: HashSet::new(),
        };
        let report = restore_from_state(&path, &restorer, false)
            .unwrap()
            .unwrap();
        assert_eq!(report.services_restored, 1);
        assert!(report.power_plan_restored);
        assert_eq!(report.processes_relaunched, 1);
        assert!(report.failures.is_empty());
        assert!(report.state_file_removed);
        assert!(!path.exists());
    }

    #[test]
    fn partial_restore_keeps_only_failed_items_then_cleans_up_on_retry() {
        let path = temp_state_path("partial");
        let mut state = SessionState::new("Valorant");
        state.stopped_services = vec!["DiagTrack".to_string(), "WSearch".to_string()];
        state.original_power_plan_guid =
            Some("381b4222-f694-41f0-9685-ff5bb260df2e".to_string());
        state.relaunch_processes = vec![RelaunchEntry {
            name: "Spotify.exe".to_string(),
            executable_path: r"C:\Apps\Spotify.exe".to_string(),
            aumid: None,
            args: Vec::new(),
        }];
        save_atomic(&path, &state).unwrap();

        let failing_restorer = MockRestorer {
            fail_services: HashSet::from(["WSearch".to_string()]),
            fail_power: false,
            fail_processes: HashSet::from(["Spotify.exe".to_string()]),
        };
        let report = restore_from_state(&path, &failing_restorer, false)
            .unwrap()
            .unwrap();
        assert_eq!(report.services_restored, 1);
        assert!(report.power_plan_restored);
        assert_eq!(report.processes_relaunched, 0);
        assert_eq!(report.failures.len(), 2);
        assert!(!report.state_file_removed);

        let remaining = load(&path).unwrap().unwrap();
        assert_eq!(remaining.stopped_services, vec!["WSearch".to_string()]);
        assert_eq!(remaining.original_power_plan_guid, None);
        assert_eq!(remaining.relaunch_processes.len(), 1);
        assert_eq!(remaining.relaunch_processes[0].name, "Spotify.exe");

        // Second essai : tout réussit et state.json est supprimé
        let ok_restorer = MockRestorer {
            fail_services: HashSet::new(),
            fail_power: false,
            fail_processes: HashSet::new(),
        };
        let retry_report = restore_from_state(&path, &ok_restorer, false)
            .unwrap()
            .unwrap();
        assert!(retry_report.failures.is_empty());
        assert!(retry_report.state_file_removed);
        assert!(!path.exists());
    }

    #[test]
    fn deserializes_legacy_relaunch_entry_without_aumid_or_args() {
        let legacy = r#"{
            "created_at_unix": 1,
            "updated_at_unix": 2,
            "reason": "test",
            "stopped_services": [],
            "original_power_plan_guid": null,
            "relaunch_processes": [
                { "name": "Spotify.exe", "executable_path": "C:\\Apps\\Spotify.exe" }
            ]
        }"#;
        let parsed: SessionState = serde_json::from_str(legacy).unwrap();
        assert_eq!(parsed.relaunch_processes.len(), 1);
        assert_eq!(parsed.relaunch_processes[0].aumid, None);
        assert!(parsed.relaunch_processes[0].args.is_empty());
    }

    #[test]
    fn session_history_append_caps_at_50_and_clears() {
        let path = temp_state_path("history");
        let _ = remove_if_exists(&path);

        for i in 0..55u64 {
            append_session_history_atomic(
                &path,
                SessionHistoryEntry {
                    started_at_unix: i * 10,
                    ended_at_unix: i * 10 + 5,
                    duration_secs: 5,
                    reason: format!("Session {i}"),
                    game_name: Some("VALORANT".to_string()),
                    profile_applied: None,
                    ram_freed_mb: i,
                    apps_closed: 2,
                    apps_relaunched: 2,
                    services_stopped: 1,
                    restore_failures: 0,
                },
            )
            .unwrap();
        }

        let loaded = load_session_history(&path);
        assert_eq!(loaded.len(), MAX_SESSION_HISTORY);
        assert_eq!(loaded[0].reason, "Session 54");
        assert_eq!(loaded.last().unwrap().reason, "Session 5");

        clear_session_history(&path).unwrap();
        assert!(!path.exists());
        assert!(load_session_history(&path).is_empty());
    }

    #[test]
    fn parallel_batch_restore_uses_batch_methods_and_collects_deterministically() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct BatchMockRestorer {
            services_batch_called: AtomicBool,
            processes_batch_called: AtomicBool,
            single_service_calls: AtomicUsize,
            single_process_calls: AtomicUsize,
        }

        impl SystemRestorer for BatchMockRestorer {
            fn start_service(&self, _service_name: &str) -> Result<(), String> {
                self.single_service_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }

            fn set_power_plan(&self, _guid: &str) -> Result<(), String> {
                Ok(())
            }

            fn relaunch_process(&self, _entry: &RelaunchEntry) -> Result<(), String> {
                self.single_process_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }

            fn start_services_batch(
                &self,
                service_names: &[String],
            ) -> Vec<(String, Result<(), String>)> {
                self.services_batch_called.store(true, Ordering::SeqCst);
                service_names
                    .iter()
                    .map(|s| {
                        let res = if s == "FailSvc" {
                            Err("refus simulé".to_string())
                        } else {
                            Ok(())
                        };
                        (s.clone(), res)
                    })
                    .collect()
            }

            fn relaunch_processes_batch(
                &self,
                entries: &[RelaunchEntry],
            ) -> Vec<(RelaunchEntry, Result<(), String>)> {
                self.processes_batch_called.store(true, Ordering::SeqCst);
                entries
                    .iter()
                    .map(|e| {
                        let res = if e.name == "FailApp.exe" {
                            Err("introuvable simulé".to_string())
                        } else {
                            Ok(())
                        };
                        (e.clone(), res)
                    })
                    .collect()
            }
        }

        let path = temp_state_path("parallel_batch");
        let mut state = SessionState::new("Parallel test");
        state.original_power_plan_guid =
            Some("381b4222-f694-41f0-9685-ff5bb260df2e".to_string());
        state.stopped_services = vec!["DiagTrack".to_string(), "FailSvc".to_string()];
        state.relaunch_processes = vec![
            RelaunchEntry {
                name: "Discord.exe".to_string(),
                executable_path: r"C:\Apps\Discord.exe".to_string(),
                aumid: None,
                args: Vec::new(),
            },
            RelaunchEntry {
                name: "FailApp.exe".to_string(),
                executable_path: r"C:\Apps\FailApp.exe".to_string(),
                aumid: None,
                args: Vec::new(),
            },
        ];
        save_atomic(&path, &state).unwrap();

        let restorer = BatchMockRestorer {
            services_batch_called: AtomicBool::new(false),
            processes_batch_called: AtomicBool::new(false),
            single_service_calls: AtomicUsize::new(0),
            single_process_calls: AtomicUsize::new(0),
        };
        let report = restore_from_state(&path, &restorer, false)
            .unwrap()
            .unwrap();

        assert!(restorer.services_batch_called.load(Ordering::SeqCst));
        assert!(restorer.processes_batch_called.load(Ordering::SeqCst));
        assert_eq!(restorer.single_service_calls.load(Ordering::SeqCst), 0);
        assert_eq!(restorer.single_process_calls.load(Ordering::SeqCst), 0);
        assert!(report.power_plan_restored);
        assert_eq!(report.services_restored, 1);
        assert_eq!(report.processes_relaunched, 1);
        assert_eq!(report.relaunched_names, vec!["Discord.exe".to_string()]);
        assert_eq!(report.failures.len(), 2);
        assert_eq!(report.failures[0].kind, "service");
        assert_eq!(report.failures[0].target, "FailSvc");
        assert_eq!(report.failures[1].kind, "process");
        assert_eq!(report.failures[1].target, "FailApp.exe");
        assert!(!report.state_file_removed);

        let remaining = load(&path).unwrap().unwrap();
        assert_eq!(remaining.stopped_services, vec!["FailSvc".to_string()]);
        assert_eq!(remaining.relaunch_processes.len(), 1);
        assert_eq!(remaining.relaunch_processes[0].name, "FailApp.exe");

        let _ = remove_if_exists(&path);
    }
}
