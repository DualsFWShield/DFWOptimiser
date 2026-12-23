//! Détection passive des jeux (registre Steam + snapshot processus) et machine à états debounce.
//!
//! Aucun `OpenProcess` n'est jamais appelé sur un jeu ou un anti-cheat lors de la détection.

use crate::safety;
use std::time::{Duration, Instant};

/// Représentation minimale d'un processus issu de `CreateToolhelp32Snapshot`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningProcess {
    pub pid: u32,
    pub name: String,
}

/// Instantané des signaux de jeu détectés à un instant donné.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DetectionSnapshot {
    pub steam_app_id: Option<u32>,
    pub matched_process: Option<String>,
}

impl DetectionSnapshot {
    pub fn is_detected(&self) -> bool {
        self.steam_app_id.is_some() || self.matched_process.is_some()
    }

    pub fn describe(&self) -> String {
        match (&self.steam_app_id, &self.matched_process) {
            (Some(app_id), Some(proc_name)) => {
                format!("Steam RunningAppID={app_id} + processus {proc_name}")
            }
            (Some(app_id), None) => format!("Steam RunningAppID={app_id}"),
            (None, Some(proc_name)) => format!("processus {proc_name}"),
            (None, None) => "aucun jeu détecté".to_string(),
        }
    }
}

/// Énumère passivement les processus en cours via `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)`.
#[cfg(windows)]
pub fn enumerate_processes() -> Result<Vec<RunningProcess>, String> {
    use crate::win_utils::from_wide_null;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE || snapshot.is_null() {
            return Err("Échec de CreateToolhelp32Snapshot".to_string());
        }

        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut processes = Vec::new();

        if Process32FirstW(snapshot, &mut entry) != 0 {
            loop {
                processes.push(RunningProcess {
                    pid: entry.th32ProcessID,
                    name: from_wide_null(&entry.szExeFile),
                });
                if Process32NextW(snapshot, &mut entry) == 0 {
                    break;
                }
            }
        }

        CloseHandle(snapshot);
        Ok(processes)
    }
}

#[cfg(not(windows))]
pub fn enumerate_processes() -> Result<Vec<RunningProcess>, String> {
    Ok(Vec::new())
}

/// Lit passivement `HKCU\Software\Valve\Steam\RunningAppID` (`REG_DWORD`).
/// Retourne `Some(id)` si et seulement si la valeur existe et est différente de `0`.
#[cfg(windows)]
pub fn read_steam_running_app_id() -> Option<u32> {
    use crate::win_utils::to_wide_null;
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD};

    let subkey = to_wide_null(r"Software\Valve\Steam");
    let value_name = to_wide_null("RunningAppID");
    let mut data: u32 = 0;
    let mut data_size: u32 = std::mem::size_of::<u32>() as u32;

    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            value_name.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&mut data as *mut u32).cast::<c_void>(),
            &mut data_size,
        )
    };

    if status == ERROR_SUCCESS && data != 0 {
        Some(data)
    } else {
        None
    }
}

#[cfg(not(windows))]
pub fn read_steam_running_app_id() -> Option<u32> {
    None
}

/// Recherche le premier processus surveillé actif dans un snapshot.
pub fn find_watched_process(
    processes: &[RunningProcess],
    watch_processes: &[String],
) -> Option<String> {
    if watch_processes.is_empty() {
        return None;
    }
    processes.iter().find_map(|p| {
        if safety::is_watched_process(&p.name, watch_processes) {
            Some(p.name.clone())
        } else {
            None
        }
    })
}

/// Effectue un cycle complet de détection passive (Steam + `watch_processes`).
pub fn detect_game(watch_processes: &[String]) -> DetectionSnapshot {
    let steam_app_id = read_steam_running_app_id();
    let matched_process = enumerate_processes()
        .ok()
        .and_then(|list| find_watched_process(&list, watch_processes));
    DetectionSnapshot {
        steam_app_id,
        matched_process,
    }
}

/// Transition émise par la machine à états anti-rebond.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DebounceAction {
    None,
    Activate(DetectionSnapshot),
    Deactivate(DetectionSnapshot),
}

#[derive(Debug, Clone)]
enum DebounceState {
    Idle,
    Starting {
        since: Instant,
    },
    Active {
        last_signal: DetectionSnapshot,
    },
    Stopping {
        missing_since: Instant,
        last_signal: DetectionSnapshot,
    },
}

/// Machine à états anti-rebond pour éviter les bascules intempestives.
#[derive(Debug, Clone)]
pub struct DebounceMachine {
    start_delay: Duration,
    stop_grace: Duration,
    state: DebounceState,
}

impl DebounceMachine {
    pub fn new(start_delay_secs: u64, stop_grace_secs: u64) -> Self {
        Self {
            start_delay: Duration::from_secs(start_delay_secs),
            stop_grace: Duration::from_secs(stop_grace_secs),
            state: DebounceState::Idle,
        }
    }

    pub fn is_active(&self) -> bool {
        matches!(
            self.state,
            DebounceState::Active { .. } | DebounceState::Stopping { .. }
        )
    }

    pub fn state_label(&self) -> &'static str {
        match self.state {
            DebounceState::Idle => "idle",
            DebounceState::Starting { .. } => "starting",
            DebounceState::Active { .. } => "active",
            DebounceState::Stopping { .. } => "stopping",
        }
    }

    /// Met à jour l'état selon le signal courant (`Some` si jeu détecté, `None` sinon).
    pub fn update(&mut self, detected: Option<DetectionSnapshot>, now: Instant) -> DebounceAction {
        match (&self.state, detected) {
            (DebounceState::Idle, None) => DebounceAction::None,
            (DebounceState::Idle, Some(signal)) => {
                if self.start_delay.is_zero() {
                    self.state = DebounceState::Active {
                        last_signal: signal.clone(),
                    };
                    DebounceAction::Activate(signal)
                } else {
                    self.state = DebounceState::Starting { since: now };
                    DebounceAction::None
                }
            }
            (DebounceState::Starting { .. }, None) => {
                self.state = DebounceState::Idle;
                DebounceAction::None
            }
            (DebounceState::Starting { since }, Some(signal)) => {
                if now.saturating_duration_since(*since) >= self.start_delay {
                    self.state = DebounceState::Active {
                        last_signal: signal.clone(),
                    };
                    DebounceAction::Activate(signal)
                } else {
                    DebounceAction::None
                }
            }
            (DebounceState::Active { .. }, Some(signal)) => {
                self.state = DebounceState::Active {
                    last_signal: signal,
                };
                DebounceAction::None
            }
            (DebounceState::Active { last_signal }, None) => {
                let saved = last_signal.clone();
                if self.stop_grace.is_zero() {
                    self.state = DebounceState::Idle;
                    DebounceAction::Deactivate(saved)
                } else {
                    self.state = DebounceState::Stopping {
                        missing_since: now,
                        last_signal: saved,
                    };
                    DebounceAction::None
                }
            }
            (DebounceState::Stopping { .. }, Some(signal)) => {
                self.state = DebounceState::Active {
                    last_signal: signal,
                };
                DebounceAction::None
            }
            (
                DebounceState::Stopping {
                    missing_since,
                    last_signal,
                },
                None,
            ) => {
                if now.saturating_duration_since(*missing_since) >= self.stop_grace {
                    let saved = last_signal.clone();
                    self.state = DebounceState::Idle;
                    DebounceAction::Deactivate(saved)
                } else {
                    DebounceAction::None
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn steam_signal(id: u32) -> DetectionSnapshot {
        DetectionSnapshot {
            steam_app_id: Some(id),
            matched_process: None,
        }
    }

    #[test]
    fn debounce_ignores_transient_start_spike() {
        let mut machine = DebounceMachine::new(3, 10);
        let t0 = Instant::now();

        assert_eq!(machine.update(Some(steam_signal(730)), t0), DebounceAction::None);
        assert_eq!(machine.state_label(), "starting");
        assert_eq!(
            machine.update(Some(steam_signal(730)), t0 + Duration::from_secs(2)),
            DebounceAction::None
        );
        assert_eq!(
            machine.update(None, t0 + Duration::from_secs(3)),
            DebounceAction::None
        );
        assert_eq!(machine.state_label(), "idle");
        assert!(!machine.is_active());
    }

    #[test]
    fn debounce_activates_after_start_delay_and_survives_brief_dip() {
        let mut machine = DebounceMachine::new(3, 10);
        let t0 = Instant::now();

        assert_eq!(machine.update(Some(steam_signal(730)), t0), DebounceAction::None);
        assert_eq!(
            machine.update(Some(steam_signal(730)), t0 + Duration::from_secs(3)),
            DebounceAction::Activate(steam_signal(730))
        );
        assert!(machine.is_active());

        // Absence temporaire < 10s : aucune restauration
        assert_eq!(
            machine.update(None, t0 + Duration::from_secs(5)),
            DebounceAction::None
        );
        assert_eq!(machine.state_label(), "stopping");
        assert_eq!(
            machine.update(None, t0 + Duration::from_secs(14)),
            DebounceAction::None
        );
        // Le jeu revient avant expiration de stop_grace_secs
        assert_eq!(
            machine.update(Some(steam_signal(730)), t0 + Duration::from_secs(14)),
            DebounceAction::None
        );
        assert_eq!(machine.state_label(), "active");

        // Nouvelle absence >= 10s : déclenche la désactivation
        assert_eq!(
            machine.update(None, t0 + Duration::from_secs(20)),
            DebounceAction::None
        );
        assert_eq!(
            machine.update(None, t0 + Duration::from_secs(30)),
            DebounceAction::Deactivate(steam_signal(730))
        );
        assert!(!machine.is_active());
        assert_eq!(machine.state_label(), "idle");
    }

    #[test]
    fn debounce_handles_zero_delays() {
        let mut machine = DebounceMachine::new(0, 0);
        let t0 = Instant::now();
        let sig = DetectionSnapshot {
            steam_app_id: None,
            matched_process: Some("VALORANT-Win64-Shipping.exe".to_string()),
        };

        assert_eq!(
            machine.update(Some(sig.clone()), t0),
            DebounceAction::Activate(sig.clone())
        );
        assert_eq!(
            machine.update(None, t0 + Duration::from_secs(1)),
            DebounceAction::Deactivate(sig)
        );
    }

    #[test]
    fn finds_watched_process_case_insensitively() {
        let procs = vec![
            RunningProcess {
                pid: 100,
                name: "explorer.exe".to_string(),
            },
            RunningProcess {
                pid: 200,
                name: "VALORANT-Win64-Shipping.exe".to_string(),
            },
        ];
        let watch = vec!["valorant-win64-shipping".to_string()];
        assert_eq!(
            find_watched_process(&procs, &watch),
            Some("VALORANT-Win64-Shipping.exe".to_string())
        );
    }
}
