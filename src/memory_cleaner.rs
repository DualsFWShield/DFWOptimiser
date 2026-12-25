//! Module natif 100 % Rust de nettoyage de mémoire Windows (portage propre de WinMemoryCleaner).
//!
//! Utilise exclusivement les API natives documentées Windows (`NtSetSystemInformation`,
//! `SetSystemFileCacheSize`, `K32EmptyWorkingSet`, `FlushFileBuffers`) avec gestion stricte
//! des privilèges et protection des jeux, anti-cheats et de la whitelist.

use crate::config::Config;
use crate::metrics;
use crate::safety;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::time::Instant;

/// Zone mémoire Windows nettoyable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryArea {
    WorkingSet,
    SystemFileCache,
    ModifiedFileCache,
    ModifiedPageList,
    StandbyList,
    StandbyListLowPriority,
    CombinedPageList,
    RegistryCache,
}

impl MemoryArea {
    /// Toutes les zones dans l'ordre d'affichage UI.
    pub const ALL: &'static [MemoryArea] = &[
        MemoryArea::WorkingSet,
        MemoryArea::StandbyList,
        MemoryArea::StandbyListLowPriority,
        MemoryArea::SystemFileCache,
        MemoryArea::ModifiedPageList,
        MemoryArea::ModifiedFileCache,
        MemoryArea::CombinedPageList,
        MemoryArea::RegistryCache,
    ];

    /// Nom localisé (FR/EN).
    pub fn label(self, lang: crate::i18n::Lang) -> &'static str {
        use crate::i18n::tr;
        match self {
            MemoryArea::WorkingSet => tr(lang, "Ensemble de travail (Working Set)", "Working Set"),
            MemoryArea::SystemFileCache => tr(lang, "Cache de fichiers système", "System File Cache"),
            MemoryArea::ModifiedFileCache => tr(lang, "Cache de fichiers modifiés", "Modified File Cache"),
            MemoryArea::ModifiedPageList => tr(lang, "Liste de pages modifiées", "Modified Page List"),
            MemoryArea::StandbyList => tr(lang, "Liste d'attente (Standby List)", "Standby List"),
            MemoryArea::StandbyListLowPriority => {
                tr(lang, "Liste d'attente (basse priorité)", "Standby List (Low Priority)")
            }
            MemoryArea::CombinedPageList => tr(lang, "Liste de pages combinées", "Combined Page List"),
            MemoryArea::RegistryCache => tr(lang, "Cache du registre", "Registry Cache"),
        }
    }

    /// Nom lisible en français.
    pub fn label_fr(self) -> &'static str {
        self.label(crate::i18n::Lang::Fr)
    }

    /// Description localisée (FR/EN).
    pub fn description(self, lang: crate::i18n::Lang) -> &'static str {
        use crate::i18n::tr;
        match self {
            MemoryArea::WorkingSet => tr(
                lang,
                "Libère la RAM non essentielle retenue par les processus actifs. Respecte les exclusions, la whitelist et les jeux/anti-cheats quand la protection est active.",
                "Frees non-essential RAM held by active processes while respecting exclusions, whitelist, and games/anti-cheats.",
            ),
            MemoryArea::SystemFileCache => tr(
                lang,
                "Réduit le cache des fichiers système maintenu par le noyau Windows afin de restituer immédiatement de la RAM physique disponible.",
                "Trims the Windows kernel system file cache to immediately return available physical RAM.",
            ),
            MemoryArea::ModifiedFileCache => tr(
                lang,
                "Force l'écriture sur disque des caches de fichiers en attente sur chaque lecteur fixe (FlushFileBuffers), sans perte de données.",
                "Flushes pending file caches to disk on every fixed drive (FlushFileBuffers) without data loss.",
            ),
            MemoryArea::ModifiedPageList => tr(
                lang,
                "Écrit sur disque les pages mémoire modifiées puis les transfère vers la Standby List avant sa purge. Améliore nettement le gain global.",
                "Writes modified memory pages to disk and moves them to the Standby List before purging.",
            ),
            MemoryArea::StandbyList => tr(
                lang,
                "Purge intégralement le cache d'applications récemment fermées (Standby List). Libère le maximum de RAM avant un jeu. Mutuellement exclusif avec la basse priorité.",
                "Purges the full cache of recently closed apps (Standby List). Mutually exclusive with low priority.",
            ),
            MemoryArea::StandbyListLowPriority => tr(
                lang,
                "Purge uniquement les pages de moindre priorité de la Standby List. Plus doux : conserve en cache les données les plus fréquemment utilisées.",
                "Purges only low-priority pages from the Standby List, keeping frequently used data cached.",
            ),
            MemoryArea::CombinedPageList => tr(
                lang,
                "Vide la liste des pages mémoire fusionnées (page combining) de Windows 8+/11 afin de réorganiser la mémoire physique.",
                "Clears Windows merged memory pages (page combining) to reorganize physical memory.",
            ),
            MemoryArea::RegistryCache => tr(
                lang,
                "Décharge et réconcilie les ruches du registre Windows inutilisées en mémoire (Windows 8.1+/11).",
                "Unloads and reconciles unused Windows registry hives in memory.",
            ),
        }
    }

    /// Description détaillée pour les tooltips UI et l'aide CLI.
    pub fn description_fr(self) -> &'static str {
        self.description(crate::i18n::Lang::Fr)
    }

    /// Clé canonique CLI / JSON.
    pub fn cli_key(self) -> &'static str {
        match self {
            MemoryArea::WorkingSet => "working_set",
            MemoryArea::SystemFileCache => "system_file_cache",
            MemoryArea::ModifiedFileCache => "modified_file_cache",
            MemoryArea::ModifiedPageList => "modified_page_list",
            MemoryArea::StandbyList => "standby_list",
            MemoryArea::StandbyListLowPriority => "standby_list_low_priority",
            MemoryArea::CombinedPageList => "combined_page_list",
            MemoryArea::RegistryCache => "registry_cache",
        }
    }

    /// Parse un nom ou alias court CLI en `MemoryArea`.
    pub fn from_cli_key(s: &str) -> Option<Self> {
        let normalized = s.trim().to_ascii_lowercase().replace(['-', ' '], "_");
        match normalized.as_str() {
            "working_set" | "workingset" | "ws" => Some(MemoryArea::WorkingSet),
            "system_file_cache" | "systemfilecache" | "system_cache" => {
                Some(MemoryArea::SystemFileCache)
            }
            "modified_file_cache" | "modifiedfilecache" | "file_cache" => {
                Some(MemoryArea::ModifiedFileCache)
            }
            "modified_page_list" | "modifiedpagelist" | "modified" => {
                Some(MemoryArea::ModifiedPageList)
            }
            "standby_list" | "standbylist" | "standby" => Some(MemoryArea::StandbyList),
            "standby_list_low_priority" | "standbylistlowpriority" | "standby_low" => {
                Some(MemoryArea::StandbyListLowPriority)
            }
            "combined_page_list" | "combinedpagelist" | "combined" => {
                Some(MemoryArea::CombinedPageList)
            }
            "registry_cache" | "registrycache" | "registry" => Some(MemoryArea::RegistryCache),
            _ => None,
        }
    }
}

impl fmt::Display for MemoryArea {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.label_fr())
    }
}

fn default_true() -> bool {
    true
}

/// Sélection individuelle des 8 zones mémoire à nettoyer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryAreasConfig {
    #[serde(default = "default_true")]
    pub working_set: bool,
    #[serde(default = "default_true")]
    pub system_file_cache: bool,
    #[serde(default = "default_true")]
    pub modified_file_cache: bool,
    #[serde(default = "default_true")]
    pub modified_page_list: bool,
    #[serde(default = "default_true")]
    pub standby_list: bool,
    #[serde(default)]
    pub standby_list_low_priority: bool,
    #[serde(default = "default_true")]
    pub combined_page_list: bool,
    #[serde(default = "default_true")]
    pub registry_cache: bool,
}

impl Default for MemoryAreasConfig {
    fn default() -> Self {
        Self {
            working_set: true,
            system_file_cache: true,
            modified_file_cache: true,
            modified_page_list: true,
            standby_list: true,
            standby_list_low_priority: false,
            combined_page_list: true,
            registry_cache: true,
        }
    }
}

impl MemoryAreasConfig {
    /// Toutes les zones désactivées (utile pour construire une sélection depuis la CLI).
    pub fn none() -> Self {
        Self {
            working_set: false,
            system_file_cache: false,
            modified_file_cache: false,
            modified_page_list: false,
            standby_list: false,
            standby_list_low_priority: false,
            combined_page_list: false,
            registry_cache: false,
        }
    }

    /// Garantit l'exclusion mutuelle entre `standby_list` et `standby_list_low_priority`.
    pub fn normalize(&mut self) {
        if self.standby_list && self.standby_list_low_priority {
            self.standby_list_low_priority = false;
        }
    }

    /// Indique si une zone est activée.
    pub fn is_enabled(&self, area: MemoryArea) -> bool {
        match area {
            MemoryArea::WorkingSet => self.working_set,
            MemoryArea::SystemFileCache => self.system_file_cache,
            MemoryArea::ModifiedFileCache => self.modified_file_cache,
            MemoryArea::ModifiedPageList => self.modified_page_list,
            MemoryArea::StandbyList => self.standby_list,
            MemoryArea::StandbyListLowPriority => self.standby_list_low_priority,
            MemoryArea::CombinedPageList => self.combined_page_list,
            MemoryArea::RegistryCache => self.registry_cache,
        }
    }

    /// Définit l'état d'une zone en respectant l'exclusion mutuelle Standby.
    pub fn set_enabled(&mut self, area: MemoryArea, enabled: bool) {
        match area {
            MemoryArea::WorkingSet => self.working_set = enabled,
            MemoryArea::SystemFileCache => self.system_file_cache = enabled,
            MemoryArea::ModifiedFileCache => self.modified_file_cache = enabled,
            MemoryArea::ModifiedPageList => self.modified_page_list = enabled,
            MemoryArea::StandbyList => {
                self.standby_list = enabled;
                if enabled {
                    self.standby_list_low_priority = false;
                }
            }
            MemoryArea::StandbyListLowPriority => {
                self.standby_list_low_priority = enabled;
                if enabled {
                    self.standby_list = false;
                }
            }
            MemoryArea::CombinedPageList => self.combined_page_list = enabled,
            MemoryArea::RegistryCache => self.registry_cache = enabled,
        }
    }

    /// Bascule une zone en respectant l'exclusion mutuelle Standby.
    pub fn toggle(&mut self, area: MemoryArea) {
        let next = !self.is_enabled(area);
        self.set_enabled(area, next);
    }

    /// Indique si au moins une zone est activée.
    pub fn any_enabled(&self) -> bool {
        MemoryArea::ALL.iter().any(|&a| self.is_enabled(a))
    }

    /// Retourne les zones activées dans l'ordre optimal du pipeline :
    /// flush des caches & pages modifiées **avant** la purge de la Standby List.
    pub fn enabled_in_pipeline_order(&self) -> Vec<MemoryArea> {
        const ORDER: &[MemoryArea] = &[
            MemoryArea::WorkingSet,
            MemoryArea::SystemFileCache,
            MemoryArea::ModifiedFileCache,
            MemoryArea::ModifiedPageList,
            MemoryArea::StandbyList,
            MemoryArea::StandbyListLowPriority,
            MemoryArea::CombinedPageList,
            MemoryArea::RegistryCache,
        ];
        ORDER
            .iter()
            .copied()
            .filter(|&a| {
                if a == MemoryArea::StandbyListLowPriority && self.standby_list {
                    return false;
                }
                self.is_enabled(a)
            })
            .collect()
    }

    /// Parse une spécification CLI (`"all"` ou liste séparée par virgules).
    pub fn from_cli_spec(spec: &str) -> Result<Self, String> {
        let trimmed = spec.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("all") {
            return Ok(Self::default());
        }
        let mut cfg = Self::none();
        for token in trimmed.split(',') {
            let token = token.trim();
            if token.is_empty() {
                continue;
            }
            let Some(area) = MemoryArea::from_cli_key(token) else {
                return Err(format!(
                    "Zone mémoire inconnue : '{token}'. Valeurs acceptées : all, working_set, system_file_cache, modified_file_cache, modified_page_list, standby_list, standby_list_low_priority, combined_page_list, registry_cache."
                ));
            };
            cfg.set_enabled(area, true);
        }
        if !cfg.any_enabled() {
            return Err("Aucune zone mémoire valide sélectionnée.".to_string());
        }
        cfg.normalize();
        Ok(cfg)
    }
}

fn default_low_memory_cooldown_mins() -> u32 {
    5
}

/// Configuration persistée du nettoyeur RAM dans `config.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryCleanerConfig {
    #[serde(default = "default_true")]
    pub clean_on_game_start: bool,
    #[serde(default = "default_true")]
    pub clean_while_gaming: bool,
    #[serde(default)]
    pub auto_clean_interval_mins: u32,
    #[serde(default)]
    pub auto_clean_below_free_percent: u8,
    #[serde(default = "default_low_memory_cooldown_mins")]
    pub low_memory_cooldown_mins: u32,
    #[serde(default = "default_true")]
    pub enable_hotkey: bool,
    #[serde(default = "default_true")]
    pub show_notifications: bool,
    #[serde(default = "default_true")]
    pub protect_games_and_whitelist: bool,
    #[serde(default)]
    pub areas: MemoryAreasConfig,
    #[serde(default)]
    pub excluded_processes: Vec<String>,
}

impl Default for MemoryCleanerConfig {
    fn default() -> Self {
        Self {
            clean_on_game_start: true,
            clean_while_gaming: true,
            auto_clean_interval_mins: 0,
            auto_clean_below_free_percent: 0,
            low_memory_cooldown_mins: default_low_memory_cooldown_mins(),
            enable_hotkey: true,
            show_notifications: true,
            protect_games_and_whitelist: true,
            areas: MemoryAreasConfig::default(),
            excluded_processes: Vec::new(),
        }
    }
}

/// Résultat d'exécution d'une zone mémoire individuelle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AreaCleanOutcome {
    pub area: MemoryArea,
    pub duration_ms: u64,
    pub error: Option<String>,
    pub detail: Option<String>,
}

/// Rapport complet d'une passe de nettoyage mémoire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryCleanReport {
    pub reason: String,
    pub physical_free_before_mb: u64,
    pub physical_free_after_mb: u64,
    pub virtual_free_before_mb: u64,
    pub virtual_free_after_mb: u64,
    pub total_duration_ms: u64,
    pub outcomes: Vec<AreaCleanOutcome>,
}

impl MemoryCleanReport {
    /// Gain net de RAM physique libre (en Mo, peut être négatif si un autre processus alloue en même temps).
    pub fn physical_freed_mb(&self) -> i64 {
        self.physical_free_after_mb as i64 - self.physical_free_before_mb as i64
    }

    /// Gain net de mémoire virtuelle libre (en Mo).
    pub fn virtual_freed_mb(&self) -> i64 {
        self.virtual_free_after_mb as i64 - self.virtual_free_before_mb as i64
    }

    pub fn succeeded_count(&self) -> usize {
        self.outcomes.iter().filter(|o| o.error.is_none()).count()
    }

    pub fn failed_count(&self) -> usize {
        self.outcomes.iter().filter(|o| o.error.is_some()).count()
    }

    /// Résumé concis sur une ligne pour le journal GUI / les notifications.
    pub fn format_compact_summary(&self) -> String {
        let freed = self.physical_freed_mb();
        let sign_str = if freed >= 0 {
            format!("+{freed} Mo libérés")
        } else {
            format!("{freed} Mo")
        };
        format!(
            "RAM libre {} -> {} Mo ({sign_str}), virt. {} -> {} Mo | {}/{} zone(s) OK en {:.2}s ({})",
            self.physical_free_before_mb,
            self.physical_free_after_mb,
            self.virtual_free_before_mb,
            self.virtual_free_after_mb,
            self.succeeded_count(),
            self.outcomes.len(),
            self.total_duration_ms as f64 / 1000.0,
            self.reason
        )
    }

    /// Rapport détaillé multi-lignes pour la CLI (`--clean-memory`).
    pub fn format_cli_report(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "=== Nettoyage mémoire ({}) ===\n",
            self.reason
        ));
        for outcome in &self.outcomes {
            let status = match &outcome.error {
                None => "OK  ",
                Some(_) => "ERR ",
            };
            let extra = if let Some(ref err) = outcome.error {
                format!(" — {err}")
            } else if let Some(ref detail) = outcome.detail {
                format!(" — {detail}")
            } else {
                String::new()
            };
            out.push_str(&format!(
                "  [{status}] {:<36} ({:>4} ms){extra}\n",
                outcome.area.label_fr(),
                outcome.duration_ms
            ));
        }
        out.push_str(&format!(
            "RAM physique libre : {} -> {} Mo ({:+} Mo)\n",
            self.physical_free_before_mb,
            self.physical_free_after_mb,
            self.physical_freed_mb()
        ));
        out.push_str(&format!(
            "Mémoire virtuelle libre : {} -> {} Mo ({:+} Mo)\n",
            self.virtual_free_before_mb,
            self.virtual_free_after_mb,
            self.virtual_freed_mb()
        ));
        out.push_str(&format!(
            "Total : {}/{} zone(s) réussie(s) en {:.2}s\n",
            self.succeeded_count(),
            self.outcomes.len(),
            self.total_duration_ms as f64 / 1000.0
        ));
        out
    }
}

/// Construit l'ensemble normalisé des processus exclus du nettoyage `WorkingSet`.
pub fn build_working_set_exclusions(config: &Config) -> HashSet<String> {
    let mut set = HashSet::new();
    for entry in &config.memory_cleaner.excluded_processes {
        let norm = safety::normalize_process_name(entry);
        if !norm.is_empty() {
            set.insert(norm);
        }
    }
    if config.memory_cleaner.protect_games_and_whitelist {
        for watched in &config.watch_processes {
            let norm = safety::normalize_process_name(watched);
            if !norm.is_empty() {
                set.insert(norm);
            }
        }
        for wl in &config.whitelist_processes {
            let norm = safety::normalize_process_name(wl);
            if !norm.is_empty() {
                set.insert(norm);
            }
        }
    }
    set
}

#[cfg(windows)]
mod win_impl {
    use super::*;
    use crate::detect;
    use crate::win_utils;
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER,
        ERROR_NOT_ALL_ASSIGNED, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, LUID,
    };
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FlushFileBuffers, GetDriveTypeW, GetLogicalDriveStringsW,
        FILE_ATTRIBUTE_NORMAL, FILE_FLAG_NO_BUFFERING, FILE_SHARE_READ, FILE_SHARE_WRITE,
        OPEN_EXISTING,
    };
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows_sys::Win32::System::Memory::SetSystemFileCacheSize;
    use windows_sys::Win32::System::ProcessStatus::K32EmptyWorkingSet;
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentProcessId, OpenProcess, OpenProcessToken,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_QUOTA,
    };
    use windows_sys::Win32::System::WindowsProgramming::DRIVE_FIXED;

    const SYSTEM_FILE_CACHE_INFORMATION: i32 = 21;
    const SYSTEM_MEMORY_LIST_INFORMATION: i32 = 80;
    const SYSTEM_COMBINE_PHYSICAL_MEMORY_INFORMATION: i32 = 130;
    const SYSTEM_REGISTRY_RECONCILIATION_INFORMATION: i32 = 155;

    const MEMORY_EMPTY_WORKING_SETS: i32 = 2;
    const MEMORY_FLUSH_MODIFIED_LIST: i32 = 3;
    const MEMORY_PURGE_STANDBY_LIST: i32 = 4;
    const MEMORY_PURGE_LOW_PRIORITY_STANDBY_LIST: i32 = 5;

    const SE_DEBUG_PRIVILEGE: &str = "SeDebugPrivilege";
    const SE_INCREASE_QUOTA_PRIVILEGE: &str = "SeIncreaseQuotaPrivilege";
    const SE_PROFILE_SINGLE_PROCESS_PRIVILEGE: &str = "SeProfileSingleProcessPrivilege";

    type NtSetSystemInformationFn =
        unsafe extern "system" fn(i32, *mut c_void, u32) -> i32;

    #[repr(C)]
    struct SystemFileCacheInformation {
        current_size: usize,
        peak_size: usize,
        page_fault_count: usize,
        minimum_working_set: usize,
        maximum_working_set: usize,
        current_size_including_transition_in_pages: usize,
        peak_size_including_transition_in_pages: usize,
        transition_repurpose_count: usize,
        flags: usize,
    }

    #[repr(C)]
    struct MemoryCombineInformationEx {
        handle: usize,
        pages_combined: usize,
        flags: u64,
    }

    /// Active un privilège Windows dans le jeton du processus courant.
    /// Vérifie explicitement `ERROR_NOT_ALL_ASSIGNED` (1300) comme requis par Win32.
    pub fn enable_privilege(privilege_name: &str) -> Result<(), String> {
        let wide_name = win_utils::to_wide_null(privilege_name);
        unsafe {
            let mut token: HANDLE = null_mut();
            if OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES,
                &mut token,
            ) == 0
            {
                return Err(format!(
                    "OpenProcessToken a échoué pour {privilege_name} (code {})",
                    GetLastError()
                ));
            }

            let res = (|| -> Result<(), String> {
                let mut luid = LUID {
                    LowPart: 0,
                    HighPart: 0,
                };
                if LookupPrivilegeValueW(null(), wide_name.as_ptr(), &mut luid) == 0 {
                    return Err(format!(
                        "LookupPrivilegeValueW a échoué pour {privilege_name} (code {})",
                        GetLastError()
                    ));
                }

                let mut tp: TOKEN_PRIVILEGES = std::mem::zeroed();
                tp.PrivilegeCount = 1;
                tp.Privileges[0].Luid = luid;
                tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

                let ok = AdjustTokenPrivileges(token, 0, &tp, 0, null_mut(), null_mut());
                let err = GetLastError();
                if ok == 0 {
                    return Err(format!(
                        "AdjustTokenPrivileges a échoué pour {privilege_name} (code {err})"
                    ));
                }
                if err == ERROR_NOT_ALL_ASSIGNED {
                    return Err(format!(
                        "Privilège administrateur {privilege_name} non accordé"
                    ));
                }
                Ok(())
            })();

            CloseHandle(token);
            res
        }
    }

    fn load_nt_set_system_information() -> Result<NtSetSystemInformationFn, String> {
        let ntdll_name = win_utils::to_wide_null("ntdll.dll");
        unsafe {
            let module = GetModuleHandleW(ntdll_name.as_ptr());
            if module.is_null() {
                return Err("Module ntdll.dll introuvable".to_string());
            }
            let proc = GetProcAddress(module, b"NtSetSystemInformation\0".as_ptr());
            let Some(addr) = proc else {
                return Err("Fonction NtSetSystemInformation introuvable dans ntdll.dll".to_string());
            };
            Ok(std::mem::transmute::<
                unsafe extern "system" fn() -> isize,
                NtSetSystemInformationFn,
            >(addr))
        }
    }

    fn call_memory_list_command(cmd: i32) -> Result<(), String> {
        enable_privilege(SE_PROFILE_SINGLE_PROCESS_PRIVILEGE)?;
        let nt_set = load_nt_set_system_information()?;
        let mut command = cmd;
        let status = unsafe {
            nt_set(
                SYSTEM_MEMORY_LIST_INFORMATION,
                (&mut command as *mut i32).cast::<c_void>(),
                size_of::<i32>() as u32,
            )
        };
        if status == 0 {
            Ok(())
        } else {
            Err(format!("NtSetSystemInformation(MemoryList={cmd}) NTSTATUS 0x{:08X}", status as u32))
        }
    }

    fn clean_working_set(
        exclusions: &HashSet<String>,
        game_active: bool,
        protect_games_and_whitelist: bool,
    ) -> Result<Option<String>, String> {
        let use_per_process = !exclusions.is_empty() || (game_active && protect_games_and_whitelist);
        if !use_per_process {
            call_memory_list_command(MEMORY_EMPTY_WORKING_SETS)?;
            return Ok(Some("Mode noyau global (0 OpenProcess)".to_string()));
        }

        // Best-effort SeDebugPrivilege pour toucher plus de processus user-space
        let _ = enable_privilege(SE_DEBUG_PRIVILEGE);
        let self_pid = unsafe { GetCurrentProcessId() };
        let processes = detect::enumerate_processes()?;
        let self_tree = detect::collect_descendant_pids(&processes, &[self_pid]);
        // Protection passive anti-cheat (0 OpenProcess) : descendants des launchers + fenêtre premier plan
        let launcher_descendants = if game_active && protect_games_and_whitelist {
            detect::collect_launcher_descendant_pids(&processes)
        } else {
            HashSet::new()
        };
        // Whitelist par jeu + protection de l'arbre de processus (ex: Overwolf + OverwolfBrowser)
        let mut protected_wl_pids = HashSet::new();
        if protect_games_and_whitelist {
            let mut wl_roots: Vec<u32> = Vec::new();
            for p in &processes {
                let n = safety::normalize_process_name(&p.name);
                if exclusions.contains(&n) {
                    wl_roots.push(p.pid);
                }
            }
            protected_wl_pids = detect::collect_descendant_pids(&processes, &wl_roots);
            for pid in wl_roots {
                protected_wl_pids.insert(pid);
            }
        }
        let fg_pid = if game_active && protect_games_and_whitelist {
            detect::get_foreground_window_pid()
        } else {
            None
        };
        let mut trimmed_count: usize = 0;

        for proc_info in processes {
            if proc_info.pid <= 4
                || proc_info.pid == self_pid
                || self_tree.contains(&proc_info.pid)
                || protected_wl_pids.contains(&proc_info.pid)
            {
                continue;
            }
            if safety::is_process_denied(&proc_info.name) {
                continue;
            }
            if detect::is_known_game_process(&proc_info.name) {
                continue;
            }
            let norm = safety::normalize_process_name(&proc_info.name);
            if exclusions.contains(&norm) {
                continue;
            }
            if game_active
                && protect_games_and_whitelist
                && (launcher_descendants.contains(&proc_info.pid) || fg_pid == Some(proc_info.pid))
            {
                continue;
            }

            unsafe {
                let handle = OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_QUOTA,
                    0,
                    proc_info.pid,
                );
                if handle.is_null() {
                    continue;
                }
                let ok = K32EmptyWorkingSet(handle);
                if ok != 0 {
                    trimmed_count += 1;
                } else {
                    let err = GetLastError();
                    if err != ERROR_ACCESS_DENIED && err != ERROR_INVALID_PARAMETER {
                        // On continue silencieusement pour ne pas bloquer le reste
                    }
                }
                CloseHandle(handle);
            }
        }

        Ok(Some(format!(
            "{trimmed_count} processus nettoyé(s) (protections actives)"
        )))
    }

    fn clean_system_file_cache() -> Result<Option<String>, String> {
        enable_privilege(SE_INCREASE_QUOTA_PRIVILEGE)?;
        let nt_set = load_nt_set_system_information()?;
        let mut info = SystemFileCacheInformation {
            current_size: 0,
            peak_size: 0,
            page_fault_count: 0,
            minimum_working_set: usize::MAX,
            maximum_working_set: usize::MAX,
            current_size_including_transition_in_pages: 0,
            peak_size_including_transition_in_pages: 0,
            transition_repurpose_count: 0,
            flags: 0,
        };
        let status = unsafe {
            nt_set(
                SYSTEM_FILE_CACHE_INFORMATION,
                (&mut info as *mut SystemFileCacheInformation).cast::<c_void>(),
                size_of::<SystemFileCacheInformation>() as u32,
            )
        };
        let nt_err = if status != 0 {
            Some(format!(
                "NtSetSystemInformation(FileCache) NTSTATUS 0x{:08X}",
                status as u32
            ))
        } else {
            None
        };

        let ok = unsafe { SetSystemFileCacheSize(usize::MAX, usize::MAX, 0) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return match nt_err {
                Some(prev) => Err(format!("{prev} | SetSystemFileCacheSize code {err}")),
                None => Err(format!("SetSystemFileCacheSize a échoué (code {err})")),
            };
        }
        Ok(nt_err.map(|w| format!("Cache purgé (avertissement : {w})")))
    }

    fn enumerate_fixed_drive_letters() -> Vec<String> {
        unsafe {
            let required = GetLogicalDriveStringsW(0, null_mut());
            if required == 0 {
                return Vec::new();
            }
            let mut buf = vec![0u16; required as usize + 2];
            let written = GetLogicalDriveStringsW(buf.len() as u32, buf.as_mut_ptr());
            if written == 0 {
                return Vec::new();
            }
            let mut drives = Vec::new();
            let mut start = 0usize;
            while start < written as usize {
                let end = buf[start..written as usize]
                    .iter()
                    .position(|&c| c == 0)
                    .map(|p| start + p)
                    .unwrap_or(written as usize);
                if end > start {
                    let root = String::from_utf16_lossy(&buf[start..end]);
                    let root_wide = win_utils::to_wide_null(&root);
                    if GetDriveTypeW(root_wide.as_ptr()) == DRIVE_FIXED {
                        drives.push(root);
                    }
                }
                start = end + 1;
            }
            drives
        }
    }

    fn clean_modified_file_cache() -> Result<Option<String>, String> {
        let drives = enumerate_fixed_drive_letters();
        let mut flushed = 0usize;
        let mut last_err = None;

        for root in &drives {
            let letter = root.trim_end_matches(['\\', ':']);
            if letter.is_empty() {
                continue;
            }
            let volume_path = format!(r"\\.\{letter}:");
            let wide_path = win_utils::to_wide_null(&volume_path);
            unsafe {
                let handle = CreateFileW(
                    wide_path.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    null(),
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_NO_BUFFERING,
                    null_mut(),
                );
                if handle == INVALID_HANDLE_VALUE || handle.is_null() {
                    last_err = Some(format!("{volume_path} (code {})", GetLastError()));
                    continue;
                }
                if FlushFileBuffers(handle) != 0 {
                    flushed += 1;
                } else {
                    last_err = Some(format!("{volume_path} flush code {}", GetLastError()));
                }
                CloseHandle(handle);
            }
        }

        if flushed > 0 || drives.is_empty() {
            Ok(Some(format!("{flushed}/{} volume(s) fixe(s) vidé(s)", drives.len())))
        } else {
            Err(last_err.unwrap_or_else(|| "Aucun volume fixe accessible".to_string()))
        }
    }

    fn clean_combined_page_list() -> Result<Option<String>, String> {
        enable_privilege(SE_PROFILE_SINGLE_PROCESS_PRIVILEGE)?;
        let nt_set = load_nt_set_system_information()?;
        let mut info = MemoryCombineInformationEx {
            handle: 0,
            pages_combined: 0,
            flags: 0,
        };
        let status = unsafe {
            nt_set(
                SYSTEM_COMBINE_PHYSICAL_MEMORY_INFORMATION,
                (&mut info as *mut MemoryCombineInformationEx).cast::<c_void>(),
                size_of::<MemoryCombineInformationEx>() as u32,
            )
        };
        if status == 0 {
            if info.pages_combined > 0 {
                Ok(Some(format!("{} page(s) combinée(s)", info.pages_combined)))
            } else {
                Ok(None)
            }
        } else {
            Err(format!(
                "NtSetSystemInformation(CombinedPageList) NTSTATUS 0x{:08X}",
                status as u32
            ))
        }
    }

    fn clean_registry_cache() -> Result<Option<String>, String> {
        let nt_set = load_nt_set_system_information()?;
        let status = unsafe {
            nt_set(
                SYSTEM_REGISTRY_RECONCILIATION_INFORMATION,
                null_mut(),
                0,
            )
        };
        if status == 0 {
            Ok(None)
        } else {
            Err(format!(
                "NtSetSystemInformation(RegistryCache) NTSTATUS 0x{:08X}",
                status as u32
            ))
        }
    }

    /// Optimisation VRAM best-effort : vide le working set des applications GPU
    /// d'arrière-plan (règles `kill_processes` de catégorie `gpu`) sans fermer aucune app.
    /// Les jeux, la whitelist, les exclusions mémoire et les processus protégés sont ignorés.
    pub fn trim_background_gpu_processes(config: &Config) -> Result<usize, String> {
        let targets: HashSet<String> = config
            .kill_processes
            .iter()
            .filter(|r| r.category == crate::config::ResourceCategory::Gpu)
            .map(|r| safety::normalize_process_name(&r.name))
            .filter(|n| !n.is_empty())
            .collect();
        if targets.is_empty() {
            return Ok(0);
        }
        let exclusions = build_working_set_exclusions(config);
        let _ = enable_privilege(SE_DEBUG_PRIVILEGE);
        let self_pid = unsafe { GetCurrentProcessId() };
        let processes = detect::enumerate_processes()?;
        let self_tree = detect::collect_descendant_pids(&processes, &[self_pid]);
        let (_, game_wl_names) = crate::optimizer::active_game_whitelist(config, &processes);
        let wl_roots: Vec<u32> = processes
            .iter()
            .filter(|p| {
                let n = safety::normalize_process_name(&p.name);
                exclusions.contains(&n) || game_wl_names.contains(&n)
            })
            .map(|p| p.pid)
            .collect();
        let protected_wl_tree = detect::collect_descendant_pids(&processes, &wl_roots);
        let mut trimmed = 0usize;
        for proc_info in processes {
            if proc_info.pid <= 4
                || proc_info.pid == self_pid
                || self_tree.contains(&proc_info.pid)
                || protected_wl_tree.contains(&proc_info.pid)
            {
                continue;
            }
            let norm = safety::normalize_process_name(&proc_info.name);
            if !targets.contains(&norm) {
                continue;
            }
            if safety::is_process_denied(&proc_info.name)
                || detect::is_known_game_process(&proc_info.name)
                || exclusions.contains(&norm)
                || game_wl_names.contains(&norm)
                || win_utils::query_process_session_id(proc_info.pid) == Some(0)
            {
                continue;
            }
            unsafe {
                let handle = OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_QUOTA,
                    0,
                    proc_info.pid,
                );
                if handle.is_null() {
                    continue;
                }
                if K32EmptyWorkingSet(handle) != 0 {
                    trimmed += 1;
                }
                CloseHandle(handle);
            }
        }
        Ok(trimmed)
    }

    pub fn clean_area(
        area: MemoryArea,
        exclusions: &HashSet<String>,
        game_active: bool,
        protect_games_and_whitelist: bool,
    ) -> Result<Option<String>, String> {
        match area {
            MemoryArea::WorkingSet => {
                clean_working_set(exclusions, game_active, protect_games_and_whitelist)
            }
            MemoryArea::SystemFileCache => clean_system_file_cache(),
            MemoryArea::ModifiedFileCache => clean_modified_file_cache(),
            MemoryArea::ModifiedPageList => {
                call_memory_list_command(MEMORY_FLUSH_MODIFIED_LIST).map(|()| None)
            }
            MemoryArea::StandbyList => {
                call_memory_list_command(MEMORY_PURGE_STANDBY_LIST).map(|()| None)
            }
            MemoryArea::StandbyListLowPriority => {
                call_memory_list_command(MEMORY_PURGE_LOW_PRIORITY_STANDBY_LIST).map(|()| None)
            }
            MemoryArea::CombinedPageList => clean_combined_page_list(),
            MemoryArea::RegistryCache => clean_registry_cache(),
        }
    }
}

#[cfg(not(windows))]
mod stub_impl {
    use super::*;

    pub fn enable_privilege(_privilege_name: &str) -> Result<(), String> {
        Err("Privilèges Windows indisponibles sur cette plateforme".to_string())
    }

    pub fn trim_background_gpu_processes(_config: &Config) -> Result<usize, String> {
        Err("Optimisation VRAM disponible uniquement sous Windows".to_string())
    }

    pub fn clean_area(
        _area: MemoryArea,
        _exclusions: &HashSet<String>,
        _game_active: bool,
        _protect_games_and_whitelist: bool,
    ) -> Result<Option<String>, String> {
        Err("Nettoyage mémoire disponible uniquement sous Windows".to_string())
    }
}

#[cfg(windows)]
pub use win_impl::{enable_privilege, trim_background_gpu_processes};

#[cfg(not(windows))]
pub use stub_impl::{enable_privilege, trim_background_gpu_processes};

/// Construit la sélection de zones **100 % noyau** pour l'anti-stutter pendant le jeu
/// (zéro `OpenProcess`, zéro blocage disque).
pub fn in_game_standby_areas(base: &MemoryAreasConfig) -> MemoryAreasConfig {
    let use_full_standby = base.standby_list;
    MemoryAreasConfig {
        working_set: false,
        system_file_cache: base.system_file_cache,
        modified_file_cache: false,
        modified_page_list: base.modified_page_list,
        standby_list: use_full_standby,
        standby_list_low_priority: !use_full_standby,
        combined_page_list: false,
        registry_cache: false,
    }
}

/// Nettoyage anti-stutter léger pendant une session de jeu (Standby List / cache noyau uniquement,
/// aucun `OpenProcess` sur les jeux ni anti-cheats).
pub fn clean_memory_in_game_standby(config: &Config, reason: &str) -> MemoryCleanReport {
    let safe_areas = in_game_standby_areas(&config.memory_cleaner.areas);
    clean_memory(&safe_areas, config, true, reason)
}

/// Exécute le nettoyage mémoire sur les zones sélectionnées et retourne un rapport complet.
pub fn clean_memory(
    areas: &MemoryAreasConfig,
    config: &Config,
    game_active: bool,
    reason: &str,
) -> MemoryCleanReport {
    let start_all = Instant::now();
    let before = metrics::read_memory_snapshot();
    let pipeline = areas.enabled_in_pipeline_order();

    if !crate::win_utils::is_elevated() {
        let outcomes = pipeline
            .into_iter()
            .map(|area| AreaCleanOutcome {
                area,
                duration_ms: 0,
                error: Some("Privilèges administrateur requis".to_string()),
                detail: None,
            })
            .collect();
        let after = metrics::read_memory_snapshot();
        return MemoryCleanReport {
            reason: reason.to_string(),
            physical_free_before_mb: before.ram_free_mb,
            physical_free_after_mb: after.ram_free_mb,
            virtual_free_before_mb: before.virtual_free_mb,
            virtual_free_after_mb: after.virtual_free_mb,
            total_duration_ms: start_all.elapsed().as_millis() as u64,
            outcomes,
        };
    }

    let mut exclusions = build_working_set_exclusions(config);
    if config.memory_cleaner.protect_games_and_whitelist {
        if let Ok(procs) = crate::detect::enumerate_processes() {
            let (_, game_wl) = crate::optimizer::active_game_whitelist(config, &procs);
            exclusions.extend(game_wl);
        }
    }
    let mut outcomes = Vec::with_capacity(pipeline.len());

    for area in pipeline {
        let area_start = Instant::now();
        #[cfg(windows)]
        let res = win_impl::clean_area(
            area,
            &exclusions,
            game_active,
            config.memory_cleaner.protect_games_and_whitelist,
        );
        #[cfg(not(windows))]
        let res = stub_impl::clean_area(
            area,
            &exclusions,
            game_active,
            config.memory_cleaner.protect_games_and_whitelist,
        );
        let duration_ms = area_start.elapsed().as_millis() as u64;
        match res {
            Ok(detail) => outcomes.push(AreaCleanOutcome {
                area,
                duration_ms,
                error: None,
                detail,
            }),
            Err(err) => outcomes.push(AreaCleanOutcome {
                area,
                duration_ms,
                error: Some(err),
                detail: None,
            }),
        }
    }

    let after = metrics::read_memory_snapshot();
    MemoryCleanReport {
        reason: reason.to_string(),
        physical_free_before_mb: before.ram_free_mb,
        physical_free_after_mb: after.ram_free_mb,
        virtual_free_before_mb: before.virtual_free_mb,
        virtual_free_after_mb: after.virtual_free_mb,
        total_duration_ms: start_all.elapsed().as_millis() as u64,
        outcomes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standby_areas_are_mutually_exclusive() {
        let mut areas = MemoryAreasConfig::default();
        assert!(areas.standby_list);
        assert!(!areas.standby_list_low_priority);

        areas.toggle(MemoryArea::StandbyListLowPriority);
        assert!(areas.standby_list_low_priority);
        assert!(!areas.standby_list);

        areas.toggle(MemoryArea::StandbyList);
        assert!(areas.standby_list);
        assert!(!areas.standby_list_low_priority);

        // Normalisation après JSON manuel contenant les deux à true
        areas.standby_list_low_priority = true;
        areas.normalize();
        assert!(areas.standby_list);
        assert!(!areas.standby_list_low_priority);
    }

    #[test]
    fn pipeline_order_flushes_modified_before_standby() {
        let areas = MemoryAreasConfig::default();
        let order = areas.enabled_in_pipeline_order();
        let mod_pos = order
            .iter()
            .position(|a| *a == MemoryArea::ModifiedPageList)
            .unwrap();
        let standby_pos = order
            .iter()
            .position(|a| *a == MemoryArea::StandbyList)
            .unwrap();
        assert!(mod_pos < standby_pos);
        assert!(!order.contains(&MemoryArea::StandbyListLowPriority));
    }

    #[test]
    fn parses_cli_area_specs() {
        let all = MemoryAreasConfig::from_cli_spec("all").unwrap();
        assert_eq!(all, MemoryAreasConfig::default());

        let subset = MemoryAreasConfig::from_cli_spec("standby, working_set, file_cache").unwrap();
        assert!(subset.standby_list);
        assert!(subset.working_set);
        assert!(subset.modified_file_cache);
        assert!(!subset.registry_cache);
        assert!(!subset.combined_page_list);

        let low = MemoryAreasConfig::from_cli_spec("standby, standby_low").unwrap();
        assert!(low.standby_list_low_priority);
        assert!(!low.standby_list);

        assert!(MemoryAreasConfig::from_cli_spec("inconnue").is_err());
    }

    #[test]
    fn builds_normalized_exclusions_respecting_protection_flag() {
        let mut cfg = Config::default();
        cfg.memory_cleaner.excluded_processes.push("OBS64.EXE".to_string());
        cfg.whitelist_processes.push(r"C:\Apps\Discord.exe".to_string());

        let ex = build_working_set_exclusions(&cfg);
        assert!(ex.contains("obs64"));
        assert!(ex.contains("discord"));
        assert!(ex.contains("valorant-win64-shipping"));

        cfg.memory_cleaner.protect_games_and_whitelist = false;
        let ex_min = build_working_set_exclusions(&cfg);
        assert!(ex_min.contains("obs64"));
        assert!(!ex_min.contains("discord"));
        assert!(!ex_min.contains("valorant-win64-shipping"));
    }

    #[test]
    fn formats_compact_and_cli_reports() {
        let report = MemoryCleanReport {
            reason: "manuel".to_string(),
            physical_free_before_mb: 4000,
            physical_free_after_mb: 6500,
            virtual_free_before_mb: 10000,
            virtual_free_after_mb: 11200,
            total_duration_ms: 420,
            outcomes: vec![
                AreaCleanOutcome {
                    area: MemoryArea::WorkingSet,
                    duration_ms: 210,
                    error: None,
                    detail: Some("42 processus nettoyé(s)".to_string()),
                },
                AreaCleanOutcome {
                    area: MemoryArea::StandbyList,
                    duration_ms: 210,
                    error: None,
                    detail: None,
                },
            ],
        };
        assert_eq!(report.physical_freed_mb(), 2500);
        assert_eq!(report.virtual_freed_mb(), 1200);
        assert_eq!(report.succeeded_count(), 2);
        assert_eq!(report.failed_count(), 0);
        assert!(report.format_compact_summary().contains("+2500 Mo libérés"));
        assert!(report.format_cli_report().contains("RAM physique libre : 4000 -> 6500 Mo (+2500 Mo)"));
    }

    #[test]
    fn in_game_standby_areas_never_uses_working_set_or_disk_flush() {
        let mut base = MemoryAreasConfig::default();
        let safe = in_game_standby_areas(&base);
        assert!(!safe.working_set);
        assert!(!safe.modified_file_cache);
        assert!(!safe.combined_page_list);
        assert!(!safe.registry_cache);
        assert!(safe.standby_list);
        assert!(!safe.standby_list_low_priority);

        // Si Standby List complète est désactivée, bascule en basse priorité
        base.standby_list = false;
        base.standby_list_low_priority = true;
        let safe_low = in_game_standby_areas(&base);
        assert!(!safe_low.standby_list);
        assert!(safe_low.standby_list_low_priority);
        assert!(!safe_low.working_set);
    }
}
