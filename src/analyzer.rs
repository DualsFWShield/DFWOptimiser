//! Analyseur temps réel strictement passif des applications (RAM, CPU, GPU, VRAM).
//!
//! N'appelle **jamais** `OpenProcess` : utilise uniquement `CreateToolhelp32Snapshot`,
//! `EnumWindows` + `IsWindowVisible` et les compteurs système Windows PDH.

use crate::config::{Config, ResourceCategory};
use crate::detect::RunningProcess;
use crate::safety;
use std::collections::{HashMap, HashSet};

/// Statut de classification d'une application détectée.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppStopStatus {
    /// Présente dans `kill_processes` et activée (`enabled: true`).
    KillEnabled,
    /// Présente dans `kill_processes` mais désactivée (`enabled: false`).
    KillDisabled,
    /// Protégée par `whitelist_processes`.
    Whitelisted,
    /// Candidate détectée comme pouvant être arrêtée sans risque pendant un jeu.
    StoppableCandidate,
    /// Protégée de manière inconditionnelle (denylist, jeu surveillé, outil courant).
    Protected(&'static str),
    /// Processus de fond non classé comme arrêt sûr.
    BackgroundOther,
}

impl AppStopStatus {
    pub fn short_label(&self) -> &'static str {
        match self {
            AppStopStatus::KillEnabled => "Kill ON",
            AppStopStatus::KillDisabled => "Kill OFF",
            AppStopStatus::Whitelisted => "Whitelist",
            AppStopStatus::StoppableCandidate => "Arrêtable",
            AppStopStatus::Protected(_) => "Protégé",
            AppStopStatus::BackgroundOther => "Arrière-plan",
        }
    }
}

/// Critère de tri dans l'analyseur.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortMode {
    Impact,
    Ram,
    Cpu,
    Gpu,
}

/// Filtre d'affichage dans l'analyseur.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterMode {
    Stoppable,
    All,
}

/// Mesures brutes par PID collectées passivement via PDH.
#[derive(Debug, Clone, Default)]
pub struct RawProcessMetric {
    pub pid: u32,
    pub ram_bytes: u64,
    pub cpu_percent: f64,
    pub gpu_percent: f64,
    pub vram_bytes: u64,
}

/// Application agrégée par nom normalisé avec consommation et statut.
#[derive(Debug, Clone)]
pub struct AnalyzedApp {
    pub name: String,
    pub normalized_name: String,
    pub instance_count: usize,
    pub ram_mb: u64,
    pub cpu_percent: f64,
    pub gpu_percent: f64,
    pub vram_mb: u64,
    pub has_visible_window: bool,
    pub suggested_category: ResourceCategory,
    pub status: AppStopStatus,
    pub stoppable: bool,
    pub impact_score: f64,
}

/// Extrait le PID depuis un nom d'instance WDDM PDH
/// (ex. `pid_12345_luid_0x00000000_0x00010a4f_phys_0_eng_0_engtype_3D`).
pub fn parse_gpu_counter_pid(instance_name: &str) -> Option<u32> {
    let rest = instance_name.strip_prefix("pid_")?;
    let digits = rest.split('_').next()?;
    digits.parse::<u32>().ok()
}

/// Agrège les processus par nom normalisé et classifie chaque application.
pub fn aggregate_and_classify(
    processes: &[RunningProcess],
    raw_metrics: &HashMap<u32, RawProcessMetric>,
    visible_pids: &HashSet<u32>,
    config: &Config,
) -> Vec<AnalyzedApp> {
    struct Acc {
        name: String,
        instance_count: usize,
        ram_bytes: u64,
        cpu_percent: f64,
        gpu_percent: f64,
        vram_bytes: u64,
        has_visible_window: bool,
        contains_self: bool,
    }

    let current_pid = std::process::id();
    let mut map: HashMap<String, Acc> = HashMap::new();

    for proc_info in processes {
        let norm = safety::normalize_process_name(&proc_info.name);
        if norm.is_empty() {
            continue;
        }
        let m = raw_metrics.get(&proc_info.pid);
        let entry = map.entry(norm).or_insert_with(|| Acc {
            name: proc_info.name.clone(),
            instance_count: 0,
            ram_bytes: 0,
            cpu_percent: 0.0,
            gpu_percent: 0.0,
            vram_bytes: 0,
            has_visible_window: false,
            contains_self: false,
        });
        entry.instance_count += 1;
        if proc_info.pid == current_pid {
            entry.contains_self = true;
        }
        if visible_pids.contains(&proc_info.pid) {
            entry.has_visible_window = true;
        }
        if let Some(rm) = m {
            entry.ram_bytes = entry.ram_bytes.saturating_add(rm.ram_bytes);
            entry.cpu_percent += rm.cpu_percent;
            entry.gpu_percent = entry.gpu_percent.max(rm.gpu_percent);
            entry.vram_bytes = entry.vram_bytes.saturating_add(rm.vram_bytes);
        }
    }

    let mut apps: Vec<AnalyzedApp> = map
        .into_iter()
        .map(|(normalized_name, acc)| {
            let ram_mb = acc.ram_bytes / (1024 * 1024);
            let vram_mb = acc.vram_bytes / (1024 * 1024);
            let cpu_percent = acc.cpu_percent.clamp(0.0, 100.0);
            let gpu_percent = acc.gpu_percent.clamp(0.0, 100.0);

            let suggested_category = if vram_mb >= 50 || gpu_percent >= 2.0 {
                ResourceCategory::Gpu
            } else if cpu_percent >= 5.0 {
                ResourceCategory::Cpu
            } else {
                ResourceCategory::Ram
            };

            let status = if acc.contains_self {
                AppStopStatus::Protected("processus gamemode-rs courant")
            } else if normalized_name == "idle" {
                AppStopStatus::Protected("processus système inactif")
            } else if let Some(reason) = safety::denylist_reason_process(&acc.name) {
                AppStopStatus::Protected(reason)
            } else if safety::is_watched_process(&acc.name, &config.watch_processes) {
                AppStopStatus::Protected("jeu surveillé (watch_processes)")
            } else if safety::is_whitelisted_process(&acc.name, &config.whitelist_processes) {
                AppStopStatus::Whitelisted
            } else if let Some(rule) = config
                .kill_processes
                .iter()
                .find(|r| safety::normalize_process_name(&r.name) == normalized_name)
            {
                if rule.enabled {
                    AppStopStatus::KillEnabled
                } else {
                    AppStopStatus::KillDisabled
                }
            } else if acc.has_visible_window
                || safety::KNOWN_STOPPABLE_USER_APPS.contains(&normalized_name.as_str())
                || ram_mb >= 80
                || cpu_percent >= 2.0
                || gpu_percent >= 2.0
                || vram_mb >= 40
            {
                AppStopStatus::StoppableCandidate
            } else {
                AppStopStatus::BackgroundOther
            };

            let stoppable = matches!(
                status,
                AppStopStatus::KillEnabled
                    | AppStopStatus::KillDisabled
                    | AppStopStatus::StoppableCandidate
            );

            let impact_score =
                ram_mb as f64 + (vram_mb as f64 * 1.5) + (cpu_percent * 40.0) + (gpu_percent * 40.0);

            AnalyzedApp {
                name: acc.name,
                normalized_name,
                instance_count: acc.instance_count,
                ram_mb,
                cpu_percent,
                gpu_percent,
                vram_mb,
                has_visible_window: acc.has_visible_window,
                suggested_category,
                status,
                stoppable,
                impact_score,
            }
        })
        .collect();

    sort_apps(&mut apps, SortMode::Impact);
    apps
}

/// Trie la liste d'applications selon le critère choisi.
pub fn sort_apps(apps: &mut [AnalyzedApp], mode: SortMode) {
    apps.sort_by(|a, b| {
        let ord = match mode {
            SortMode::Impact => b
                .impact_score
                .partial_cmp(&a.impact_score)
                .unwrap_or(std::cmp::Ordering::Equal),
            SortMode::Ram => b.ram_mb.cmp(&a.ram_mb),
            SortMode::Cpu => b
                .cpu_percent
                .partial_cmp(&a.cpu_percent)
                .unwrap_or(std::cmp::Ordering::Equal),
            SortMode::Gpu => b
                .vram_mb
                .cmp(&a.vram_mb)
                .then_with(|| {
                    b.gpu_percent
                        .partial_cmp(&a.gpu_percent)
                        .unwrap_or(std::cmp::Ordering::Equal)
                }),
        };
        ord.then_with(|| a.normalized_name.cmp(&b.normalized_name))
    });
}

/// Filtre les applications affichées dans la GUI ou la CLI.
pub fn filter_apps<'a>(apps: &'a [AnalyzedApp], filter: FilterMode) -> Vec<&'a AnalyzedApp> {
    match filter {
        FilterMode::Stoppable => apps
            .iter()
            .filter(|a| {
                a.stoppable || matches!(a.status, AppStopStatus::Whitelisted)
            })
            .collect(),
        FilterMode::All => apps.iter().collect(),
    }
}

/// Formate un tableau texte lisible pour `--analyze`.
pub fn format_analysis_table(apps: &[AnalyzedApp], limit: usize) -> String {
    let mut out = String::new();
    let stoppable_count = apps.iter().filter(|a| a.stoppable).count();
    out.push_str(&format!(
        "=== Analyse passive des applications ({} total, {} arrêtables) ===\n",
        apps.len(),
        stoppable_count
    ));
    out.push_str(&format!(
        "{:<28} {:>5} {:>9} {:>7} {:>7} {:>9}  {}\n",
        "Application", "Inst", "RAM (Mo)", "CPU %", "GPU %", "VRAM (Mo)", "Statut"
    ));
    out.push_str(&format!("{}\n", "-".repeat(92)));

    if apps.is_empty() {
        out.push_str("(aucune donnée de processus disponible sur cette plateforme)\n");
        return out;
    }

    for app in apps.iter().take(limit) {
        let display_name = if app.name.len() > 27 {
            format!("{}…", &app.name[..26])
        } else {
            app.name.clone()
        };
        out.push_str(&format!(
            "{:<28} {:>5} {:>9} {:>6.1}% {:>6.1}% {:>9}  {}\n",
            display_name,
            app.instance_count,
            app.ram_mb,
            app.cpu_percent,
            app.gpu_percent,
            app.vram_mb,
            app.status.short_label()
        ));
    }
    out
}

// ---------- Implémentation Windows PDH persistante (0 OpenProcess) ----------

#[cfg(windows)]
mod win_impl {
    use super::*;
    use crate::detect;
    use crate::win_utils::{from_wide_null, to_wide_null};
    use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM};
    use windows_sys::Win32::System::Performance::{
        PdhAddEnglishCounterW, PdhCloseQuery, PdhCollectQueryData, PdhGetFormattedCounterArrayW,
        PdhOpenQueryW, PDH_FMT_COUNTERVALUE_ITEM_W, PDH_FMT_DOUBLE, PDH_FMT_LARGE,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindowThreadProcessId, IsWindowVisible,
    };

    const ERROR_SUCCESS_U32: u32 = 0;
    const PDH_MORE_DATA_U32: u32 = 0x8000_07D2;

    unsafe extern "system" fn enum_visible_windows_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        if IsWindowVisible(hwnd) != 0 {
            let mut pid: u32 = 0;
            GetWindowThreadProcessId(hwnd, &mut pid);
            if pid != 0 {
                let set = &mut *(lparam as *mut HashSet<u32>);
                set.insert(pid);
            }
        }
        1
    }

    fn collect_visible_window_pids() -> HashSet<u32> {
        let mut set = HashSet::new();
        unsafe {
            EnumWindows(
                Some(enum_visible_windows_cb),
                (&mut set as *mut HashSet<u32>) as LPARAM,
            );
        }
        set
    }

    fn wide_ptr_to_string(ptr: *mut u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        unsafe {
            let mut len = 0usize;
            while *ptr.add(len) != 0 && len < 512 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(ptr, len);
            from_wide_null(slice)
        }
    }

    fn read_counter_large(counter: isize) -> Vec<(String, i64)> {
        let mut out = Vec::new();
        let mut buf_size: u32 = 0;
        let mut item_count: u32 = 0;
        unsafe {
            for _ in 0..3 {
                let status = PdhGetFormattedCounterArrayW(
                    counter,
                    PDH_FMT_LARGE,
                    &mut buf_size,
                    &mut item_count,
                    std::ptr::null_mut(),
                );
                if (status != PDH_MORE_DATA_U32 && status != ERROR_SUCCESS_U32) || buf_size == 0 {
                    return out;
                }
                let item_size = std::mem::size_of::<PDH_FMT_COUNTERVALUE_ITEM_W>();
                let cap = (buf_size as usize).div_ceil(item_size).max(1) + 4;
                let mut buffer: Vec<PDH_FMT_COUNTERVALUE_ITEM_W> = vec![std::mem::zeroed(); cap];
                buf_size = (cap * item_size) as u32;
                let status2 = PdhGetFormattedCounterArrayW(
                    counter,
                    PDH_FMT_LARGE,
                    &mut buf_size,
                    &mut item_count,
                    buffer.as_mut_ptr(),
                );
                if status2 == ERROR_SUCCESS_U32 {
                    for item in &buffer[..item_count as usize] {
                        if item.FmtValue.CStatus == ERROR_SUCCESS_U32 {
                            let name = wide_ptr_to_string(item.szName);
                            let val = item.FmtValue.Anonymous.largeValue;
                            out.push((name, val));
                        }
                    }
                    return out;
                }
                if status2 != PDH_MORE_DATA_U32 {
                    return out;
                }
            }
        }
        out
    }

    fn read_counter_double(counter: isize) -> Vec<(String, f64)> {
        let mut out = Vec::new();
        let mut buf_size: u32 = 0;
        let mut item_count: u32 = 0;
        unsafe {
            for _ in 0..3 {
                let status = PdhGetFormattedCounterArrayW(
                    counter,
                    PDH_FMT_DOUBLE,
                    &mut buf_size,
                    &mut item_count,
                    std::ptr::null_mut(),
                );
                if (status != PDH_MORE_DATA_U32 && status != ERROR_SUCCESS_U32) || buf_size == 0 {
                    return out;
                }
                let item_size = std::mem::size_of::<PDH_FMT_COUNTERVALUE_ITEM_W>();
                let cap = (buf_size as usize).div_ceil(item_size).max(1) + 4;
                let mut buffer: Vec<PDH_FMT_COUNTERVALUE_ITEM_W> = vec![std::mem::zeroed(); cap];
                buf_size = (cap * item_size) as u32;
                let status2 = PdhGetFormattedCounterArrayW(
                    counter,
                    PDH_FMT_DOUBLE,
                    &mut buf_size,
                    &mut item_count,
                    buffer.as_mut_ptr(),
                );
                if status2 == ERROR_SUCCESS_U32 {
                    for item in &buffer[..item_count as usize] {
                        if item.FmtValue.CStatus == ERROR_SUCCESS_U32 {
                            let name = wide_ptr_to_string(item.szName);
                            let val = item.FmtValue.Anonymous.doubleValue;
                            if val.is_finite() {
                                out.push((name, val));
                            }
                        }
                    }
                    return out;
                }
                if status2 != PDH_MORE_DATA_U32 {
                    return out;
                }
            }
        }
        out
    }

    fn add_counter(query: isize, path: &str) -> Option<isize> {
        let wide = to_wide_null(path);
        let mut counter: isize = 0;
        let status = unsafe { PdhAddEnglishCounterW(query, wide.as_ptr(), 0, &mut counter) };
        if status == ERROR_SUCCESS_U32 && counter != 0 {
            Some(counter)
        } else {
            None
        }
    }

    pub struct ProcessAnalyzer {
        query: isize,
        c_pid: Option<isize>,
        c_ram: Option<isize>,
        c_cpu: Option<isize>,
        c_gpu_mem: Option<isize>,
        c_gpu_util: Option<isize>,
        logical_cpus: f64,
    }

    impl ProcessAnalyzer {
        pub fn new() -> Self {
            let logical_cpus = std::thread::available_parallelism()
                .map(|n| n.get() as f64)
                .unwrap_or(1.0)
                .max(1.0);

            let mut query: isize = 0;
            let ok = unsafe { PdhOpenQueryW(std::ptr::null(), 0, &mut query) } == ERROR_SUCCESS_U32;
            if !ok || query == 0 {
                return Self {
                    query: 0,
                    c_pid: None,
                    c_ram: None,
                    c_cpu: None,
                    c_gpu_mem: None,
                    c_gpu_util: None,
                    logical_cpus,
                };
            }

            let c_pid = add_counter(query, r"\Process(*)\ID Process");
            let c_ram = add_counter(query, r"\Process(*)\Working Set - Private");
            let c_cpu = add_counter(query, r"\Process(*)\% Processor Time");
            let c_gpu_mem = add_counter(query, r"\GPU Process Memory(*)\Dedicated Usage");
            let c_gpu_util = add_counter(query, r"\GPU Engine(*)\Utilization Percentage");

            // Collecte initiale pour amorcer les compteurs de taux (CPU / GPU %)
            unsafe {
                let _ = PdhCollectQueryData(query);
            }

            Self {
                query,
                c_pid,
                c_ram,
                c_cpu,
                c_gpu_mem,
                c_gpu_util,
                logical_cpus,
            }
        }

        pub fn sample(&mut self, config: &Config) -> Vec<AnalyzedApp> {
            let processes = detect::enumerate_processes().unwrap_or_default();
            let visible_pids = collect_visible_window_pids();
            let mut raw_metrics: HashMap<u32, RawProcessMetric> = HashMap::new();

            if self.query != 0
                && unsafe { PdhCollectQueryData(self.query) } == ERROR_SUCCESS_U32
            {
                let mut instance_to_pid: HashMap<String, u32> = HashMap::new();
                if let Some(c_pid) = self.c_pid {
                    for (inst, pid_val) in read_counter_large(c_pid) {
                        if pid_val > 0 && inst != "_Total" && inst != "Idle" {
                            let pid = pid_val as u32;
                            instance_to_pid.insert(inst, pid);
                            raw_metrics.entry(pid).or_insert_with(|| RawProcessMetric {
                                pid,
                                ..Default::default()
                            });
                        }
                    }
                }

                if let Some(c_ram) = self.c_ram {
                    for (inst, bytes) in read_counter_large(c_ram) {
                        if bytes > 0 {
                            if let Some(&pid) = instance_to_pid.get(&inst) {
                                let rm = raw_metrics.entry(pid).or_insert_with(|| {
                                    RawProcessMetric {
                                        pid,
                                        ..Default::default()
                                    }
                                });
                                rm.ram_bytes = bytes as u64;
                            }
                        }
                    }
                }

                if let Some(c_cpu) = self.c_cpu {
                    for (inst, pct) in read_counter_double(c_cpu) {
                        if pct > 0.0 {
                            if let Some(&pid) = instance_to_pid.get(&inst) {
                                let rm = raw_metrics.entry(pid).or_insert_with(|| {
                                    RawProcessMetric {
                                        pid,
                                        ..Default::default()
                                    }
                                });
                                rm.cpu_percent = (pct / self.logical_cpus).clamp(0.0, 100.0);
                            }
                        }
                    }
                }

                if let Some(c_gpu_mem) = self.c_gpu_mem {
                    for (inst, bytes) in read_counter_large(c_gpu_mem) {
                        if bytes > 0 {
                            if let Some(pid) = parse_gpu_counter_pid(&inst) {
                                let rm = raw_metrics.entry(pid).or_insert_with(|| {
                                    RawProcessMetric {
                                        pid,
                                        ..Default::default()
                                    }
                                });
                                rm.vram_bytes = rm.vram_bytes.saturating_add(bytes as u64);
                            }
                        }
                    }
                }

                if let Some(c_gpu_util) = self.c_gpu_util {
                    for (inst, pct) in read_counter_double(c_gpu_util) {
                        if pct > 0.0 {
                            if let Some(pid) = parse_gpu_counter_pid(&inst) {
                                let rm = raw_metrics.entry(pid).or_insert_with(|| {
                                    RawProcessMetric {
                                        pid,
                                        ..Default::default()
                                    }
                                });
                                rm.gpu_percent = rm.gpu_percent.max(pct.clamp(0.0, 100.0));
                            }
                        }
                    }
                }
            }

            aggregate_and_classify(&processes, &raw_metrics, &visible_pids, config)
        }
    }

    impl Drop for ProcessAnalyzer {
        fn drop(&mut self) {
            if self.query != 0 {
                unsafe {
                    PdhCloseQuery(self.query);
                }
            }
        }
    }
}

#[cfg(not(windows))]
mod stub_impl {
    use super::*;

    pub struct ProcessAnalyzer;

    impl ProcessAnalyzer {
        pub fn new() -> Self {
            Self
        }

        pub fn sample(&mut self, _config: &Config) -> Vec<AnalyzedApp> {
            Vec::new()
        }
    }
}

#[cfg(windows)]
pub use win_impl::ProcessAnalyzer;

#[cfg(not(windows))]
pub use stub_impl::ProcessAnalyzer;

impl Default for ProcessAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_wddm_gpu_counter_pids() {
        assert_eq!(
            parse_gpu_counter_pid("pid_12345_luid_0x00000000_0x00010a4f_phys_0_eng_0_engtype_3D"),
            Some(12345)
        );
        assert_eq!(
            parse_gpu_counter_pid("pid_404_luid_0x00000000_0x0000d210_phys_0"),
            Some(404)
        );
        assert_eq!(parse_gpu_counter_pid("_Total"), None);
        assert_eq!(parse_gpu_counter_pid("pid_abc_luid"), None);
    }

    #[test]
    fn aggregates_multi_process_and_classifies_statuses() {
        let mut cfg = Config::default();
        cfg.whitelist_processes.push("Discord.exe".to_string());
        cfg.kill_processes
            .iter_mut()
            .find(|r| r.name == "chrome.exe")
            .unwrap()
            .enabled = true;

        let processes = vec![
            RunningProcess {
                pid: 10,
                name: "chrome.exe".to_string(),
            },
            RunningProcess {
                pid: 11,
                name: "chrome.exe".to_string(),
            },
            RunningProcess {
                pid: 20,
                name: "Discord.exe".to_string(),
            },
            RunningProcess {
                pid: 30,
                name: "Spotify.exe".to_string(),
            },
            RunningProcess {
                pid: 40,
                name: "MsMpEng.exe".to_string(),
            },
            RunningProcess {
                pid: 50,
                name: "CustomHeavyApp.exe".to_string(),
            },
            RunningProcess {
                pid: 60,
                name: "tinybg.exe".to_string(),
            },
        ];

        let mut metrics = HashMap::new();
        metrics.insert(
            10,
            RawProcessMetric {
                pid: 10,
                ram_bytes: 300 * 1024 * 1024,
                cpu_percent: 2.0,
                gpu_percent: 5.0,
                vram_bytes: 120 * 1024 * 1024,
            },
        );
        metrics.insert(
            11,
            RawProcessMetric {
                pid: 11,
                ram_bytes: 500 * 1024 * 1024,
                cpu_percent: 3.5,
                gpu_percent: 8.0,
                vram_bytes: 80 * 1024 * 1024,
            },
        );
        metrics.insert(
            20,
            RawProcessMetric {
                pid: 20,
                ram_bytes: 400 * 1024 * 1024,
                cpu_percent: 1.0,
                gpu_percent: 1.0,
                vram_bytes: 90 * 1024 * 1024,
            },
        );
        metrics.insert(
            50,
            RawProcessMetric {
                pid: 50,
                ram_bytes: 250 * 1024 * 1024,
                cpu_percent: 6.0,
                gpu_percent: 0.0,
                vram_bytes: 0,
            },
        );
        metrics.insert(
            60,
            RawProcessMetric {
                pid: 60,
                ram_bytes: 5 * 1024 * 1024,
                cpu_percent: 0.0,
                gpu_percent: 0.0,
                vram_bytes: 0,
            },
        );

        let visible = HashSet::new();
        let apps = aggregate_and_classify(&processes, &metrics, &visible, &cfg);

        let chrome = apps.iter().find(|a| a.normalized_name == "chrome").unwrap();
        assert_eq!(chrome.instance_count, 2);
        assert_eq!(chrome.ram_mb, 800);
        assert_eq!(chrome.vram_mb, 200);
        assert!((chrome.cpu_percent - 5.5).abs() < 0.01);
        assert!((chrome.gpu_percent - 8.0).abs() < 0.01);
        assert_eq!(chrome.status, AppStopStatus::KillEnabled);
        assert_eq!(chrome.suggested_category, ResourceCategory::Gpu);
        assert!(chrome.stoppable);

        let discord = apps.iter().find(|a| a.normalized_name == "discord").unwrap();
        assert_eq!(discord.status, AppStopStatus::Whitelisted);
        assert!(!discord.stoppable);

        let spotify = apps.iter().find(|a| a.normalized_name == "spotify").unwrap();
        assert_eq!(spotify.status, AppStopStatus::KillDisabled);
        assert!(spotify.stoppable);

        let defender = apps.iter().find(|a| a.normalized_name == "msmpeng").unwrap();
        assert!(matches!(defender.status, AppStopStatus::Protected(_)));
        assert!(!defender.stoppable);

        let heavy = apps
            .iter()
            .find(|a| a.normalized_name == "customheavyapp")
            .unwrap();
        assert_eq!(heavy.status, AppStopStatus::StoppableCandidate);
        assert_eq!(heavy.suggested_category, ResourceCategory::Cpu);
        assert!(heavy.stoppable);

        let tiny = apps.iter().find(|a| a.normalized_name == "tinybg").unwrap();
        assert_eq!(tiny.status, AppStopStatus::BackgroundOther);
        assert!(!tiny.stoppable);

        // Vérifie que chrome est en premier par impact
        assert_eq!(apps[0].normalized_name, "chrome");

        let filtered = filter_apps(&apps, FilterMode::Stoppable);
        assert!(filtered.iter().any(|a| a.normalized_name == "chrome"));
        assert!(filtered.iter().any(|a| a.normalized_name == "discord"));
        assert!(!filtered.iter().any(|a| a.normalized_name == "msmpeng"));
        assert!(!filtered.iter().any(|a| a.normalized_name == "tinybg"));
    }
}
