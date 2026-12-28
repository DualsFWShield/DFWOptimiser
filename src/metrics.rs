//! Télémétrie locale avant / après : RAM, CPU global et VRAM dédiée (PDH ou fallback nvidia-smi).

use crate::win_utils;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Instantané réseau passif (débit en temps réel via `GetIfTable2` + ping léger optionnel).
#[derive(Debug, Clone, Default)]
pub struct LiveNetworkMetrics {
    pub link_type: &'static str,
    pub adapter_name: String,
    pub rx_bytes_per_sec: u64,
    pub tx_bytes_per_sec: u64,
    pub link_speed_mbps: u64,
    pub ping_ms: Option<f64>,
}

/// Formate un débit réseau en unité lisible française (`0 Ko/s`, `340 Ko/s`, `2.4 Mo/s`, `1.12 Go/s`).
pub fn format_rate_fr(bytes_per_sec: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes_per_sec as f64;
    if bytes_per_sec == 0 {
        "0 Ko/s".to_string()
    } else if b < MB {
        let kb = (b / KB).max(1.0);
        format!("{kb:.0} Ko/s")
    } else if b < GB {
        format!("{:.1} Mo/s", b / MB)
    } else {
        format!("{:.2} Go/s", b / GB)
    }
}

/// Instantané rapide de la mémoire physique et virtuelle (sans délai CPU).
#[derive(Debug, Clone, Copy, Default)]
pub struct MemorySnapshot {
    pub ram_total_mb: u64,
    pub ram_used_mb: u64,
    pub ram_free_mb: u64,
    pub ram_load_percent: u32,
    pub virtual_total_mb: u64,
    pub virtual_used_mb: u64,
    pub virtual_free_mb: u64,
}

/// Instantané local des ressources système.
#[derive(Debug, Clone, Default)]
pub struct SystemMetrics {
    pub ram_total_mb: u64,
    pub ram_used_mb: u64,
    pub ram_free_mb: u64,
    pub ram_load_percent: u32,
    pub virtual_total_mb: u64,
    pub virtual_used_mb: u64,
    pub virtual_free_mb: u64,
    pub cpu_percent: f64,
    pub vram_used_mb: Option<u64>,
    pub vram_source: &'static str,
    pub net: LiveNetworkMetrics,
}

/// Moniteur passif de débit réseau (`GetIfTable2` / `FreeMibTable`, < 0,1 ms).
pub struct NetworkThroughputMonitor {
    last_rx: u64,
    last_tx: u64,
    last_at: Option<Instant>,
}

impl Default for NetworkThroughputMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl NetworkThroughputMonitor {
    pub fn new() -> Self {
        Self {
            last_rx: 0,
            last_tx: 0,
            last_at: None,
        }
    }

    #[cfg(windows)]
    pub fn sample(&mut self, ping_ms: Option<f64>) -> LiveNetworkMetrics {
        use windows_sys::Win32::Foundation::NO_ERROR;
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            FreeMibTable, GetIfTable2, IF_TYPE_IEEE80211, MIB_IF_TABLE2,
        };
        use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;

        const VIRTUAL_PATTERNS: &[&str] = &[
            "vethernet",
            "bluetooth",
            "vmware",
            "virtualbox",
            "loopback",
            "tap",
            "tun",
            "vpn",
            "wireguard",
            "tailscale",
            "zerotier",
            "warp",
            "qos",
            "wfp",
            "filter",
            "npcap",
            "miniport",
        ];

        let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        let rc = unsafe { GetIfTable2(&mut table) };
        if rc != NO_ERROR || table.is_null() {
            return LiveNetworkMetrics {
                link_type: "",
                ping_ms,
                ..LiveNetworkMetrics::default()
            };
        }

        let mut total_rx = 0u64;
        let mut total_tx = 0u64;
        let mut best_hw: Option<(&'static str, String, u64, bool)> = None;
        let mut best_fallback: Option<(&'static str, String, u64, bool)> = None;

        unsafe {
            let count = (*table).NumEntries as usize;
            let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), count);

            for row in rows {
                if row.OperStatus != IfOperStatusUp || row.Type == 24 || row.TunnelType != 0 {
                    continue;
                }
                let alias = win_utils::from_wide_null(&row.Alias);
                let desc = win_utils::from_wide_null(&row.Description);
                let lower_a = alias.to_ascii_lowercase();
                let lower_d = desc.to_ascii_lowercase();
                if VIRTUAL_PATTERNS
                    .iter()
                    .any(|p| lower_a.contains(p) || lower_d.contains(p))
                {
                    continue;
                }
                let is_hw = (row.InterfaceAndOperStatusFlags._bitfield & 0x01) != 0;
                let is_wifi = row.Type == IF_TYPE_IEEE80211;
                let link_type = if is_wifi { "Wi-Fi" } else { "Ethernet" };
                let speed_mbps = row.ReceiveLinkSpeed / 1_000_000;
                let name = if !desc.trim().is_empty() {
                    desc.trim().to_string()
                } else {
                    alias.trim().to_string()
                };

                if is_hw {
                    total_rx = total_rx.saturating_add(row.InOctets);
                    total_tx = total_tx.saturating_add(row.OutOctets);
                    let replace = match &best_hw {
                        None => true,
                        Some((_, _, _, prev_wifi)) => *prev_wifi && !is_wifi,
                    };
                    if replace {
                        best_hw = Some((link_type, name, speed_mbps, is_wifi));
                    }
                } else if best_fallback.is_none() || (best_fallback.as_ref().is_some_and(|x| x.3) && !is_wifi) {
                    best_fallback = Some((link_type, name, speed_mbps, is_wifi));
                }
            }

            if best_hw.is_none() {
                for row in rows {
                    if row.OperStatus != IfOperStatusUp || row.Type == 24 || row.TunnelType != 0 {
                        continue;
                    }
                    let alias = win_utils::from_wide_null(&row.Alias);
                    let desc = win_utils::from_wide_null(&row.Description);
                    let lower_a = alias.to_ascii_lowercase();
                    let lower_d = desc.to_ascii_lowercase();
                    if VIRTUAL_PATTERNS
                        .iter()
                        .any(|p| lower_a.contains(p) || lower_d.contains(p))
                    {
                        continue;
                    }
                    total_rx = total_rx.saturating_add(row.InOctets);
                    total_tx = total_tx.saturating_add(row.OutOctets);
                }
            }

            FreeMibTable(table as *const std::ffi::c_void);
        }

        let now = Instant::now();
        let (rx_rate, tx_rate) = match self.last_at {
            Some(prev) => {
                let dt = now.saturating_duration_since(prev).as_secs_f64();
                if dt > 0.05 && total_rx >= self.last_rx && total_tx >= self.last_tx {
                    (
                        ((total_rx - self.last_rx) as f64 / dt) as u64,
                        ((total_tx - self.last_tx) as f64 / dt) as u64,
                    )
                } else {
                    (0, 0)
                }
            }
            None => (0, 0),
        };
        self.last_rx = total_rx;
        self.last_tx = total_tx;
        self.last_at = Some(now);

        match best_hw.or(best_fallback) {
            Some((link_type, adapter_name, link_speed_mbps, _)) => LiveNetworkMetrics {
                link_type,
                adapter_name,
                rx_bytes_per_sec: rx_rate,
                tx_bytes_per_sec: tx_rate,
                link_speed_mbps,
                ping_ms,
            },
            None => LiveNetworkMetrics {
                link_type: "Hors ligne",
                adapter_name: String::new(),
                rx_bytes_per_sec: 0,
                tx_bytes_per_sec: 0,
                link_speed_mbps: 0,
                ping_ms: None,
            },
        }
    }

    #[cfg(not(windows))]
    pub fn sample(&mut self, ping_ms: Option<f64>) -> LiveNetworkMetrics {
        LiveNetworkMetrics {
            link_type: "",
            ping_ms,
            ..LiveNetworkMetrics::default()
        }
    }
}

/// Compteurs des actions réellement effectuées lors de l'activation.
#[derive(Debug, Clone, Default)]
pub struct ActionCounts {
    pub processes_ram: usize,
    pub processes_cpu: usize,
    pub processes_gpu: usize,
    pub services_stopped: usize,
}

impl ActionCounts {
    pub fn total_processes(&self) -> usize {
        self.processes_ram + self.processes_cpu + self.processes_gpu
    }
}

/// Calcule le pourcentage CPU entre deux échantillons `GetSystemTimes`.
/// Attention : sous Windows, `kernel` inclut déjà `idle`.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn compute_cpu_percent(
    idle1: u64,
    kernel1: u64,
    user1: u64,
    idle2: u64,
    kernel2: u64,
    user2: u64,
) -> f64 {
    let idle_delta = idle2.saturating_sub(idle1);
    let kernel_delta = kernel2.saturating_sub(kernel1);
    let user_delta = user2.saturating_sub(user1);
    let total = kernel_delta.saturating_add(user_delta);
    if total == 0 {
        return 0.0;
    }
    let busy = total.saturating_sub(idle_delta);
    (busy as f64 / total as f64 * 100.0).clamp(0.0, 100.0)
}

/// Parse la sortie CSV de `nvidia-smi --query-gpu=memory.used,memory.total --format=csv,noheader,nounits`
/// et retourne la somme de la VRAM utilisée en Mo.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn parse_nvidia_smi_vram_mb(output: &str) -> Option<u64> {
    let mut total_used = 0u64;
    let mut found = false;
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some(first_col) = trimmed.split(',').next() else {
            continue;
        };
        if let Ok(used) = first_col.trim().parse::<u64>() {
            total_used = total_used.saturating_add(used);
            found = true;
        }
    }
    if found {
        Some(total_used)
    } else {
        None
    }
}

#[cfg(windows)]
pub fn read_memory_snapshot() -> MemorySnapshot {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

    unsafe {
        let mut status: MEMORYSTATUSEX = std::mem::zeroed();
        status.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
        if GlobalMemoryStatusEx(&mut status) == 0 {
            return MemorySnapshot::default();
        }
        let ram_total_mb = status.ullTotalPhys / (1024 * 1024);
        let ram_free_mb = status.ullAvailPhys / (1024 * 1024);
        let ram_used_mb = ram_total_mb.saturating_sub(ram_free_mb);
        let virtual_total_mb = status.ullTotalPageFile / (1024 * 1024);
        let virtual_free_mb = status.ullAvailPageFile / (1024 * 1024);
        let virtual_used_mb = virtual_total_mb.saturating_sub(virtual_free_mb);
        MemorySnapshot {
            ram_total_mb,
            ram_used_mb,
            ram_free_mb,
            ram_load_percent: status.dwMemoryLoad,
            virtual_total_mb,
            virtual_used_mb,
            virtual_free_mb,
        }
    }
}

#[cfg(not(windows))]
pub fn read_memory_snapshot() -> MemorySnapshot {
    MemorySnapshot::default()
}

#[cfg(windows)]
fn filetime_to_u64(ft: windows_sys::Win32::Foundation::FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
}

#[cfg(windows)]
fn read_cpu_percent() -> f64 {
    use std::thread;
    use std::time::Duration;
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::GetSystemTimes;

    let mut idle1 = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let mut kernel1 = idle1;
    let mut user1 = idle1;
    let mut idle2 = idle1;
    let mut kernel2 = idle1;
    let mut user2 = idle1;

    unsafe {
        if GetSystemTimes(&mut idle1, &mut kernel1, &mut user1) == 0 {
            return 0.0;
        }
    }
    thread::sleep(Duration::from_millis(500));
    unsafe {
        if GetSystemTimes(&mut idle2, &mut kernel2, &mut user2) == 0 {
            return 0.0;
        }
    }

    compute_cpu_percent(
        filetime_to_u64(idle1),
        filetime_to_u64(kernel1),
        filetime_to_u64(user1),
        filetime_to_u64(idle2),
        filetime_to_u64(kernel2),
        filetime_to_u64(user2),
    )
}

/// Lit la VRAM dédiée globale via les compteurs Windows PDH (`\GPU Adapter Memory(*)\Dedicated Usage`).
#[cfg(windows)]
fn read_vram_pdh_mb() -> Option<u64> {
    use windows_sys::Win32::System::Performance::{
        PdhAddEnglishCounterW, PdhCloseQuery, PdhCollectQueryData, PdhGetFormattedCounterArrayW,
        PdhOpenQueryW, PDH_FMT_COUNTERVALUE_ITEM_W, PDH_FMT_LARGE,
    };

    const ERROR_SUCCESS_U32: u32 = 0;
    const PDH_MORE_DATA_U32: u32 = 0x8000_07D2;

    let counter_path = win_utils::to_wide_null(r"\GPU Adapter Memory(*)\Dedicated Usage");
    let mut query: isize = 0;
    let mut counter: isize = 0;

    unsafe {
        if PdhOpenQueryW(std::ptr::null(), 0, &mut query) != ERROR_SUCCESS_U32 {
            return None;
        }

        let result = (|| -> Option<u64> {
            if PdhAddEnglishCounterW(query, counter_path.as_ptr(), 0, &mut counter)
                != ERROR_SUCCESS_U32
            {
                return None;
            }
            if PdhCollectQueryData(query) != ERROR_SUCCESS_U32 {
                return None;
            }

            let mut buf_size: u32 = 0;
            let mut item_count: u32 = 0;
            let probe = PdhGetFormattedCounterArrayW(
                counter,
                PDH_FMT_LARGE,
                &mut buf_size,
                &mut item_count,
                std::ptr::null_mut(),
            );
            if probe != PDH_MORE_DATA_U32 && probe != ERROR_SUCCESS_U32 {
                return None;
            }
            if buf_size == 0 {
                return None;
            }

            let item_size = std::mem::size_of::<PDH_FMT_COUNTERVALUE_ITEM_W>();
            let capacity = (buf_size as usize).div_ceil(item_size).max(1);
            let mut buffer: Vec<PDH_FMT_COUNTERVALUE_ITEM_W> = Vec::with_capacity(capacity);
            buffer.resize(capacity, std::mem::zeroed());

            let status = PdhGetFormattedCounterArrayW(
                counter,
                PDH_FMT_LARGE,
                &mut buf_size,
                &mut item_count,
                buffer.as_mut_ptr(),
            );
            if status != ERROR_SUCCESS_U32 || item_count == 0 {
                return None;
            }

            let mut total_bytes: u64 = 0;
            for item in &buffer[..item_count as usize] {
                if item.FmtValue.CStatus == ERROR_SUCCESS_U32 {
                    let val = item.FmtValue.Anonymous.largeValue;
                    if val > 0 {
                        total_bytes = total_bytes.saturating_add(val as u64);
                    }
                }
            }
            Some(total_bytes / (1024 * 1024))
        })();

        PdhCloseQuery(query);
        result
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
fn read_vram_nvidia_smi_mb() -> Option<u64> {
    let output = win_utils::run_hidden_command(
        "nvidia-smi",
        &[
            "--query-gpu=memory.used,memory.total",
            "--format=csv,noheader,nounits",
        ],
    )
    .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_nvidia_smi_vram_mb(&stdout)
}

/// Lit les compteurs bruts `GetSystemTimes` (idle, kernel, user) sans délai.
#[cfg(windows)]
fn read_raw_cpu_times() -> Option<(u64, u64, u64)> {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::GetSystemTimes;

    let mut idle = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let mut kernel = idle;
    let mut user = idle;
    unsafe {
        if GetSystemTimes(&mut idle, &mut kernel, &mut user) == 0 {
            return None;
        }
    }
    Some((
        filetime_to_u64(idle),
        filetime_to_u64(kernel),
        filetime_to_u64(user),
    ))
}

#[cfg(not(windows))]
fn read_raw_cpu_times() -> Option<(u64, u64, u64)> {
    None
}

/// Échantillonneur temps réel non-bloquant (zéro `sleep` 500 ms, PDH persistant, ping async).
pub struct LiveMetricsSampler {
    prev_cpu: Option<(u64, u64, u64)>,
    #[cfg(windows)]
    pdh_query: isize,
    #[cfg(windows)]
    pdh_counter: isize,
    #[cfg(windows)]
    pdh_tried: bool,
    #[cfg(windows)]
    pdh_ready: bool,
    #[cfg(windows)]
    pdh_buffer: Vec<windows_sys::Win32::System::Performance::PDH_FMT_COUNTERVALUE_ITEM_W>,
    last_nvidia_smi: Option<(Instant, Option<u64>)>,
    net_monitor: NetworkThroughputMonitor,
    last_ping_ms: Arc<Mutex<Option<f64>>>,
    ping_in_flight: Arc<AtomicBool>,
    last_ping_started: Option<Instant>,
}

impl Default for LiveMetricsSampler {
    fn default() -> Self {
        Self::new()
    }
}

impl LiveMetricsSampler {
    pub fn new() -> Self {
        Self {
            prev_cpu: read_raw_cpu_times(),
            #[cfg(windows)]
            pdh_query: 0,
            #[cfg(windows)]
            pdh_counter: 0,
            #[cfg(windows)]
            pdh_tried: false,
            #[cfg(windows)]
            pdh_ready: false,
            #[cfg(windows)]
            pdh_buffer: Vec::new(),
            last_nvidia_smi: None,
            net_monitor: NetworkThroughputMonitor::new(),
            last_ping_ms: Arc::new(Mutex::new(None)),
            ping_in_flight: Arc::new(AtomicBool::new(false)),
            last_ping_started: None,
        }
    }

    /// Réinitialise les bases CPU / débit réseau / ping au passage en arrière-plan
    /// afin d'éviter un delta lissé sur une longue période inactive.
    pub fn reset_baselines(&mut self) {
        self.prev_cpu = read_raw_cpu_times();
        self.net_monitor = NetworkThroughputMonitor::new();
        self.last_ping_started = None;
    }

    /// Libère les handles PDH persistants et le tampon scratch (ex. masquage dans le tray).
    /// La prochaine invocation de [`Self::sample_live`] réinitialisera PDH paresseusement.
    pub fn release_resources(&mut self) {
        #[cfg(windows)]
        {
            if self.pdh_query != 0 {
                unsafe {
                    windows_sys::Win32::System::Performance::PdhCloseQuery(self.pdh_query);
                }
            }
            self.pdh_query = 0;
            self.pdh_counter = 0;
            self.pdh_tried = false;
            self.pdh_ready = false;
            self.pdh_buffer.clear();
            self.pdh_buffer.shrink_to_fit();
        }
    }

    #[cfg(windows)]
    fn read_vram_pdh_persistent(&mut self) -> Option<u64> {
        use windows_sys::Win32::System::Performance::{
            PdhAddEnglishCounterW, PdhCloseQuery, PdhCollectQueryData,
            PdhGetFormattedCounterArrayW, PdhOpenQueryW, PDH_FMT_COUNTERVALUE_ITEM_W,
            PDH_FMT_LARGE,
        };

        const ERROR_SUCCESS_U32: u32 = 0;
        const PDH_MORE_DATA_U32: u32 = 0x8000_07D2;

        if !self.pdh_tried {
            self.pdh_tried = true;
            let counter_path = win_utils::to_wide_null(r"\GPU Adapter Memory(*)\Dedicated Usage");
            let mut query: isize = 0;
            let mut counter: isize = 0;
            unsafe {
                if PdhOpenQueryW(std::ptr::null(), 0, &mut query) == ERROR_SUCCESS_U32 {
                    if PdhAddEnglishCounterW(query, counter_path.as_ptr(), 0, &mut counter)
                        == ERROR_SUCCESS_U32
                    {
                        self.pdh_query = query;
                        self.pdh_counter = counter;
                        self.pdh_ready = true;
                    } else {
                        PdhCloseQuery(query);
                    }
                }
            }
        }

        if !self.pdh_ready || self.pdh_query == 0 {
            return None;
        }

        unsafe {
            if PdhCollectQueryData(self.pdh_query) != ERROR_SUCCESS_U32 {
                return None;
            }
            let mut buf_size: u32 = 0;
            let mut item_count: u32 = 0;
            let probe = PdhGetFormattedCounterArrayW(
                self.pdh_counter,
                PDH_FMT_LARGE,
                &mut buf_size,
                &mut item_count,
                std::ptr::null_mut(),
            );
            if probe != PDH_MORE_DATA_U32 && probe != ERROR_SUCCESS_U32 {
                return None;
            }
            if buf_size == 0 {
                return None;
            }
            let item_size = std::mem::size_of::<PDH_FMT_COUNTERVALUE_ITEM_W>();
            let capacity = (buf_size as usize).div_ceil(item_size).max(1);
            if self.pdh_buffer.len() < capacity {
                self.pdh_buffer.resize(capacity, std::mem::zeroed());
            }
            let mut actual_buf_size = (self.pdh_buffer.len() * item_size) as u32;

            let status = PdhGetFormattedCounterArrayW(
                self.pdh_counter,
                PDH_FMT_LARGE,
                &mut actual_buf_size,
                &mut item_count,
                self.pdh_buffer.as_mut_ptr(),
            );
            if status != ERROR_SUCCESS_U32 || item_count == 0 {
                return None;
            }
            let mut total_bytes: u64 = 0;
            for item in &self.pdh_buffer[..item_count as usize] {
                if item.FmtValue.CStatus == ERROR_SUCCESS_U32 {
                    let val = item.FmtValue.Anonymous.largeValue;
                    if val > 0 {
                        total_bytes = total_bytes.saturating_add(val as u64);
                    }
                }
            }
            Some(total_bytes / (1024 * 1024))
        }
    }

    fn read_vram_nvidia_throttled(&mut self) -> Option<u64> {
        let now = Instant::now();
        if let Some((at, cached)) = self.last_nvidia_smi {
            if now.saturating_duration_since(at) < Duration::from_secs(10) {
                return cached;
            }
        }
        let val = read_vram_nvidia_smi_mb();
        self.last_nvidia_smi = Some((now, val));
        val
    }

    fn maybe_spawn_ping(&mut self) {
        let now = Instant::now();
        let should_ping = self
            .last_ping_started
            .map(|t| now.saturating_duration_since(t) >= Duration::from_secs(4))
            .unwrap_or(true);
        if !should_ping {
            return;
        }
        if self.ping_in_flight.swap(true, Ordering::SeqCst) {
            return;
        }
        self.last_ping_started = Some(now);
        let ping_store = Arc::clone(&self.last_ping_ms);
        let in_flight = Arc::clone(&self.ping_in_flight);
        let spawned = std::thread::Builder::new()
            .name("dfw-live-ping".to_string())
            .spawn(move || {
                let stats = crate::network::ping_ipv4(
                    std::net::Ipv4Addr::new(1, 1, 1, 1),
                    "1.1.1.1",
                    None,
                    1,
                    350,
                );
                if let Ok(mut guard) = ping_store.lock() {
                    *guard = if stats.received > 0 {
                        Some(stats.avg_ms)
                    } else {
                        None
                    };
                }
                in_flight.store(false, Ordering::SeqCst);
            });
        if spawned.is_err() {
            self.ping_in_flight.store(false, Ordering::SeqCst);
        }
    }

    /// Capture instantanée des métriques live (RAM, CPU delta, VRAM PDH persistant, débit & ping async).
    pub fn sample_live(&mut self) -> SystemMetrics {
        let mem = read_memory_snapshot();
        let curr_cpu = read_raw_cpu_times();
        let cpu_percent = match (self.prev_cpu, curr_cpu) {
            (Some((i1, k1, u1)), Some((i2, k2, u2))) => compute_cpu_percent(i1, k1, u1, i2, k2, u2),
            _ => 0.0,
        };
        if curr_cpu.is_some() {
            self.prev_cpu = curr_cpu;
        }

        #[cfg(windows)]
        let (vram_used_mb, vram_source) = if let Some(mb) = self.read_vram_pdh_persistent() {
            (Some(mb), "PDH")
        } else if let Some(mb) = self.read_vram_nvidia_throttled() {
            (Some(mb), "nvidia-smi")
        } else {
            (None, "N/A")
        };

        #[cfg(not(windows))]
        let (vram_used_mb, vram_source) = (self.read_vram_nvidia_throttled(), "N/A (hors Windows)");

        self.maybe_spawn_ping();
        let current_ping = self.last_ping_ms.lock().ok().and_then(|g| *g);
        let net = self.net_monitor.sample(current_ping);

        SystemMetrics {
            ram_total_mb: mem.ram_total_mb,
            ram_used_mb: mem.ram_used_mb,
            ram_free_mb: mem.ram_free_mb,
            ram_load_percent: mem.ram_load_percent,
            virtual_total_mb: mem.virtual_total_mb,
            virtual_used_mb: mem.virtual_used_mb,
            virtual_free_mb: mem.virtual_free_mb,
            cpu_percent,
            vram_used_mb,
            vram_source,
            net,
        }
    }
}

#[cfg(windows)]
impl Drop for LiveMetricsSampler {
    fn drop(&mut self) {
        self.release_resources();
    }
}

/// Capture un snapshot complet des métriques système (RAM, CPU, VRAM).
#[cfg(windows)]
pub fn capture_metrics() -> SystemMetrics {
    let mem = read_memory_snapshot();
    let cpu_percent = read_cpu_percent();
    let (vram_used_mb, vram_source) = if let Some(mb) = read_vram_pdh_mb() {
        (Some(mb), "PDH")
    } else if let Some(mb) = read_vram_nvidia_smi_mb() {
        (Some(mb), "nvidia-smi")
    } else {
        (None, "N/A")
    };
    SystemMetrics {
        ram_total_mb: mem.ram_total_mb,
        ram_used_mb: mem.ram_used_mb,
        ram_free_mb: mem.ram_free_mb,
        ram_load_percent: mem.ram_load_percent,
        virtual_total_mb: mem.virtual_total_mb,
        virtual_used_mb: mem.virtual_used_mb,
        virtual_free_mb: mem.virtual_free_mb,
        cpu_percent,
        vram_used_mb,
        vram_source,
        net: LiveNetworkMetrics::default(),
    }
}

#[cfg(not(windows))]
pub fn capture_metrics() -> SystemMetrics {
    SystemMetrics {
        vram_source: "N/A (hors Windows)",
        ..SystemMetrics::default()
    }
}

fn format_vram(metrics: &SystemMetrics) -> String {
    match metrics.vram_used_mb {
        Some(mb) => format!("{mb} Mo ({})", metrics.vram_source),
        None => "N/A".to_string(),
    }
}

/// Affiche un snapshot simple (utilisé par `--status` ou `--dry-run`).
pub fn print_single_snapshot(metrics: &SystemMetrics) {
    println!("┌───────────────────────┬──────────────────────────┐");
    println!("│ Métrique              │ Valeur actuelle          │");
    println!("├───────────────────────┼──────────────────────────┤");
    println!(
        "│ RAM utilisée / totale │ {:>6} / {:<6} Mo       │",
        metrics.ram_used_mb, metrics.ram_total_mb
    );
    println!(
        "│ RAM libre             │ {:>6} Mo ({:>2} % charge)   │",
        metrics.ram_free_mb, metrics.ram_load_percent
    );
    println!(
        "│ Virtuelle (pagefile)  │ {:>6} / {:<6} Mo       │",
        metrics.virtual_used_mb, metrics.virtual_total_mb
    );
    println!(
        "│ CPU global            │ {:>5.1} %                  │",
        metrics.cpu_percent
    );
    println!(
        "│ VRAM dédiée utilisée  │ {:<24} │",
        format_vram(metrics)
    );
    println!("└───────────────────────┴──────────────────────────┘");
}

/// Affiche le tableau comparatif avant / après activation.
pub fn print_comparison_table(
    before: &SystemMetrics,
    after: &SystemMetrics,
    counts: &ActionCounts,
    power_plan_summary: Option<&str>,
) {
    let ram_freed_mb = before.ram_used_mb as i64 - after.ram_used_mb as i64;
    let cpu_delta = after.cpu_percent - before.cpu_percent;
    let vram_delta = match (before.vram_used_mb, after.vram_used_mb) {
        (Some(b), Some(a)) => format!("{:+} Mo", a as i64 - b as i64),
        _ => "N/A".to_string(),
    };
    let vram_before = before
        .vram_used_mb
        .map(|v| format!("{v} Mo"))
        .unwrap_or_else(|| "N/A".to_string());
    let vram_after = after
        .vram_used_mb
        .map(|v| format!("{v} Mo"))
        .unwrap_or_else(|| "N/A".to_string());

    println!("┌───────────────────────┬──────────────┬──────────────┬──────────────┐");
    println!("│ Métrique              │ Avant        │ Après        │ Delta        │");
    println!("├───────────────────────┼──────────────┼──────────────┼──────────────┤");
    println!(
        "│ RAM utilisée          │ {:>8} Mo  │ {:>8} Mo  │ {:>+8} Mo  │",
        before.ram_used_mb,
        after.ram_used_mb,
        after.ram_used_mb as i64 - before.ram_used_mb as i64
    );
    println!(
        "│ RAM libre             │ {:>8} Mo  │ {:>8} Mo  │ {:>+8} Mo  │",
        before.ram_free_mb,
        after.ram_free_mb,
        ram_freed_mb
    );
    println!(
        "│ CPU global            │ {:>10.1} % │ {:>10.1} % │ {:>+10.1} % │",
        before.cpu_percent, after.cpu_percent, cpu_delta
    );
    println!(
        "│ VRAM dédiée utilisée  │ {:>12} │ {:>12} │ {:>12} │",
        vram_before, vram_after, vram_delta
    );
    println!("└───────────────────────┴──────────────┴──────────────┴──────────────┘");
    println!(
        "Actions : {} processus fermé(s) (ram: {}, cpu: {}, gpu: {}), {} service(s) arrêté(s).",
        counts.total_processes(),
        counts.processes_ram,
        counts.processes_cpu,
        counts.processes_gpu,
        counts.services_stopped
    );
    if ram_freed_mb > 0 {
        println!("RAM libérée estimée : {ram_freed_mb} Mo.");
    }
    if let Some(summary) = power_plan_summary {
        println!("Plan d'alimentation : {summary}");
    }
}

/// Formate un résumé compact avant/après pour le journal de l'interface graphique.
pub fn format_compact_delta(
    before: &SystemMetrics,
    after: &SystemMetrics,
    counts: &ActionCounts,
    power_plan_summary: Option<&str>,
) -> String {
    let ram_freed_mb = before.ram_used_mb as i64 - after.ram_used_mb as i64;
    let vram_part = match (before.vram_used_mb, after.vram_used_mb) {
        (Some(b), Some(a)) => format!(", VRAM {} -> {} Mo ({:+} Mo)", b, a, a as i64 - b as i64),
        _ => String::new(),
    };
    let plan_part = power_plan_summary
        .map(|s| format!(" | Plan : {s}"))
        .unwrap_or_default();
    format!(
        "RAM {} -> {} Mo (libérée: {:+} Mo), CPU {:.1}% -> {:.1}%{} | {} proc (ram:{}, cpu:{}, gpu:{}), {} svc{plan_part}",
        before.ram_used_mb,
        after.ram_used_mb,
        ram_freed_mb,
        before.cpu_percent,
        after.cpu_percent,
        vram_part,
        counts.total_processes(),
        counts.processes_ram,
        counts.processes_cpu,
        counts.processes_gpu,
        counts.services_stopped,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_cpu_percentage_correctly() {
        // kernel includes idle: idle delta = 300, kernel delta = 500, user delta = 500
        // total = 1000, busy = 700 => 70%
        let pct = compute_cpu_percent(100, 1000, 2000, 400, 1500, 2500);
        assert!((pct - 70.0).abs() < 0.001);
        assert_eq!(compute_cpu_percent(10, 20, 30, 10, 20, 30), 0.0);
    }

    #[test]
    fn parses_nvidia_smi_output() {
        assert_eq!(parse_nvidia_smi_vram_mb("1240, 12288\n"), Some(1240));
        assert_eq!(
            parse_nvidia_smi_vram_mb("1000, 8192\n500, 8192\n"),
            Some(1500)
        );
        assert_eq!(parse_nvidia_smi_vram_mb(""), None);
        assert_eq!(parse_nvidia_smi_vram_mb("N/A, N/A\n"), None);
    }

    #[test]
    fn formats_network_rates_in_french() {
        assert_eq!(format_rate_fr(0), "0 Ko/s");
        assert_eq!(format_rate_fr(512), "1 Ko/s");
        assert_eq!(format_rate_fr(340 * 1024), "340 Ko/s");
        assert_eq!(format_rate_fr((2.4 * 1024.0 * 1024.0) as u64), "2.4 Mo/s");
        assert_eq!(
            format_rate_fr((1.12 * 1024.0 * 1024.0 * 1024.0) as u64),
            "1.12 Go/s"
        );
    }

    #[test]
    fn live_metrics_sampler_runs_without_blocking_sleep() {
        let mut sampler = LiveMetricsSampler::new();
        let t_first = Instant::now();
        let first = sampler.sample_live();
        let first_elapsed = t_first.elapsed();
        assert!(first.cpu_percent >= 0.0 && first.cpu_percent <= 100.0);
        // La 1re ouverture PDH Windows charge les compteurs une seule fois ; les appels suivants
        // réutilisent le handle persistant sans aucun sleep(500ms).
        let t_second = Instant::now();
        let second = sampler.sample_live();
        let second_elapsed = t_second.elapsed();
        assert!(second.cpu_percent >= 0.0 && second.cpu_percent <= 100.0);
        assert!(
            second_elapsed < Duration::from_millis(250),
            "2e appel trop lent ({second_elapsed:?}, 1er={first_elapsed:?})"
        );
        sampler.reset_baselines();
        let t_third = Instant::now();
        let third = sampler.sample_live();
        let third_elapsed = t_third.elapsed();
        assert!(third.cpu_percent >= 0.0 && third.cpu_percent <= 100.0);
        assert!(
            third_elapsed < Duration::from_millis(250),
            "3e appel trop lent ({third_elapsed:?}, 1er={first_elapsed:?})"
        );
    }
}
