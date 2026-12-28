//! Diagnostic réseau natif Win32 (`GetAdaptersAddresses`, ICMP `IcmpSendEcho`/`IcmpSendEcho2Ex`, Path MTU).
//!
//! 100 % indépendant de la langue de Windows (aucun parsing texte de `ping.exe`).

use crate::network::{DnsPreset, NetworkRoutingMode};
use std::net::Ipv4Addr;
use std::thread;

/// Informations essentielles d'une interface réseau Windows.
#[derive(Debug, Clone)]
pub struct NetworkAdapterInfo {
    pub interface_index: u32,
    pub alias: String,
    pub description: String,
    pub guid: String,
    pub if_type: u32,
    pub is_wifi: bool,
    pub is_up: bool,
    pub ipv4: Option<Ipv4Addr>,
    pub gateway_v4: Option<Ipv4Addr>,
    pub dns_v4: Vec<Ipv4Addr>,
    pub mtu: u32,
    pub is_virtual: bool,
}

/// Statistiques agrégées d'une série de pings ICMP.
#[derive(Debug, Clone)]
pub struct PingStats {
    pub target: String,
    pub label: String,
    pub sent: u32,
    pub received: u32,
    pub min_ms: f64,
    pub avg_ms: f64,
    pub max_ms: f64,
    pub jitter_ms: f64,
    pub loss_percent: f64,
}

impl PingStats {
    pub fn unreachable(target: impl Into<String>, label: impl Into<String>, sent: u32) -> Self {
        Self {
            target: target.into(),
            label: label.into(),
            sent,
            received: 0,
            min_ms: 0.0,
            avg_ms: 0.0,
            max_ms: 0.0,
            jitter_ms: 0.0,
            loss_percent: 100.0,
        }
    }

    pub fn from_samples(
        target: impl Into<String>,
        label: impl Into<String>,
        sent: u32,
        samples: &[f64],
    ) -> Self {
        if samples.is_empty() || sent == 0 {
            return Self::unreachable(target, label, sent);
        }
        let received = samples.len() as u32;
        let mut min_ms = f64::MAX;
        let mut max_ms = 0.0f64;
        let mut sum = 0.0f64;
        for &s in samples {
            if s < min_ms {
                min_ms = s;
            }
            if s > max_ms {
                max_ms = s;
            }
            sum += s;
        }
        let avg_ms = sum / samples.len() as f64;
        let jitter_ms = (max_ms - min_ms).max(0.0);
        let loss_percent = ((sent.saturating_sub(received)) as f64 / sent as f64) * 100.0;
        Self {
            target: target.into(),
            label: label.into(),
            sent,
            received,
            min_ms,
            avg_ms,
            max_ms,
            jitter_ms,
            loss_percent,
        }
    }

    /// Score combiné inspiré d'AetherRoute V7 (plus bas = meilleur lien).
    pub fn route_score(&self) -> f64 {
        if self.received == 0 {
            return 99999.0;
        }
        (self.loss_percent * 25.0) + self.avg_ms + (self.jitter_ms * 0.5)
    }
}

/// Résultat comparatif Wi-Fi vs Ethernet/USB.
#[derive(Debug, Clone)]
pub struct LinkBenchmarkReport {
    pub wifi_label: String,
    pub wifi_stats: Option<PingStats>,
    pub eth_label: String,
    pub eth_stats: Option<PingStats>,
    pub recommended_mode: NetworkRoutingMode,
    pub recommendation_fr: String,
}

/// Rapport complet d'analyse réseau (liens, DNS, serveurs de jeu, MTU).
#[derive(Debug, Clone)]
pub struct NetworkAnalysisReport {
    pub quality_score: u8,
    pub quality_label_fr: String,
    pub links: LinkBenchmarkReport,
    pub dns_results: Vec<PingStats>,
    pub fastest_dns: Option<DnsPreset>,
    pub game_servers: Vec<PingStats>,
    pub discovered_mtu: Option<u32>,
}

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
    "hotspotshield",
    "warp",
];

fn is_virtual_adapter(alias: &str, desc: &str) -> bool {
    let a = alias.to_ascii_lowercase();
    let d = desc.to_ascii_lowercase();
    VIRTUAL_PATTERNS.iter().any(|p| a.contains(p) || d.contains(p))
}

#[cfg(windows)]
mod win_impl {
    use super::*;
    use crate::win_utils::from_wide_null;
    use std::ffi::{c_void, CStr};
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho, IcmpSendEcho2Ex,
        GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_INCLUDE_PREFIX, ICMP_ECHO_REPLY, IF_TYPE_IEEE80211,
        IP_ADAPTER_ADDRESSES_LH, IP_OPTION_INFORMATION,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

    const IP_FLAG_DF: u8 = 0x02;

    unsafe fn sockaddr_to_ipv4(sa: *const windows_sys::Win32::Networking::WinSock::SOCKADDR) -> Option<Ipv4Addr> {
        if sa.is_null() {
            return None;
        }
        if (*sa).sa_family != AF_INET {
            return None;
        }
        let sin = &*(sa as *const SOCKADDR_IN);
        let bytes = sin.sin_addr.S_un.S_addr.to_ne_bytes();
        let ip = Ipv4Addr::from(bytes);
        if ip.is_unspecified() {
            None
        } else {
            Some(ip)
        }
    }

    pub fn discover_adapters() -> Vec<NetworkAdapterInfo> {
        let mut adapters = Vec::new();
        let flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_INCLUDE_PREFIX;
        let mut buf_len: u32 = 16 * 1024;
        let mut buf = vec![0u8; buf_len as usize];

        let mut rc = unsafe {
            GetAdaptersAddresses(
                AF_INET as u32,
                flags,
                null(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut buf_len,
            )
        };
        if rc == ERROR_BUFFER_OVERFLOW {
            buf.resize(buf_len as usize + 1024, 0);
            rc = unsafe {
                GetAdaptersAddresses(
                    AF_INET as u32,
                    flags,
                    null(),
                    buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                    &mut buf_len,
                )
            };
        }
        if rc != ERROR_SUCCESS {
            return adapters;
        }

        let mut ptr = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !ptr.is_null() {
            unsafe {
                let a = &*ptr;
                let if_index = a.Anonymous1.Anonymous.IfIndex;
                let alias = if !a.FriendlyName.is_null() {
                    let mut len = 0usize;
                    while *a.FriendlyName.add(len) != 0 {
                        len += 1;
                    }
                    from_wide_null(std::slice::from_raw_parts(a.FriendlyName, len + 1))
                } else {
                    String::new()
                };
                let description = if !a.Description.is_null() {
                    let mut len = 0usize;
                    while *a.Description.add(len) != 0 {
                        len += 1;
                    }
                    from_wide_null(std::slice::from_raw_parts(a.Description, len + 1))
                } else {
                    String::new()
                };
                let guid = if !a.AdapterName.is_null() {
                    CStr::from_ptr(a.AdapterName as *const i8)
                        .to_string_lossy()
                        .into_owned()
                } else {
                    String::new()
                };

                let mut ipv4 = None;
                let mut u = a.FirstUnicastAddress;
                while !u.is_null() {
                    if let Some(ip) = sockaddr_to_ipv4((*u).Address.lpSockaddr) {
                        ipv4 = Some(ip);
                        break;
                    }
                    u = (*u).Next;
                }

                let mut gateway_v4 = None;
                let mut g = a.FirstGatewayAddress;
                while !g.is_null() {
                    if let Some(ip) = sockaddr_to_ipv4((*g).Address.lpSockaddr) {
                        gateway_v4 = Some(ip);
                        break;
                    }
                    g = (*g).Next;
                }

                let mut dns_v4 = Vec::new();
                let mut d = a.FirstDnsServerAddress;
                while !d.is_null() {
                    if let Some(ip) = sockaddr_to_ipv4((*d).Address.lpSockaddr) {
                        if !dns_v4.contains(&ip) {
                            dns_v4.push(ip);
                        }
                    }
                    d = (*d).Next;
                }

                let is_wifi = a.IfType == IF_TYPE_IEEE80211;
                let is_up = a.OperStatus == IfOperStatusUp;
                let is_virtual = is_virtual_adapter(&alias, &description);

                adapters.push(NetworkAdapterInfo {
                    interface_index: if_index,
                    alias,
                    description,
                    guid,
                    if_type: a.IfType,
                    is_wifi,
                    is_up,
                    ipv4,
                    gateway_v4,
                    dns_v4,
                    mtu: a.Mtu,
                    is_virtual,
                });

                ptr = a.Next;
            }
        }
        adapters
    }

    pub fn ping_ipv4(
        dest: Ipv4Addr,
        label: &str,
        source: Option<Ipv4Addr>,
        count: u32,
        timeout_ms: u32,
    ) -> PingStats {
        let target_str = dest.to_string();
        if count == 0 {
            return PingStats::unreachable(target_str, label, 0);
        }

        let icmp_handle = unsafe { IcmpCreateFile() };
        if icmp_handle.is_null() || icmp_handle == INVALID_HANDLE_VALUE {
            return PingStats::unreachable(target_str, label, count);
        }

        let payload = [0x44u8; 32]; // 'D' x 32
        let dest_u32 = u32::from_ne_bytes(dest.octets());
        let src_u32 = source.map(|ip| u32::from_ne_bytes(ip.octets()));
        let reply_size = std::mem::size_of::<ICMP_ECHO_REPLY>() + payload.len() + 32;
        let mut reply_buf = vec![0u8; reply_size];
        let mut samples = Vec::with_capacity(count as usize);

        for i in 0..count {
            let ret = unsafe {
                if let Some(s) = src_u32 {
                    IcmpSendEcho2Ex(
                        icmp_handle,
                        null_mut(),
                        None,
                        null(),
                        s,
                        dest_u32,
                        payload.as_ptr() as *const c_void,
                        payload.len() as u16,
                        null(),
                        reply_buf.as_mut_ptr() as *mut c_void,
                        reply_buf.len() as u32,
                        timeout_ms,
                    )
                } else {
                    IcmpSendEcho(
                        icmp_handle,
                        dest_u32,
                        payload.as_ptr() as *const c_void,
                        payload.len() as u16,
                        null(),
                        reply_buf.as_mut_ptr() as *mut c_void,
                        reply_buf.len() as u32,
                        timeout_ms,
                    )
                }
            };
            if ret > 0 {
                let reply = unsafe { &*(reply_buf.as_ptr() as *const ICMP_ECHO_REPLY) };
                if reply.Status == 0 {
                    samples.push(reply.RoundTripTime as f64);
                }
            }
            if i + 1 < count {
                std::thread::sleep(std::time::Duration::from_millis(45));
            }
        }

        unsafe {
            IcmpCloseHandle(icmp_handle);
        }
        PingStats::from_samples(target_str, label, count, &samples)
    }

    pub fn discover_path_mtu(dest: Ipv4Addr) -> Option<u32> {
        let icmp_handle = unsafe { IcmpCreateFile() };
        if icmp_handle.is_null() || icmp_handle == INVALID_HANDLE_VALUE {
            return None;
        }
        let dest_u32 = u32::from_ne_bytes(dest.octets());
        let opts = IP_OPTION_INFORMATION {
            Ttl: 64,
            Tos: 0,
            Flags: IP_FLAG_DF,
            OptionsSize: 0,
            OptionsData: null_mut(),
        };

        let mut found = None;
        for payload_size in [1472usize, 1464, 1452, 1420, 1400, 1360, 1300] {
            let payload = vec![0x41u8; payload_size];
            let reply_size = std::mem::size_of::<ICMP_ECHO_REPLY>() + payload_size + 64;
            let mut reply_buf = vec![0u8; reply_size];
            let ret = unsafe {
                IcmpSendEcho(
                    icmp_handle,
                    dest_u32,
                    payload.as_ptr() as *const c_void,
                    payload.len() as u16,
                    &opts,
                    reply_buf.as_mut_ptr() as *mut c_void,
                    reply_buf.len() as u32,
                    1200,
                )
            };
            if ret > 0 {
                let reply = unsafe { &*(reply_buf.as_ptr() as *const ICMP_ECHO_REPLY) };
                if reply.Status == 0 {
                    found = Some((payload_size + 28) as u32);
                    break;
                }
            }
        }

        unsafe {
            IcmpCloseHandle(icmp_handle);
        }
        found
    }
}

#[cfg(not(windows))]
mod win_impl {
    use super::*;

    pub fn discover_adapters() -> Vec<NetworkAdapterInfo> {
        Vec::new()
    }

    pub fn ping_ipv4(
        dest: Ipv4Addr,
        label: &str,
        _source: Option<Ipv4Addr>,
        count: u32,
        _timeout_ms: u32,
    ) -> PingStats {
        PingStats::unreachable(dest.to_string(), label, count)
    }

    pub fn discover_path_mtu(_dest: Ipv4Addr) -> Option<u32> {
        None
    }
}

pub use win_impl::{discover_adapters, discover_path_mtu, ping_ipv4};

/// Sélectionne le meilleur adaptateur Wi-Fi actif et le meilleur Ethernet/USB actif.
pub fn find_wifi_and_ethernet() -> (Option<NetworkAdapterInfo>, Option<NetworkAdapterInfo>) {
    let adapters = discover_adapters();
    let wifi = adapters
        .iter()
        .find(|a| a.is_wifi && a.is_up && a.ipv4.is_some())
        .cloned();
    let eth = adapters
        .iter()
        .find(|a| !a.is_wifi && !a.is_virtual && a.is_up && a.ipv4.is_some() && a.gateway_v4.is_some())
        .cloned();
    (wifi, eth)
}

/// Compare en parallèle les liens Wi-Fi et Ethernet/USB (6 pings ICMP natifs vers `1.1.1.1`).
pub fn benchmark_links() -> LinkBenchmarkReport {
    let (wifi_opt, eth_opt) = find_wifi_and_ethernet();
    let target = Ipv4Addr::new(1, 1, 1, 1);

    let wifi_label = wifi_opt
        .as_ref()
        .map(|w| w.alias.clone())
        .unwrap_or_else(|| "Déconnecté".to_string());
    let eth_label = eth_opt
        .as_ref()
        .map(|e| e.alias.clone())
        .unwrap_or_else(|| "Déconnecté".to_string());

    let wifi_ip = wifi_opt.as_ref().and_then(|w| w.ipv4);
    let eth_ip = eth_opt.as_ref().and_then(|e| e.ipv4);

    let (wifi_stats, eth_stats) = thread::scope(|s| {
        let wifi_handle = wifi_ip.map(|ip| {
            let lbl = wifi_label.as_str();
            s.spawn(move || ping_ipv4(target, lbl, Some(ip), 6, 900))
        });
        let eth_handle = eth_ip.map(|ip| {
            let lbl = eth_label.as_str();
            s.spawn(move || ping_ipv4(target, lbl, Some(ip), 6, 900))
        });
        (
            wifi_handle.and_then(|h| h.join().ok()),
            eth_handle.and_then(|h| h.join().ok()),
        )
    });

    let wifi_ok = wifi_stats.as_ref().map(|s| s.received > 0).unwrap_or(false);
    let eth_ok = eth_stats.as_ref().map(|s| s.received > 0).unwrap_or(false);
    let wifi_score = wifi_stats.as_ref().map(PingStats::route_score).unwrap_or(99999.0);
    let eth_score = eth_stats.as_ref().map(PingStats::route_score).unwrap_or(99999.0);

    let (recommended_mode, recommendation_fr) = match (wifi_ok, eth_ok) {
        (true, true) => {
            if eth_score <= wifi_score {
                let e = eth_stats.as_ref().unwrap();
                (
                    NetworkRoutingMode::EthernetOnly,
                    format!(
                        "Recommandé : Eth/USB ({:.0} ms, {:.0}% perte)",
                        e.avg_ms, e.loss_percent
                    ),
                )
            } else {
                let w = wifi_stats.as_ref().unwrap();
                (
                    NetworkRoutingMode::SplitRoute,
                    format!(
                        "Recommandé : Split Route (Wi-Fi {:.0} ms, {:.0}% perte)",
                        w.avg_ms, w.loss_percent
                    ),
                )
            }
        }
        (false, true) => {
            let e = eth_stats.as_ref().unwrap();
            (
                NetworkRoutingMode::EthernetOnly,
                format!(
                    "Recommandé : Eth/USB ({:.0} ms, {:.0}% perte)",
                    e.avg_ms, e.loss_percent
                ),
            )
        }
        (true, false) => {
            let w = wifi_stats.as_ref().unwrap();
            (
                NetworkRoutingMode::WifiOnly,
                format!(
                    "Recommandé : Wi-Fi ({:.0} ms, {:.0}% perte)",
                    w.avg_ms, w.loss_percent
                ),
            )
        }
        (false, false) => (
            NetworkRoutingMode::Off,
            "Aucun lien internet actif n'a répondu.".to_string(),
        ),
    };

    LinkBenchmarkReport {
        wifi_label,
        wifi_stats,
        eth_label,
        eth_stats,
        recommended_mode,
        recommendation_fr,
    }
}

/// Exécute un diagnostic réseau complet en parallèle (liens, 4 DNS, serveurs de jeu, Path MTU)
/// via `std::thread::scope`.
pub fn run_full_network_analysis() -> NetworkAnalysisReport {
    let dns_targets = [
        (DnsPreset::Cloudflare, Ipv4Addr::new(1, 1, 1, 1), "Cloudflare DNS"),
        (DnsPreset::Google, Ipv4Addr::new(8, 8, 8, 8), "Google DNS"),
        (DnsPreset::Quad9, Ipv4Addr::new(9, 9, 9, 9), "Quad9 DNS"),
        (DnsPreset::OpenDns, Ipv4Addr::new(208, 67, 222, 222), "OpenDNS"),
    ];
    let game_targets = [
        (Ipv4Addr::new(104, 160, 141, 3), "LoL EUW"),
        (Ipv4Addr::new(104, 160, 142, 3), "LoL EUNE"),
        (Ipv4Addr::new(104, 160, 131, 1), "LoL NA"),
        (Ipv4Addr::new(162, 249, 72, 1), "Riot Direct"),
        (Ipv4Addr::new(155, 133, 248, 34), "CS2 EU"),
    ];

    let (links, discovered_mtu, dns_raw, game_servers) = thread::scope(|s| {
        let links_handle = s.spawn(benchmark_links);
        let mtu_handle = s.spawn(|| discover_path_mtu(Ipv4Addr::new(1, 1, 1, 1)));
        let dns_handles: Vec<_> = dns_targets
            .iter()
            .map(|&(preset, ip, label)| {
                s.spawn(move || (preset, ping_ipv4(ip, label, None, 3, 900)))
            })
            .collect();
        let game_handles: Vec<_> = game_targets
            .iter()
            .map(|&(ip, label)| s.spawn(move || ping_ipv4(ip, label, None, 2, 900)))
            .collect();

        let links = links_handle
            .join()
            .unwrap_or_else(|_| LinkBenchmarkReport {
                wifi_label: "Erreur".to_string(),
                wifi_stats: None,
                eth_label: "Erreur".to_string(),
                eth_stats: None,
                recommended_mode: NetworkRoutingMode::Off,
                recommendation_fr: "Échec du benchmark des liens.".to_string(),
            });
        let discovered_mtu = mtu_handle.join().ok().flatten();
        let dns_raw: Vec<_> = dns_handles.into_iter().filter_map(|h| h.join().ok()).collect();
        let game_servers: Vec<_> = game_handles.into_iter().filter_map(|h| h.join().ok()).collect();
        (links, discovered_mtu, dns_raw, game_servers)
    });

    let mut dns_results = Vec::with_capacity(dns_raw.len());
    let mut fastest_dns: Option<(DnsPreset, f64)> = None;
    for (preset, stats) in dns_raw {
        if stats.received > 0 {
            let better = fastest_dns
                .map(|(_, best)| stats.avg_ms < best)
                .unwrap_or(true);
            if better {
                fastest_dns = Some((preset, stats.avg_ms));
            }
        }
        dns_results.push(stats);
    }

    let (quality_score, quality_label_fr) = compute_quality_score(&links, &dns_results);

    NetworkAnalysisReport {
        quality_score,
        quality_label_fr: quality_label_fr.to_string(),
        links,
        dns_results,
        fastest_dns: fastest_dns.map(|(p, _)| p),
        game_servers,
        discovered_mtu,
    }
}

/// Calcule un score de qualité réseau 0–100 (inspiré de NGXSMK `get_network_quality_score`).
pub fn compute_quality_score(
    links: &LinkBenchmarkReport,
    dns_results: &[PingStats],
) -> (u8, &'static str) {
    let best = [links.eth_stats.as_ref(), links.wifi_stats.as_ref()]
        .into_iter()
        .flatten()
        .filter(|s| s.received > 0)
        .min_by(|a, b| a.route_score().partial_cmp(&b.route_score()).unwrap_or(std::cmp::Ordering::Equal))
        .or_else(|| dns_results.iter().find(|s| s.received > 0));

    let Some(s) = best else {
        return (0, "Hors ligne");
    };

    let mut score: i32 = 100;
    if s.avg_ms > 100.0 {
        score -= 35;
    } else if s.avg_ms > 60.0 {
        score -= 20;
    } else if s.avg_ms > 35.0 {
        score -= 10;
    }
    if s.jitter_ms > 25.0 {
        score -= 15;
    } else if s.jitter_ms > 10.0 {
        score -= 7;
    }
    if s.loss_percent > 5.0 {
        score -= 40;
    } else if s.loss_percent > 0.0 {
        score -= 15;
    }
    let score = score.clamp(0, 100) as u8;
    let label = if score >= 85 {
        "Excellente"
    } else if score >= 65 {
        "Bonne"
    } else if score >= 40 {
        "Correcte"
    } else {
        "Faible"
    };
    (score, label)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_ping_stats_and_route_score() {
        let stats = PingStats::from_samples("1.1.1.1", "Cloudflare", 4, &[10.0, 14.0, 12.0]);
        assert_eq!(stats.sent, 4);
        assert_eq!(stats.received, 3);
        assert_eq!(stats.min_ms, 10.0);
        assert_eq!(stats.max_ms, 14.0);
        assert!((stats.avg_ms - 12.0).abs() < 0.01);
        assert!((stats.jitter_ms - 4.0).abs() < 0.01);
        assert!((stats.loss_percent - 25.0).abs() < 0.01);

        let good = PingStats::from_samples("1.1.1.1", "Eth", 4, &[15.0, 15.0, 16.0, 14.0]);
        assert!(good.route_score() < stats.route_score());
    }

    #[test]
    fn detects_virtual_adapters() {
        assert!(is_virtual_adapter("vEthernet (WSL)", "Hyper-V Virtual Ethernet"));
        assert!(is_virtual_adapter("CloudflareWARP", "Cloudflare WARP Interface"));
        assert!(!is_virtual_adapter("Ethernet", "Realtek PCIe GbE Family Controller"));
        assert!(!is_virtual_adapter("Wi-Fi", "Intel(R) Wi-Fi 6 AX201"));
    }

    #[test]
    fn quality_score_ranks_connections_sensibly() {
        let good_stats = PingStats::from_samples("1.1.1.1", "Eth", 4, &[12.0, 13.0, 12.0, 13.0]);
        let links = LinkBenchmarkReport {
            wifi_label: "Déconnecté".to_string(),
            wifi_stats: None,
            eth_label: "Eth".to_string(),
            eth_stats: Some(good_stats),
            recommended_mode: NetworkRoutingMode::EthernetOnly,
            recommendation_fr: String::new(),
        };
        let (score, label) = compute_quality_score(&links, &[]);
        assert!(score >= 85);
        assert_eq!(label, "Excellente");
    }
}
