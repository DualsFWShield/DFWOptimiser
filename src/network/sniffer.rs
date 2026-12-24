//! Sniffer UDP passif pour le mode Split Route (portage 100 % Rust d'AetherRoute V7).
//!
//! Utilise exclusivement `CreateToolhelp32Snapshot` + `GetExtendedUdpTable` (zéro `OpenProcess`
//! sur les jeux/anti-cheats) et un socket raw IPv4 local (`SIO_RCVALL`) pour détecter l'IP du
//! serveur de jeu et la router vers Wi-Fi (`/32`, métrique 1).

use crate::network::{tuner, AddedRoute, NetworkRollbackState};
use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

/// Indique si une IPv4 est publiquement routable (exclut loopback, RFC1918, link-local, CGNAT, multicast).
pub fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _d] = ip.octets();
    if a == 0 || a == 10 || a == 127 || a >= 224 {
        return false;
    }
    if a == 100 && (64..=127).contains(&b) {
        return false;
    }
    if a == 169 && b == 254 {
        return false;
    }
    if a == 172 && (16..=31).contains(&b) {
        return false;
    }
    if a == 192 && (b == 0 || b == 168 || (b == 88 && c == 99)) {
        return false;
    }
    if a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100)) {
        return false;
    }
    if a == 203 && b == 0 && c == 113 {
        return false;
    }
    true
}

/// Parse un paquet IPv4 brut et retourne `(src_ip, src_port, dst_ip, dst_port)` s'il s'agit de UDP.
pub fn parse_ipv4_udp_packet(buf: &[u8]) -> Option<(Ipv4Addr, u16, Ipv4Addr, u16)> {
    if buf.len() < 28 {
        return None;
    }
    let version = buf[0] >> 4;
    if version != 4 {
        return None;
    }
    let ihl = ((buf[0] & 0x0F) as usize) * 4;
    if ihl < 20 || buf.len() < ihl + 8 {
        return None;
    }
    // Protocole 17 = UDP
    if buf[9] != 17 {
        return None;
    }
    let src_ip = Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]);
    let dst_ip = Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]);
    let src_port = u16::from_be_bytes([buf[ihl], buf[ihl + 1]]);
    let dst_port = u16::from_be_bytes([buf[ihl + 2], buf[ihl + 3]]);
    Some((src_ip, src_port, dst_ip, dst_port))
}

fn is_ignored_udp_port(port: u16) -> bool {
    matches!(port, 0 | 53 | 123 | 443 | 1900 | 5353)
}

/// Handle vers le thread sniffer UDP Split-Route.
pub struct UdpSnifferHandle {
    stop_flag: Arc<AtomicBool>,
    join_handle: Option<JoinHandle<()>>,
}

impl UdpSnifferHandle {
    #[cfg(windows)]
    pub fn start(
        usb_ip: Ipv4Addr,
        wifi_index: u32,
        wifi_gateway: Ipv4Addr,
        watch_processes: Vec<String>,
        rollback_shared: Arc<Mutex<NetworkRollbackState>>,
        log_cb: impl Fn(String) + Send + 'static,
    ) -> Result<Self, String> {
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop_flag);
        let handle = std::thread::Builder::new()
            .name("dfw-optimizer-udp-sniffer".to_string())
            .spawn(move || {
                win_impl::sniffer_loop(
                    stop_thread,
                    usb_ip,
                    wifi_index,
                    wifi_gateway,
                    watch_processes,
                    rollback_shared,
                    log_cb,
                );
            })
            .map_err(|e| format!("Impossible de démarrer le thread sniffer UDP : {e}"))?;
        Ok(Self {
            stop_flag,
            join_handle: Some(handle),
        })
    }

    #[cfg(not(windows))]
    pub fn start(
        _usb_ip: Ipv4Addr,
        _wifi_index: u32,
        _wifi_gateway: Ipv4Addr,
        _watch_processes: Vec<String>,
        _rollback_shared: Arc<Mutex<NetworkRollbackState>>,
        _log_cb: impl Fn(String) + Send + 'static,
    ) -> Result<Self, String> {
        Err("Sniffer UDP disponible uniquement sous Windows.".to_string())
    }

    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(h) = self.join_handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for UdpSnifferHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(windows)]
mod win_impl {
    use super::*;
    use crate::detect;
    use crate::safety;
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use std::time::{Duration, Instant};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedUdpTable, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::{
        bind, closesocket, recv, setsockopt, socket, WSACleanup, WSAIoctl, WSAStartup, AF_INET,
        INVALID_SOCKET, IPPROTO_IP, RCVALL_ON, SIO_RCVALL, SOCKADDR, SOCKADDR_IN, SOCKET,
        SOCK_RAW, SOL_SOCKET, SO_RCVTIMEO, WSADATA,
    };

    const TARGET_GAME_PROCS: &[&str] = &[
        "valorant-win64-shipping",
        "valorant",
        "cs2",
        "efootball",
        "league of legends",
    ];

    fn collect_game_udp_ports(watch_processes: &[String]) -> HashSet<u16> {
        let mut ports = HashSet::new();
        let Ok(procs) = detect::enumerate_processes() else {
            return ports;
        };
        let mut target_pids = HashSet::new();
        for p in procs {
            let norm = safety::normalize_process_name(&p.name);
            let is_builtin = TARGET_GAME_PROCS.contains(&norm.as_str());
            let is_watched = watch_processes
                .iter()
                .any(|w| safety::normalize_process_name(w) == norm);
            if is_builtin || is_watched {
                target_pids.insert(p.pid);
            }
        }
        if target_pids.is_empty() {
            return ports;
        }

        let mut size: u32 = 8192;
        let mut buf = vec![0u8; size as usize];
        let mut rc = unsafe {
            GetExtendedUdpTable(
                buf.as_mut_ptr() as *mut c_void,
                &mut size,
                0,
                AF_INET as u32,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if rc == 122 {
            // ERROR_INSUFFICIENT_BUFFER
            buf.resize(size as usize + 512, 0);
            rc = unsafe {
                GetExtendedUdpTable(
                    buf.as_mut_ptr() as *mut c_void,
                    &mut size,
                    0,
                    AF_INET as u32,
                    UDP_TABLE_OWNER_PID,
                    0,
                )
            };
        }
        if rc != 0 {
            return ports;
        }

        unsafe {
            let table = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
            let count = table.dwNumEntries as usize;
            let row_ptr = table.table.as_ptr() as *const MIB_UDPROW_OWNER_PID;
            for i in 0..count {
                let row = &*row_ptr.add(i);
                if target_pids.contains(&row.dwOwningPid) {
                    let port_net = row.dwLocalPort as u16;
                    let local_port = u16::from_be(port_net);
                    if local_port > 0 {
                        ports.insert(local_port);
                    }
                }
            }
        }
        ports
    }

    fn open_raw_sniffer_socket(bind_ip: Ipv4Addr) -> Option<SOCKET> {
        unsafe {
            let s = socket(AF_INET as i32, SOCK_RAW, IPPROTO_IP);
            if s == INVALID_SOCKET {
                return None;
            }
            let mut addr: SOCKADDR_IN = std::mem::zeroed();
            addr.sin_family = AF_INET;
            addr.sin_port = 0;
            addr.sin_addr.S_un.S_addr = u32::from_ne_bytes(bind_ip.octets());
            if bind(
                s,
                (&addr as *const SOCKADDR_IN) as *const SOCKADDR,
                std::mem::size_of::<SOCKADDR_IN>() as i32,
            ) != 0
            {
                closesocket(s);
                return None;
            }
            let timeout_ms: u32 = 100;
            let _ = setsockopt(
                s,
                SOL_SOCKET,
                SO_RCVTIMEO,
                (&timeout_ms as *const u32).cast::<u8>(),
                std::mem::size_of::<u32>() as i32,
            );
            let rcvall_mode: u32 = RCVALL_ON as u32;
            let mut bytes_returned: u32 = 0;
            if WSAIoctl(
                s,
                SIO_RCVALL,
                (&rcvall_mode as *const u32).cast::<c_void>(),
                std::mem::size_of::<u32>() as u32,
                null_mut(),
                0,
                &mut bytes_returned,
                null_mut(),
                None,
            ) != 0
            {
                let _ = null::<u8>();
                closesocket(s);
                return None;
            }
            Some(s)
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sniffer_loop(
        stop_flag: Arc<AtomicBool>,
        usb_ip: Ipv4Addr,
        wifi_index: u32,
        wifi_gateway: Ipv4Addr,
        watch_processes: Vec<String>,
        rollback_shared: Arc<Mutex<NetworkRollbackState>>,
        log_cb: impl Fn(String),
    ) {
        let mut wsa: WSADATA = unsafe { std::mem::zeroed() };
        let wsa_ok = unsafe { WSAStartup(0x0202, &mut wsa) == 0 };
        if !wsa_ok {
            log_cb("[RÉSEAU] Échec WSAStartup pour le sniffer UDP.".to_string());
            return;
        }

        let mut raw_sock: Option<SOCKET> = None;
        let mut buf = vec![0u8; 65535];
        let mut game_ports: HashSet<u16> = HashSet::new();
        let mut seen_counts: HashMap<Ipv4Addr, u32> = HashMap::new();
        let mut leak_counts: HashMap<Ipv4Addr, u32> = HashMap::new();
        let mut routed_ips: HashSet<Ipv4Addr> = HashSet::new();
        let mut unlatched_ips: HashSet<Ipv4Addr> = HashSet::new();
        let mut last_refresh = Instant::now() - Duration::from_secs(2);

        log_cb(format!("[RÉSEAU] Sniffer UDP passif armé sur {usb_ip}."));

        while !stop_flag.load(Ordering::Relaxed) {
            if last_refresh.elapsed() >= Duration::from_millis(400) {
                last_refresh = Instant::now();
                game_ports = collect_game_udp_ports(&watch_processes);
            }

            if game_ports.is_empty() {
                if let Some(s) = raw_sock.take() {
                    unsafe {
                        closesocket(s);
                    }
                }
                std::thread::sleep(Duration::from_millis(300));
                continue;
            }

            if raw_sock.is_none() {
                raw_sock = open_raw_sniffer_socket(usb_ip);
                if raw_sock.is_none() {
                    log_cb("[RÉSEAU] Sniffer UDP : impossible d'ouvrir le socket raw (droits Admin requis).".to_string());
                    std::thread::sleep(Duration::from_secs(2));
                    continue;
                }
            }

            let sock = raw_sock.unwrap();
            let n = unsafe { recv(sock, buf.as_mut_ptr(), buf.len() as i32, 0) };
            if n <= 0 {
                continue;
            }
            let Some((src_ip, src_port, dst_ip, dst_port)) = parse_ipv4_udp_packet(&buf[..n as usize])
            else {
                continue;
            };

            let (remote_ip, remote_port) = if src_ip == usb_ip && game_ports.contains(&src_port) {
                (dst_ip, dst_port)
            } else if dst_ip == usb_ip && game_ports.contains(&dst_port) {
                (src_ip, src_port)
            } else {
                continue;
            };

            if is_ignored_udp_port(remote_port) || !is_public_ipv4(remote_ip) {
                continue;
            }

            if !routed_ips.contains(&remote_ip) {
                let c = seen_counts.entry(remote_ip).or_insert(0);
                *c += 1;
                if *c >= 2 {
                    let prefix = format!("{remote_ip}/32");
                    if tuner::add_ipv4_route(&prefix, wifi_index, wifi_gateway, 1).is_ok() {
                        routed_ips.insert(remote_ip);
                        if let Ok(mut rb) = rollback_shared.lock() {
                            rb.added_routes.push(AddedRoute {
                                prefix_cidr: prefix,
                                interface_index: wifi_index,
                                next_hop: wifi_gateway.to_string(),
                            });
                        }
                        log_cb(format!(
                            "[RÉSEAU] Serveur de jeu détecté ({remote_ip}) → routé vers Wi-Fi."
                        ));
                    }
                }
            } else if !unlatched_ips.contains(&remote_ip) {
                let lc = leak_counts.entry(remote_ip).or_insert(0);
                *lc += 1;
                if *lc == 8 {
                    if let Ok(rule_name) = tuner::add_unlatch_firewall_rule(usb_ip, remote_ip) {
                        unlatched_ips.insert(remote_ip);
                        if let Ok(mut rb) = rollback_shared.lock() {
                            rb.firewall_rules.push(rule_name);
                        }
                        log_cb(format!(
                            "[RÉSEAU] Bascule forcée du flux UDP {remote_ip} vers Wi-Fi."
                        ));
                    }
                }
            }
        }

        if let Some(s) = raw_sock.take() {
            unsafe {
                closesocket(s);
            }
        }
        unsafe {
            WSACleanup();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_public_vs_private_ipv4() {
        assert!(is_public_ipv4(Ipv4Addr::new(162, 249, 72, 1)));
        assert!(is_public_ipv4(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(!is_public_ipv4(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(!is_public_ipv4(Ipv4Addr::new(192, 168, 1, 10)));
        assert!(!is_public_ipv4(Ipv4Addr::new(10, 0, 0, 5)));
        assert!(!is_public_ipv4(Ipv4Addr::new(172, 16, 0, 1)));
        assert!(!is_public_ipv4(Ipv4Addr::new(100, 64, 1, 1)));
        assert!(!is_public_ipv4(Ipv4Addr::new(224, 0, 0, 1)));
    }

    #[test]
    fn parses_ipv4_udp_packets_and_rejects_tcp() {
        let mut pkt = vec![0u8; 32];
        pkt[0] = 0x45; // IPv4, IHL = 5 (20 octets)
        pkt[9] = 17; // UDP
        pkt[12..16].copy_from_slice(&[192, 168, 1, 50]);
        pkt[16..20].copy_from_slice(&[162, 249, 72, 10]);
        pkt[20..22].copy_from_slice(&51234u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&7001u16.to_be_bytes());

        let parsed = parse_ipv4_udp_packet(&pkt).unwrap();
        assert_eq!(
            parsed,
            (
                Ipv4Addr::new(192, 168, 1, 50),
                51234,
                Ipv4Addr::new(162, 249, 72, 10),
                7001
            )
        );

        pkt[9] = 6; // TCP
        assert!(parse_ipv4_udp_packet(&pkt).is_none());
        assert!(parse_ipv4_udp_packet(&pkt[..10]).is_none());
    }
}
