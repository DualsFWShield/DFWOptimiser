//! Relais transparent DNS/TLS dual-endpoint (portage 100 % Rust d'AetherRoute V7).
//!
//! - Ne modifie jamais le proxy HTTP Windows.
//! - Chiffre la clé `TUNNEL_KEY` via DPAPI (`CryptProtectData` / `CryptUnprotectData`).
//! - Utilise WinHTTP natif (`winhttp.dll`) pour `/check` et le tunnel WebSocket binaire WSS `/tunnel`.
//! - Expose un résolveur DNS UDP local (`127.0.0.1:53`, `[::1]:53` best-effort) et des listeners TCP
//!   (`80` best-effort, `443`, `5223`) avec extraction TLS ClientHello SNI et HTTP `Host:`.

use crate::network::RelayConfig;
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const EMBEDDED_DOMAINS: &str = include_str!("../../rules/network/domains.txt");
const EMBEDDED_DIRECT: &str = include_str!("../../rules/network/direct-domains.txt");
const EMBEDDED_CF_ONLY: &str = include_str!("../../rules/network/cloudflare-only-domains.txt");
const EMBEDDED_RENDER_ONLY: &str = include_str!("../../rules/network/render-only-domains.txt");

/// Route retenue par la politique de domaines AetherRoute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayRoute {
    Direct,
    RenderFirst,
    RenderOnly,
    CloudflareOnly,
}

/// Ensembles de domaines chargés depuis `rules/network/` (avec fallback intégré).
#[derive(Debug, Clone)]
pub struct DomainPolicy {
    pub routed: HashSet<String>,
    pub render_only: HashSet<String>,
    pub cloudflare_only: HashSet<String>,
    pub direct: HashSet<String>,
}

impl DomainPolicy {
    pub fn load_default(relay_cfg: &RelayConfig) -> Self {
        let dir = crate::network::find_network_rules_dir();
        let read_or_embedded = |file_name: &str, fallback: &str| -> String {
            if let Some(ref d) = dir {
                if let Ok(text) = std::fs::read_to_string(d.join(file_name)) {
                    return text;
                }
            }
            fallback.to_string()
        };

        let mut routed = parse_domain_list(&read_or_embedded("domains.txt", EMBEDDED_DOMAINS));
        for d in &relay_cfg.custom_domains {
            if let Some(norm) = normalize_domain(d) {
                routed.insert(norm);
            }
        }
        let mut direct = parse_domain_list(&read_or_embedded("direct-domains.txt", EMBEDDED_DIRECT));
        for d in &relay_cfg.custom_direct_domains {
            if let Some(norm) = normalize_domain(d) {
                direct.insert(norm);
            }
        }
        let render_only = parse_domain_list(&read_or_embedded(
            "render-only-domains.txt",
            EMBEDDED_RENDER_ONLY,
        ));
        let cloudflare_only = parse_domain_list(&read_or_embedded(
            "cloudflare-only-domains.txt",
            EMBEDDED_CF_ONLY,
        ));

        Self {
            routed,
            render_only,
            cloudflare_only,
            direct,
        }
    }

    pub fn is_local_host(host: &str) -> bool {
        let name = host.trim().trim_end_matches('.').to_ascii_lowercase();
        !name.contains('.')
            || name.ends_with(".local")
            || name.ends_with(".localhost")
            || name.ends_with(".lan")
            || name.ends_with(".home.arpa")
    }

    fn matches_set(host: &str, set: &HashSet<String>) -> bool {
        let name = host.trim().trim_end_matches('.').to_ascii_lowercase();
        set.iter()
            .any(|d| name == *d || name.ends_with(&format!(".{d}")))
    }

    pub fn route_for_host(&self, host: &str, has_worker: bool) -> RelayRoute {
        if host.trim().is_empty() || Self::is_local_host(host) {
            return RelayRoute::Direct;
        }
        if Self::matches_set(host, &self.direct) {
            return RelayRoute::Direct;
        }
        if Self::matches_set(host, &self.render_only) {
            return RelayRoute::RenderOnly;
        }
        if Self::matches_set(host, &self.cloudflare_only) {
            return if has_worker {
                RelayRoute::CloudflareOnly
            } else {
                RelayRoute::Direct
            };
        }
        if Self::matches_set(host, &self.routed) {
            return RelayRoute::RenderFirst;
        }
        RelayRoute::Direct
    }

    pub fn should_relay_dns(&self, host: &str, has_worker: bool) -> bool {
        self.route_for_host(host, has_worker) != RelayRoute::Direct
    }
}

fn normalize_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.len() > 253 {
        return None;
    }
    if !trimmed.contains('.')
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return None;
    }
    Some(trimmed)
}

pub fn parse_domain_list(content: &str) -> HashSet<String> {
    content
        .split(['\r', '\n'])
        .filter_map(normalize_domain)
        .collect()
}

/// Valide une URL de relais (`https://` ou `wss://`, hôte DNS, sans clé ni paramètres) et retourne `(host, port)`.
pub fn validate_relay_url(url: &str) -> Result<(String, u16), String> {
    let trimmed = url.trim();
    let rest = if let Some(r) = trimmed.strip_prefix("https://") {
        r
    } else if let Some(r) = trimmed.strip_prefix("wss://") {
        r
    } else {
        return Err("L'URL du relais doit commencer par https:// ou wss://.".to_string());
    };
    if rest.contains(['?', '#', '@']) {
        return Err("Ne mettez aucune clé, identifiant ou query dans l'URL du relais.".to_string());
    }
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    if path != "/" && path != "/tunnel" {
        return Err("Chemin du relais invalide (seuls / et /tunnel sont acceptés).".to_string());
    }
    let (host, port) = match authority.split_once(':') {
        Some((h, p_str)) => {
            let port = p_str
                .parse::<u16>()
                .map_err(|_| "Port du relais invalide.".to_string())?;
            (h, port)
        }
        None => (authority, 443),
    };
    let host_norm = normalize_domain(host)
        .ok_or_else(|| "Nom d'hôte DNS du relais invalide.".to_string())?;
    Ok((host_norm, port))
}

/// Valide la clé `TUNNEL_KEY` (`32..=128` caractères `[A-Za-z0-9_-]`).
pub fn validate_tunnel_key(key: &str) -> Result<(), String> {
    if key.len() < 32 || key.len() > 128 {
        return Err("La clé TUNNEL_KEY doit contenir entre 32 et 128 caractères.".to_string());
    }
    if !key
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err("La clé TUNNEL_KEY ne peut contenir que lettres, chiffres, '-' et '_'.".to_string());
    }
    Ok(())
}

/// Parse la première question DNS d'un paquet UDP -> `(hostname, qtype, qclass, q_end)`.
pub fn parse_dns_question(packet: &[u8]) -> Option<(String, u16, u16, usize)> {
    if packet.len() < 17 {
        return None;
    }
    let mut pos = 12usize;
    let mut labels = Vec::new();
    while pos < packet.len() {
        let len = packet[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if (len & 0xC0) != 0 || len > 63 || pos + len > packet.len() {
            return None;
        }
        let part = std::str::from_utf8(&packet[pos..pos + len]).ok()?;
        labels.push(part);
        pos += len;
    }
    if labels.is_empty() || pos + 4 > packet.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
    let qclass = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]);
    let q_end = pos + 4;
    Some((labels.join(".").to_ascii_lowercase(), qtype, qclass, q_end))
}

/// Construit une réponse DNS `A` pointant vers `127.0.0.1` (TTL 30 s).
pub fn build_dns_loopback_answer(req: &[u8], q_end: usize) -> Vec<u8> {
    if q_end < 12 || q_end > req.len() {
        return Vec::new();
    }
    let q_len = q_end - 12;
    let mut resp = vec![0u8; 12 + q_len + 16];
    resp[0] = req[0];
    resp[1] = req[1];
    resp[2] = 0x81;
    resp[3] = 0x80;
    resp[5] = 1; // QDCOUNT
    resp[7] = 1; // ANCOUNT
    resp[12..12 + q_len].copy_from_slice(&req[12..q_end]);
    let p = 12 + q_len;
    resp[p] = 0xC0;
    resp[p + 1] = 0x0C; // pointer to question name
    resp[p + 2] = 0x00;
    resp[p + 3] = 0x01; // TYPE A
    resp[p + 4] = 0x00;
    resp[p + 5] = 0x01; // CLASS IN
    resp[p + 9] = 30; // TTL = 30s
    resp[p + 11] = 4; // RDLENGTH = 4
    resp[p + 12..p + 16].copy_from_slice(&[127, 0, 0, 1]);
    resp
}

/// Construit une réponse DNS `NODATA` (pour AAAA / SVCB / HTTPS).
pub fn build_dns_nodata_answer(req: &[u8], q_end: usize) -> Vec<u8> {
    if q_end < 12 || q_end > req.len() {
        return Vec::new();
    }
    let q_len = q_end - 12;
    let mut resp = vec![0u8; 12 + q_len];
    resp[0] = req[0];
    resp[1] = req[1];
    resp[2] = 0x81;
    resp[3] = 0x80;
    resp[5] = 1; // QDCOUNT
    resp[12..12 + q_len].copy_from_slice(&req[12..q_end]);
    resp
}

/// Extrait l'en-tête HTTP `Host:` d'une requête HTTP/1.x brute.
pub fn extract_http_host(header: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(header).ok()?;
    for line in text.split(['\r', '\n']) {
        let trimmed = line.trim();
        if trimmed.len() > 5 && trimmed[..5].eq_ignore_ascii_case("host:") {
            let val = trimmed[5..].trim();
            let host = val.split(':').next()?.trim().trim_end_matches('.');
            if !host.is_empty() {
                return Some(host.to_ascii_lowercase());
            }
        }
    }
    None
}

/// Extrait le `server_name` (SNI) d'un enregistrement TLS `ClientHello`.
pub fn extract_tls_sni(record: &[u8]) -> Option<String> {
    if record.len() < 45 || record[0] != 0x16 || record[5] != 0x01 {
        return None;
    }
    let mut pos = 9usize; // skip record header (5) + handshake header (4)
    pos = pos.checked_add(2 + 32)?; // legacy version + random
    if pos >= record.len() {
        return None;
    }
    let session_len = record[pos] as usize;
    pos = pos.checked_add(1 + session_len)?;
    if pos + 2 > record.len() {
        return None;
    }
    let cipher_len = u16::from_be_bytes([record[pos], record[pos + 1]]) as usize;
    pos = pos.checked_add(2 + cipher_len)?;
    if pos >= record.len() {
        return None;
    }
    let comp_len = record[pos] as usize;
    pos = pos.checked_add(1 + comp_len)?;
    if pos + 2 > record.len() {
        return None;
    }
    let ext_len = u16::from_be_bytes([record[pos], record[pos + 1]]) as usize;
    pos += 2;
    let end = record.len().min(pos + ext_len);

    while pos + 4 <= end {
        let ext_type = u16::from_be_bytes([record[pos], record[pos + 1]]);
        let len = u16::from_be_bytes([record[pos + 2], record[pos + 3]]) as usize;
        pos += 4;
        if pos + len > end {
            return None;
        }
        if ext_type == 0 && len >= 5 {
            let list_len = u16::from_be_bytes([record[pos], record[pos + 1]]) as usize;
            let mut p = pos + 2;
            let list_end = (pos + len).min(p + list_len);
            while p + 3 <= list_end {
                let name_type = record[p];
                let name_len = u16::from_be_bytes([record[p + 1], record[p + 2]]) as usize;
                p += 3;
                if p + name_len > list_end {
                    return None;
                }
                if name_type == 0 {
                    let s = std::str::from_utf8(&record[p..p + name_len]).ok()?;
                    return Some(s.trim_end_matches('.').to_ascii_lowercase());
                }
                p += name_len;
            }
        }
        pos += len;
    }
    None
}

#[cfg(windows)]
mod win_impl {
    use super::*;
    use crate::win_utils::{from_wide_null, to_wide_null};
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Networking::WinHttp::{
        WinHttpAddRequestHeaders, WinHttpCloseHandle, WinHttpConnect, WinHttpOpen,
        WinHttpOpenRequest, WinHttpQueryHeaders, WinHttpReceiveResponse, WinHttpSendRequest,
        WinHttpSetOption, WinHttpWebSocketClose, WinHttpWebSocketCompleteUpgrade,
        WinHttpWebSocketReceive, WinHttpWebSocketSend, WINHTTP_ACCESS_TYPE_NO_PROXY,
        WINHTTP_ADDREQ_FLAG_ADD, WINHTTP_ADDREQ_FLAG_REPLACE, WINHTTP_FLAG_SECURE,
        WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, WINHTTP_QUERY_FLAG_NUMBER,
        WINHTTP_QUERY_STATUS_CODE, WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE,
        WINHTTP_WEB_SOCKET_CLOSE_BUFFER_TYPE, WINHTTP_WEB_SOCKET_SUCCESS_CLOSE_STATUS,
    };
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPT_INTEGER_BLOB,
    };

    const MAX_CONCURRENT_CONNS: usize = 64;

    pub fn protect_secret_hex(plain: &str) -> Result<String, String> {
        let bytes = plain.as_bytes();
        let data_in = CRYPT_INTEGER_BLOB {
            cbData: bytes.len() as u32,
            pbData: bytes.as_ptr() as *mut u8,
        };
        let mut data_out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: null_mut(),
        };
        let ok = unsafe {
            CryptProtectData(&data_in, null(), null(), null(), null(), 0, &mut data_out)
        };
        if ok == 0 || data_out.pbData.is_null() {
            return Err("Échec CryptProtectData (DPAPI).".to_string());
        }
        let encrypted =
            unsafe { std::slice::from_raw_parts(data_out.pbData, data_out.cbData as usize) };
        let mut hex = String::with_capacity(encrypted.len() * 2);
        for b in encrypted {
            hex.push_str(&format!("{b:02x}"));
        }
        unsafe {
            LocalFree(data_out.pbData as *mut c_void);
        }
        Ok(hex)
    }

    pub fn unprotect_secret_hex(hex: &str) -> Result<String, String> {
        let clean = hex.trim();
        if clean.is_empty() || clean.len() % 2 != 0 {
            return Err("Clé chiffrée DPAPI invalide.".to_string());
        }
        let mut raw = Vec::with_capacity(clean.len() / 2);
        for i in (0..clean.len()).step_by(2) {
            let byte = u8::from_str_radix(&clean[i..i + 2], 16)
                .map_err(|_| "Hexadécimal DPAPI invalide.".to_string())?;
            raw.push(byte);
        }
        let data_in = CRYPT_INTEGER_BLOB {
            cbData: raw.len() as u32,
            pbData: raw.as_mut_ptr(),
        };
        let mut data_out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: null_mut(),
        };
        let ok = unsafe {
            CryptUnprotectData(&data_in, null_mut(), null(), null(), null(), 0, &mut data_out)
        };
        if ok == 0 || data_out.pbData.is_null() {
            return Err("Échec CryptUnprotectData (clé liée à un autre compte Windows ?).".to_string());
        }
        let decrypted =
            unsafe { std::slice::from_raw_parts(data_out.pbData, data_out.cbData as usize) };
        let out = String::from_utf8(decrypted.to_vec())
            .map_err(|_| "Clé déchiffrée non UTF-8.".to_string());
        unsafe {
            LocalFree(data_out.pbData as *mut c_void);
        }
        out
    }

    pub fn verify_relay_endpoint(url: &str, key: &str, _timeout_ms: u32) -> Result<(), String> {
        validate_tunnel_key(key)?;
        let (host, port) = validate_relay_url(url)?;
        let ua_w = to_wide_null("DFWOptimizer/1.0");
        let host_w = to_wide_null(&host);
        let verb_w = to_wide_null("GET");
        let path_w = to_wide_null("/check");
        let auth_hdr_w = to_wide_null(&format!("Authorization: Bearer {key}\r\n"));
        let check_hdr_w = to_wide_null("X-AetherRelay-Check");

        unsafe {
            let h_session = WinHttpOpen(
                ua_w.as_ptr(),
                WINHTTP_ACCESS_TYPE_NO_PROXY,
                null(),
                null(),
                0,
            );
            if h_session.is_null() {
                return Err("WinHttpOpen a échoué.".to_string());
            }
            let h_conn = WinHttpConnect(h_session, host_w.as_ptr(), port, 0);
            if h_conn.is_null() {
                WinHttpCloseHandle(h_session);
                return Err(format!("Impossible de joindre {host}:{port}."));
            }
            let h_req = WinHttpOpenRequest(
                h_conn,
                verb_w.as_ptr(),
                path_w.as_ptr(),
                null(),
                null(),
                null(),
                WINHTTP_FLAG_SECURE,
            );
            if h_req.is_null() {
                WinHttpCloseHandle(h_conn);
                WinHttpCloseHandle(h_session);
                return Err("WinHttpOpenRequest a échoué.".to_string());
            }
            let _ = WinHttpAddRequestHeaders(
                h_req,
                auth_hdr_w.as_ptr(),
                u32::MAX,
                WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE,
            );
            let sent = WinHttpSendRequest(h_req, null(), 0, null(), 0, 0, 0);
            let recv = if sent != 0 {
                WinHttpReceiveResponse(h_req, null_mut())
            } else {
                0
            };
            let res = if recv != 0 {
                let mut status: u32 = 0;
                let mut status_size: u32 = std::mem::size_of::<u32>() as u32;
                let mut idx: u32 = 0;
                let ok_status = WinHttpQueryHeaders(
                    h_req,
                    WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                    null(),
                    (&mut status as *mut u32).cast::<c_void>(),
                    &mut status_size,
                    &mut idx,
                );
                let mut hdr_buf = [0u16; 32];
                let mut hdr_size = (hdr_buf.len() * 2) as u32;
                let mut idx2: u32 = 0;
                let ok_hdr = WinHttpQueryHeaders(
                    h_req,
                    0xFFFF, // WINHTTP_QUERY_CUSTOM
                    check_hdr_w.as_ptr(),
                    hdr_buf.as_mut_ptr().cast::<c_void>(),
                    &mut hdr_size,
                    &mut idx2,
                );
                let hdr_val = if ok_hdr != 0 {
                    from_wide_null(&hdr_buf)
                } else {
                    String::new()
                };
                if ok_status != 0 && status == 204 && hdr_val.trim() == "1" {
                    Ok(())
                } else if status == 401 {
                    Err(format!("{host} a rejeté la clé TUNNEL_KEY (HTTP 401)."))
                } else {
                    Err(format!(
                        "{host} a retourné une réponse inattendue (HTTP {status})."
                    ))
                }
            } else {
                Err(format!("Impossible de joindre {host}:{port} via HTTPS."))
            };
            WinHttpCloseHandle(h_req);
            WinHttpCloseHandle(h_conn);
            WinHttpCloseHandle(h_session);
            res
        }
    }

    struct WinHttpWs {
        h_session: *mut c_void,
        h_conn: *mut c_void,
        h_ws: *mut c_void,
    }
    unsafe impl Send for WinHttpWs {}
    unsafe impl Sync for WinHttpWs {}

    impl WinHttpWs {
        fn connect(
            endpoint_host: &str,
            endpoint_port: u16,
            key: &str,
            target_host: &str,
            target_port: u16,
        ) -> Result<Self, String> {
            let ua_w = to_wide_null("DFWOptimizer/1.0");
            let host_w = to_wide_null(endpoint_host);
            let verb_w = to_wide_null("GET");
            let path = format!("/tunnel?host={target_host}&port={target_port}");
            let path_w = to_wide_null(&path);
            let auth_hdr_w = to_wide_null(&format!("Authorization: Bearer {key}\r\n"));

            unsafe {
                let h_session = WinHttpOpen(
                    ua_w.as_ptr(),
                    WINHTTP_ACCESS_TYPE_NO_PROXY,
                    null(),
                    null(),
                    0,
                );
                if h_session.is_null() {
                    return Err("WinHttpOpen failed".to_string());
                }
                let h_conn = WinHttpConnect(h_session, host_w.as_ptr(), endpoint_port, 0);
                if h_conn.is_null() {
                    WinHttpCloseHandle(h_session);
                    return Err("WinHttpConnect failed".to_string());
                }
                let h_req = WinHttpOpenRequest(
                    h_conn,
                    verb_w.as_ptr(),
                    path_w.as_ptr(),
                    null(),
                    null(),
                    null(),
                    WINHTTP_FLAG_SECURE,
                );
                if h_req.is_null() {
                    WinHttpCloseHandle(h_conn);
                    WinHttpCloseHandle(h_session);
                    return Err("WinHttpOpenRequest failed".to_string());
                }
                let ok_opt = WinHttpSetOption(
                    h_req,
                    WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET,
                    null(),
                    0,
                );
                let _ = WinHttpAddRequestHeaders(
                    h_req,
                    auth_hdr_w.as_ptr(),
                    u32::MAX,
                    WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE,
                );
                let ok_send = if ok_opt != 0 {
                    WinHttpSendRequest(h_req, null(), 0, null(), 0, 0, 0)
                } else {
                    0
                };
                let ok_recv = if ok_send != 0 {
                    WinHttpReceiveResponse(h_req, null_mut())
                } else {
                    0
                };
                if ok_recv == 0 {
                    WinHttpCloseHandle(h_req);
                    WinHttpCloseHandle(h_conn);
                    WinHttpCloseHandle(h_session);
                    return Err("Upgrade WSS échoué".to_string());
                }
                let h_ws = WinHttpWebSocketCompleteUpgrade(h_req, 0);
                WinHttpCloseHandle(h_req);
                if h_ws.is_null() {
                    WinHttpCloseHandle(h_conn);
                    WinHttpCloseHandle(h_session);
                    return Err("WinHttpWebSocketCompleteUpgrade failed".to_string());
                }
                Ok(Self {
                    h_session,
                    h_conn,
                    h_ws,
                })
            }
        }

        fn send_binary(&self, data: &[u8]) -> bool {
            unsafe {
                WinHttpWebSocketSend(
                    self.h_ws,
                    WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE,
                    data.as_ptr().cast::<c_void>(),
                    data.len() as u32,
                ) == 0
            }
        }

        fn receive(&self, buf: &mut [u8]) -> Option<(usize, bool)> {
            let mut bytes_read: u32 = 0;
            let mut buf_type: i32 = 0;
            let rc = unsafe {
                WinHttpWebSocketReceive(
                    self.h_ws,
                    buf.as_mut_ptr().cast::<c_void>(),
                    buf.len() as u32,
                    &mut bytes_read,
                    &mut buf_type,
                )
            };
            if rc != 0 {
                return None;
            }
            if buf_type == WINHTTP_WEB_SOCKET_CLOSE_BUFFER_TYPE {
                return Some((0, true));
            }
            Some((bytes_read as usize, false))
        }

        fn close(&self) {
            unsafe {
                let _ = WinHttpWebSocketClose(
                    self.h_ws,
                    WINHTTP_WEB_SOCKET_SUCCESS_CLOSE_STATUS as u16,
                    null(),
                    0,
                );
            }
        }
    }

    impl Drop for WinHttpWs {
        fn drop(&mut self) {
            unsafe {
                WinHttpCloseHandle(self.h_ws);
                WinHttpCloseHandle(self.h_conn);
                WinHttpCloseHandle(self.h_session);
            }
        }
    }

    fn query_upstream_dns(req: &[u8], upstream: &[Ipv4Addr]) -> Option<Vec<u8>> {
        let mut candidates = upstream.to_vec();
        for fb in [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)] {
            if !candidates.contains(&fb) {
                candidates.push(fb);
            }
        }
        let mut resp = [0u8; 4096];
        for dns_ip in candidates {
            if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
                let _ = sock.set_read_timeout(Some(Duration::from_millis(1600)));
                let target = SocketAddr::from((dns_ip, 53));
                if sock.send_to(req, target).is_ok() {
                    if let Ok((n, _)) = sock.recv_from(&mut resp) {
                        return Some(resp[..n].to_vec());
                    }
                }
            }
        }
        None
    }

    fn read_tls_client_hello(stream: &mut TcpStream) -> Option<Vec<u8>> {
        let mut hdr = [0u8; 5];
        stream.read_exact(&mut hdr).ok()?;
        if hdr[0] != 0x16 || hdr[1] != 0x03 {
            return None;
        }
        let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if !(4..=18432).contains(&len) {
            return None;
        }
        let mut record = vec![0u8; 5 + len];
        record[..5].copy_from_slice(&hdr);
        stream.read_exact(&mut record[5..]).ok()?;
        Some(record)
    }

    fn read_http_header(stream: &mut TcpStream) -> Option<Vec<u8>> {
        let mut buf = Vec::with_capacity(1024);
        let mut byte = [0u8; 1];
        while buf.len() < 8192 {
            if stream.read(&mut byte).ok()? == 0 {
                return None;
            }
            buf.push(byte[0]);
            let l = buf.len();
            if l >= 4 && &buf[l - 4..l] == b"\r\n\r\n" {
                return Some(buf);
            }
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn serve_tcp_client(
        mut local: TcpStream,
        port: u16,
        render: (String, u16),
        worker: Option<(String, u16)>,
        key: String,
        policy: Arc<DomainPolicy>,
        worker_cooldown: Arc<Mutex<HashMap<String, Instant>>>,
        stop_flag: Arc<AtomicBool>,
        active_conns: Arc<AtomicUsize>,
        log_cb: Arc<dyn Fn(String) + Send + Sync>,
    ) {
        let _ = local.set_nodelay(true);
        let _ = local.set_read_timeout(Some(Duration::from_secs(10)));

        let initial = if port == 80 {
            read_http_header(&mut local)
        } else {
            read_tls_client_hello(&mut local)
        };
        let Some(first_pkt) = initial else {
            active_conns.fetch_sub(1, Ordering::Relaxed);
            return;
        };
        let host_opt = if port == 80 {
            extract_http_host(&first_pkt)
        } else {
            extract_tls_sni(&first_pkt)
        };
        let Some(host) = host_opt else {
            active_conns.fetch_sub(1, Ordering::Relaxed);
            return;
        };

        let route = policy.route_for_host(&host, worker.is_some());
        let ws = match route {
            RelayRoute::Direct => None,
            RelayRoute::RenderOnly => {
                WinHttpWs::connect(&render.0, render.1, &key, &host, port).ok()
            }
            RelayRoute::CloudflareOnly => {
                if let Some((wh, wp)) = worker.as_ref() {
                    let cooling = worker_cooldown
                        .lock()
                        .ok()
                        .and_then(|m| m.get(&host).copied())
                        .map(|t| Instant::now() < t)
                        .unwrap_or(false);
                    if cooling {
                        None
                    } else {
                        match WinHttpWs::connect(wh, *wp, &key, &host, port) {
                            Ok(s) => Some(s),
                            Err(_) => {
                                if let Ok(mut m) = worker_cooldown.lock() {
                                    m.insert(host.clone(), Instant::now() + Duration::from_secs(20));
                                }
                                None
                            }
                        }
                    }
                } else {
                    None
                }
            }
            RelayRoute::RenderFirst => {
                match WinHttpWs::connect(&render.0, render.1, &key, &host, port) {
                    Ok(s) => Some(s),
                    Err(_) => {
                        if let Some((wh, wp)) = worker.as_ref() {
                            WinHttpWs::connect(wh, *wp, &key, &host, port).ok()
                        } else {
                            None
                        }
                    }
                }
            }
        };

        let Some(ws) = ws else {
            (log_cb)(format!("[RELAIS] Connexion échouée pour {host}:{port}."));
            active_conns.fetch_sub(1, Ordering::Relaxed);
            return;
        };

        if !ws.send_binary(&first_pkt) {
            ws.close();
            active_conns.fetch_sub(1, Ordering::Relaxed);
            return;
        }
        (log_cb)(format!("[RELAIS] Connecté {host}:{port}."));

        let ws_arc = Arc::new(ws);
        let ws_dl = Arc::clone(&ws_arc);
        let Ok(mut local_dl) = local.try_clone() else {
            ws_arc.close();
            active_conns.fetch_sub(1, Ordering::Relaxed);
            return;
        };
        let _ = local.set_read_timeout(Some(Duration::from_millis(250)));
        let stop_dl = Arc::clone(&stop_flag);
        let done = Arc::new(AtomicBool::new(false));
        let done_dl = Arc::clone(&done);

        let dl_thread = std::thread::spawn(move || {
            let mut buf = vec![0u8; 16384];
            while !stop_dl.load(Ordering::Relaxed) && !done_dl.load(Ordering::Relaxed) {
                match ws_dl.receive(&mut buf) {
                    Some((n, false)) if n > 0 => {
                        if local_dl.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                    _ => break,
                }
            }
            done_dl.store(true, Ordering::Relaxed);
        });

        let mut up_buf = vec![0u8; 16384];
        while !stop_flag.load(Ordering::Relaxed) && !done.load(Ordering::Relaxed) {
            match local.read(&mut up_buf) {
                Ok(0) => break,
                Ok(n) => {
                    if !ws_arc.send_binary(&up_buf[..n]) {
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::WouldBlock =>
                {
                    continue;
                }
                Err(_) => break,
            }
        }
        done.store(true, Ordering::Relaxed);
        ws_arc.close();
        let _ = dl_thread.join();
        active_conns.fetch_sub(1, Ordering::Relaxed);
    }

    pub struct TransparentRelayHandle {
        stop_flag: Arc<AtomicBool>,
        ipv6_dns_available: bool,
        threads: Vec<JoinHandle<()>>,
    }

    impl TransparentRelayHandle {
        pub fn start(
            render_url: &str,
            worker_url: Option<&str>,
            key: &str,
            policy: DomainPolicy,
            upstream_dns: Vec<Ipv4Addr>,
            log_cb: impl Fn(String) + Send + Sync + 'static,
        ) -> Result<Self, String> {
            validate_tunnel_key(key)?;
            let render = validate_relay_url(render_url)?;
            let worker = match worker_url.filter(|s| !s.trim().is_empty()) {
                Some(w) => Some(validate_relay_url(w)?),
                None => None,
            };

            let dns_v4 = UdpSocket::bind("127.0.0.1:53")
                .map_err(|e| format!("Port UDP 53 occupé : {e}"))?;
            let _ = dns_v4.set_read_timeout(Some(Duration::from_millis(200)));

            let dns_v6 = UdpSocket::bind("[::1]:53").ok();
            let ipv6_dns_available = if let Some(ref s) = dns_v6 {
                let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
                true
            } else {
                false
            };

            let tls_443 = TcpListener::bind("127.0.0.1:443")
                .map_err(|e| format!("Port TCP 443 occupé : {e}"))?;
            let _ = tls_443.set_nonblocking(true);

            let tls_5223 = TcpListener::bind("127.0.0.1:5223")
                .map_err(|e| format!("Port TCP 5223 occupé : {e}"))?;
            let _ = tls_5223.set_nonblocking(true);

            let http_80 = TcpListener::bind("127.0.0.1:80").ok();
            if let Some(ref l) = http_80 {
                let _ = l.set_nonblocking(true);
            }

            let stop_flag = Arc::new(AtomicBool::new(false));
            let policy_arc = Arc::new(policy);
            let log_arc: Arc<dyn Fn(String) + Send + Sync> = Arc::new(log_cb);
            let worker_cooldown = Arc::new(Mutex::new(HashMap::new()));
            let active_conns = Arc::new(AtomicUsize::new(0));
            let has_worker = worker.is_some();
            let mut threads = Vec::new();

            let spawn_dns_loop = |sock: UdpSocket,
                                  stop: Arc<AtomicBool>,
                                  pol: Arc<DomainPolicy>,
                                  up: Vec<Ipv4Addr>,
                                  render_h: String,
                                  worker_h: Option<String>| {
                std::thread::spawn(move || {
                    let mut buf = [0u8; 2048];
                    while !stop.load(Ordering::Relaxed) {
                        match sock.recv_from(&mut buf) {
                            Ok((n, src)) if n >= 12 => {
                                let req = buf[..n].to_vec();
                                let reply = if let Some((host, qtype, qclass, q_end)) =
                                    parse_dns_question(&req)
                                {
                                    let is_relay_ep = host == render_h
                                        || worker_h.as_deref() == Some(host.as_str());
                                    if !is_relay_ep
                                        && qclass == 1
                                        && pol.should_relay_dns(&host, has_worker)
                                    {
                                        if qtype == 1 {
                                            Some(build_dns_loopback_answer(&req, q_end))
                                        } else if matches!(qtype, 28 | 64 | 65) {
                                            Some(build_dns_nodata_answer(&req, q_end))
                                        } else {
                                            query_upstream_dns(&req, &up)
                                        }
                                    } else {
                                        query_upstream_dns(&req, &up)
                                    }
                                } else {
                                    query_upstream_dns(&req, &up)
                                };
                                if let Some(r) = reply {
                                    let _ = sock.send_to(&r, src);
                                }
                            }
                            _ => {}
                        }
                    }
                })
            };

            let wh_opt = worker.as_ref().map(|(h, _)| h.clone());
            threads.push(spawn_dns_loop(
                dns_v4,
                Arc::clone(&stop_flag),
                Arc::clone(&policy_arc),
                upstream_dns.clone(),
                render.0.clone(),
                wh_opt.clone(),
            ));
            if let Some(s6) = dns_v6 {
                threads.push(spawn_dns_loop(
                    s6,
                    Arc::clone(&stop_flag),
                    Arc::clone(&policy_arc),
                    upstream_dns,
                    render.0.clone(),
                    wh_opt,
                ));
            }

            let mut listeners = vec![(tls_443, 443u16), (tls_5223, 5223u16)];
            if let Some(l80) = http_80 {
                listeners.push((l80, 80u16));
            }

            for (listener, port) in listeners {
                let stop = Arc::clone(&stop_flag);
                let render_c = render.clone();
                let worker_c = worker.clone();
                let key_c = key.to_string();
                let pol_c = Arc::clone(&policy_arc);
                let cool_c = Arc::clone(&worker_cooldown);
                let active_c = Arc::clone(&active_conns);
                let log_c = Arc::clone(&log_arc);
                threads.push(std::thread::spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        match listener.accept() {
                            Ok((stream, _)) => {
                                if active_c.load(Ordering::Relaxed) >= MAX_CONCURRENT_CONNS {
                                    drop(stream);
                                    continue;
                                }
                                active_c.fetch_add(1, Ordering::Relaxed);
                                let r = render_c.clone();
                                let w = worker_c.clone();
                                let k = key_c.clone();
                                let p = Arc::clone(&pol_c);
                                let cool = Arc::clone(&cool_c);
                                let s = Arc::clone(&stop);
                                let a = Arc::clone(&active_c);
                                let l = Arc::clone(&log_c);
                                let _ = std::thread::spawn(move || {
                                    serve_tcp_client(stream, port, r, w, k, p, cool, s, a, l);
                                });
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                std::thread::sleep(Duration::from_millis(25));
                            }
                            Err(_) => break,
                        }
                    }
                }));
            }

            (log_arc)(
                "[RELAIS] Relais transparent DNS/TLS prêt sur 127.0.0.1 (53, 80/443/5223)."
                    .to_string(),
            );
            Ok(Self {
                stop_flag,
                ipv6_dns_available,
                threads,
            })
        }

        pub fn ipv6_dns_available(&self) -> bool {
            self.ipv6_dns_available
        }

        pub fn stop(&mut self) {
            self.stop_flag.store(true, Ordering::SeqCst);
            for t in self.threads.drain(..) {
                let _ = t.join();
            }
        }
    }

    impl Drop for TransparentRelayHandle {
        fn drop(&mut self) {
            self.stop();
        }
    }
}

#[cfg(not(windows))]
mod win_impl {
    use super::*;

    pub fn protect_secret_hex(_plain: &str) -> Result<String, String> {
        Err("DPAPI disponible uniquement sous Windows.".to_string())
    }
    pub fn unprotect_secret_hex(_hex: &str) -> Result<String, String> {
        Err("DPAPI disponible uniquement sous Windows.".to_string())
    }
    pub fn verify_relay_endpoint(_url: &str, _key: &str, _timeout_ms: u32) -> Result<(), String> {
        Err("WinHTTP disponible uniquement sous Windows.".to_string())
    }

    pub struct TransparentRelayHandle;
    impl TransparentRelayHandle {
        pub fn start(
            _render_url: &str,
            _worker_url: Option<&str>,
            _key: &str,
            _policy: DomainPolicy,
            _upstream_dns: Vec<Ipv4Addr>,
            _log_cb: impl Fn(String) + Send + Sync + 'static,
        ) -> Result<Self, String> {
            Err("Relais transparent disponible uniquement sous Windows.".to_string())
        }
        pub fn ipv6_dns_available(&self) -> bool {
            false
        }
        pub fn stop(&mut self) {}
    }
}

pub use win_impl::{
    protect_secret_hex, unprotect_secret_hex, verify_relay_endpoint, TransparentRelayHandle,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_relay_urls_and_keys() {
        assert_eq!(
            validate_relay_url("https://my-relay.onrender.com").unwrap(),
            ("my-relay.onrender.com".to_string(), 443)
        );
        assert_eq!(
            validate_relay_url("wss://worker.example.workers.dev/tunnel").unwrap(),
            ("worker.example.workers.dev".to_string(), 443)
        );
        assert!(validate_relay_url("http://insecure.example.com").is_err());
        assert!(validate_relay_url("https://relay.example.com?key=secret").is_err());

        assert!(validate_tunnel_key("a".repeat(32).as_str()).is_ok());
        assert!(validate_tunnel_key("short").is_err());
        assert!(validate_tunnel_key("bad!char".repeat(5).as_str()).is_err());
    }

    #[test]
    fn domain_policy_enforces_direct_priority_and_dual_relays() {
        let policy = DomainPolicy::load_default(&RelayConfig::default());
        assert_eq!(
            policy.route_for_host("auth.riotgames.com", true),
            RelayRoute::RenderFirst
        );
        assert_eq!(
            policy.route_for_host("api.steampowered.com", true),
            RelayRoute::CloudflareOnly
        );
        assert_eq!(
            policy.route_for_host("api.steampowered.com", false),
            RelayRoute::Direct
        );
        assert_eq!(
            policy.route_for_host("valorant.secure.dyn.riotcdn.net", true),
            RelayRoute::Direct
        );
        assert_eq!(
            policy.route_for_host("www.chess.com", true),
            RelayRoute::Direct
        );
        assert_eq!(
            policy.route_for_host("printer.local", true),
            RelayRoute::Direct
        );
    }

    #[test]
    fn parses_dns_question_and_builds_loopback_and_nodata_answers() {
        // Transaction ID 0x1234, RD=1, QDCOUNT=1, "example.com" A IN
        let mut pkt = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        pkt.push(7);
        pkt.extend_from_slice(b"example");
        pkt.push(3);
        pkt.extend_from_slice(b"com");
        pkt.push(0);
        pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);

        let (host, qtype, qclass, q_end) = parse_dns_question(&pkt).unwrap();
        assert_eq!(host, "example.com");
        assert_eq!(qtype, 1);
        assert_eq!(qclass, 1);
        assert_eq!(q_end, pkt.len());

        let ans = build_dns_loopback_answer(&pkt, q_end);
        assert_eq!(&ans[0..2], &[0x12, 0x34]);
        assert_eq!(ans[7], 1);
        assert_eq!(&ans[ans.len() - 4..], &[127, 0, 0, 1]);

        let nodata = build_dns_nodata_answer(&pkt, q_end);
        assert_eq!(nodata[7], 0);
        assert_eq!(nodata.len(), q_end);
    }

    #[test]
    fn extracts_http_host_and_tls_client_hello_sni() {
        let http = b"GET / HTTP/1.1\r\nHost: Auth.RiotGames.com:443\r\nUser-Agent: test\r\n\r\n";
        assert_eq!(
            extract_http_host(http).as_deref(),
            Some("auth.riotgames.com")
        );

        let host = b"playvalorant.com";
        let sni_name_len = host.len();
        let sni_list_len = 3 + sni_name_len;
        let sni_ext_len = 2 + sni_list_len;
        let exts_total_len = 4 + sni_ext_len;
        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        hs.extend_from_slice(&[0, 0, 0]); // placeholder length
        hs.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy
        hs.extend_from_slice(&[0u8; 32]); // random
        hs.push(0); // session id len
        hs.extend_from_slice(&[0, 2, 0x13, 0x01]); // cipher suites
        hs.extend_from_slice(&[1, 0]); // compression
        hs.extend_from_slice(&(exts_total_len as u16).to_be_bytes());
        hs.extend_from_slice(&0u16.to_be_bytes()); // ext type SNI
        hs.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
        hs.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
        hs.push(0); // host_name
        hs.extend_from_slice(&(sni_name_len as u16).to_be_bytes());
        hs.extend_from_slice(host);

        let hs_body_len = hs.len() - 4;
        hs[1..4].copy_from_slice(&(hs_body_len as u32).to_be_bytes()[1..4]);

        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);

        assert_eq!(extract_tls_sni(&rec).as_deref(), Some("playvalorant.com"));
    }

    #[cfg(windows)]
    #[test]
    fn dpapi_round_trip_protects_and_restores_secret() {
        let secret = "AetherTestKey_0123456789_abcdef_XYZ";
        let hex = protect_secret_hex(secret).unwrap();
        assert!(!hex.is_empty());
        assert!(!hex.contains(secret));
        let restored = unprotect_secret_hex(&hex).unwrap();
        assert_eq!(restored, secret);
    }
}
