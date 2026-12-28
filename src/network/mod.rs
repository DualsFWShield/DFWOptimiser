//! Moteur réseau 100 % Rust (portage natif d'AetherRoute V7 et NGXSMK GameNet Optimizer).
//!
//! Fonctionnalités :
//! - Diagnostic réseau natif Win32 (`GetAdaptersAddresses`, `IcmpSendEcho`/`IcmpSendEcho2Ex`, Path MTU).
//! - Benchmark Wi-Fi vs Ethernet/USB et test des serveurs DNS / serveurs de jeu.
//! - Optimisations TCP/IP & système réversibles (Nagle, MMCSS, QoS DSCP 46, DNS, MTU, LSO,
//!   économie d'énergie NIC, WLAN autoconfig, métriques de routage).
//! - Sniffer UDP passif Split-Route (`GetExtendedUdpTable` + raw IPv4, zéro `OpenProcess` sur les jeux).
//! - Relais transparent DNS/TLS dual-endpoint (Render + Cloudflare Worker via WinHTTP WSS + DPAPI).
//!
//! Toute modification système est sauvegardée dans `NetworkRollbackState` (persisté dans `state.json`)
//! et intégralement restaurée au `--restore` / `--net-restore` ou à la fermeture.

pub mod icmp;
pub mod relay;
pub mod sniffer;
pub mod tuner;

pub use icmp::{
    benchmark_links, discover_adapters, discover_path_mtu, find_wifi_and_ethernet, ping_ipv4,
    run_full_network_analysis, LinkBenchmarkReport, NetworkAdapterInfo, NetworkAnalysisReport,
    PingStats,
};
pub use relay::{
    build_dns_loopback_answer, build_dns_nodata_answer, extract_http_host, extract_tls_sni,
    parse_dns_question, protect_secret_hex, unprotect_secret_hex, validate_relay_url,
    validate_tunnel_key, verify_relay_endpoint, DomainPolicy, RelayRoute, TransparentRelayHandle,
};
pub use sniffer::{is_public_ipv4, parse_ipv4_udp_packet, UdpSnifferHandle};
pub use tuner::{restore_network_state, RIOT_DIRECT_CIDRS};

use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Mode de routage réseau (inspiré d'AetherRoute V7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkRoutingMode {
    #[default]
    Off,
    SplitRoute,
    WifiOnly,
    EthernetOnly,
}

impl NetworkRoutingMode {
    pub const ALL: &'static [NetworkRoutingMode] = &[
        NetworkRoutingMode::Off,
        NetworkRoutingMode::SplitRoute,
        NetworkRoutingMode::WifiOnly,
        NetworkRoutingMode::EthernetOnly,
    ];

    pub fn label(self, lang: crate::i18n::Lang) -> &'static str {
        use crate::i18n::tr;
        match self {
            NetworkRoutingMode::Off => "OFF",
            NetworkRoutingMode::SplitRoute => "Split Route",
            NetworkRoutingMode::WifiOnly => "Wi-Fi",
            NetworkRoutingMode::EthernetOnly => tr(lang, "Eth/USB", "Eth/USB"),
        }
    }

    pub fn label_fr(self) -> &'static str {
        self.label(crate::i18n::Lang::Fr)
    }

    pub fn cli_key(self) -> &'static str {
        match self {
            NetworkRoutingMode::Off => "off",
            NetworkRoutingMode::SplitRoute => "split",
            NetworkRoutingMode::WifiOnly => "wifi",
            NetworkRoutingMode::EthernetOnly => "ethernet",
        }
    }

    pub fn from_cli_str(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" | "none" | "disabled" => Ok(NetworkRoutingMode::Off),
            "split" | "split_route" | "split-route" => Ok(NetworkRoutingMode::SplitRoute),
            "wifi" | "wifi_only" | "wifi-only" => Ok(NetworkRoutingMode::WifiOnly),
            "eth" | "ethernet" | "ethernet_only" | "ethernet-only" | "usb" => {
                Ok(NetworkRoutingMode::EthernetOnly)
            }
            other => Err(format!(
                "Mode de routage invalide : '{other}' (attendu : off, split, wifi, ethernet)."
            )),
        }
    }
}

/// Préréglage de serveur DNS (inspiré de NGXSMK GameNet Optimizer).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsPreset {
    #[default]
    System,
    Cloudflare,
    Google,
    Quad9,
    OpenDns,
}

impl DnsPreset {
    pub const ALL: &'static [DnsPreset] = &[
        DnsPreset::System,
        DnsPreset::Cloudflare,
        DnsPreset::Google,
        DnsPreset::Quad9,
        DnsPreset::OpenDns,
    ];

    pub fn label(self, lang: crate::i18n::Lang) -> &'static str {
        use crate::i18n::tr;
        match self {
            DnsPreset::System => tr(lang, "Système", "System"),
            DnsPreset::Cloudflare => "1.1.1.1",
            DnsPreset::Google => "8.8.8.8",
            DnsPreset::Quad9 => "9.9.9.9",
            DnsPreset::OpenDns => "OpenDNS",
        }
    }

    pub fn label_fr(self) -> &'static str {
        self.label(crate::i18n::Lang::Fr)
    }

    pub fn cli_key(self) -> &'static str {
        match self {
            DnsPreset::System => "system",
            DnsPreset::Cloudflare => "cloudflare",
            DnsPreset::Google => "google",
            DnsPreset::Quad9 => "quad9",
            DnsPreset::OpenDns => "opendns",
        }
    }

    pub fn servers_v4(self) -> Option<(&'static str, &'static str)> {
        match self {
            DnsPreset::System => None,
            DnsPreset::Cloudflare => Some(("1.1.1.1", "1.0.0.1")),
            DnsPreset::Google => Some(("8.8.8.8", "8.8.4.4")),
            DnsPreset::Quad9 => Some(("9.9.9.9", "149.112.112.112")),
            DnsPreset::OpenDns => Some(("208.67.222.222", "208.67.220.220")),
        }
    }

    pub fn from_cli_str(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "system" | "default" | "dhcp" | "off" => Ok(DnsPreset::System),
            "cloudflare" | "cf" | "1.1.1.1" => Ok(DnsPreset::Cloudflare),
            "google" | "8.8.8.8" => Ok(DnsPreset::Google),
            "quad9" | "9.9.9.9" => Ok(DnsPreset::Quad9),
            "opendns" | "cisco" => Ok(DnsPreset::OpenDns),
            other => Err(format!(
                "Préréglage DNS invalide : '{other}' (attendu : system, cloudflare, google, quad9, opendns)."
            )),
        }
    }
}

/// Configuration du relais transparent DNS/TLS AetherRoute (clé chiffrée DPAPI).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub render_url: String,
    #[serde(default)]
    pub worker_url: String,
    /// Clé `TUNNEL_KEY` chiffrée via Windows DPAPI (hexadécimal) — jamais stockée en clair.
    #[serde(default)]
    pub protected_key_hex: String,
    #[serde(default)]
    pub custom_domains: Vec<String>,
    #[serde(default)]
    pub custom_direct_domains: Vec<String>,
}

/// Configuration persistée du module réseau dans `config.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkConfig {
    #[serde(default)]
    pub optimize_on_game_start: bool,
    #[serde(default)]
    pub routing_mode: NetworkRoutingMode,
    #[serde(default)]
    pub dns_preset: DnsPreset,
    #[serde(default = "default_true")]
    pub disable_nagle: bool,
    #[serde(default = "default_true")]
    pub disable_network_throttling: bool,
    #[serde(default = "default_true")]
    pub qos_dscp_games: bool,
    #[serde(default)]
    pub disable_nic_power_saving: bool,
    #[serde(default)]
    pub disable_lso_ipv4: bool,
    #[serde(default)]
    pub disable_wlan_autoconfig: bool,
    #[serde(default)]
    pub optimize_mtu: bool,
    #[serde(default)]
    pub relay: RelayConfig,
}

fn default_true() -> bool {
    true
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            optimize_on_game_start: false,
            routing_mode: NetworkRoutingMode::Off,
            dns_preset: DnsPreset::System,
            disable_nagle: true,
            disable_network_throttling: true,
            qos_dscp_games: true,
            disable_nic_power_saving: false,
            disable_lso_ipv4: false,
            disable_wlan_autoconfig: false,
            optimize_mtu: false,
            relay: RelayConfig::default(),
        }
    }
}

/// Sauvegarde d'une entrée registre Nagle pour une interface TCP/IP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NagleRegBackup {
    pub interface_guid: String,
    pub old_tcp_ack_frequency: Option<u32>,
    pub old_tcp_no_delay: Option<u32>,
}

/// Sauvegarde des valeurs MMCSS (`Multimedia\SystemProfile`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MmcssRegBackup {
    pub old_network_throttling_index: Option<u32>,
    pub old_system_responsiveness: Option<u32>,
}

/// Sauvegarde DNS par famille (IPv4 / IPv6) d'une interface réseau.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsInterfaceBackup {
    pub interface_index: u32,
    pub interface_alias: String,
    pub interface_guid: String,
    pub ipv4_static: Option<Vec<String>>,
    pub ipv6_changed: bool,
    pub ipv6_static: Option<Vec<String>>,
}

/// Route IPv4 ajoutée temporairement (à supprimer lors du rollback).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddedRoute {
    pub prefix_cidr: String,
    pub interface_index: u32,
    pub next_hop: String,
}

/// Sauvegarde de MTU modifiée sur un adaptateur.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MtuBackup {
    pub interface_alias: String,
    pub old_mtu: u32,
}

/// État complet de rollback réseau persisté de façon atomique dans `state.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkRollbackState {
    #[serde(default)]
    pub routing_mode_applied: NetworkRoutingMode,
    #[serde(default)]
    pub modified_metric_interfaces: Vec<u32>,
    #[serde(default)]
    pub added_routes: Vec<AddedRoute>,
    #[serde(default)]
    pub firewall_rules: Vec<String>,
    #[serde(default)]
    pub qos_policy_names: Vec<String>,
    #[serde(default)]
    pub nagle_backups: Vec<NagleRegBackup>,
    #[serde(default)]
    pub mmcss_backup: Option<MmcssRegBackup>,
    #[serde(default)]
    pub dns_backups: Vec<DnsInterfaceBackup>,
    #[serde(default)]
    pub wlan_autoconfig_disabled_aliases: Vec<String>,
    #[serde(default)]
    pub lso_disabled_aliases: Vec<String>,
    #[serde(default)]
    pub nic_power_modified_aliases: Vec<String>,
    #[serde(default)]
    pub mtu_backups: Vec<MtuBackup>,
}

impl NetworkRollbackState {
    pub fn is_empty(&self) -> bool {
        self.routing_mode_applied == NetworkRoutingMode::Off
            && self.modified_metric_interfaces.is_empty()
            && self.added_routes.is_empty()
            && self.firewall_rules.is_empty()
            && self.qos_policy_names.is_empty()
            && self.nagle_backups.is_empty()
            && self.mmcss_backup.is_none()
            && self.dns_backups.is_empty()
            && self.wlan_autoconfig_disabled_aliases.is_empty()
            && self.lso_disabled_aliases.is_empty()
            && self.nic_power_modified_aliases.is_empty()
            && self.mtu_backups.is_empty()
    }
}

/// Résultat de l'activation du moteur réseau (contient les threads de fond éventuels).
pub struct NetworkActivationOutcome {
    pub rollback: NetworkRollbackState,
    pub sniffer: Option<UdpSnifferHandle>,
    pub relay: Option<TransparentRelayHandle>,
    pub notes: Vec<String>,
}

/// Handles actifs (sniffer UDP Split-Route et relais transparent DNS/TLS) détenus pendant la session.
#[derive(Default)]
pub struct NetworkRuntime {
    sniffer: Option<UdpSnifferHandle>,
    relay: Option<TransparentRelayHandle>,
}

impl NetworkRuntime {
    pub fn is_running(&self) -> bool {
        self.sniffer.is_some() || self.relay.is_some()
    }

    pub fn install(&mut self, sniffer: Option<UdpSnifferHandle>, relay: Option<TransparentRelayHandle>) {
        self.stop_all();
        self.sniffer = sniffer;
        self.relay = relay;
    }

    pub fn stop_all(&mut self) {
        if let Some(mut s) = self.sniffer.take() {
            s.stop();
        }
        if let Some(mut r) = self.relay.take() {
            r.stop();
        }
    }
}

impl Drop for NetworkRuntime {
    fn drop(&mut self) {
        self.stop_all();
    }
}

/// Applique les optimisations réseau configurées et enregistre chaque action dans `rollback`
/// (persisté au fur et à mesure via `persist_cb` si fourni).
pub fn apply_network_optimization(
    net_cfg: &NetworkConfig,
    watch_processes: &[String],
    log_cb: impl Fn(String) + Send + Sync + 'static,
    persist_cb: Option<&(dyn Fn(&NetworkRollbackState) + Send + Sync)>,
) -> Result<NetworkActivationOutcome, String> {
    let mut rollback = NetworkRollbackState::default();
    let mut notes = Vec::new();
    let mut sniffer = None;
    let mut relay = None;

    let logger = Arc::new(log_cb);

    let (wifi_opt, eth_opt) = icmp::find_wifi_and_ethernet();
    let active_adapters: Vec<NetworkAdapterInfo> = icmp::discover_adapters()
        .into_iter()
        .filter(|a| a.is_up && !a.is_virtual && a.ipv4.is_some())
        .collect();

    if let Some(ref p) = persist_cb {
        p(&rollback);
    }

    // Exécution parallèle des groupes indépendants (registre/TCP/QoS, batch PowerShell NIC,
    // MTU, WLAN autoconfig, DNS). Le rollback est fusionné sur le thread principal de façon déterministe.
    let will_use_relay = net_cfg.routing_mode == NetworkRoutingMode::WifiOnly
        && net_cfg.relay.enabled
        && !net_cfg.relay.render_url.trim().is_empty()
        && !net_cfg.relay.protected_key_hex.trim().is_empty();

    let adapter_aliases: Vec<String> = active_adapters.iter().map(|a| a.alias.clone()).collect();
    let power_aliases: &[String] = if net_cfg.disable_nic_power_saving {
        &adapter_aliases
    } else {
        &[]
    };
    let lso_aliases: &[String] = if net_cfg.disable_lso_ipv4 {
        &adapter_aliases
    } else {
        &[]
    };
    let dns_servers = if !will_use_relay {
        net_cfg.dns_preset.servers_v4()
    } else {
        None
    };

    let (reg_res, ps_res, mtu_res, wlan_res, dns_res) = std::thread::scope(|s| {
        // 1-4. TCP auto-tuning + MMCSS + Nagle + QoS DSCP
        let reg_handle = s.spawn(|| {
            let mut tcp_note = None;
            if let Err(e) = tuner::ensure_tcp_autotuning_normal() {
                tcp_note = Some(format!("[RÉSEAU] TCP auto-tuning ignoré : {e}"));
            }

            let mut mmcss_backup = None;
            let mut mmcss_notes = Vec::new();
            if net_cfg.disable_network_throttling {
                match tuner::apply_mmcss_gaming() {
                    Ok(backup) => {
                        mmcss_backup = Some(backup);
                        mmcss_notes.push(
                            "[RÉSEAU] MMCSS optimisé (NetworkThrottlingIndex désactivé, SystemResponsiveness=10)."
                                .to_string(),
                        );
                    }
                    Err(e) => mmcss_notes.push(format!("[RÉSEAU] MMCSS ignoré : {e}")),
                }
            }

            let mut nagle_backups = Vec::new();
            let mut nagle_notes = Vec::new();
            if net_cfg.disable_nagle {
                for adapter in &active_adapters {
                    if adapter.guid.is_empty() {
                        continue;
                    }
                    match tuner::apply_nagle_disable(&adapter.guid) {
                        Ok(backup) => nagle_backups.push(backup),
                        Err(e) => nagle_notes.push(format!(
                            "[RÉSEAU] Nagle ({}) ignoré : {e}",
                            adapter.alias
                        )),
                    }
                }
                if !nagle_backups.is_empty() {
                    nagle_notes.push(format!(
                        "[RÉSEAU] Nagle désactivé sur {} interface(s).",
                        nagle_backups.len()
                    ));
                }
            }

            let mut qos_policy_names = Vec::new();
            let mut qos_notes = Vec::new();
            if net_cfg.qos_dscp_games {
                let mut game_exes = vec![
                    "VALORANT-Win64-Shipping.exe".to_string(),
                    "cs2.exe".to_string(),
                    "League of Legends.exe".to_string(),
                ];
                for w in watch_processes {
                    let trimmed = w.trim();
                    if !trimmed.is_empty()
                        && !game_exes
                            .iter()
                            .any(|g| g.eq_ignore_ascii_case(trimmed))
                    {
                        game_exes.push(trimmed.to_string());
                    }
                }
                for exe in game_exes {
                    match tuner::apply_qos_dscp_policy(&exe) {
                        Ok(policy_name) => qos_policy_names.push(policy_name),
                        Err(e) => qos_notes.push(format!("[RÉSEAU] QoS ({exe}) ignoré : {e}")),
                    }
                }
                if !qos_policy_names.is_empty() {
                    qos_notes.push(format!(
                        "[RÉSEAU] QoS DSCP 46 actif pour {} jeu(x).",
                        qos_policy_names.len()
                    ));
                }
            }

            (
                tcp_note,
                mmcss_backup,
                mmcss_notes,
                nagle_backups,
                nagle_notes,
                qos_policy_names,
                qos_notes,
            )
        });

        // 5. Économie d'énergie NIC & LSO IPv4 (batch PowerShell unique)
        let ps_handle = s.spawn(|| {
            tuner::apply_nic_powershell_options_batch(power_aliases, false, lso_aliases, false)
        });

        // 6. Optimisation MTU (optionnelle)
        let mtu_handle = s.spawn(|| {
            let mut backups = Vec::new();
            let mut mtu_note = None;
            if net_cfg.optimize_mtu {
                if let Some(mtu) = icmp::discover_path_mtu(std::net::Ipv4Addr::new(1, 1, 1, 1)) {
                    for adapter in &active_adapters {
                        if adapter.mtu > 0
                            && adapter.mtu != mtu
                            && tuner::set_interface_mtu(&adapter.alias, mtu).is_ok()
                        {
                            backups.push(MtuBackup {
                                interface_alias: adapter.alias.clone(),
                                old_mtu: adapter.mtu,
                            });
                        }
                    }
                    if !backups.is_empty() {
                        mtu_note = Some(format!(
                            "[RÉSEAU] MTU ajusté à {mtu} sur {} interface(s).",
                            backups.len()
                        ));
                    } else {
                        mtu_note = Some(format!("[RÉSEAU] MTU déjà optimal ({mtu})."));
                    }
                }
            }
            (backups, mtu_note)
        });

        // 7. WLAN autoconfig (anti-pics de ping Wi-Fi)
        let wlan_handle = s.spawn(|| {
            if net_cfg.disable_wlan_autoconfig {
                if let Some(ref wifi) = wifi_opt {
                    if tuner::set_wlan_autoconfig(&wifi.alias, false).is_ok() {
                        return Some(wifi.alias.clone());
                    }
                }
            }
            None
        });

        // 8. Préréglage DNS (si le relais transparent Wi-Fi n'est pas actif)
        let dns_handle = s.spawn(|| {
            let mut backups = Vec::new();
            let mut dns_notes = Vec::new();
            if let Some((primary, secondary)) = dns_servers {
                for adapter in &active_adapters {
                    if adapter.guid.is_empty() {
                        continue;
                    }
                    match tuner::backup_and_set_dns_v4(adapter, primary, Some(secondary)) {
                        Ok(backup) => backups.push(backup),
                        Err(e) => {
                            dns_notes.push(format!("[RÉSEAU] DNS ({}) ignoré : {e}", adapter.alias))
                        }
                    }
                }
                if !backups.is_empty() {
                    let _ = tuner::flush_dns();
                    dns_notes.push(format!(
                        "[RÉSEAU] DNS basculé vers {} ({primary} / {secondary}).",
                        net_cfg.dns_preset.label_fr()
                    ));
                }
            }
            (backups, dns_notes)
        });

        (
            reg_handle.join().unwrap_or_default(),
            ps_handle.join().unwrap_or_default(),
            mtu_handle.join().unwrap_or_default(),
            wlan_handle.join().unwrap_or(None),
            dns_handle.join().unwrap_or_default(),
        )
    });

    let (
        tcp_note,
        mmcss_backup,
        mmcss_notes,
        nagle_backups,
        nagle_notes,
        qos_policy_names,
        qos_notes,
    ) = reg_res;
    if let Some(n) = tcp_note {
        notes.push(n);
    }
    if let Some(b) = mmcss_backup {
        rollback.mmcss_backup = Some(b);
    }
    notes.extend(mmcss_notes);
    rollback.nagle_backups.extend(nagle_backups);
    notes.extend(nagle_notes);
    rollback.qos_policy_names.extend(qos_policy_names);
    notes.extend(qos_notes);

    let (ok_power, ok_lso) = ps_res;
    if !ok_power.is_empty() {
        notes.push(format!(
            "[RÉSEAU] Économie d'énergie désactivée sur {} adaptateur(s).",
            ok_power.len()
        ));
        rollback.nic_power_modified_aliases.extend(ok_power);
    }
    if !ok_lso.is_empty() {
        notes.push(format!(
            "[RÉSEAU] LSO IPv4 désactivé sur {} adaptateur(s).",
            ok_lso.len()
        ));
        rollback.lso_disabled_aliases.extend(ok_lso);
    }

    let (mtu_backups, mtu_note) = mtu_res;
    rollback.mtu_backups.extend(mtu_backups);
    if let Some(n) = mtu_note {
        notes.push(n);
    }

    if let Some(alias) = wlan_res {
        notes.push(format!("[RÉSEAU] Scan Wi-Fi en arrière-plan coupé ({alias})."));
        rollback.wlan_autoconfig_disabled_aliases.push(alias);
    }

    let (dns_backups, dns_notes) = dns_res;
    rollback.dns_backups.extend(dns_backups);
    notes.extend(dns_notes);

    if let Some(ref p) = persist_cb {
        p(&rollback);
    }

    // 9. Mode de routage AetherRoute
    if net_cfg.routing_mode != NetworkRoutingMode::Off {
        match tuner::apply_routing_mode(
            net_cfg.routing_mode,
            wifi_opt.as_ref(),
            eth_opt.as_ref(),
            &mut rollback,
        ) {
            Ok(route_notes) => {
                notes.extend(route_notes);
                if let Some(ref p) = persist_cb {
                    p(&rollback);
                }
            }
            Err(e) => notes.push(format!("[RÉSEAU] Routage ignoré : {e}")),
        }

        // Sniffer UDP passif en mode Split Route
        if net_cfg.routing_mode == NetworkRoutingMode::SplitRoute {
            if let (Some(wifi), Some(eth)) = (wifi_opt.as_ref(), eth_opt.as_ref()) {
                if let (Some(wifi_gw), Some(usb_ip)) = (wifi.gateway_v4, eth.ipv4) {
                    let rb_shared = Arc::new(Mutex::new(rollback.clone()));
                    let log_clone = Arc::clone(&logger);
                    let wifi_idx = wifi.interface_index;
                    let watch_owned = watch_processes.to_vec();
                    match UdpSnifferHandle::start(
                        usb_ip,
                        wifi_idx,
                        wifi_gw,
                        watch_owned,
                        Arc::clone(&rb_shared),
                        move |msg| (log_clone)(msg),
                    ) {
                        Ok(handle) => {
                            sniffer = Some(handle);
                            notes.push("[RÉSEAU] Sniffer UDP Split-Route armé (passif).".to_string());
                        }
                        Err(e) => {
                            notes.push(format!("[RÉSEAU] Sniffer UDP indisponible : {e}"));
                        }
                    }
                }
            }
        }

        // Relais transparent DNS/TLS en mode Wi-Fi Only
        if will_use_relay {
            if let Some(ref wifi) = wifi_opt {
                match relay::unprotect_secret_hex(&net_cfg.relay.protected_key_hex) {
                    Ok(secret) => {
                        let policy = relay::DomainPolicy::load_default(&net_cfg.relay);
                        let worker_opt = if net_cfg.relay.worker_url.trim().is_empty() {
                            None
                        } else {
                            Some(net_cfg.relay.worker_url.as_str())
                        };
                        let log_clone = Arc::clone(&logger);
                        match TransparentRelayHandle::start(
                            &net_cfg.relay.render_url,
                            worker_opt,
                            &secret,
                            policy,
                            wifi.dns_v4.clone(),
                            move |msg| (log_clone)(msg),
                        ) {
                            Ok(handle) => {
                                let ipv6_ok = handle.ipv6_dns_available();
                                match tuner::backup_and_set_loopback_dns(wifi, ipv6_ok) {
                                    Ok(backup) => {
                                        rollback.dns_backups.push(backup);
                                        let _ = tuner::flush_dns();
                                        relay = Some(handle);
                                        notes.push(
                                            "[RÉSEAU] Relais transparent DNS/TLS actif sur 127.0.0.1 (UDP jeu/voix direct)."
                                                .to_string(),
                                        );
                                    }
                                    Err(e) => {
                                        let mut h = handle;
                                        h.stop();
                                        notes.push(format!(
                                            "[RÉSEAU] Impossible de rediriger le DNS Wi-Fi : {e}"
                                        ));
                                    }
                                }
                            }
                            Err(e) => {
                                notes.push(format!("[RÉSEAU] Relais transparent indisponible : {e}"));
                            }
                        }
                    }
                    Err(e) => {
                        notes.push(format!("[RÉSEAU] Clé relais DPAPI illisible : {e}"));
                    }
                }
            }
        }
    }

    if let Some(ref p) = persist_cb {
        p(&rollback);
    }

    Ok(NetworkActivationOutcome {
        rollback,
        sniffer,
        relay,
        notes,
    })
}

/// Restaure l'état réseau complet depuis un `NetworkRollbackState`.
pub fn restore_network_optimization(rollback: &NetworkRollbackState) -> Result<Vec<String>, String> {
    restore_network_state(rollback)
}

/// Chemin optionnel du dossier `rules/network` à côté de l'exécutable ou du répertoire courant.
pub fn find_network_rules_dir() -> Option<std::path::PathBuf> {
    let exe_dir = crate::cli::exe_dir();
    let cand1 = exe_dir.join("rules").join("network");
    if cand1.is_dir() {
        return Some(cand1);
    }
    if let Ok(cwd) = std::env::current_dir() {
        let cand2 = cwd.join("rules").join("network");
        if cand2.is_dir() {
            return Some(cand2);
        }
    }
    None
}

/// Helper pour écrire atomiquement une sauvegarde réseau dans `state.json` (utilisé par CLI).
pub fn persist_network_rollback_in_state(
    state_path: &Path,
    rollback: &NetworkRollbackState,
    reason: &str,
) -> Result<(), String> {
    let mut session = crate::state::load(state_path)?
        .unwrap_or_else(|| crate::state::SessionState::new(reason));
    if rollback.is_empty() {
        session.network_rollback = None;
    } else {
        session.network_rollback = Some(rollback.clone());
    }
    session.touch();
    if session.is_empty() {
        crate::state::remove_if_exists(state_path)
    } else {
        crate::state::save_atomic(state_path, &session)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cli_routing_modes_and_dns_presets() {
        assert_eq!(
            NetworkRoutingMode::from_cli_str("split").unwrap(),
            NetworkRoutingMode::SplitRoute
        );
        assert_eq!(
            NetworkRoutingMode::from_cli_str("wifi").unwrap(),
            NetworkRoutingMode::WifiOnly
        );
        assert_eq!(
            NetworkRoutingMode::from_cli_str("ethernet").unwrap(),
            NetworkRoutingMode::EthernetOnly
        );
        assert_eq!(
            NetworkRoutingMode::from_cli_str("off").unwrap(),
            NetworkRoutingMode::Off
        );
        assert!(NetworkRoutingMode::from_cli_str("invalid").is_err());

        assert_eq!(DnsPreset::from_cli_str("cloudflare").unwrap(), DnsPreset::Cloudflare);
        assert_eq!(DnsPreset::from_cli_str("google").unwrap(), DnsPreset::Google);
        assert_eq!(DnsPreset::from_cli_str("quad9").unwrap(), DnsPreset::Quad9);
        assert_eq!(DnsPreset::from_cli_str("opendns").unwrap(), DnsPreset::OpenDns);
        assert_eq!(DnsPreset::from_cli_str("system").unwrap(), DnsPreset::System);
        assert!(DnsPreset::from_cli_str("bogus").is_err());
    }

    #[test]
    fn network_config_and_rollback_default_and_round_trip() {
        let cfg = NetworkConfig::default();
        assert!(!cfg.optimize_on_game_start);
        assert_eq!(cfg.routing_mode, NetworkRoutingMode::Off);
        assert_eq!(cfg.dns_preset, DnsPreset::System);
        assert!(cfg.disable_nagle);
        assert!(cfg.disable_network_throttling);
        assert!(cfg.qos_dscp_games);

        let json = serde_json::to_string(&cfg).unwrap();
        let decoded: NetworkConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, cfg);

        let rb = NetworkRollbackState::default();
        assert!(rb.is_empty());
    }
}
