//! Optimisations système & réseau réversibles (portage natif d'AetherRoute V7 et NGXSMK).
//!
//! Gère : routes IPv4 (`CreateIpForwardEntry2` / `DeleteIpForwardEntry2`), Nagle (`TcpAckFrequency`,
//! `TCPNoDelay`), MMCSS (`NetworkThrottlingIndex`, `SystemResponsiveness`), QoS DSCP 46, DNS
//! (sauvegarde registre indépendante de la langue), TCP auto-tuning, WLAN autoconfig, LSO,
//! économie d'énergie NIC et MTU.

use crate::network::{
    AddedRoute, DnsInterfaceBackup, MmcssRegBackup, NagleRegBackup, NetworkAdapterInfo,
    NetworkRollbackState, NetworkRoutingMode,
};
use crate::win_utils;
use std::net::Ipv4Addr;

/// Préfixes Riot Direct officiels pré-routés vers Wi-Fi en mode Split Route (issus d'AetherRoute V7).
pub const RIOT_DIRECT_CIDRS: &[&str] = &[
    "162.249.72.0/21",
    "104.160.131.0/24",
    "104.160.136.0/24",
    "104.160.141.0/24",
    "104.160.142.0/24",
    "104.160.143.0/24",
    "192.207.0.0/24",
    "43.229.64.0/22",
    "45.7.36.0/22",
    "103.240.226.0/23",
    "151.106.248.0/22",
    "185.40.64.0/22",
];

/// Parse `"a.b.c.d/len"` en `(Ipv4Addr, prefix_len)`.
pub fn parse_ipv4_cidr(cidr: &str) -> Option<(Ipv4Addr, u8)> {
    let trimmed = cidr.trim();
    let (ip_str, len_str) = match trimmed.split_once('/') {
        Some((a, b)) => (a.trim(), b.trim()),
        None => (trimmed, "32"),
    };
    let ip: Ipv4Addr = ip_str.parse().ok()?;
    let prefix_len: u8 = len_str.parse().ok()?;
    if prefix_len > 32 {
        return None;
    }
    Some((ip, prefix_len))
}

fn sanitize_qos_slug(exe_name: &str) -> String {
    let mut out = String::with_capacity(exe_name.len());
    for ch in exe_name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        "Game".to_string()
    } else {
        trimmed.to_string()
    }
}

fn parse_ip_csv(raw: &str) -> Vec<String> {
    raw.split([',', ' ', ';'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

pub fn ensure_tcp_autotuning_normal() -> Result<(), String> {
    let out = win_utils::run_hidden_command(
        "netsh",
        &["int", "tcp", "set", "global", "autotuninglevel=normal"],
    )?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

pub fn flush_dns() -> Result<(), String> {
    if win_impl::flush_dns_native() {
        return Ok(());
    }
    let out = win_utils::run_hidden_command("ipconfig", &["/flushdns"])?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("ipconfig /flushdns code {:?}", out.status.code()))
    }
}

pub fn set_wlan_autoconfig(alias: &str, enabled: bool) -> Result<(), String> {
    let mode = if enabled { "yes" } else { "no" };
    let iface_arg = format!("interface={alias}");
    let out = win_utils::run_hidden_command(
        "netsh",
        &["wlan", "set", "autoconfig", &format!("enabled={mode}"), &iface_arg],
    )?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("netsh wlan autoconfig code {:?}", out.status.code()))
    }
}

pub fn set_interface_mtu(alias: &str, mtu: u32) -> Result<(), String> {
    let mtu_arg = format!("mtu={mtu}");
    let out = win_utils::run_hidden_command(
        "netsh",
        &["interface", "ipv4", "set", "subinterface", alias, &mtu_arg, "store=active"],
    )?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("netsh mtu code {:?}", out.status.code()))
    }
}

fn run_powershell_batch(statements: &[String]) -> Result<String, String> {
    if statements.is_empty() {
        return Ok(String::new());
    }
    let script = statements.join("; ");
    let out = win_utils::run_hidden_command("powershell.exe", &["-NoProfile", "-Command", &script])?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

fn build_interface_metric_auto_ps(if_index: u32) -> String {
    format!(
        "Set-NetRoute -InterfaceIndex {if_index} -DestinationPrefix '0.0.0.0/0' -RouteMetric 0 -ErrorAction SilentlyContinue | Out-Null; \
         Set-NetIPInterface -InterfaceIndex {if_index} -AutomaticMetric Enabled -ErrorAction SilentlyContinue | Out-Null"
    )
}

fn build_interface_metric_ps(if_index: u32, if_metric: u32, route_metric: u32) -> String {
    format!(
        "Set-NetIPInterface -InterfaceIndex {if_index} -InterfaceMetric {if_metric} -ErrorAction Stop | Out-Null; \
         Set-NetRoute -InterfaceIndex {if_index} -DestinationPrefix '0.0.0.0/0' -RouteMetric {route_metric} -ErrorAction SilentlyContinue | Out-Null"
    )
}

fn build_nic_power_ps(alias: &str, enabled: bool) -> String {
    let val = if enabled { "Enabled" } else { "Disabled" };
    let safe_alias = alias.replace('\'', "''");
    format!(
        "Set-NetAdapterPowerManagement -Name '{safe_alias}' -AllowComputerToTurnOffDevice {val} -ErrorAction Stop | Out-Null"
    )
}

fn build_adapter_lso_ps(alias: &str, enabled: bool) -> String {
    let cmdlet = if enabled {
        "Enable-NetAdapterLso"
    } else {
        "Disable-NetAdapterLso"
    };
    let safe_alias = alias.replace('\'', "''");
    format!("{cmdlet} -Name '{safe_alias}' -IPv4 -ErrorAction Stop | Out-Null")
}

/// Applique les options PowerShell NIC (économie d'énergie et/ou LSO IPv4) en UNE seule
/// invocation `powershell.exe` et retourne les alias effectivement modifiés pour chaque option.
pub fn apply_nic_powershell_options_batch(
    power_aliases: &[String],
    power_enabled: bool,
    lso_aliases: &[String],
    lso_enabled: bool,
) -> (Vec<String>, Vec<String>) {
    let mut statements = Vec::with_capacity(power_aliases.len() + lso_aliases.len());
    for (idx, alias) in power_aliases.iter().enumerate() {
        let inner = build_nic_power_ps(alias, power_enabled);
        statements.push(format!(
            "try {{ {inner}; [Console]::Out.WriteLine('OK_PWR:{idx}') }} catch {{}}"
        ));
    }
    for (idx, alias) in lso_aliases.iter().enumerate() {
        let inner = build_adapter_lso_ps(alias, lso_enabled);
        statements.push(format!(
            "try {{ {inner}; [Console]::Out.WriteLine('OK_LSO:{idx}') }} catch {{}}"
        ));
    }
    if statements.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let Ok(stdout) = run_powershell_batch(&statements) else {
        return (Vec::new(), Vec::new());
    };
    let mut ok_power = Vec::new();
    let mut ok_lso = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("OK_PWR:") {
            if let Ok(idx) = rest.parse::<usize>() {
                if let Some(alias) = power_aliases.get(idx) {
                    ok_power.push(alias.clone());
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("OK_LSO:") {
            if let Ok(idx) = rest.parse::<usize>() {
                if let Some(alias) = lso_aliases.get(idx) {
                    ok_lso.push(alias.clone());
                }
            }
        }
    }
    (ok_power, ok_lso)
}

pub fn set_interface_metric_auto(if_index: u32) -> Result<(), String> {
    let _ = run_powershell_batch(&[build_interface_metric_auto_ps(if_index)])?;
    Ok(())
}

pub fn set_interface_and_default_metric(
    if_index: u32,
    if_metric: u32,
    route_metric: u32,
) -> Result<(), String> {
    let _ = run_powershell_batch(&[build_interface_metric_ps(if_index, if_metric, route_metric)])?;
    Ok(())
}

fn set_interface_metrics_batch(specs: &[(u32, u32, u32)]) -> Vec<u32> {
    if specs.is_empty() {
        return Vec::new();
    }
    let statements: Vec<String> = specs
        .iter()
        .map(|&(if_index, if_metric, route_metric)| {
            let inner = build_interface_metric_ps(if_index, if_metric, route_metric);
            format!("try {{ {inner}; [Console]::Out.WriteLine('OK_METRIC:{if_index}') }} catch {{}}")
        })
        .collect();
    let Ok(stdout) = run_powershell_batch(&statements) else {
        return Vec::new();
    };
    let mut succeeded = Vec::new();
    for line in stdout.lines() {
        if let Some(rest) = line.trim().strip_prefix("OK_METRIC:") {
            if let Ok(idx) = rest.parse::<u32>() {
                succeeded.push(idx);
            }
        }
    }
    succeeded
}

pub fn set_nic_power_saving(alias: &str, enabled: bool) -> Result<(), String> {
    let _ = run_powershell_batch(&[build_nic_power_ps(alias, enabled)])?;
    Ok(())
}

pub fn set_adapter_lso_ipv4(alias: &str, enabled: bool) -> Result<(), String> {
    let _ = run_powershell_batch(&[build_adapter_lso_ps(alias, enabled)])?;
    Ok(())
}

pub fn add_unlatch_firewall_rule(usb_ip: Ipv4Addr, remote_ip: Ipv4Addr) -> Result<String, String> {
    let rule_name = format!("DFWOptimizer_Unlatch_{remote_ip}");
    let out = win_utils::run_hidden_command(
        "netsh",
        &[
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={rule_name}"),
            "dir=out",
            "action=block",
            "protocol=UDP",
            &format!("localip={usb_ip}"),
            &format!("remoteip={remote_ip}"),
        ],
    )?;
    if out.status.success() {
        Ok(rule_name)
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

pub fn delete_firewall_rule(rule_name: &str) {
    let _ = win_utils::run_hidden_command(
        "netsh",
        &[
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            &format!("name={rule_name}"),
        ],
    );
}

#[cfg(windows)]
mod win_impl {
    use super::*;
    use crate::win_utils::{from_wide_null, to_wide_null};
    use std::ptr::{null, null_mut};
    use std::sync::OnceLock;
    use windows_sys::Win32::Foundation::{ERROR_OBJECT_ALREADY_EXISTS, ERROR_SUCCESS};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        CreateIpForwardEntry2, DeleteIpForwardEntry2, InitializeIpForwardEntry, MIB_IPFORWARD_ROW2,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegDeleteValueW, RegOpenKeyExW,
        RegQueryValueExW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE,
        KEY_WRITE, REG_DWORD, REG_OPTION_NON_VOLATILE, REG_SZ,
    };

    type DnsFlushResolverCacheFn = unsafe extern "system" fn() -> i32;
    static DNS_FLUSH_CACHE: OnceLock<Option<DnsFlushResolverCacheFn>> = OnceLock::new();

    pub fn flush_dns_native() -> bool {
        let Some(func) = *DNS_FLUSH_CACHE.get_or_init(|| unsafe {
            let lib_name = to_wide_null("dnsapi.dll");
            let module = LoadLibraryW(lib_name.as_ptr());
            if module.is_null() {
                return None;
            }
            let proc = GetProcAddress(module, b"DnsFlushResolverCache\0".as_ptr())?;
            Some(std::mem::transmute::<
                unsafe extern "system" fn() -> isize,
                DnsFlushResolverCacheFn,
            >(proc))
        }) else {
            return false;
        };
        unsafe { func() != 0 }
    }

    const MMCSS_SUBKEY: &str =
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile";
    const QOS_ROOT: &str = r"SOFTWARE\Policies\Microsoft\Windows\QoS";

    unsafe fn reg_read_dword(hkey: HKEY, name: &str) -> Option<u32> {
        let name_w = to_wide_null(name);
        let mut kind: u32 = 0;
        let mut val: u32 = 0;
        let mut size: u32 = std::mem::size_of::<u32>() as u32;
        let rc = RegQueryValueExW(
            hkey,
            name_w.as_ptr(),
            null(),
            &mut kind,
            (&mut val as *mut u32).cast::<u8>(),
            &mut size,
        );
        if rc == ERROR_SUCCESS && kind == REG_DWORD {
            Some(val)
        } else {
            None
        }
    }

    unsafe fn reg_write_dword(hkey: HKEY, name: &str, value: u32) -> Result<(), String> {
        let name_w = to_wide_null(name);
        let rc = RegSetValueExW(
            hkey,
            name_w.as_ptr(),
            0,
            REG_DWORD,
            (&value as *const u32).cast::<u8>(),
            std::mem::size_of::<u32>() as u32,
        );
        if rc == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(format!("RegSetValueExW('{name}') code {rc}"))
        }
    }

    unsafe fn reg_delete_value(hkey: HKEY, name: &str) {
        let name_w = to_wide_null(name);
        let _ = RegDeleteValueW(hkey, name_w.as_ptr());
    }

    unsafe fn reg_write_sz(hkey: HKEY, name: &str, value: &str) -> Result<(), String> {
        let name_w = to_wide_null(name);
        let val_w = to_wide_null(value);
        let bytes = (val_w.len() * 2) as u32;
        let rc = RegSetValueExW(
            hkey,
            name_w.as_ptr(),
            0,
            REG_SZ,
            val_w.as_ptr().cast::<u8>(),
            bytes,
        );
        if rc == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(format!("RegSetValueExW('{name}') code {rc}"))
        }
    }

    unsafe fn reg_read_sz(hkey: HKEY, name: &str) -> Option<String> {
        let name_w = to_wide_null(name);
        let mut kind: u32 = 0;
        let mut size: u32 = 0;
        let rc = RegQueryValueExW(hkey, name_w.as_ptr(), null(), &mut kind, null_mut(), &mut size);
        if rc != ERROR_SUCCESS || size == 0 {
            return None;
        }
        let mut buf = vec![0u16; (size as usize / 2) + 2];
        let mut real_size = (buf.len() * 2) as u32;
        let rc2 = RegQueryValueExW(
            hkey,
            name_w.as_ptr(),
            null(),
            &mut kind,
            buf.as_mut_ptr().cast::<u8>(),
            &mut real_size,
        );
        if rc2 == ERROR_SUCCESS {
            Some(from_wide_null(&buf))
        } else {
            None
        }
    }

    pub fn add_ipv4_route(
        prefix_cidr: &str,
        interface_index: u32,
        next_hop: Ipv4Addr,
        metric: u32,
    ) -> Result<(), String> {
        let (dest_ip, prefix_len) =
            parse_ipv4_cidr(prefix_cidr).ok_or_else(|| format!("CIDR invalide : '{prefix_cidr}'"))?;
        unsafe {
            let mut row: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
            InitializeIpForwardEntry(&mut row);
            row.InterfaceIndex = interface_index;
            row.DestinationPrefix.Prefix.si_family = AF_INET;
            row.DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
            row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr =
                u32::from_ne_bytes(dest_ip.octets());
            row.DestinationPrefix.PrefixLength = prefix_len;
            row.NextHop.si_family = AF_INET;
            row.NextHop.Ipv4.sin_family = AF_INET;
            row.NextHop.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(next_hop.octets());
            row.Metric = metric;

            let rc = CreateIpForwardEntry2(&row);
            if rc == ERROR_SUCCESS || rc == ERROR_OBJECT_ALREADY_EXISTS {
                Ok(())
            } else {
                Err(format!(
                    "CreateIpForwardEntry2('{prefix_cidr}') code {rc}"
                ))
            }
        }
    }

    pub fn delete_ipv4_route(
        prefix_cidr: &str,
        interface_index: u32,
        next_hop: Ipv4Addr,
    ) -> Result<(), String> {
        let (dest_ip, prefix_len) =
            parse_ipv4_cidr(prefix_cidr).ok_or_else(|| format!("CIDR invalide : '{prefix_cidr}'"))?;
        unsafe {
            let mut row: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
            InitializeIpForwardEntry(&mut row);
            row.InterfaceIndex = interface_index;
            row.DestinationPrefix.Prefix.si_family = AF_INET;
            row.DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
            row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr =
                u32::from_ne_bytes(dest_ip.octets());
            row.DestinationPrefix.PrefixLength = prefix_len;
            row.NextHop.si_family = AF_INET;
            row.NextHop.Ipv4.sin_family = AF_INET;
            row.NextHop.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(next_hop.octets());

            let rc = DeleteIpForwardEntry2(&row);
            if rc == ERROR_SUCCESS || rc == 1168 {
                // 1168 = ERROR_NOT_FOUND
                Ok(())
            } else {
                Err(format!(
                    "DeleteIpForwardEntry2('{prefix_cidr}') code {rc}"
                ))
            }
        }
    }

    pub fn apply_nagle_disable(interface_guid: &str) -> Result<NagleRegBackup, String> {
        let subkey = format!(
            r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{interface_guid}"
        );
        let subkey_w = to_wide_null(&subkey);
        unsafe {
            let mut hkey: HKEY = null_mut();
            let rc = RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                subkey_w.as_ptr(),
                0,
                KEY_READ | KEY_SET_VALUE,
                &mut hkey,
            );
            if rc != ERROR_SUCCESS {
                return Err(format!("Impossible d'ouvrir {subkey} (code {rc})"));
            }
            let backup = NagleRegBackup {
                interface_guid: interface_guid.to_string(),
                old_tcp_ack_frequency: reg_read_dword(hkey, "TcpAckFrequency"),
                old_tcp_no_delay: reg_read_dword(hkey, "TCPNoDelay"),
            };
            let r1 = reg_write_dword(hkey, "TcpAckFrequency", 1);
            let r2 = reg_write_dword(hkey, "TCPNoDelay", 1);
            RegCloseKey(hkey);
            r1.and(r2)?;
            Ok(backup)
        }
    }

    pub fn restore_nagle(backup: &NagleRegBackup) {
        let subkey = format!(
            r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{}",
            backup.interface_guid
        );
        let subkey_w = to_wide_null(&subkey);
        unsafe {
            let mut hkey: HKEY = null_mut();
            if RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey_w.as_ptr(), 0, KEY_SET_VALUE, &mut hkey)
                != ERROR_SUCCESS
            {
                return;
            }
            match backup.old_tcp_ack_frequency {
                Some(v) => {
                    let _ = reg_write_dword(hkey, "TcpAckFrequency", v);
                }
                None => reg_delete_value(hkey, "TcpAckFrequency"),
            }
            match backup.old_tcp_no_delay {
                Some(v) => {
                    let _ = reg_write_dword(hkey, "TCPNoDelay", v);
                }
                None => reg_delete_value(hkey, "TCPNoDelay"),
            }
            RegCloseKey(hkey);
        }
    }

    pub fn apply_mmcss_gaming() -> Result<MmcssRegBackup, String> {
        let subkey_w = to_wide_null(MMCSS_SUBKEY);
        unsafe {
            let mut hkey: HKEY = null_mut();
            let rc = RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                subkey_w.as_ptr(),
                0,
                KEY_READ | KEY_SET_VALUE,
                &mut hkey,
            );
            if rc != ERROR_SUCCESS {
                return Err(format!("Impossible d'ouvrir MMCSS (code {rc})"));
            }
            let backup = MmcssRegBackup {
                old_network_throttling_index: reg_read_dword(hkey, "NetworkThrottlingIndex"),
                old_system_responsiveness: reg_read_dword(hkey, "SystemResponsiveness"),
            };
            let r1 = reg_write_dword(hkey, "NetworkThrottlingIndex", 0xFFFF_FFFF);
            let r2 = reg_write_dword(hkey, "SystemResponsiveness", 10);
            RegCloseKey(hkey);
            r1.and(r2)?;
            Ok(backup)
        }
    }

    pub fn restore_mmcss(backup: &MmcssRegBackup) {
        let subkey_w = to_wide_null(MMCSS_SUBKEY);
        unsafe {
            let mut hkey: HKEY = null_mut();
            if RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey_w.as_ptr(), 0, KEY_SET_VALUE, &mut hkey)
                != ERROR_SUCCESS
            {
                return;
            }
            match backup.old_network_throttling_index {
                Some(v) => {
                    let _ = reg_write_dword(hkey, "NetworkThrottlingIndex", v);
                }
                None => reg_delete_value(hkey, "NetworkThrottlingIndex"),
            }
            match backup.old_system_responsiveness {
                Some(v) => {
                    let _ = reg_write_dword(hkey, "SystemResponsiveness", v);
                }
                None => reg_delete_value(hkey, "SystemResponsiveness"),
            }
            RegCloseKey(hkey);
        }
    }

    pub fn apply_qos_dscp_policy(exe_name: &str) -> Result<String, String> {
        let policy_name = format!("DFWOptimizer_QoS_{}", sanitize_qos_slug(exe_name));
        let subkey = format!(r"{QOS_ROOT}\{policy_name}");
        let subkey_w = to_wide_null(&subkey);
        unsafe {
            let mut hkey: HKEY = null_mut();
            let mut disp: u32 = 0;
            let rc = RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                subkey_w.as_ptr(),
                0,
                null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                null(),
                &mut hkey,
                &mut disp,
            );
            if rc != ERROR_SUCCESS {
                return Err(format!("RegCreateKeyExW QoS code {rc}"));
            }
            let res = reg_write_sz(hkey, "Version", "1.0")
                .and_then(|_| reg_write_sz(hkey, "Application Name", exe_name))
                .and_then(|_| reg_write_sz(hkey, "Protocol", "UDP"))
                .and_then(|_| reg_write_sz(hkey, "Local Port", "*"))
                .and_then(|_| reg_write_sz(hkey, "Local IP", "*"))
                .and_then(|_| reg_write_sz(hkey, "Local IP Prefix Length", "*"))
                .and_then(|_| reg_write_sz(hkey, "Remote Port", "*"))
                .and_then(|_| reg_write_sz(hkey, "Remote IP", "*"))
                .and_then(|_| reg_write_sz(hkey, "Remote IP Prefix Length", "*"))
                .and_then(|_| reg_write_sz(hkey, "DSCP Value", "46"))
                .and_then(|_| reg_write_sz(hkey, "Throttle Rate", "-1"));
            RegCloseKey(hkey);
            res.map(|_| policy_name)
        }
    }

    pub fn delete_qos_policy(policy_name: &str) {
        let subkey = format!(r"{QOS_ROOT}\{policy_name}");
        let subkey_w = to_wide_null(&subkey);
        unsafe {
            let _ = RegDeleteTreeW(HKEY_LOCAL_MACHINE, subkey_w.as_ptr());
        }
    }

    fn read_static_dns_from_registry(interface_guid: &str, ipv6: bool) -> Option<Vec<String>> {
        let branch = if ipv6 { "Tcpip6" } else { "Tcpip" };
        let subkey = format!(
            r"SYSTEM\CurrentControlSet\Services\{branch}\Parameters\Interfaces\{interface_guid}"
        );
        let subkey_w = to_wide_null(&subkey);
        unsafe {
            let mut hkey: HKEY = null_mut();
            if RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey_w.as_ptr(), 0, KEY_READ, &mut hkey)
                != ERROR_SUCCESS
            {
                return None;
            }
            let raw = reg_read_sz(hkey, "NameServer");
            RegCloseKey(hkey);
            let parsed = raw.map(|s| parse_ip_csv(&s)).unwrap_or_default();
            if parsed.is_empty() {
                None
            } else {
                Some(parsed)
            }
        }
    }

    pub fn snapshot_dns(adapter: &NetworkAdapterInfo, capture_ipv6: bool) -> DnsInterfaceBackup {
        DnsInterfaceBackup {
            interface_index: adapter.interface_index,
            interface_alias: adapter.alias.clone(),
            interface_guid: adapter.guid.clone(),
            ipv4_static: read_static_dns_from_registry(&adapter.guid, false),
            ipv6_changed: false,
            ipv6_static: if capture_ipv6 {
                read_static_dns_from_registry(&adapter.guid, true)
            } else {
                None
            },
        }
    }
}

#[cfg(not(windows))]
mod win_impl {
    use super::*;

    pub fn flush_dns_native() -> bool {
        false
    }
    pub fn add_ipv4_route(_p: &str, _idx: u32, _nh: Ipv4Addr, _m: u32) -> Result<(), String> {
        Err("Routes IPv4 disponibles uniquement sous Windows.".to_string())
    }
    pub fn delete_ipv4_route(_p: &str, _idx: u32, _nh: Ipv4Addr) -> Result<(), String> {
        Ok(())
    }
    pub fn apply_nagle_disable(_guid: &str) -> Result<NagleRegBackup, String> {
        Err("Registre Windows uniquement.".to_string())
    }
    pub fn restore_nagle(_backup: &NagleRegBackup) {}
    pub fn apply_mmcss_gaming() -> Result<MmcssRegBackup, String> {
        Err("Registre Windows uniquement.".to_string())
    }
    pub fn restore_mmcss(_backup: &MmcssRegBackup) {}
    pub fn apply_qos_dscp_policy(_exe: &str) -> Result<String, String> {
        Err("QoS Windows uniquement.".to_string())
    }
    pub fn delete_qos_policy(_name: &str) {}
    pub fn snapshot_dns(adapter: &NetworkAdapterInfo, _capture_ipv6: bool) -> DnsInterfaceBackup {
        DnsInterfaceBackup {
            interface_index: adapter.interface_index,
            interface_alias: adapter.alias.clone(),
            interface_guid: adapter.guid.clone(),
            ipv4_static: None,
            ipv6_changed: false,
            ipv6_static: None,
        }
    }
}

pub use win_impl::{
    add_ipv4_route, apply_mmcss_gaming, apply_nagle_disable, apply_qos_dscp_policy,
    delete_ipv4_route, delete_qos_policy, restore_mmcss, restore_nagle, snapshot_dns,
};

fn set_netsh_dns(alias: &str, ipv6: bool, servers: Option<&[String]>) -> Result<(), String> {
    let family = if ipv6 { "ipv6" } else { "ipv4" };
    let name_arg = format!("name={alias}");
    match servers {
        None | Some([]) => {
            let out = win_utils::run_hidden_command(
                "netsh",
                &["interface", family, "set", "dnsservers", &name_arg, "source=dhcp"],
            )?;
            if out.status.success() {
                Ok(())
            } else {
                Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
            }
        }
        Some(list) => {
            let first = &list[0];
            let out = win_utils::run_hidden_command(
                "netsh",
                &[
                    "interface",
                    family,
                    "set",
                    "dnsservers",
                    &name_arg,
                    "static",
                    first,
                    "validate=no",
                ],
            )?;
            if !out.status.success() {
                return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
            }
            for (idx, srv) in list.iter().enumerate().skip(1) {
                let _ = win_utils::run_hidden_command(
                    "netsh",
                    &[
                        "interface",
                        family,
                        "add",
                        "dnsservers",
                        &name_arg,
                        srv,
                        &format!("index={}", idx + 1),
                        "validate=no",
                    ],
                );
            }
            Ok(())
        }
    }
}

pub fn backup_and_set_dns_v4(
    adapter: &NetworkAdapterInfo,
    primary: &str,
    secondary: Option<&str>,
) -> Result<DnsInterfaceBackup, String> {
    let backup = snapshot_dns(adapter, false);
    let mut servers = vec![primary.to_string()];
    if let Some(sec) = secondary.filter(|s| !s.is_empty()) {
        servers.push(sec.to_string());
    }
    set_netsh_dns(&adapter.alias, false, Some(&servers))?;
    Ok(backup)
}

pub fn backup_and_set_loopback_dns(
    adapter: &NetworkAdapterInfo,
    redirect_ipv6: bool,
) -> Result<DnsInterfaceBackup, String> {
    let mut backup = snapshot_dns(adapter, redirect_ipv6);
    set_netsh_dns(&adapter.alias, false, Some(&["127.0.0.1".to_string()]))?;
    if redirect_ipv6 && set_netsh_dns(&adapter.alias, true, Some(&["::1".to_string()])).is_ok() {
        backup.ipv6_changed = true;
    }
    Ok(backup)
}

pub fn apply_routing_mode(
    mode: NetworkRoutingMode,
    wifi_opt: Option<&NetworkAdapterInfo>,
    eth_opt: Option<&NetworkAdapterInfo>,
    rollback: &mut NetworkRollbackState,
) -> Result<Vec<String>, String> {
    let mut notes = Vec::new();
    match mode {
        NetworkRoutingMode::Off => Ok(notes),
        NetworkRoutingMode::SplitRoute => {
            let wifi = wifi_opt
                .ok_or_else(|| "Mode Split Route : adaptateur Wi-Fi actif requis.".to_string())?;
            let eth = eth_opt.ok_or_else(|| {
                "Mode Split Route : adaptateur Ethernet/USB actif requis.".to_string()
            })?;
            let wifi_gw = wifi
                .gateway_v4
                .ok_or_else(|| "Passerelle IPv4 Wi-Fi introuvable.".to_string())?;

            let ok = set_interface_metrics_batch(&[
                (wifi.interface_index, 5, 500),
                (eth.interface_index, 20, 5),
            ]);
            for idx in &ok {
                rollback.modified_metric_interfaces.push(*idx);
            }
            if !ok.contains(&wifi.interface_index) || !ok.contains(&eth.interface_index) {
                return Err("Impossible de configurer les métriques Wi-Fi / Ethernet.".to_string());
            }
            rollback.routing_mode_applied = mode;

            let mut routed = 0usize;
            for cidr in RIOT_DIRECT_CIDRS {
                if add_ipv4_route(cidr, wifi.interface_index, wifi_gw, 1).is_ok() {
                    rollback.added_routes.push(AddedRoute {
                        prefix_cidr: (*cidr).to_string(),
                        interface_index: wifi.interface_index,
                        next_hop: wifi_gw.to_string(),
                    });
                    routed += 1;
                }
            }
            notes.push(format!(
                "[RÉSEAU] Split Route actif (Eth défaut, Wi-Fi jeux : {routed}/{} CIDRs Riot Direct pré-routés).",
                RIOT_DIRECT_CIDRS.len()
            ));
            Ok(notes)
        }
        NetworkRoutingMode::WifiOnly => {
            let wifi = wifi_opt
                .ok_or_else(|| "Mode Wi-Fi Only : adaptateur Wi-Fi actif requis.".to_string())?;
            let mut specs = vec![(wifi.interface_index, 5, 5)];
            if let Some(eth) = eth_opt {
                specs.push((eth.interface_index, 500, 500));
            }
            let ok = set_interface_metrics_batch(&specs);
            for idx in &ok {
                rollback.modified_metric_interfaces.push(*idx);
            }
            if !ok.contains(&wifi.interface_index) {
                return Err("Impossible de configurer la métrique Wi-Fi.".to_string());
            }
            rollback.routing_mode_applied = mode;
            notes.push(format!("[RÉSEAU] Mode Wi-Fi Only actif ({}).", wifi.alias));
            Ok(notes)
        }
        NetworkRoutingMode::EthernetOnly => {
            let eth = eth_opt.ok_or_else(|| {
                "Mode Ethernet Only : adaptateur Ethernet/USB actif requis.".to_string()
            })?;
            let mut specs = vec![(eth.interface_index, 5, 5)];
            if let Some(wifi) = wifi_opt {
                specs.push((wifi.interface_index, 500, 500));
            }
            let ok = set_interface_metrics_batch(&specs);
            for idx in &ok {
                rollback.modified_metric_interfaces.push(*idx);
            }
            if !ok.contains(&eth.interface_index) {
                return Err("Impossible de configurer la métrique Ethernet/USB.".to_string());
            }
            rollback.routing_mode_applied = mode;
            notes.push(format!("[RÉSEAU] Mode Eth/USB Only actif ({}).", eth.alias));
            Ok(notes)
        }
    }
}

/// Restaure intégralement toutes les modifications réseau enregistrées dans `rollback`.
/// Parallélise les groupes indépendants (DNS, pare-feu/routes, batch PowerShell, netsh, registre).
pub fn restore_network_state(rollback: &NetworkRollbackState) -> Result<Vec<String>, String> {
    let mut ps_statements = Vec::with_capacity(
        rollback.modified_metric_interfaces.len()
            + rollback.lso_disabled_aliases.len()
            + rollback.nic_power_modified_aliases.len(),
    );
    for &if_index in &rollback.modified_metric_interfaces {
        ps_statements.push(build_interface_metric_auto_ps(if_index));
    }
    for alias in &rollback.lso_disabled_aliases {
        ps_statements.push(format!(
            "try {{ {} }} catch {{}}",
            build_adapter_lso_ps(alias, true)
        ));
    }
    for alias in &rollback.nic_power_modified_aliases {
        ps_statements.push(format!(
            "try {{ {} }} catch {{}}",
            build_nic_power_ps(alias, true)
        ));
    }

    let dns_notes = std::thread::scope(|s| {
        // 1. DNS (ordre inverse, restaure DHCP si old_static est None)
        let dns_handle = s.spawn(|| {
            let mut local_notes = Vec::with_capacity(rollback.dns_backups.len());
            for dns in &rollback.dns_backups {
                let _ = set_netsh_dns(&dns.interface_alias, false, dns.ipv4_static.as_deref());
                if dns.ipv6_changed {
                    let _ = set_netsh_dns(&dns.interface_alias, true, dns.ipv6_static.as_deref());
                }
                local_notes.push(format!("DNS restauré ({})", dns.interface_alias));
            }
            if !rollback.dns_backups.is_empty() {
                let _ = flush_dns();
            }
            local_notes
        });

        // 2. Règles pare-feu unlatch UDP + Routes IPv4 ajoutées
        let routes_fw_handle = s.spawn(|| {
            for rule in &rollback.firewall_rules {
                delete_firewall_rule(rule);
            }
            for route in &rollback.added_routes {
                if let Ok(nh) = route.next_hop.parse::<Ipv4Addr>() {
                    let _ = delete_ipv4_route(&route.prefix_cidr, route.interface_index, nh);
                }
            }
        });

        // 3. Batch PowerShell unique (métriques auto, LSO, économie d'énergie NIC)
        let ps_handle = s.spawn(|| {
            if !ps_statements.is_empty() {
                let _ = run_powershell_batch(&ps_statements);
            }
        });

        // 4. WLAN autoconfig & MTU (netsh)
        let netsh_handle = s.spawn(|| {
            for alias in &rollback.wlan_autoconfig_disabled_aliases {
                let _ = set_wlan_autoconfig(alias, true);
            }
            for mtu in &rollback.mtu_backups {
                let _ = set_interface_mtu(&mtu.interface_alias, mtu.old_mtu);
            }
        });

        // 5. Politiques QoS DSCP + Registre Nagle & MMCSS (appels Win32 rapides)
        let reg_handle = s.spawn(|| {
            for policy in &rollback.qos_policy_names {
                delete_qos_policy(policy);
            }
            for nb in &rollback.nagle_backups {
                restore_nagle(nb);
            }
            if let Some(ref mb) = rollback.mmcss_backup {
                restore_mmcss(mb);
            }
        });

        let _ = routes_fw_handle.join();
        let _ = ps_handle.join();
        let _ = netsh_handle.join();
        let _ = reg_handle.join();
        dns_handle.join().unwrap_or_default()
    });

    let mut notes = dns_notes;
    if rollback.is_empty() {
        notes.push("Aucune modification réseau active à restaurer.".to_string());
    } else {
        notes.push("Configuration réseau intégralement restaurée.".to_string());
    }

    Ok(notes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_cidrs_accurately() {
        assert_eq!(
            parse_ipv4_cidr("162.249.72.0/21"),
            Some((Ipv4Addr::new(162, 249, 72, 0), 21))
        );
        assert_eq!(
            parse_ipv4_cidr("104.160.141.3"),
            Some((Ipv4Addr::new(104, 160, 141, 3), 32))
        );
        assert_eq!(parse_ipv4_cidr("999.0.0.1/24"), None);
        assert_eq!(parse_ipv4_cidr("10.0.0.0/33"), None);
    }

    #[test]
    fn riot_direct_cidrs_are_all_valid() {
        assert_eq!(RIOT_DIRECT_CIDRS.len(), 12);
        for cidr in RIOT_DIRECT_CIDRS {
            assert!(parse_ipv4_cidr(cidr).is_some(), "CIDR invalide : {cidr}");
        }
    }

    #[test]
    fn sanitizes_qos_slugs_and_parses_ip_lists() {
        assert_eq!(
            sanitize_qos_slug("League of Legends.exe"),
            "League_of_Legends_exe"
        );
        assert_eq!(parse_ip_csv("1.1.1.1,8.8.8.8"), vec!["1.1.1.1", "8.8.8.8"]);
        assert_eq!(parse_ip_csv("1.1.1.1 1.0.0.1"), vec!["1.1.1.1", "1.0.0.1"]);
        assert!(parse_ip_csv("").is_empty());
    }

    #[test]
    fn builds_batched_powershell_statements_with_escaping() {
        let pwr = build_nic_power_ps("Wi-Fi d'essai", false);
        assert!(pwr.contains("Wi-Fi d''essai"));
        assert!(pwr.contains("Disabled"));

        let lso_off = build_adapter_lso_ps("Ethernet", false);
        assert!(lso_off.starts_with("Disable-NetAdapterLso -Name 'Ethernet' -IPv4"));
        let lso_on = build_adapter_lso_ps("Ethernet", true);
        assert!(lso_on.starts_with("Enable-NetAdapterLso -Name 'Ethernet' -IPv4"));

        let metric = build_interface_metric_ps(7, 5, 500);
        assert!(metric.contains("-InterfaceIndex 7"));
        assert!(metric.contains("-InterfaceMetric 5"));
        assert!(metric.contains("-RouteMetric 500"));

        let auto = build_interface_metric_auto_ps(7);
        assert!(auto.contains("-InterfaceIndex 7"));
        assert!(auto.contains("-AutomaticMetric Enabled"));
    }
}
