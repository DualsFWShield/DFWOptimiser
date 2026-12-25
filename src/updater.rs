//! Recherche de mises à jour GitHub Releases et auto-mise à jour atomique « Installer et redémarrer ».
//!
//! - Client HTTPS natif via WinHTTP (`winhttp.dll`), aucune dépendance TLS/HTTP externe.
//! - Redirections HTTP suivies manuellement avec validation stricte du domaine (`*.github.com`,
//!   `*.githubusercontent.com`) et suppression d'en-têtes spécifiques sur les sauts CDN.
//! - Hachage FIPS 180-4 SHA-256 pure-Rust vérifié contre `SHA256SUMS.txt` + validation d'en-tête PE.
//! - Remplacement atomique hors-verrou via une copie temporaire en mode `--apply-update`
//!   (sans retélécharger ni lancer `DFWOptimizer-setup.exe`).

use serde_json::Value;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

pub const GITHUB_OWNER: &str = "DualsFWShield";
pub const GITHUB_REPO: &str = "DFWOptimiser";
pub const LATEST_RELEASE_API_URL: &str =
    "https://api.github.com/repos/DualsFWShield/DFWOptimiser/releases/latest";

const GUI_ASSET_NAME: &str = "DFWOptimizer.exe";
const CLI_ASSET_NAME: &str = "DFWOptimizer-cli.exe";
const SHA256SUMS_ASSET_NAME: &str = "SHA256SUMS.txt";
const MIN_PE_BINARY_SIZE: u64 = 64 * 1024;
const MAX_REDIRECT_HOPS: usize = 6;
const USER_AGENT: &str = concat!("DFWOptimizer/", env!("CARGO_PKG_VERSION"));

pub fn current_pkg_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

pub fn current_git_sha() -> &'static str {
    env!("DFW_GIT_SHA")
}

pub fn current_build_number() -> u64 {
    env!("DFW_BUILD_NUMBER").parse::<u64>().unwrap_or(0)
}

pub fn current_display_version() -> &'static str {
    env!("DFW_DISPLAY_VERSION")
}

// -------- Informations de release & comparaison --------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseInfo {
    pub tag_name: String,
    pub display_version: String,
    pub build_number: u64,
    pub commit_sha: Option<String>,
    pub published_at: String,
    pub notes_summary: String,
    pub html_url: String,
    pub gui_url: String,
    pub gui_size: u64,
    pub gui_sha256: String,
    pub cli_url: Option<String>,
    pub cli_size: u64,
    pub cli_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateCheckResult {
    UpToDate { latest: ReleaseInfo },
    UpdateAvailable(ReleaseInfo),
}

// -------- SHA-256 pure-Rust (FIPS 180-4) --------

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

struct Sha256 {
    state: [u32; 8],
    bit_len: u64,
    buf: [u8; 64],
    buf_len: usize,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            bit_len: 0,
            buf: [0u8; 64],
            buf_len: 0,
        }
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.bit_len = self.bit_len.wrapping_add((data.len() as u64).wrapping_mul(8));
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                Self::compress(&mut self.state, &self.buf);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let block: &[u8; 64] = data[..64].try_into().unwrap();
            Self::compress(&mut self.state, block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize_hex(mut self) -> String {
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            Self::compress(&mut self.state, &self.buf);
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&self.bit_len.to_be_bytes());
        Self::compress(&mut self.state, &self.buf);

        let mut out = String::with_capacity(64);
        for word in self.state {
            for byte in word.to_be_bytes() {
                out.push_str(&format!("{byte:02x}"));
            }
        }
        out
    }
}

pub fn sha256_bytes(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize_hex()
}

pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut f = File::open(path)
        .map_err(|e| format!("Impossible d'ouvrir '{}' pour SHA-256 : {e}", path.display()))?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("Erreur de lecture '{}' pour SHA-256 : {e}", path.display()))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize_hex())
}

// -------- Validation manifeste, URL et binaire PE --------

pub fn parse_sha256sums(content: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(hash) = parts.next() else {
            continue;
        };
        let Some(raw_name) = parts.next() else {
            continue;
        };
        if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        let name = raw_name.trim_start_matches('*');
        if !name.is_empty() {
            map.insert(name.to_ascii_lowercase(), hash.to_ascii_lowercase());
        }
    }
    map
}

pub fn is_trusted_github_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    h == "api.github.com"
        || h == "github.com"
        || h.ends_with(".github.com")
        || h.ends_with(".githubusercontent.com")
}

/// Parse et valide une URL HTTPS pointant exclusivement vers les domaines GitHub autorisés.
/// Retourne `(host, port, path_and_query)`.
pub fn validate_github_https_url(url: &str) -> Result<(String, u16, String), String> {
    let trimmed = url.trim();
    let rest = trimmed
        .strip_prefix("https://")
        .ok_or_else(|| format!("URL refusée (HTTPS requis) : {trimmed}"))?;
    let (authority, path_part) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(format!("Autorité URL invalide : {trimmed}"));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => {
            let port = p
                .parse::<u16>()
                .map_err(|_| format!("Port URL invalide : {trimmed}"))?;
            (h, port)
        }
        None => (authority, 443),
    };
    if host.is_empty() || !is_trusted_github_host(host) {
        return Err(format!("Hôte non autorisé pour la mise à jour : {host}"));
    }
    Ok((host.to_string(), port, path_part.to_string()))
}

pub fn validate_pe_binary(path: &Path) -> Result<(), String> {
    let meta = fs::metadata(path)
        .map_err(|e| format!("Fichier téléchargé introuvable ({}) : {e}", path.display()))?;
    if meta.len() < MIN_PE_BINARY_SIZE {
        return Err(format!(
            "Binaire téléchargé trop petit ({} o) — fichier corrompu ou tronqué.",
            meta.len()
        ));
    }
    let mut f = File::open(path)
        .map_err(|e| format!("Impossible d'inspecter '{}' : {e}", path.display()))?;
    let mut dos = [0u8; 64];
    f.read_exact(&mut dos)
        .map_err(|_| "En-tête DOS MZ illisible.".to_string())?;
    if &dos[0..2] != b"MZ" {
        return Err("Signature DOS MZ absente dans le binaire téléchargé.".to_string());
    }
    let e_lfanew = u32::from_le_bytes([dos[60], dos[61], dos[62], dos[63]]) as u64;
    if e_lfanew < 64 || e_lfanew + 4 > meta.len() {
        return Err("Offset PE invalide dans le binaire téléchargé.".to_string());
    }
    f.seek(SeekFrom::Start(e_lfanew))
        .map_err(|_| "Seek vers l'en-tête PE impossible.".to_string())?;
    let mut pe_sig = [0u8; 4];
    f.read_exact(&mut pe_sig)
        .map_err(|_| "Signature PE illisible.".to_string())?;
    if &pe_sig != b"PE\0\0" {
        return Err("Signature PE\\0\\0 absente dans le binaire téléchargé.".to_string());
    }
    Ok(())
}

// -------- Parsing GitHub Releases & comparaison de versions --------

fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let s = raw.trim().trim_start_matches(['v', 'V']);
    let base = s.split(['-', ' ', '+']).next()?;
    let mut parts = base.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next().and_then(|p| p.parse::<u64>().ok()).unwrap_or(0);
    Some((major, minor, patch))
}

fn extract_build_number(text: &str) -> u64 {
    let bytes = text.as_bytes();
    let needle = b"-build.";
    let mut i = 0;
    while i + needle.len() < bytes.len() {
        if &bytes[i..i + needle.len()] == needle {
            let start = i + needle.len();
            let mut end = start;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            if end > start {
                if let Ok(n) = text[start..end].parse::<u64>() {
                    return n;
                }
            }
        }
        i += 1;
    }
    0
}

fn extract_commit_from_body(body: &str) -> Option<String> {
    let marker = "commit `";
    if let Some(idx) = body.find(marker) {
        let rest = &body[idx + marker.len()..];
        if let Some(end) = rest.find('`') {
            let candidate = rest[..end].trim();
            if candidate.len() >= 7 && candidate.chars().all(|c| c.is_ascii_hexdigit()) {
                return Some(candidate.to_ascii_lowercase());
            }
        }
    }
    None
}

fn extract_display_version_from_body(body: &str) -> Option<String> {
    let marker = "**DFWOptimizer** (";
    if let Some(idx) = body.find(marker) {
        let rest = &body[idx + marker.len()..];
        if let Some(end) = rest.find([',', ')']) {
            let ver = rest[..end].trim();
            if !ver.is_empty() {
                return Some(ver.to_string());
            }
        }
    }
    None
}

fn extract_notes_summary(body: &str, max_chars: usize) -> String {
    let first_line = body
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with('-'))
        .unwrap_or("")
        .replace("**", "")
        .replace('`', "");
    if first_line.chars().count() > max_chars {
        let mut s: String = first_line.chars().take(max_chars.saturating_sub(1)).collect();
        s.push('…');
        s
    } else {
        first_line
    }
}

pub fn extract_sha256sums_url(release_json: &str) -> Result<String, String> {
    let root: Value = serde_json::from_str(release_json)
        .map_err(|e| format!("Réponse GitHub JSON invalide : {e}"))?;
    let assets = root
        .get("assets")
        .and_then(Value::as_array)
        .ok_or_else(|| "Aucun asset trouvé dans la release GitHub.".to_string())?;
    for a in assets {
        let name = a.get("name").and_then(Value::as_str).unwrap_or("");
        if name.eq_ignore_ascii_case(SHA256SUMS_ASSET_NAME) {
            let url = a
                .get("browser_download_url")
                .and_then(Value::as_str)
                .ok_or_else(|| "URL SHA256SUMS.txt manquante.".to_string())?;
            validate_github_https_url(url)?;
            return Ok(url.to_string());
        }
    }
    Err("Fichier SHA256SUMS.txt introuvable dans la release GitHub.".to_string())
}

pub fn parse_release_info(release_json: &str, sha256sums_txt: &str) -> Result<ReleaseInfo, String> {
    let root: Value = serde_json::from_str(release_json)
        .map_err(|e| format!("Réponse GitHub JSON invalide : {e}"))?;
    let tag_name = root
        .get("tag_name")
        .and_then(Value::as_str)
        .unwrap_or("latest")
        .to_string();
    let html_url = root
        .get("html_url")
        .and_then(Value::as_str)
        .unwrap_or("https://github.com/DualsFWShield/DFWOptimiser/releases/latest")
        .to_string();
    let published_at = root
        .get("published_at")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let body = root.get("body").and_then(Value::as_str).unwrap_or("");
    let target_commitish = root
        .get("target_commitish")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| s.len() >= 7 && s.chars().all(|c| c.is_ascii_hexdigit()))
        .map(|s| s[..7].to_ascii_lowercase());

    let commit_sha = extract_commit_from_body(body).or(target_commitish);
    let display_version = extract_display_version_from_body(body).unwrap_or_else(|| {
        if tag_name != "latest" {
            tag_name.clone()
        } else if let Some(ref sha) = commit_sha {
            format!("latest ({sha})")
        } else {
            "latest".to_string()
        }
    });
    let build_number = extract_build_number(&display_version)
        .max(extract_build_number(body));
    let notes_summary = extract_notes_summary(body, 180);

    let checksums = parse_sha256sums(sha256sums_txt);
    let assets = root
        .get("assets")
        .and_then(Value::as_array)
        .ok_or_else(|| "Aucun asset trouvé dans la release GitHub.".to_string())?;

    let mut gui_url: Option<String> = None;
    let mut gui_size = 0u64;
    let mut cli_url: Option<String> = None;
    let mut cli_size = 0u64;

    for a in assets {
        let name = a.get("name").and_then(Value::as_str).unwrap_or("");
        let url = a
            .get("browser_download_url")
            .and_then(Value::as_str)
            .unwrap_or("");
        let size = a.get("size").and_then(Value::as_u64).unwrap_or(0);
        if name.eq_ignore_ascii_case(GUI_ASSET_NAME) && !url.is_empty() {
            validate_github_https_url(url)?;
            gui_url = Some(url.to_string());
            gui_size = size;
        } else if name.eq_ignore_ascii_case(CLI_ASSET_NAME) && !url.is_empty() {
            validate_github_https_url(url)?;
            cli_url = Some(url.to_string());
            cli_size = size;
        }
    }

    let gui_url = gui_url.ok_or_else(|| "Asset DFWOptimizer.exe absent de la release.".to_string())?;
    let gui_sha256 = checksums
        .get(&GUI_ASSET_NAME.to_ascii_lowercase())
        .cloned()
        .ok_or_else(|| "Empreinte SHA-256 de DFWOptimizer.exe absente de SHA256SUMS.txt.".to_string())?;
    let cli_sha256 = checksums.get(&CLI_ASSET_NAME.to_ascii_lowercase()).cloned();

    Ok(ReleaseInfo {
        tag_name,
        display_version,
        build_number,
        commit_sha,
        published_at,
        notes_summary,
        html_url,
        gui_url,
        gui_size,
        gui_sha256,
        cli_url,
        cli_size,
        cli_sha256,
    })
}

pub fn evaluate_update(
    local_ver: &str,
    local_build_num: u64,
    local_git_sha: &str,
    local_exe_sha256: &str,
    remote: ReleaseInfo,
) -> UpdateCheckResult {
    // 1. Empreinte SHA-256 identique => strictement à jour
    if !local_exe_sha256.is_empty() && local_exe_sha256.eq_ignore_ascii_case(&remote.gui_sha256) {
        return UpdateCheckResult::UpToDate { latest: remote };
    }

    // 2. Comparaison semver si tag ou display_version expose une version majeure.mineure.patch
    let local_sem = parse_semver(local_ver);
    let remote_sem = parse_semver(&remote.tag_name).or_else(|| parse_semver(&remote.display_version));
    if let (Some(l), Some(r)) = (local_sem, remote_sem) {
        if r > l {
            return UpdateCheckResult::UpdateAvailable(remote);
        }
        if r < l {
            return UpdateCheckResult::UpToDate { latest: remote };
        }
    }

    // 3. Comparaison par numéro de build CI si les deux sont connus
    if local_build_num > 0 && remote.build_number > 0 {
        return if remote.build_number > local_build_num {
            UpdateCheckResult::UpdateAvailable(remote)
        } else {
            UpdateCheckResult::UpToDate { latest: remote }
        };
    }

    // 4. Comparaison par SHA git court
    let lsha = local_git_sha.trim().to_ascii_lowercase();
    if !lsha.is_empty() && lsha != "dev" {
        if let Some(ref rsha) = remote.commit_sha {
            let rlow = rsha.to_ascii_lowercase();
            if rlow.starts_with(&lsha) || lsha.starts_with(&rlow) {
                return UpdateCheckResult::UpToDate { latest: remote };
            }
        }
    }

    // 5. Binaires différents sans preuve que la version locale est plus récente
    UpdateCheckResult::UpdateAvailable(remote)
}

// -------- Remplacement atomique d'un exécutable (testable sur fichiers temporaires) --------

pub fn replace_binary_with_backup(staged: &Path, target: &Path) -> Result<PathBuf, String> {
    let backup = PathBuf::from(format!("{}.old", target.display()));
    let _ = fs::remove_file(&backup);

    if target.exists() {
        fs::rename(target, &backup).map_err(|e| {
            format!(
                "Impossible de déplacer l'ancien binaire '{}' : {e}",
                target.display()
            )
        })?;
    }

    match fs::copy(staged, target) {
        Ok(_) => Ok(backup),
        Err(copy_err) => {
            // Rollback immédiat si la copie échoue
            if backup.exists() {
                let _ = fs::rename(&backup, target);
            }
            Err(format!(
                "Échec de copie vers '{}' ({copy_err}). Version précédente restaurée.",
                target.display()
            ))
        }
    }
}

// -------- Client WinHTTP natif & application de mise à jour (Windows) --------

#[derive(Debug, Clone)]
pub struct StagedUpdate {
    pub version: String,
    pub staging_dir: PathBuf,
    pub updater_exe: PathBuf,
    pub staged_gui: PathBuf,
    pub target_gui: PathBuf,
    pub staged_cli: Option<PathBuf>,
    pub target_cli: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct ApplyUpdateArgs {
    pub parent_pid: u32,
    pub target_exe: PathBuf,
    pub staged_gui: PathBuf,
    pub target_cli: Option<PathBuf>,
    pub staged_cli: Option<PathBuf>,
    pub relaunch_config: Option<PathBuf>,
    pub relaunch_minimized: bool,
    pub updated_to: String,
}

#[cfg(windows)]
mod win {
    use super::*;
    use crate::win_utils::{self, from_wide_null, to_wide_null};
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use std::sync::atomic::Ordering;
    use std::thread;
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
    use windows_sys::Win32::Networking::WinHttp::{
        WinHttpAddRequestHeaders, WinHttpCloseHandle, WinHttpConnect, WinHttpOpen,
        WinHttpOpenRequest, WinHttpQueryDataAvailable, WinHttpQueryHeaders, WinHttpReadData,
        WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetOption, WinHttpSetTimeouts,
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
        WINHTTP_ADDREQ_FLAG_ADD, WINHTTP_ADDREQ_FLAG_REPLACE, WINHTTP_FLAG_SECURE,
        WINHTTP_OPTION_REDIRECT_POLICY, WINHTTP_OPTION_REDIRECT_POLICY_NEVER,
        WINHTTP_QUERY_CONTENT_LENGTH, WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_LOCATION,
        WINHTTP_QUERY_STATUS_CODE,
    };
    use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_DELAY_UNTIL_REBOOT};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE,
    };
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK, SW_SHOW};

    fn query_header_string(h_req: *mut c_void, header: u32) -> Option<String> {
        let mut buf_len: u32 = 0;
        unsafe {
            let _ = WinHttpQueryHeaders(h_req, header, null(), null_mut(), &mut buf_len, null_mut());
            if buf_len == 0 {
                return None;
            }
            let wchar_len = (buf_len as usize / 2) + 1;
            let mut buf = vec![0u16; wchar_len];
            let ok = WinHttpQueryHeaders(
                h_req,
                header,
                null(),
                buf.as_mut_ptr().cast::<c_void>(),
                &mut buf_len,
                null_mut(),
            );
            if ok == 0 {
                return None;
            }
            Some(from_wide_null(&buf))
        }
    }

    fn query_status_code(h_req: *mut c_void) -> Option<u32> {
        let mut code: u32 = 0;
        let mut len = std::mem::size_of::<u32>() as u32;
        let ok = unsafe {
            WinHttpQueryHeaders(
                h_req,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                null(),
                (&mut code as *mut u32).cast::<c_void>(),
                &mut len,
                null_mut(),
            )
        };
        (ok != 0).then_some(code)
    }

    pub fn winhttp_get_to_writer(
        initial_url: &str,
        initial_accept: Option<&str>,
        cancel: Option<&AtomicBool>,
        on_progress: &mut dyn FnMut(u64, Option<u64>),
        writer: &mut dyn Write,
    ) -> Result<(), String> {
        let ua_w = to_wide_null(USER_AGENT);
        let h_session = unsafe {
            let s = WinHttpOpen(
                ua_w.as_ptr(),
                WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                null(),
                null(),
                0,
            );
            if s.is_null() {
                WinHttpOpen(
                    ua_w.as_ptr(),
                    WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                    null(),
                    null(),
                    0,
                )
            } else {
                s
            }
        };
        if h_session.is_null() {
            return Err("WinHttpOpen a échoué (réseau indisponible).".to_string());
        }
        unsafe {
            let _ = WinHttpSetTimeouts(h_session, 10_000, 10_000, 15_000, 30_000);
        }

        let mut current_url = initial_url.to_string();
        let mut current_accept = initial_accept.map(str::to_string);

        let result = (|| -> Result<(), String> {
            for hop in 0..=MAX_REDIRECT_HOPS {
                if cancel.map(|c| c.load(Ordering::Relaxed)).unwrap_or(false) {
                    return Err("Téléchargement annulé.".to_string());
                }
                let (host, port, path) = validate_github_https_url(&current_url)?;
                let host_w = to_wide_null(&host);
                let verb_w = to_wide_null("GET");
                let path_w = to_wide_null(&path);

                let h_conn = unsafe { WinHttpConnect(h_session, host_w.as_ptr(), port, 0) };
                if h_conn.is_null() {
                    return Err(format!("Impossible de joindre {host}:{port}."));
                }

                let h_req = unsafe {
                    WinHttpOpenRequest(
                        h_conn,
                        verb_w.as_ptr(),
                        path_w.as_ptr(),
                        null(),
                        null(),
                        null(),
                        WINHTTP_FLAG_SECURE,
                    )
                };
                if h_req.is_null() {
                    unsafe { WinHttpCloseHandle(h_conn) };
                    return Err("WinHttpOpenRequest a échoué.".to_string());
                }

                let hop_res: Result<Option<String>, String> = (|| {
                    unsafe {
                        let never = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
                        let _ = WinHttpSetOption(
                            h_req,
                            WINHTTP_OPTION_REDIRECT_POLICY,
                            (&never as *const u32).cast::<c_void>(),
                            std::mem::size_of::<u32>() as u32,
                        );
                        if let Some(ref accept) = current_accept {
                            let hdr = to_wide_null(&format!("Accept: {accept}\r\n"));
                            let _ = WinHttpAddRequestHeaders(
                                h_req,
                                hdr.as_ptr(),
                                u32::MAX,
                                WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE,
                            );
                        }
                        if WinHttpSendRequest(h_req, null(), 0, null(), 0, 0, 0) == 0 {
                            return Err(format!("Échec de la requête HTTPS vers {host}."));
                        }
                        if WinHttpReceiveResponse(h_req, null_mut()) == 0 {
                            return Err(format!("Aucune réponse HTTPS de {host}."));
                        }
                    }

                    let status = query_status_code(h_req)
                        .ok_or_else(|| "Code de statut HTTP illisible.".to_string())?;
                    if matches!(status, 301 | 302 | 303 | 307 | 308) {
                        if hop == MAX_REDIRECT_HOPS {
                            return Err("Trop de redirections HTTPS.".to_string());
                        }
                        let loc = query_header_string(h_req, WINHTTP_QUERY_LOCATION)
                            .ok_or_else(|| format!("Redirection HTTP {status} sans en-tête Location."))?;
                        return Ok(Some(loc));
                    }
                    if !(200..300).contains(&status) {
                        return Err(format!("Réponse GitHub HTTP {status} sur {host}."));
                    }

                    let content_len = query_header_string(h_req, WINHTTP_QUERY_CONTENT_LENGTH)
                        .and_then(|s| s.trim().parse::<u64>().ok());
                    let mut downloaded = 0u64;
                    let mut buf = vec![0u8; 65536];
                    loop {
                        if cancel.map(|c| c.load(Ordering::Relaxed)).unwrap_or(false) {
                            return Err("Téléchargement annulé.".to_string());
                        }
                        let mut available: u32 = 0;
                        let ok = unsafe { WinHttpQueryDataAvailable(h_req, &mut available) };
                        if ok == 0 {
                            return Err("Erreur lors de la lecture du flux HTTPS.".to_string());
                        }
                        if available == 0 {
                            break;
                        }
                        let to_read = (available as usize).min(buf.len()) as u32;
                        let mut read: u32 = 0;
                        let rok = unsafe {
                            WinHttpReadData(
                                h_req,
                                buf.as_mut_ptr().cast::<c_void>(),
                                to_read,
                                &mut read,
                            )
                        };
                        if rok == 0 {
                            return Err("Lecture WinHttpReadData interrompue.".to_string());
                        }
                        if read == 0 {
                            break;
                        }
                        writer
                            .write_all(&buf[..read as usize])
                            .map_err(|e| format!("Échec d'écriture disque : {e}"))?;
                        downloaded += u64::from(read);
                        on_progress(downloaded, content_len);
                    }
                    Ok(None)
                })();

                unsafe {
                    WinHttpCloseHandle(h_req);
                    WinHttpCloseHandle(h_conn);
                }

                match hop_res? {
                    Some(next_url) => {
                        validate_github_https_url(&next_url)?;
                        // Ne jamais transmettre Accept GitHub JSON aux sauts CDN
                        current_accept = None;
                        current_url = next_url;
                    }
                    None => return Ok(()),
                }
            }
            Err("Nombre maximal de redirections atteint.".to_string())
        })();

        unsafe { WinHttpCloseHandle(h_session) };
        result
    }

    pub fn winhttp_get_text(url: &str, accept: Option<&str>) -> Result<String, String> {
        let mut buf = Vec::new();
        let mut noop = |_d: u64, _t: Option<u64>| {};
        winhttp_get_to_writer(url, accept, None, &mut noop, &mut buf)?;
        String::from_utf8(buf).map_err(|_| "Réponse serveur non UTF-8.".to_string())
    }

    pub fn check_for_updates() -> Result<UpdateCheckResult, String> {
        let release_json = winhttp_get_text(
            LATEST_RELEASE_API_URL,
            Some("application/vnd.github+json"),
        )?;
        let sums_url = extract_sha256sums_url(&release_json)?;
        let sums_txt = winhttp_get_text(&sums_url, None)?;
        let remote = parse_release_info(&release_json, &sums_txt)?;

        let local_exe_sha = std::env::current_exe()
            .ok()
            .and_then(|p| sha256_file(&p).ok())
            .unwrap_or_default();

        Ok(evaluate_update(
            current_pkg_version(),
            current_build_number(),
            current_git_sha(),
            &local_exe_sha,
            remote,
        ))
    }

    pub fn download_and_stage_update(
        release: &ReleaseInfo,
        cancel: &AtomicBool,
        on_progress: &mut dyn FnMut(u64, u64),
    ) -> Result<StagedUpdate, String> {
        let target_gui = std::env::current_exe()
            .map_err(|e| format!("Impossible de résoudre l'exécutable courant : {e}"))?;
        let exe_dir = target_gui
            .parent()
            .ok_or_else(|| "Dossier d'installation introuvable.".to_string())?;
        let local_cli = exe_dir.join(CLI_ASSET_NAME);
        let include_cli = local_cli.exists() && release.cli_url.is_some() && release.cli_sha256.is_some();

        let total_expected = release.gui_size + if include_cli { release.cli_size } else { 0 };
        let staging_dir = std::env::temp_dir().join(format!("DFWOptimizer-update-{}", std::process::id()));
        let _ = fs::remove_dir_all(&staging_dir);
        fs::create_dir_all(&staging_dir)
            .map_err(|e| format!("Impossible de créer le dossier temporaire : {e}"))?;

        let cleanup_on_err = |dir: &Path| {
            let _ = fs::remove_dir_all(dir);
        };

        let staged_gui = staging_dir.join("DFWOptimizer.exe.new");
        let gui_res = (|| -> Result<(), String> {
            let mut file = File::create(&staged_gui)
                .map_err(|e| format!("Impossible de créer le fichier temporaire : {e}"))?;
            winhttp_get_to_writer(
                &release.gui_url,
                None,
                Some(cancel),
                &mut |done, _| on_progress(done, total_expected),
                &mut file,
            )?;
            file.flush().map_err(|e| format!("Flush disque échoué : {e}"))?;
            drop(file);
            let actual_sha = sha256_file(&staged_gui)?;
            if !actual_sha.eq_ignore_ascii_case(&release.gui_sha256) {
                return Err("Vérification SHA-256 échouée pour DFWOptimizer.exe.".to_string());
            }
            validate_pe_binary(&staged_gui)?;
            Ok(())
        })();
        if let Err(e) = gui_res {
            cleanup_on_err(&staging_dir);
            return Err(e);
        }

        let (staged_cli, target_cli) = if include_cli {
            let cli_url = release.cli_url.as_deref().unwrap();
            let cli_sha = release.cli_sha256.as_deref().unwrap();
            let dst = staging_dir.join("DFWOptimizer-cli.exe.new");
            let base = release.gui_size;
            let cli_res = (|| -> Result<(), String> {
                let mut file = File::create(&dst)
                    .map_err(|e| format!("Impossible de créer le fichier CLI temporaire : {e}"))?;
                winhttp_get_to_writer(
                    cli_url,
                    None,
                    Some(cancel),
                    &mut |done, _| on_progress(base + done, total_expected),
                    &mut file,
                )?;
                file.flush().map_err(|e| format!("Flush CLI échoué : {e}"))?;
                drop(file);
                let actual_sha = sha256_file(&dst)?;
                if !actual_sha.eq_ignore_ascii_case(cli_sha) {
                    return Err("Vérification SHA-256 échouée pour DFWOptimizer-cli.exe.".to_string());
                }
                validate_pe_binary(&dst)?;
                Ok(())
            })();
            if let Err(e) = cli_res {
                cleanup_on_err(&staging_dir);
                return Err(e);
            }
            (Some(dst), Some(local_cli))
        } else {
            (None, None)
        };

        let updater_exe = staging_dir.join("DFWOptimizer-updater.exe");
        if let Err(e) = fs::copy(&target_gui, &updater_exe) {
            cleanup_on_err(&staging_dir);
            return Err(format!("Impossible de préparer l'assistant de mise à jour : {e}"));
        }

        Ok(StagedUpdate {
            version: release.display_version.clone(),
            staging_dir,
            updater_exe,
            staged_gui,
            target_gui,
            staged_cli,
            target_cli,
        })
    }

    fn is_dir_writable(dir: &Path) -> bool {
        let probe = dir.join(format!(".dfw-write-probe-{}", std::process::id()));
        if File::create(&probe).is_ok() {
            let _ = fs::remove_file(&probe);
            true
        } else {
            false
        }
    }

    pub fn spawn_apply_update_and_restart(
        staged: &StagedUpdate,
        config_path: Option<&Path>,
        start_minimized: bool,
    ) -> Result<(), String> {
        let pid = std::process::id();
        let mut args = vec![
            "--apply-update".to_string(),
            "--parent-pid".to_string(),
            pid.to_string(),
            "--target-exe".to_string(),
            staged.target_gui.display().to_string(),
            "--staged-gui".to_string(),
            staged.staged_gui.display().to_string(),
            "--updated-to".to_string(),
            staged.version.clone(),
        ];
        if let (Some(ref tc), Some(ref sc)) = (&staged.target_cli, &staged.staged_cli) {
            args.push("--target-cli".to_string());
            args.push(tc.display().to_string());
            args.push("--staged-cli".to_string());
            args.push(sc.display().to_string());
        }
        if let Some(cfg) = config_path {
            args.push("--relaunch-config".to_string());
            args.push(cfg.display().to_string());
        }
        if start_minimized {
            args.push("--relaunch-minimized".to_string());
        }

        let writable = staged
            .target_gui
            .parent()
            .map(is_dir_writable)
            .unwrap_or(false);

        if writable {
            std::process::Command::new(&staged.updater_exe)
                .args(&args)
                .spawn()
                .map_err(|e| format!("Impossible de lancer l'assistant de mise à jour : {e}"))?;
            Ok(())
        } else {
            let op_w = to_wide_null("runas");
            let file_w = to_wide_null(&staged.updater_exe.display().to_string());
            let params_str = args
                .iter()
                .map(|a| win_utils::quote_windows_arg(a))
                .collect::<Vec<_>>()
                .join(" ");
            let params_w = to_wide_null(&params_str);
            let res = unsafe {
                ShellExecuteW(
                    null_mut(),
                    op_w.as_ptr(),
                    file_w.as_ptr(),
                    params_w.as_ptr(),
                    null(),
                    SW_SHOW,
                )
            };
            if (res as isize) <= 32 {
                return Err("Élévation administrateur annulée ou refusée — mise à jour non appliquée.".to_string());
            }
            Ok(())
        }
    }

    fn show_update_error_box(msg: &str) {
        let title = to_wide_null("DFWOptimizer — Échec de mise à jour");
        let body = to_wide_null(msg);
        unsafe {
            MessageBoxW(null_mut(), body.as_ptr(), title.as_ptr(), MB_OK | MB_ICONERROR);
        }
    }

    fn wait_for_parent_exit(parent_pid: u32) {
        if parent_pid == 0 {
            return;
        }
        unsafe {
            let handle = OpenProcess(PROCESS_SYNCHRONIZE, 0, parent_pid);
            if !handle.is_null() {
                let res = WaitForSingleObject(handle, 30_000);
                CloseHandle(handle);
                if res != WAIT_OBJECT_0 {
                    thread::sleep(Duration::from_millis(500));
                }
            }
        }
    }

    fn replace_with_retries(staged: &Path, target: &Path) -> Result<PathBuf, String> {
        let mut last_err = String::new();
        for _ in 0..25 {
            match replace_binary_with_backup(staged, target) {
                Ok(backup) => return Ok(backup),
                Err(err) => {
                    last_err = err;
                    thread::sleep(Duration::from_millis(200));
                }
            }
        }
        Err(last_err)
    }

    fn remove_or_schedule_reboot(path: &Path) {
        if fs::remove_file(path).is_err() && path.exists() {
            let wide = to_wide_null(&path.display().to_string());
            unsafe {
                let _ = MoveFileExW(wide.as_ptr(), null(), MOVEFILE_DELAY_UNTIL_REBOOT);
            }
        }
    }

    fn relaunch_target(args: &ApplyUpdateArgs, staging_dir: Option<&Path>, updated_to: Option<&str>) {
        let mut cmd = std::process::Command::new(&args.target_exe);
        if let Some(dir) = staging_dir {
            cmd.arg("--cleanup-update").arg(dir);
        }
        if let Some(ver) = updated_to {
            cmd.arg("--updated-to").arg(ver);
        }
        if let Some(ref cfg) = args.relaunch_config {
            cmd.arg("--config").arg(cfg);
        }
        if args.relaunch_minimized {
            cmd.arg("--minimized");
        }
        if let Some(parent) = args.target_exe.parent() {
            cmd.current_dir(parent);
        }
        let _ = cmd.spawn();
    }

    pub fn run_apply_update_mode(args: ApplyUpdateArgs) -> Result<(), String> {
        wait_for_parent_exit(args.parent_pid);
        let staging_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf));

        if let Err(err) = validate_pe_binary(&args.staged_gui) {
            show_update_error_box(&err);
            relaunch_target(&args, staging_dir.as_deref(), None);
            return Err(err);
        }

        let gui_backup = match replace_with_retries(&args.staged_gui, &args.target_exe) {
            Ok(b) => b,
            Err(err) => {
                show_update_error_box(&err);
                relaunch_target(&args, staging_dir.as_deref(), None);
                return Err(err);
            }
        };
        let _ = fs::remove_file(&args.staged_gui);
        remove_or_schedule_reboot(&gui_backup);

        if let (Some(ref sc), Some(ref tc)) = (&args.staged_cli, &args.target_cli) {
            if validate_pe_binary(sc).is_ok() {
                if let Ok(cli_backup) = replace_with_retries(sc, tc) {
                    let _ = fs::remove_file(sc);
                    remove_or_schedule_reboot(&cli_backup);
                }
            }
        }

        relaunch_target(&args, staging_dir.as_deref(), Some(&args.updated_to));
        Ok(())
    }

    pub fn cleanup_after_update(cleanup_dir: Option<PathBuf>) {
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(400));
            if let Some(dir) = cleanup_dir {
                for _ in 0..10 {
                    if !dir.exists() || fs::remove_dir_all(&dir).is_ok() {
                        break;
                    }
                    thread::sleep(Duration::from_millis(250));
                }
            }
            if let Ok(exe) = std::env::current_exe() {
                if let Some(dir) = exe.parent() {
                    for stale in ["DFWOptimizer.exe.old", "DFWOptimizer-cli.exe.old"] {
                        let p = dir.join(stale);
                        if p.exists() {
                            let _ = fs::remove_file(p);
                        }
                    }
                }
            }
        });
    }
}

#[cfg(windows)]
pub use win::{
    check_for_updates, cleanup_after_update, download_and_stage_update, run_apply_update_mode,
    spawn_apply_update_and_restart,
};

#[cfg(not(windows))]
pub fn check_for_updates() -> Result<UpdateCheckResult, String> {
    Err("La recherche de mise à jour native est disponible uniquement sous Windows.".to_string())
}

#[cfg(not(windows))]
pub fn download_and_stage_update(
    _release: &ReleaseInfo,
    _cancel: &AtomicBool,
    _on_progress: &mut dyn FnMut(u64, u64),
) -> Result<StagedUpdate, String> {
    Err("L'auto-mise à jour est disponible uniquement sous Windows.".to_string())
}

#[cfg(not(windows))]
pub fn spawn_apply_update_and_restart(
    _staged: &StagedUpdate,
    _config_path: Option<&Path>,
    _start_minimized: bool,
) -> Result<(), String> {
    Err("L'auto-mise à jour est disponible uniquement sous Windows.".to_string())
}

#[cfg(not(windows))]
pub fn run_apply_update_mode(_args: ApplyUpdateArgs) -> Result<(), String> {
    Err("L'auto-mise à jour est disponible uniquement sous Windows.".to_string())
}

#[cfg(not(windows))]
pub fn cleanup_after_update(_cleanup_dir: Option<PathBuf>) {}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_RELEASE_JSON: &str = r#"{
      "tag_name": "latest",
      "target_commitish": "99117e6d6264f46a105902ceb0dfca917f4a53b4",
      "html_url": "https://github.com/DualsFWShield/DFWOptimiser/releases/tag/latest",
      "published_at": "2026-12-23T13:31:46Z",
      "body": "Build automatique de **DFWOptimizer** (0.1.0-build.15, commit `28b4c37`).\n\n### Fichiers inclus\n- DFWOptimizer.exe",
      "assets": [
        {
          "name": "DFWOptimizer.exe",
          "size": 4696064,
          "browser_download_url": "https://github.com/DualsFWShield/DFWOptimiser/releases/download/latest/DFWOptimizer.exe"
        },
        {
          "name": "DFWOptimizer-cli.exe",
          "size": 1320448,
          "browser_download_url": "https://github.com/DualsFWShield/DFWOptimiser/releases/download/latest/DFWOptimizer-cli.exe"
        },
        {
          "name": "SHA256SUMS.txt",
          "size": 260,
          "browser_download_url": "https://github.com/DualsFWShield/DFWOptimiser/releases/download/latest/SHA256SUMS.txt"
        }
      ]
    }"#;

    const SAMPLE_SUMS: &str = "\
0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  DFWOptimizer-cli.exe
fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210  DFWOptimizer.exe
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  DFWOptimizer-setup.exe
";

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_bytes(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_bytes(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn validates_github_https_urls_only() {
        let (h, p, path) =
            validate_github_https_url("https://api.github.com/repos/DualsFWShield/DFWOptimiser/releases/latest")
                .unwrap();
        assert_eq!(h, "api.github.com");
        assert_eq!(p, 443);
        assert!(path.starts_with("/repos/"));

        assert!(validate_github_https_url("https://objects.githubusercontent.com/foo/bar").is_ok());
        assert!(validate_github_https_url("http://github.com/a/b").is_err());
        assert!(validate_github_https_url("https://evil.example.com/DFWOptimizer.exe").is_err());
        assert!(validate_github_https_url("https://github.com.evil.com/x").is_err());
        assert!(validate_github_https_url("https://user@github.com/x").is_err());
    }

    #[test]
    fn parses_real_github_release_and_sha256sums() {
        let url = extract_sha256sums_url(SAMPLE_RELEASE_JSON).unwrap();
        assert!(url.ends_with("SHA256SUMS.txt"));

        let info = parse_release_info(SAMPLE_RELEASE_JSON, SAMPLE_SUMS).unwrap();
        assert_eq!(info.tag_name, "latest");
        assert_eq!(info.display_version, "0.1.0-build.15");
        assert_eq!(info.build_number, 15);
        assert_eq!(info.commit_sha.as_deref(), Some("28b4c37"));
        assert_eq!(info.gui_size, 4_696_064);
        assert_eq!(
            info.gui_sha256,
            "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
        );
        assert!(info.cli_url.is_some());
        assert!(info.cli_sha256.is_some());
    }

    #[test]
    fn evaluates_update_cases_accurately() {
        let remote = parse_release_info(SAMPLE_RELEASE_JSON, SAMPLE_SUMS).unwrap();

        // 1. Même empreinte SHA-256 => à jour
        assert!(matches!(
            evaluate_update("0.1.0", 1, "aaaaaaa", &remote.gui_sha256, remote.clone()),
            UpdateCheckResult::UpToDate { .. }
        ));

        // 2. Même build number => à jour
        assert!(matches!(
            evaluate_update("0.1.0", 15, "fffffff", "1111", remote.clone()),
            UpdateCheckResult::UpToDate { .. }
        ));

        // 3. Build number distant supérieur => MAJ disponible
        assert!(matches!(
            evaluate_update("0.1.0", 14, "fffffff", "1111", remote.clone()),
            UpdateCheckResult::UpdateAvailable(_)
        ));

        // 4. Même commit SHA (sans numéro de build local) => à jour
        assert!(matches!(
            evaluate_update("0.1.0", 0, "28b4c37", "1111", remote.clone()),
            UpdateCheckResult::UpToDate { .. }
        ));

        // 5. Commit différent & hash différent => MAJ disponible
        assert!(matches!(
            evaluate_update("0.1.0", 0, "deadbee", "1111", remote.clone()),
            UpdateCheckResult::UpdateAvailable(_)
        ));

        // 6. Semver distant supérieur => MAJ disponible
        let mut tagged = remote;
        tagged.tag_name = "v0.2.0".to_string();
        tagged.display_version = "v0.2.0".to_string();
        tagged.build_number = 0;
        assert!(matches!(
            evaluate_update("0.1.0", 99, "28b4c37", "1111", tagged),
            UpdateCheckResult::UpdateAvailable(_)
        ));
    }

    #[test]
    fn validates_pe_and_replaces_binary_atomically() {
        let dir = std::env::temp_dir().join(format!("dfw-updater-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let staged = dir.join("staged.exe");
        let target = dir.join("target.exe");

        // Construit un faux binaire PE minimal (> 64 KiB)
        let mut pe = vec![0u8; 70 * 1024];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[60..64].copy_from_slice(&128u32.to_le_bytes());
        pe[128..132].copy_from_slice(b"PE\0\0");
        fs::write(&staged, &pe).unwrap();
        assert!(validate_pe_binary(&staged).is_ok());

        let bad = dir.join("bad.exe");
        fs::write(&bad, b"not a pe").unwrap();
        assert!(validate_pe_binary(&bad).is_err());

        fs::write(&target, b"old-version-content").unwrap();
        let backup = replace_binary_with_backup(&staged, &target).unwrap();
        assert_eq!(fs::read(&backup).unwrap(), b"old-version-content");
        assert_eq!(fs::read(&target).unwrap().len(), pe.len());

        let _ = fs::remove_dir_all(&dir);
    }
}
