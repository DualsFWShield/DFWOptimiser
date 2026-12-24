//! Moteur d'analyse et de nettoyage disque : expansion de variables Winapp2, détection
//! d'applications installées (registre + fichiers avec cache), exclusions, filet de sécurité,
//! nettoyage registre et protection sélective des cookies via `winsqlite3.dll`.

use crate::disk_cleaner::parser::{
    resolve_category, wildcard_match, CleanerEntry, ExcludeKeyEntry, ExcludeType, FileKeyFlag,
    RegKeyEntry,
};
use crate::disk_cleaner::winsys;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

/// Segments de chemin protégés de manière inconditionnelle (évite de casser les extensions navigateur).
const PROTECTED_PATH_SEGMENTS: &[&str] = &[r"\indexeddb\chrome-extension_"];

/// Résultat d'analyse en lecture seule pour une entrée.
#[derive(Debug, Clone)]
pub struct ScanResult {
    pub entry_name: String,
    pub category: String,
    pub volume_cache: Option<String>,
    pub files_to_delete: Vec<(String, u64)>,
    pub registry_to_delete: Vec<RegKeyEntry>,
    pub remove_self_roots: Vec<String>,
    pub total_bytes: u64,
}

impl ScanResult {
    pub fn item_count(&self) -> usize {
        self.files_to_delete.len() + self.registry_to_delete.len()
    }
}

/// Résultat d'une suppression réelle.
#[derive(Debug, Clone, Copy, Default)]
pub struct CleanOutcome {
    pub files_deleted: usize,
    pub registry_deleted: usize,
    pub bytes_freed: u64,
}

/// Expansion des variables d'environnement Winapp2 et des wildcards `*` / `?` dans les chemins.
#[derive(Debug, Clone)]
pub struct PathExpander {
    vars: Vec<(String, String)>,
}

impl Default for PathExpander {
    fn default() -> Self {
        Self::new()
    }
}

impl PathExpander {
    pub fn new() -> Self {
        let mut vars = Vec::new();
        let mut push = |name: &str, val: Option<String>| {
            if let Some(v) = val {
                let cleaned = v.trim_end_matches(['\\', '/']).to_string();
                if !cleaned.is_empty() {
                    vars.push((format!("%{name}%"), cleaned));
                }
            }
        };

        let app_data = std::env::var("APPDATA").ok();
        let local_app_data = std::env::var("LOCALAPPDATA").ok();
        let local_low = local_app_data.as_ref().map(|l| {
            Path::new(l)
                .parent()
                .map(|p| p.join("LocalLow").to_string_lossy().into_owned())
                .unwrap_or_else(|| format!("{l}\\..\\LocalLow"))
        });
        let user_profile = std::env::var("USERPROFILE").ok();
        let program_files = std::env::var("ProgramFiles").ok();
        let program_files_x86 = std::env::var("ProgramFiles(x86)").ok();
        let program_data = std::env::var("ProgramData").ok();
        let win_dir = std::env::var("SystemRoot")
            .ok()
            .or_else(|| std::env::var("windir").ok());
        let sys_drive = std::env::var("SystemDrive")
            .ok()
            .or_else(|| Some("C:".to_string()));
        let temp_dir = std::env::temp_dir().to_string_lossy().into_owned();

        push("AppData", app_data);
        push("LocalAppData", local_app_data);
        push("LocalLowAppData", local_low);
        push("ProgramFiles", program_files);
        push("ProgramFiles(x86)", program_files_x86.clone());
        push("ProgramFilesX86", program_files_x86);
        push("ProgramData", program_data.clone());
        push("CommonAppData", program_data);
        push("UserProfile", user_profile.clone());
        push("Documents", user_profile.as_ref().map(|u| format!(r"{u}\Documents")));
        push("Desktop", user_profile.as_ref().map(|u| format!(r"{u}\Desktop")));
        push("Music", user_profile.as_ref().map(|u| format!(r"{u}\Music")));
        push("Pictures", user_profile.as_ref().map(|u| format!(r"{u}\Pictures")));
        push("Videos", user_profile.as_ref().map(|u| format!(r"{u}\Videos")));
        push("SystemRoot", win_dir.clone());
        push("WinDir", win_dir.clone());
        push("System", win_dir.as_ref().map(|w| format!(r"{w}\System32")));
        push("SystemX86", win_dir.as_ref().map(|w| format!(r"{w}\SysWOW64")));
        push("Temp", Some(temp_dir.clone()));
        push("Tmp", Some(temp_dir));
        push("SystemDrive", sys_drive);

        Self { vars }
    }

    /// Remplace toutes les occurrences `%VAR%` connues (insensible à la casse) + repli `std::env::var`.
    pub fn expand_variables(&self, input: &str) -> String {
        let mut out = input.to_string();
        for (token, val) in &self.vars {
            out = replace_ignore_case(&out, token, val);
        }

        // Résout tout %VAR% système restant
        let mut expanded = String::with_capacity(out.len());
        let bytes = out.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' {
                if let Some(rel_end) = bytes[i + 1..].iter().position(|&b| b == b'%') {
                    let end = i + 1 + rel_end;
                    if end > i + 1 {
                        let name = &out[i + 1..end];
                        if let Ok(val) = std::env::var(name) {
                            expanded.push_str(val.trim_end_matches(['\\', '/']));
                            i = end + 1;
                            continue;
                        }
                    }
                }
            }
            let ch = out[i..].chars().next().unwrap();
            expanded.push(ch);
            i += ch.len_utf8();
        }

        let b = expanded.as_bytes();
        if b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
            expanded.push('\\');
        }
        expanded
    }

    /// Résout un chemin pouvant contenir `*` ou `?` et tente aussi `%ProgramFiles(x86)%`.
    pub fn resolve_paths(&self, raw_path: &str) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut results = Vec::new();
        self.resolve_recursive(&self.expand_variables(raw_path), &mut seen, &mut results);

        if raw_path
            .to_ascii_lowercase()
            .contains("%programfiles%")
        {
            let x86 = replace_ignore_case(raw_path, "%ProgramFiles%", "%ProgramFiles(x86)%");
            self.resolve_recursive(&self.expand_variables(&x86), &mut seen, &mut results);
        }
        results
    }

    fn resolve_recursive(&self, path: &str, seen: &mut HashSet<String>, out: &mut Vec<String>) {
        let normalized = path.replace('/', "\\");
        let parts: Vec<&str> = normalized.split('\\').collect();
        let Some(wc_idx) = parts.iter().position(|p| p.contains('*') || p.contains('?')) else {
            let key = normalized.to_ascii_lowercase();
            if seen.insert(key) {
                out.push(normalized);
            }
            return;
        };

        let base_path = if wc_idx == 0 {
            String::new()
        } else {
            let joined = parts[..wc_idx].join("\\");
            if joined.len() == 2 && joined.as_bytes()[1] == b':' {
                format!("{joined}\\")
            } else {
                joined
            }
        };

        let base = Path::new(&base_path);
        if !base.is_dir() {
            return;
        }
        let wildcard = parts[wc_idx];
        let remaining = &parts[wc_idx + 1..];
        let Ok(read_dir) = fs::read_dir(base) else {
            return;
        };

        for entry in read_dir.flatten() {
            let file_name = entry.file_name().to_string_lossy().into_owned();
            if !wildcard_match(wildcard, &file_name) {
                continue;
            }
            let entry_path = entry.path();
            if remaining.is_empty() {
                let s = entry_path.to_string_lossy().into_owned();
                let key = s.to_ascii_lowercase();
                if seen.insert(key) {
                    out.push(s);
                }
            } else if entry_path.is_dir() {
                let next = format!("{}\\{}", entry_path.to_string_lossy(), remaining.join("\\"));
                self.resolve_recursive(&next, seen, out);
            }
        }
    }
}

fn replace_ignore_case(source: &str, target: &str, replacement: &str) -> String {
    let src_lower = source.to_ascii_lowercase();
    let tgt_lower = target.to_ascii_lowercase();
    if tgt_lower.is_empty() || !src_lower.contains(&tgt_lower) {
        return source.to_string();
    }
    let mut out = String::with_capacity(source.len());
    let mut pos = 0usize;
    while let Some(rel) = src_lower[pos..].find(&tgt_lower) {
        let start = pos + rel;
        out.push_str(&source[pos..start]);
        out.push_str(replacement);
        pos = start + target.len();
    }
    out.push_str(&source[pos..]);
    out
}

/// Service de détection d'applications installées avec mise en cache des requêtes registre/fichiers.
pub struct DetectionService {
    expander: PathExpander,
    reg_cache: HashMap<String, bool>,
    file_cache: HashMap<String, bool>,
}

impl Default for DetectionService {
    fn default() -> Self {
        Self::new()
    }
}

impl DetectionService {
    pub fn new() -> Self {
        Self {
            expander: PathExpander::new(),
            reg_cache: HashMap::new(),
            file_cache: HashMap::new(),
        }
    }

    pub fn is_installed(&mut self, entry: &CleanerEntry) -> bool {
        if entry.is_custom && !entry.has_detection() {
            return true;
        }
        if let Some(ref sd) = entry.special_detect {
            if let Some(result) = self.check_special_detect(sd) {
                return result;
            }
        }
        for reg in &entry.detect_keys {
            if self.check_registry_cached(reg) {
                return true;
            }
        }
        for file in &entry.detect_files {
            if self.check_file_cached(file) {
                return true;
            }
        }
        false
    }

    fn check_registry_cached(&mut self, reg_path: &str) -> bool {
        let key = reg_path.to_ascii_lowercase();
        if let Some(&hit) = self.reg_cache.get(&key) {
            return hit;
        }
        let exists = reg_path_exists(reg_path);
        self.reg_cache.insert(key, exists);
        exists
    }

    fn check_file_cached(&mut self, raw_path: &str) -> bool {
        let key = raw_path.to_ascii_lowercase();
        if let Some(&hit) = self.file_cache.get(&key) {
            return hit;
        }
        let exists = self
            .expander
            .resolve_paths(raw_path)
            .iter()
            .any(|p| Path::new(p).exists());
        self.file_cache.insert(key, exists);
        exists
    }

    fn check_special_detect(&mut self, code: &str) -> Option<bool> {
        match code.trim().to_ascii_uppercase().as_str() {
            "DET_CHROME" => Some(self.check_file_cached(r"%LocalAppData%\Google\Chrome\User Data")),
            "DET_FIREFOX" => Some(self.check_file_cached(r"%AppData%\Mozilla\Firefox")),
            "DET_IE" => Some(self.check_registry_cached(
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\IEXPLORE.EXE",
            )),
            "DET_THUNDERBIRD" => Some(self.check_file_cached(r"%AppData%\Thunderbird")),
            "DET_OPERA" => {
                Some(self.check_file_cached(r"%AppData%\Opera Software\Opera Stable"))
            }
            "DET_EDGE" => Some(self.check_file_cached(r"%LocalAppData%\Microsoft\Edge\User Data")),
            "DET_WINSTORE" => Some(self.check_file_cached(r"%LocalAppData%\Packages")),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
struct FileExclusionRule {
    dir_prefix_lower: String,
    pattern: Option<String>,
}

impl FileExclusionRule {
    fn matches(&self, path: &str) -> bool {
        let p_lower = path.replace('/', "\\").to_ascii_lowercase();
        if !p_lower.starts_with(&self.dir_prefix_lower) {
            return false;
        }
        let Some(ref pat) = self.pattern else {
            return true;
        };
        if pat.contains('*') || pat.contains('?') {
            let file_name = Path::new(path)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            wildcard_match(pat, &file_name)
        } else {
            let rel = &p_lower[self.dir_prefix_lower.len()..];
            rel == pat.to_ascii_lowercase()
        }
    }
}

fn build_file_exclusions(
    entry: &CleanerEntry,
    global_exclusions: &[String],
    expander: &PathExpander,
) -> Vec<FileExclusionRule> {
    let mut rules = Vec::new();
    let all = entry
        .exclude_keys
        .iter()
        .cloned()
        .chain(global_exclusions.iter().map(|s| ExcludeKeyEntry::parse(s)));

    for ex in all {
        if ex.kind == ExcludeType::Reg || ex.path.trim().is_empty() {
            continue;
        }
        for resolved in expander.resolve_paths(&ex.path) {
            let mut prefix = resolved.replace('/', "\\");
            if !prefix.ends_with('\\') {
                prefix.push('\\');
            }
            rules.push(FileExclusionRule {
                dir_prefix_lower: prefix.to_ascii_lowercase(),
                pattern: ex.pattern.clone(),
            });
        }
    }
    rules
}

fn build_reg_exclusions(entry: &CleanerEntry, global_exclusions: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let all = entry
        .exclude_keys
        .iter()
        .cloned()
        .chain(global_exclusions.iter().map(|s| ExcludeKeyEntry::parse(s)));
    for ex in all {
        if ex.kind == ExcludeType::Reg {
            let norm = normalize_registry_path(&ex.path);
            if !norm.is_empty() {
                out.push(norm);
            }
        }
    }
    out
}

fn is_protected_path(path: &str) -> bool {
    let lower = path.replace('/', "\\").to_ascii_lowercase();
    PROTECTED_PATH_SEGMENTS
        .iter()
        .any(|seg| lower.contains(seg))
}

fn is_file_excluded(path: &str, rules: &[FileExclusionRule]) -> bool {
    rules.iter().any(|r| r.matches(path))
}

fn is_branch_excluded(dir_path: &str, rules: &[FileExclusionRule]) -> bool {
    let mut scan_root = dir_path.replace('/', "\\").to_ascii_lowercase();
    if !scan_root.ends_with('\\') {
        scan_root.push('\\');
    }
    rules
        .iter()
        .any(|r| r.pattern.is_none() && scan_root.starts_with(&r.dir_prefix_lower))
}

fn is_same_or_child_reg(path: &str, parent: &str) -> bool {
    let p = path.to_ascii_lowercase();
    let par = parent.to_ascii_lowercase();
    p == par || p.starts_with(&format!("{par}\\"))
}

fn is_reg_excluded(key_path: &str, exclusions: &[String]) -> bool {
    let norm = normalize_registry_path(key_path);
    exclusions.iter().any(|ex| is_same_or_child_reg(&norm, ex))
}

fn split_hive_subkey(path: &str) -> (String, String) {
    let cleaned = path.trim().replace('/', "\\");
    if let Some(idx) = cleaned.find('\\') {
        (
            cleaned[..idx].to_ascii_uppercase(),
            cleaned[idx + 1..].trim_matches('\\').to_string(),
        )
    } else {
        (cleaned.to_ascii_uppercase(), String::new())
    }
}

fn normalize_registry_path(path: &str) -> String {
    let (hive, sub) = split_hive_subkey(path.trim_end_matches('\\'));
    let short_hive = match hive.as_str() {
        "HKEY_CURRENT_USER" => "HKCU",
        "HKEY_LOCAL_MACHINE" => "HKLM",
        "HKEY_USERS" => "HKU",
        "HKEY_CURRENT_CONFIG" => "HKCC",
        "HKEY_CLASSES_ROOT" => "HKCR",
        other => other,
    };
    if sub.is_empty() {
        short_hive.to_string()
    } else {
        format!("{short_hive}\\{sub}")
    }
}

#[cfg(windows)]
fn is_reparse_point(path: &Path) -> bool {
    use crate::win_utils::to_wide_null;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileAttributesW, FILE_ATTRIBUTE_REPARSE_POINT,
    };

    const INVALID_FILE_ATTRIBUTES: u32 = u32::MAX;
    let wide = to_wide_null(&path.to_string_lossy());
    let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
    attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_reparse_point(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

#[cfg(windows)]
fn try_get_deletable_size(path: &Path) -> Option<u64> {
    use crate::win_utils::to_wide_null;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, DELETE, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };

    let wide = to_wide_null(&path.to_string_lossy());
    unsafe {
        let handle = CreateFileW(
            wide.as_ptr(),
            DELETE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        );
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return None;
        }
        CloseHandle(handle);
    }
    fs::metadata(path).ok().map(|m| m.len())
}

#[cfg(not(windows))]
fn try_get_deletable_size(path: &Path) -> Option<u64> {
    fs::metadata(path).ok().filter(|m| m.is_file()).map(|m| m.len())
}

#[cfg(windows)]
fn clear_readonly_and_delete(path: &Path) -> Result<u64, ()> {
    use crate::win_utils::to_wide_null;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileAttributesW, SetFileAttributesW, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY,
    };

    let size = fs::metadata(path).map_err(|_| ())?.len();
    let wide = to_wide_null(&path.to_string_lossy());
    unsafe {
        let attrs = GetFileAttributesW(wide.as_ptr());
        if attrs != u32::MAX && (attrs & FILE_ATTRIBUTE_READONLY) != 0 {
            SetFileAttributesW(wide.as_ptr(), FILE_ATTRIBUTE_NORMAL);
        }
    }
    fs::remove_file(path).map_err(|_| ())?;
    Ok(size)
}

#[cfg(not(windows))]
fn clear_readonly_and_delete(path: &Path) -> Result<u64, ()> {
    let size = fs::metadata(path).map_err(|_| ())?.len();
    fs::remove_file(path).map_err(|_| ())?;
    Ok(size)
}

#[cfg(windows)]
fn hive_handle(hive: &str) -> Option<windows_sys::Win32::System::Registry::HKEY> {
    use windows_sys::Win32::System::Registry::{
        HKEY_CLASSES_ROOT, HKEY_CURRENT_CONFIG, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS,
    };
    match hive {
        "HKCU" | "HKEY_CURRENT_USER" => Some(HKEY_CURRENT_USER),
        "HKLM" | "HKEY_LOCAL_MACHINE" => Some(HKEY_LOCAL_MACHINE),
        "HKU" | "HKEY_USERS" => Some(HKEY_USERS),
        "HKCC" | "HKEY_CURRENT_CONFIG" => Some(HKEY_CURRENT_CONFIG),
        "HKCR" | "HKEY_CLASSES_ROOT" => Some(HKEY_CLASSES_ROOT),
        _ => None,
    }
}

#[cfg(windows)]
fn reg_path_exists(path: &str) -> bool {
    use crate::win_utils::to_wide_null;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, KEY_READ,
    };

    let (raw_key, value_name) = match path.rfind('|') {
        Some(idx) => (&path[..idx], Some(path[idx + 1..].trim())),
        None => (path, None),
    };
    let (hive, subkey) = split_hive_subkey(raw_key);
    let Some(root) = hive_handle(&hive) else {
        return false;
    };
    let sub_wide = to_wide_null(&subkey);
    let mut hkey: HKEY = null_mut();
    unsafe {
        if RegOpenKeyExW(root, sub_wide.as_ptr(), 0, KEY_READ, &mut hkey) != ERROR_SUCCESS
            || hkey.is_null()
        {
            return false;
        }
        let exists = match value_name {
            Some(v) if !v.is_empty() => {
                let v_wide = to_wide_null(v);
                RegQueryValueExW(
                    hkey,
                    v_wide.as_ptr(),
                    null(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                ) == ERROR_SUCCESS
            }
            _ => true,
        };
        RegCloseKey(hkey);
        exists
    }
}

#[cfg(not(windows))]
fn reg_path_exists(_path: &str) -> bool {
    false
}

#[cfg(windows)]
fn delete_registry_item(item: &RegKeyEntry, exclusions: &[String]) -> bool {
    use crate::win_utils::to_wide_null;
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegDeleteTreeW, RegDeleteValueW, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW,
        HKEY, KEY_READ, KEY_WRITE,
    };

    let norm = normalize_registry_path(&item.key_path);
    if is_reg_excluded(&norm, exclusions) {
        return false;
    }
    let (hive, subkey) = split_hive_subkey(&item.key_path);
    let Some(root) = hive_handle(&hive) else {
        return false;
    };

    if let Some(ref val_name) = item.value_name {
        let sub_wide = to_wide_null(&subkey);
        let val_wide = to_wide_null(val_name);
        let mut hkey: HKEY = null_mut();
        unsafe {
            if RegOpenKeyExW(root, sub_wide.as_ptr(), 0, KEY_WRITE, &mut hkey) != ERROR_SUCCESS
                || hkey.is_null()
            {
                return false;
            }
            let rc = RegDeleteValueW(hkey, val_wide.as_ptr());
            RegCloseKey(hkey);
            return rc == ERROR_SUCCESS;
        }
    }

    let has_protected_child = exclusions
        .iter()
        .any(|ex| is_same_or_child_reg(ex, &norm));
    if !has_protected_child {
        let sub_wide = to_wide_null(&subkey);
        return unsafe { RegDeleteTreeW(root, sub_wide.as_ptr()) == ERROR_SUCCESS };
    }

    unsafe fn prune_except(hkey: HKEY, full_path: &str, exclusions: &[String]) {
        let mut val_names = Vec::new();
        let mut idx = 0u32;
        loop {
            let mut buf = vec![0u16; 512];
            let mut len = buf.len() as u32;
            let rc = RegEnumValueW(
                hkey,
                idx,
                buf.as_mut_ptr(),
                &mut len,
                std::ptr::null(),
                null_mut(),
                null_mut(),
                null_mut(),
            );
            if rc != ERROR_SUCCESS {
                break;
            }
            val_names.push(String::from_utf16_lossy(&buf[..len as usize]));
            idx += 1;
        }
        for name in val_names {
            let w = to_wide_null(&name);
            let _ = RegDeleteValueW(hkey, w.as_ptr());
        }

        let mut sub_names = Vec::new();
        let mut idx = 0u32;
        loop {
            let mut buf = vec![0u16; 512];
            let mut len = buf.len() as u32;
            let rc = RegEnumKeyExW(
                hkey,
                idx,
                buf.as_mut_ptr(),
                &mut len,
                std::ptr::null(),
                null_mut(),
                null_mut(),
                null_mut(),
            );
            if rc != ERROR_SUCCESS {
                break;
            }
            sub_names.push(String::from_utf16_lossy(&buf[..len as usize]));
            idx += 1;
        }
        for child in sub_names {
            let child_full = format!("{full_path}\\{child}");
            if is_reg_excluded(&child_full, exclusions) {
                continue;
            }
            let child_wide = to_wide_null(&child);
            if exclusions
                .iter()
                .any(|ex| is_same_or_child_reg(ex, &child_full))
            {
                let mut child_key: HKEY = null_mut();
                if RegOpenKeyExW(hkey, child_wide.as_ptr(), 0, KEY_READ | KEY_WRITE, &mut child_key)
                    == ERROR_SUCCESS
                    && !child_key.is_null()
                {
                    prune_except(child_key, &child_full, exclusions);
                    RegCloseKey(child_key);
                }
            } else {
                let _ = RegDeleteTreeW(hkey, child_wide.as_ptr());
            }
        }
    }

    let sub_wide = to_wide_null(&subkey);
    let mut hkey: HKEY = null_mut();
    unsafe {
        if RegOpenKeyExW(root, sub_wide.as_ptr(), 0, KEY_READ | KEY_WRITE, &mut hkey)
            != ERROR_SUCCESS
            || hkey.is_null()
        {
            return false;
        }
        prune_except(hkey, &norm, exclusions);
        RegCloseKey(hkey);
        true
    }
}

#[cfg(not(windows))]
fn delete_registry_item(_item: &RegKeyEntry, _exclusions: &[String]) -> bool {
    false
}

#[cfg(windows)]
fn refresh_recycle_bin_icon() {
    use crate::win_utils::to_wide_null;
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};

    unsafe {
        let shell32 = to_wide_null("shell32.dll");
        let module = GetModuleHandleW(shell32.as_ptr());
        if module.is_null() {
            return;
        }
        if let Some(addr) = GetProcAddress(module, b"SHUpdateRecycleBinIcon\0".as_ptr()) {
            let func: unsafe extern "system" fn() = std::mem::transmute(addr);
            func();
        }
    }
}

#[cfg(not(windows))]
fn refresh_recycle_bin_icon() {}

/// Tente de nettoyer sélectivement une base SQLite de cookies si `domains_to_keep` est non vide.
/// Retourne `(handled, count, bytes_freed)`.
#[cfg(windows)]
fn try_clean_protected_cookies(path: &str, domains_to_keep: &[String]) -> (bool, usize, u64) {
    use crate::win_utils::to_wide_null;
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    if domains_to_keep.is_empty() {
        return (false, 0, 0);
    }
    let file_name = Path::new(path)
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if !file_name.starts_with("cookies") && !file_name.starts_with("device bound sessions") {
        return (false, 0, 0);
    }
    let lower = path.to_ascii_lowercase();
    let is_firefox = file_name == "cookies.sqlite" || file_name.starts_with("cookies.sqlite-");
    let is_chromium = !is_firefox
        && (lower.contains("\\user data\\") || lower.contains("\\opera software\\"));
    if !is_firefox && !is_chromium {
        return (false, 0, 0);
    }
    // Sidecars WAL/SHM/journal ou Device Bound Sessions : protégés sans y toucher
    if file_name.contains('-')
        || file_name.starts_with("device bound sessions")
        || (is_chromium && file_name != "cookies")
    {
        return (true, 0, 0);
    }

    let kept: Vec<String> = domains_to_keep
        .iter()
        .map(|d| {
            d.trim()
                .trim_start_matches('*')
                .trim_start_matches('.')
                .trim_end_matches('.')
                .to_ascii_lowercase()
                .replace('\'', "''")
        })
        .filter(|d| !d.is_empty())
        .collect();
    if kept.is_empty() {
        return (false, 0, 0);
    }

    let dll_name = to_wide_null("winsqlite3.dll");
    let module = unsafe { LoadLibraryW(dll_name.as_ptr()) };
    if module.is_null() {
        return (true, 0, 0);
    }

    unsafe {
        type Open16 = unsafe extern "C" fn(*const u16, *mut *mut c_void) -> i32;
        type Prepare16V2 =
            unsafe extern "C" fn(*mut c_void, *const u16, i32, *mut *mut c_void, *mut *const u16) -> i32;
        type Step = unsafe extern "C" fn(*mut c_void) -> i32;
        type Finalize = unsafe extern "C" fn(*mut c_void) -> i32;
        type Changes = unsafe extern "C" fn(*mut c_void) -> i32;
        type CloseV2 = unsafe extern "C" fn(*mut c_void) -> i32;
        type BusyTimeout = unsafe extern "C" fn(*mut c_void, i32) -> i32;

        macro_rules! load_sym {
            ($name:literal, $ty:ty) => {
                match GetProcAddress(module, concat!($name, "\0").as_ptr()) {
                    Some(p) => std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(p),
                    None => return (true, 0, 0),
                }
            };
        }

        let open16 = load_sym!("sqlite3_open16", Open16);
        let prepare = load_sym!("sqlite3_prepare16_v2", Prepare16V2);
        let step = load_sym!("sqlite3_step", Step);
        let finalize = load_sym!("sqlite3_finalize", Finalize);
        let changes = load_sym!("sqlite3_changes", Changes);
        let close = load_sym!("sqlite3_close_v2", CloseV2);
        let busy = load_sym!("sqlite3_busy_timeout", BusyTimeout);

        let before = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        let path_w = to_wide_null(path);
        let mut db: *mut c_void = null_mut();
        if open16(path_w.as_ptr(), &mut db) != 0 || db.is_null() {
            if !db.is_null() {
                close(db);
            }
            return (true, 0, 0);
        }
        busy(db, 250);

        let (table, col) = if is_firefox {
            ("moz_cookies", "host")
        } else {
            ("cookies", "host_key")
        };
        let keep_expr = kept
            .iter()
            .map(|d| format!("lower(ltrim({col}, '.')) = '{d}' OR lower(ltrim({col}, '.')) LIKE '%.{d}'"))
            .collect::<Vec<_>>()
            .join(" OR ");
        let sql = format!("DELETE FROM {table} WHERE NOT ({keep_expr})");
        let sql_w = to_wide_null(&sql);
        let mut stmt: *mut c_void = null_mut();
        let mut removed = 0usize;
        if prepare(db, sql_w.as_ptr(), -1, &mut stmt, null_mut()) == 0 && !stmt.is_null() {
            let mut rc = step(stmt);
            while rc == 100 {
                rc = step(stmt);
            }
            if rc == 101 {
                removed = changes(db).max(0) as usize;
            }
            finalize(stmt);
        }
        let vac_w = to_wide_null("VACUUM");
        let mut vac_stmt: *mut c_void = null_mut();
        if prepare(db, vac_w.as_ptr(), -1, &mut vac_stmt, null_mut()) == 0 && !vac_stmt.is_null() {
            let _ = step(vac_stmt);
            finalize(vac_stmt);
        }
        close(db);
        let _ = null::<u8>();
        let after = fs::metadata(path).map(|m| m.len()).unwrap_or(before);
        (true, removed, before.saturating_sub(after))
    }
}

#[cfg(not(windows))]
fn try_clean_protected_cookies(_path: &str, _domains_to_keep: &[String]) -> (bool, usize, u64) {
    (false, 0, 0)
}

fn enumerate_dir_files(
    root: &Path,
    patterns: &[String],
    exclusions: &[FileExclusionRule],
    recurse: bool,
    seen: &mut HashSet<String>,
    out: &mut Vec<(String, u64)>,
    cancel: &AtomicBool,
) {
    if cancel.load(Ordering::Relaxed) {
        return;
    }
    let root_str = root.to_string_lossy();
    if is_branch_excluded(&root_str, exclusions) {
        return;
    }
    let Ok(read_dir) = fs::read_dir(root) else {
        return;
    };

    let mut subdirs = Vec::new();
    for item in read_dir.flatten() {
        let path = item.path();
        if is_reparse_point(&path) {
            continue;
        }
        if path.is_dir() {
            if recurse {
                subdirs.push(path);
            }
            continue;
        }
        let file_name = item.file_name().to_string_lossy().into_owned();
        let matched = patterns.iter().any(|pat| wildcard_match(pat, &file_name));
        if !matched {
            continue;
        }
        let path_str = path.to_string_lossy().into_owned();
        if is_protected_path(&path_str) || is_file_excluded(&path_str, exclusions) {
            continue;
        }
        let key = path_str.to_ascii_lowercase();
        if !seen.insert(key) {
            continue;
        }
        if let Some(size) = try_get_deletable_size(&path) {
            out.push((path_str, size));
        }
    }

    for sub in subdirs {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        enumerate_dir_files(&sub, patterns, exclusions, true, seen, out, cancel);
    }
}

fn prune_empty_dirs(root: &Path) {
    if !root.is_dir() || is_reparse_point(root) {
        return;
    }
    let mut dirs = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if is_reparse_point(&dir) {
            continue;
        }
        if let Ok(entries) = fs::read_dir(&dir) {
            for e in entries.flatten() {
                let p = e.path();
                if p.is_dir() && !is_reparse_point(&p) {
                    stack.push(p);
                }
            }
        }
        dirs.push(dir);
    }
    // Du plus profond au plus superficiel
    dirs.sort_by_key(|d| std::cmp::Reverse(d.components().count()));
    for dir in dirs {
        let is_empty = fs::read_dir(&dir)
            .map(|mut it| it.next().is_none())
            .unwrap_or(false);
        if is_empty {
            let _ = fs::remove_dir(&dir);
        }
    }
}

/// Phase 1 (lecture seule) : analyse une entrée et retourne la liste exacte des éléments récupérables.
pub fn analyze_entry(
    entry: &CleanerEntry,
    global_exclusions: &[String],
    cancel: &AtomicBool,
) -> ScanResult {
    let (category, _) = resolve_category(entry);
    if let Some(ref handler) = entry.volume_cache {
        let bytes = winsys::analyze_volume_cache(handler, cancel);
        return ScanResult {
            entry_name: entry.name.clone(),
            category,
            volume_cache: Some(handler.clone()),
            files_to_delete: Vec::new(),
            registry_to_delete: Vec::new(),
            remove_self_roots: Vec::new(),
            total_bytes: bytes,
        };
    }

    let expander = PathExpander::new();
    let file_exclusions = build_file_exclusions(entry, global_exclusions, &expander);
    let reg_exclusions = build_reg_exclusions(entry, global_exclusions);

    let mut seen_files = HashSet::new();
    let mut files = Vec::new();
    let mut remove_self_roots = Vec::new();

    for fk in &entry.file_keys {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let patterns: Vec<String> = fk
            .pattern
            .split(';')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if patterns.is_empty() {
            continue;
        }
        let recurse = matches!(fk.flag, FileKeyFlag::Recurse | FileKeyFlag::RemoveSelf);
        for resolved in expander.resolve_paths(&fk.path) {
            let p = PathBuf::from(&resolved);
            if !p.is_dir() {
                continue;
            }
            if fk.flag == FileKeyFlag::RemoveSelf {
                remove_self_roots.push(resolved.clone());
            }
            enumerate_dir_files(
                &p,
                &patterns,
                &file_exclusions,
                recurse,
                &mut seen_files,
                &mut files,
                cancel,
            );
        }
    }

    let mut reg_to_delete = Vec::new();
    for rk in &entry.reg_keys {
        if is_reg_excluded(&rk.key_path, &reg_exclusions) {
            continue;
        }
        let probe = match &rk.value_name {
            Some(v) => format!("{}|{v}", rk.key_path),
            None => rk.key_path.clone(),
        };
        if reg_path_exists(&probe) {
            reg_to_delete.push(rk.clone());
        }
    }

    let total_bytes = files.iter().map(|(_, sz)| *sz).sum();
    ScanResult {
        entry_name: entry.name.clone(),
        category,
        volume_cache: None,
        files_to_delete: files,
        registry_to_delete: reg_to_delete,
        remove_self_roots,
        total_bytes,
    }
}

/// Phase 2 (suppression) : exécute le nettoyage à partir d'un `ScanResult`.
pub fn clean_entry(
    scan: &ScanResult,
    entry: &CleanerEntry,
    global_exclusions: &[String],
    cookie_domains_to_keep: &[String],
    cancel: &AtomicBool,
) -> CleanOutcome {
    if let Some(ref handler) = scan.volume_cache {
        let freed = winsys::clean_volume_cache(handler, cancel);
        return CleanOutcome {
            files_deleted: usize::from(freed > 0),
            registry_deleted: 0,
            bytes_freed: freed,
        };
    }

    let expander = PathExpander::new();
    let file_exclusions = build_file_exclusions(entry, global_exclusions, &expander);
    let reg_exclusions = build_reg_exclusions(entry, global_exclusions);

    let mut outcome = CleanOutcome::default();
    let mut touched_recycle_bin = false;

    for (file_path, _) in &scan.files_to_delete {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        if is_protected_path(file_path) || is_file_excluded(file_path, &file_exclusions) {
            continue;
        }
        let (handled, cookies_removed, cookie_bytes) =
            try_clean_protected_cookies(file_path, cookie_domains_to_keep);
        if handled {
            outcome.files_deleted += cookies_removed;
            outcome.bytes_freed += cookie_bytes;
            continue;
        }
        if let Ok(freed) = clear_readonly_and_delete(Path::new(file_path)) {
            outcome.files_deleted += 1;
            outcome.bytes_freed += freed;
            if file_path.to_ascii_lowercase().contains(r"\$recycle.bin\") {
                touched_recycle_bin = true;
            }
        }
    }

    for rk in &scan.registry_to_delete {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        if delete_registry_item(rk, &reg_exclusions) {
            outcome.registry_deleted += 1;
        }
    }

    for root in &scan.remove_self_roots {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        prune_empty_dirs(Path::new(root));
    }

    if touched_recycle_bin {
        refresh_recycle_bin_icon();
    }

    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk_cleaner::parser::FileKeyEntry;

    #[test]
    fn expands_env_variables_and_handles_drive_root() {
        let exp = PathExpander::new();
        assert_eq!(exp.expand_variables("%SystemDrive%").ends_with('\\'), true);
        let temp = exp.expand_variables("%Temp%");
        assert!(!temp.is_empty());
        assert!(!temp.contains("%Temp%"));
    }

    #[test]
    fn analyze_and_clean_respect_exclusions_protected_segments_and_removeself() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "dfw_optimizer_disk_test_{}_{nanos}",
            std::process::id()
        ));
        let sub = root.join("sub");
        let ext_dir = root.join("IndexedDB").join("chrome-extension_abc");
        fs::create_dir_all(&sub).unwrap();
        fs::create_dir_all(&ext_dir).unwrap();

        let junk = sub.join("cache.tmp");
        let keep = sub.join("keep.tmp");
        let ext_file = ext_dir.join("vault.db");
        fs::write(&junk, vec![1u8; 1024]).unwrap();
        fs::write(&keep, vec![2u8; 512]).unwrap();
        fs::write(&ext_file, vec![3u8; 256]).unwrap();

        let entry = CleanerEntry {
            name: "UnitTest Cache".to_string(),
            section: Some("Applications".to_string()),
            lang_sec_ref: Some(3021),
            detect_keys: Vec::new(),
            detect_files: vec![root.to_string_lossy().into_owned()],
            special_detect: None,
            file_keys: vec![FileKeyEntry {
                path: root.to_string_lossy().into_owned(),
                pattern: "*.*".to_string(),
                flag: FileKeyFlag::RemoveSelf,
            }],
            reg_keys: Vec::new(),
            exclude_keys: vec![ExcludeKeyEntry::parse(&format!(
                "FILE|{}|keep.tmp",
                sub.to_string_lossy()
            ))],
            warning: None,
            default_checked: true,
            volume_cache: None,
            source_label: "test".to_string(),
            is_custom: true,
        };

        let cancel = AtomicBool::new(false);
        let scan = analyze_entry(&entry, &[], &cancel);
        assert_eq!(scan.files_to_delete.len(), 1);
        assert_eq!(scan.total_bytes, 1024);

        let cleaned = clean_entry(&scan, &entry, &[], &[], &cancel);
        assert_eq!(cleaned.files_deleted, 1);
        assert_eq!(cleaned.bytes_freed, 1024);
        assert!(!junk.exists());
        assert!(keep.exists());
        assert!(ext_file.exists());

        let _ = fs::remove_dir_all(&root);
    }
}
