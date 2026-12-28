//! Moteur d'analyse et de nettoyage disque : expansion de variables Winapp2, détection
//! d'applications installées (registre + fichiers avec cache), exclusions, filet de sécurité,
//! nettoyage registre et protection sélective des cookies via `winsqlite3.dll`.

use crate::disk_cleaner::parser::{
    resolve_category, wildcard_match, CleanerEntry, ExcludeKeyEntry, ExcludeType, FileKeyFlag,
    RegKeyEntry,
};
use crate::disk_cleaner::winsys;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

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
    /// Variables pré-normalisées : nom en minuscules (sans `%`) -> chemin sans séparateur final.
    vars: HashMap<String, String>,
}

impl Default for PathExpander {
    fn default() -> Self {
        Self::new()
    }
}

impl PathExpander {
    pub fn new() -> Self {
        let mut vars = HashMap::with_capacity(24);
        let mut push = |name: &str, val: Option<String>| {
            if let Some(v) = val {
                let cleaned = v.trim_end_matches(['\\', '/']).to_string();
                if !cleaned.is_empty() {
                    vars.insert(name.to_ascii_lowercase(), cleaned);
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

    fn lookup_var(&self, name: &str) -> Option<&str> {
        if name.is_ascii() && name.len() <= 64 {
            let mut buf = [0u8; 64];
            for (dst, &b) in buf.iter_mut().zip(name.as_bytes()) {
                *dst = b.to_ascii_lowercase();
            }
            if let Ok(key) = std::str::from_utf8(&buf[..name.len()]) {
                return self.vars.get(key).map(String::as_str);
            }
        }
        self.vars
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }

    /// Remplace toutes les occurrences `%VAR%` connues (insensible à la casse) + repli `std::env::var`
    /// en une seule passe.
    pub fn expand_variables(&self, input: &str) -> String {
        if !input.contains('%') {
            let b = input.as_bytes();
            if b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
                let mut out = String::with_capacity(3);
                out.push_str(input);
                out.push('\\');
                return out;
            }
            return input.to_string();
        }

        let mut expanded = String::with_capacity(input.len() + 32);
        let bytes = input.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' {
                if let Some(rel_end) = bytes[i + 1..].iter().position(|&b| b == b'%') {
                    let end = i + 1 + rel_end;
                    if end > i + 1 {
                        let name = &input[i + 1..end];
                        if let Some(val) = self.lookup_var(name) {
                            expanded.push_str(val);
                            i = end + 1;
                            continue;
                        }
                        if let Ok(val) = std::env::var(name) {
                            expanded.push_str(val.trim_end_matches(['\\', '/']));
                            i = end + 1;
                            continue;
                        }
                    }
                }
            }
            let ch = input[i..].chars().next().unwrap();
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

        if raw_path.contains('%') && raw_path.to_ascii_lowercase().contains("%programfiles%") {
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
        is_entry_installed_with_caches(
            entry,
            &self.expander,
            &mut self.reg_cache,
            &mut self.file_cache,
        )
    }
}

fn check_registry_cached(reg_cache: &mut HashMap<String, bool>, reg_path: &str) -> bool {
    let key = reg_path.to_ascii_lowercase();
    if let Some(&hit) = reg_cache.get(&key) {
        return hit;
    }
    let exists = reg_path_exists(reg_path);
    reg_cache.insert(key, exists);
    exists
}

fn check_file_cached(
    expander: &PathExpander,
    file_cache: &mut HashMap<String, bool>,
    raw_path: &str,
) -> bool {
    let key = raw_path.to_ascii_lowercase();
    if let Some(&hit) = file_cache.get(&key) {
        return hit;
    }
    let exists = expander
        .resolve_paths(raw_path)
        .iter()
        .any(|p| Path::new(p).exists());
    file_cache.insert(key, exists);
    exists
}

fn check_special_detect(
    expander: &PathExpander,
    reg_cache: &mut HashMap<String, bool>,
    file_cache: &mut HashMap<String, bool>,
    code: &str,
) -> Option<bool> {
    match code.trim().to_ascii_uppercase().as_str() {
        "DET_CHROME" => Some(check_file_cached(
            expander,
            file_cache,
            r"%LocalAppData%\Google\Chrome\User Data",
        )),
        "DET_FIREFOX" => Some(check_file_cached(
            expander,
            file_cache,
            r"%AppData%\Mozilla\Firefox",
        )),
        "DET_IE" => Some(check_registry_cached(
            reg_cache,
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\IEXPLORE.EXE",
        )),
        "DET_THUNDERBIRD" => Some(check_file_cached(
            expander,
            file_cache,
            r"%AppData%\Thunderbird",
        )),
        "DET_OPERA" => Some(check_file_cached(
            expander,
            file_cache,
            r"%AppData%\Opera Software\Opera Stable",
        )),
        "DET_EDGE" => Some(check_file_cached(
            expander,
            file_cache,
            r"%LocalAppData%\Microsoft\Edge\User Data",
        )),
        "DET_WINSTORE" => Some(check_file_cached(
            expander,
            file_cache,
            r"%LocalAppData%\Packages",
        )),
        _ => None,
    }
}

fn is_entry_installed_with_caches(
    entry: &CleanerEntry,
    expander: &PathExpander,
    reg_cache: &mut HashMap<String, bool>,
    file_cache: &mut HashMap<String, bool>,
) -> bool {
    if entry.is_custom && !entry.has_detection() {
        return true;
    }
    if let Some(ref sd) = entry.special_detect {
        if let Some(result) = check_special_detect(expander, reg_cache, file_cache, sd) {
            return result;
        }
    }
    for reg in &entry.detect_keys {
        if check_registry_cached(reg_cache, reg) {
            return true;
        }
    }
    for file in &entry.detect_files {
        if check_file_cached(expander, file_cache, file) {
            return true;
        }
    }
    false
}

/// Filtre en parallèle les entrées installées en partageant un seul `PathExpander`,
/// tout en conservant exactement l'ordre d'entrée d'origine.
pub(crate) fn filter_installed_parallel(entries: Vec<CleanerEntry>) -> Vec<CleanerEntry> {
    if entries.len() < 32 {
        let mut detector = DetectionService::new();
        return entries
            .into_iter()
            .filter(|e| detector.is_installed(e))
            .collect();
    }

    let expander = PathExpander::new();
    let max_workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 8);
    let workers = entries.len().min(max_workers);
    let chunk_size = entries.len().div_ceil(workers);
    let chunks: Vec<&[CleanerEntry]> = entries.chunks(chunk_size).collect();
    let mut keep_flags = vec![false; entries.len()];
    let mut flag_chunks: Vec<&mut [bool]> = keep_flags.chunks_mut(chunk_size).collect();

    std::thread::scope(|scope| {
        for (chunk, flags) in chunks.into_iter().zip(flag_chunks.iter_mut()) {
            let exp = &expander;
            scope.spawn(move || {
                let mut reg_cache = HashMap::new();
                let mut file_cache = HashMap::new();
                for (entry, keep) in chunk.iter().zip(flags.iter_mut()) {
                    *keep = is_entry_installed_with_caches(
                        entry,
                        exp,
                        &mut reg_cache,
                        &mut file_cache,
                    );
                }
            });
        }
    });

    entries
        .into_iter()
        .zip(keep_flags)
        .filter_map(|(entry, keep)| keep.then_some(entry))
        .collect()
}

fn normalize_path_lower(path: &str) -> String {
    if path.contains('/') {
        path.replace('/', "\\").to_ascii_lowercase()
    } else {
        path.to_ascii_lowercase()
    }
}

#[derive(Debug, Clone)]
struct FileExclusionRule {
    dir_prefix_lower: String,
    pattern_lower: Option<String>,
    pattern_is_wildcard: bool,
}

impl FileExclusionRule {
    fn matches_lower(&self, path_lower: &str, file_name: &str) -> bool {
        if !path_lower.starts_with(&self.dir_prefix_lower) {
            return false;
        }
        let Some(ref pat_low) = self.pattern_lower else {
            return true;
        };
        if self.pattern_is_wildcard {
            wildcard_match(pat_low, file_name)
        } else {
            &path_lower[self.dir_prefix_lower.len()..] == pat_low.as_str()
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
        let (pattern_lower, pattern_is_wildcard) = match ex.pattern {
            Some(p) => {
                let is_wc = p.contains('*') || p.contains('?');
                (Some(p.to_ascii_lowercase()), is_wc)
            }
            None => (None, false),
        };
        for resolved in expander.resolve_paths(&ex.path) {
            let mut prefix = normalize_path_lower(&resolved);
            if !prefix.ends_with('\\') {
                prefix.push('\\');
            }
            rules.push(FileExclusionRule {
                dir_prefix_lower: prefix,
                pattern_lower: pattern_lower.clone(),
                pattern_is_wildcard,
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

fn is_protected_path_lower(path_lower: &str) -> bool {
    PROTECTED_PATH_SEGMENTS
        .iter()
        .any(|seg| path_lower.contains(seg))
}

fn is_file_excluded_lower(path_lower: &str, file_name: &str, rules: &[FileExclusionRule]) -> bool {
    rules.iter().any(|r| r.matches_lower(path_lower, file_name))
}

fn is_branch_excluded_lower(dir_lower: &str, rules: &[FileExclusionRule]) -> bool {
    if rules.is_empty() {
        return false;
    }
    rules.iter().any(|r| {
        if r.pattern_lower.is_some() {
            return false;
        }
        if dir_lower.ends_with('\\') {
            dir_lower.starts_with(&r.dir_prefix_lower)
        } else if let Some(p_no_slash) = r.dir_prefix_lower.strip_suffix('\\') {
            dir_lower == p_no_slash || dir_lower.starts_with(&r.dir_prefix_lower)
        } else {
            dir_lower.starts_with(&r.dir_prefix_lower)
        }
    })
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
fn to_win32_wide_path(path: &str) -> Vec<u16> {
    use crate::win_utils::to_wide_null;
    if path.len() >= 248 && !path.starts_with(r"\\?\") {
        let bytes = path.as_bytes();
        if path.starts_with(r"\\") {
            let mut extended = String::with_capacity(path.len() + 8);
            extended.push_str(r"\\?\UNC\");
            extended.push_str(&path[2..]);
            return to_wide_null(&extended);
        } else if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'\\'
        {
            let mut extended = String::with_capacity(path.len() + 4);
            extended.push_str(r"\\?\");
            extended.push_str(path);
            return to_wide_null(&extended);
        }
    }
    to_wide_null(path)
}

#[cfg(windows)]
fn is_reparse_point(path: &Path) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileAttributesW, FILE_ATTRIBUTE_REPARSE_POINT,
    };

    const INVALID_FILE_ATTRIBUTES: u32 = u32::MAX;
    let wide = to_win32_wide_path(&path.to_string_lossy());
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
fn is_file_deletable(path: &str) -> bool {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, DELETE, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };

    let wide = to_win32_wide_path(path);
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
            return false;
        }
        CloseHandle(handle);
        true
    }
}

#[cfg(windows)]
fn clear_readonly_and_delete(path: &str, known_size: Option<u64>) -> Result<u64, ()> {
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_ACCESS_DENIED};
    use windows_sys::Win32::Storage::FileSystem::{
        DeleteFileW, GetFileAttributesW, SetFileAttributesW, FILE_ATTRIBUTE_NORMAL,
        FILE_ATTRIBUTE_READONLY,
    };

    let wide = to_win32_wide_path(path);
    let ok = unsafe { DeleteFileW(wide.as_ptr()) != 0 };
    if !ok {
        let err = unsafe { GetLastError() };
        if err != ERROR_ACCESS_DENIED {
            return Err(());
        }
        unsafe {
            let attrs = GetFileAttributesW(wide.as_ptr());
            if attrs != u32::MAX && (attrs & FILE_ATTRIBUTE_READONLY) != 0 {
                SetFileAttributesW(wide.as_ptr(), FILE_ATTRIBUTE_NORMAL);
            }
            if DeleteFileW(wide.as_ptr()) == 0 {
                return Err(());
            }
        }
    }
    Ok(known_size.unwrap_or(0))
}

#[cfg(not(windows))]
fn clear_readonly_and_delete(path: &str, known_size: Option<u64>) -> Result<u64, ()> {
    let size = match known_size {
        Some(sz) => sz,
        None => fs::metadata(path).map_err(|_| ())?.len(),
    };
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

#[cfg(windows)]
struct WinSqliteApi {
    open16: unsafe extern "C" fn(*const u16, *mut *mut std::ffi::c_void) -> i32,
    prepare: unsafe extern "C" fn(
        *mut std::ffi::c_void,
        *const u16,
        i32,
        *mut *mut std::ffi::c_void,
        *mut *const u16,
    ) -> i32,
    step: unsafe extern "C" fn(*mut std::ffi::c_void) -> i32,
    finalize: unsafe extern "C" fn(*mut std::ffi::c_void) -> i32,
    changes: unsafe extern "C" fn(*mut std::ffi::c_void) -> i32,
    close: unsafe extern "C" fn(*mut std::ffi::c_void) -> i32,
    busy: unsafe extern "C" fn(*mut std::ffi::c_void, i32) -> i32,
}

#[cfg(windows)]
unsafe impl Send for WinSqliteApi {}
#[cfg(windows)]
unsafe impl Sync for WinSqliteApi {}

#[cfg(windows)]
fn win_sqlite_api() -> Option<&'static WinSqliteApi> {
    use crate::win_utils::to_wide_null;
    use std::ffi::c_void;
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    static API: OnceLock<Option<WinSqliteApi>> = OnceLock::new();
    API.get_or_init(|| {
        let dll_name = to_wide_null("winsqlite3.dll");
        let module = unsafe { LoadLibraryW(dll_name.as_ptr()) };
        if module.is_null() {
            return None;
        }
        unsafe {
            type Open16 = unsafe extern "C" fn(*const u16, *mut *mut c_void) -> i32;
            type Prepare16V2 = unsafe extern "C" fn(
                *mut c_void,
                *const u16,
                i32,
                *mut *mut c_void,
                *mut *const u16,
            ) -> i32;
            type Step = unsafe extern "C" fn(*mut c_void) -> i32;
            type Finalize = unsafe extern "C" fn(*mut c_void) -> i32;
            type Changes = unsafe extern "C" fn(*mut c_void) -> i32;
            type CloseV2 = unsafe extern "C" fn(*mut c_void) -> i32;
            type BusyTimeout = unsafe extern "C" fn(*mut c_void, i32) -> i32;

            macro_rules! load_sym {
                ($name:literal, $ty:ty) => {
                    match GetProcAddress(module, concat!($name, "\0").as_ptr()) {
                        Some(p) => {
                            std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(p)
                        }
                        None => return None,
                    }
                };
            }

            Some(WinSqliteApi {
                open16: load_sym!("sqlite3_open16", Open16),
                prepare: load_sym!("sqlite3_prepare16_v2", Prepare16V2),
                step: load_sym!("sqlite3_step", Step),
                finalize: load_sym!("sqlite3_finalize", Finalize),
                changes: load_sym!("sqlite3_changes", Changes),
                close: load_sym!("sqlite3_close_v2", CloseV2),
                busy: load_sym!("sqlite3_busy_timeout", BusyTimeout),
            })
        }
    })
    .as_ref()
}

/// Tente de nettoyer sélectivement une base SQLite de cookies si `domains_to_keep` est non vide.
/// Retourne `(handled, count, bytes_freed)`.
#[cfg(windows)]
fn try_clean_protected_cookies(
    path: &str,
    path_lower: &str,
    domains_to_keep: &[String],
) -> (bool, usize, u64) {
    use crate::win_utils::to_wide_null;
    use std::ffi::c_void;
    use std::ptr::null_mut;

    if domains_to_keep.is_empty() {
        return (false, 0, 0);
    }
    let file_name = path_lower
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(path_lower);
    if !file_name.starts_with("cookies") && !file_name.starts_with("device bound sessions") {
        return (false, 0, 0);
    }
    let is_firefox = file_name == "cookies.sqlite" || file_name.starts_with("cookies.sqlite-");
    let is_chromium = !is_firefox
        && (path_lower.contains("\\user data\\") || path_lower.contains("\\opera software\\"));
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

    let Some(api) = win_sqlite_api() else {
        return (true, 0, 0);
    };

    unsafe {
        let before = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        let path_w = to_wide_null(path);
        let mut db: *mut c_void = null_mut();
        if (api.open16)(path_w.as_ptr(), &mut db) != 0 || db.is_null() {
            if !db.is_null() {
                (api.close)(db);
            }
            return (true, 0, 0);
        }
        (api.busy)(db, 250);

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
        if (api.prepare)(db, sql_w.as_ptr(), -1, &mut stmt, null_mut()) == 0 && !stmt.is_null() {
            let mut rc = (api.step)(stmt);
            while rc == 100 {
                rc = (api.step)(stmt);
            }
            if rc == 101 {
                removed = (api.changes)(db).max(0) as usize;
            }
            (api.finalize)(stmt);
        }
        let vac_w = to_wide_null("VACUUM");
        let mut vac_stmt: *mut c_void = null_mut();
        if (api.prepare)(db, vac_w.as_ptr(), -1, &mut vac_stmt, null_mut()) == 0
            && !vac_stmt.is_null()
        {
            let _ = (api.step)(vac_stmt);
            (api.finalize)(vac_stmt);
        }
        (api.close)(db);
        let after = fs::metadata(path).map(|m| m.len()).unwrap_or(before);
        (true, removed, before.saturating_sub(after))
    }
}

#[cfg(not(windows))]
fn try_clean_protected_cookies(
    _path: &str,
    _path_lower: &str,
    _domains_to_keep: &[String],
) -> (bool, usize, u64) {
    (false, 0, 0)
}

#[cfg(windows)]
fn enumerate_dir_files(
    root: &str,
    patterns: &[String],
    exclusions: &[FileExclusionRule],
    recurse: bool,
    seen: &mut HashSet<String>,
    out: &mut Vec<(String, u64)>,
    cancel: &AtomicBool,
) {
    use std::ffi::c_void;
    use std::ptr::null;
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        FindClose, FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExW, FindNextFileW,
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FIND_FIRST_EX_LARGE_FETCH,
        WIN32_FIND_DATAW,
    };

    if cancel.load(Ordering::Relaxed) {
        return;
    }
    let root_norm = if root.contains('/') {
        Cow::Owned(root.replace('/', "\\"))
    } else {
        Cow::Borrowed(root)
    };
    let root_trimmed = root_norm.trim_end_matches('\\');
    if root_trimmed.is_empty() {
        return;
    }
    let root_lower = if root_trimmed.len() == 2 && root_trimmed.as_bytes()[1] == b':' {
        format!("{}\\", root_trimmed.to_ascii_lowercase())
    } else {
        root_trimmed.to_ascii_lowercase()
    };
    if is_branch_excluded_lower(&root_lower, exclusions) {
        return;
    }

    let search_pattern = format!("{root_trimmed}\\*");
    let wide_pattern = to_win32_wide_path(&search_pattern);
    let mut find_data: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
    let handle = unsafe {
        FindFirstFileExW(
            wide_pattern.as_ptr(),
            FindExInfoBasic,
            (&mut find_data as *mut WIN32_FIND_DATAW).cast::<c_void>(),
            FindExSearchNameMatch,
            null(),
            FIND_FIRST_EX_LARGE_FETCH,
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return;
    }

    let mut subdirs: Vec<String> = Vec::new();
    let base_prefix = format!("{root_trimmed}\\");

    loop {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let attrs = find_data.dwFileAttributes;
        let name_slice = &find_data.cFileName;
        let name_len = name_slice
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(name_slice.len());
        let name_units = &name_slice[..name_len];

        let is_dot = name_len == 1 && name_units[0] == b'.' as u16;
        let is_dotdot = name_len == 2
            && name_units[0] == b'.' as u16
            && name_units[1] == b'.' as u16;

        if !is_dot && !is_dotdot && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0 {
            if (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                if recurse {
                    let name = String::from_utf16_lossy(name_units);
                    let mut full_path = String::with_capacity(base_prefix.len() + name.len());
                    full_path.push_str(&base_prefix);
                    full_path.push_str(&name);
                    subdirs.push(full_path);
                }
            } else {
                let name = String::from_utf16_lossy(name_units);
                if patterns.iter().any(|pat| wildcard_match(pat, &name)) {
                    let mut full_path = String::with_capacity(base_prefix.len() + name.len());
                    full_path.push_str(&base_prefix);
                    full_path.push_str(&name);
                    let path_lower = full_path.to_ascii_lowercase();
                    if !is_protected_path_lower(&path_lower)
                        && !is_file_excluded_lower(&path_lower, &name, exclusions)
                        && seen.insert(path_lower)
                        && is_file_deletable(&full_path)
                    {
                        let size = ((find_data.nFileSizeHigh as u64) << 32)
                            | (find_data.nFileSizeLow as u64);
                        out.push((full_path, size));
                    }
                }
            }
        }

        if unsafe { FindNextFileW(handle, &mut find_data) } == 0 {
            break;
        }
    }

    unsafe {
        FindClose(handle);
    }

    for sub in subdirs {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        enumerate_dir_files(&sub, patterns, exclusions, true, seen, out, cancel);
    }
}

#[cfg(not(windows))]
fn enumerate_dir_files(
    root: &str,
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
    let root_lower = normalize_path_lower(root);
    if is_branch_excluded_lower(&root_lower, exclusions) {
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
                subdirs.push(path.to_string_lossy().into_owned());
            }
            continue;
        }
        let file_name = item.file_name().to_string_lossy().into_owned();
        if !patterns.iter().any(|pat| wildcard_match(pat, &file_name)) {
            continue;
        }
        let path_str = path.to_string_lossy().into_owned();
        let path_lower = normalize_path_lower(&path_str);
        if is_protected_path_lower(&path_lower)
            || is_file_excluded_lower(&path_lower, &file_name, exclusions)
        {
            continue;
        }
        if !seen.insert(path_lower) {
            continue;
        }
        if let Ok(meta) = fs::metadata(&path) {
            if meta.is_file() {
                out.push((path_str, meta.len()));
            }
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
    let expander = PathExpander::new();
    analyze_entry_with_expander(entry, global_exclusions, cancel, &expander)
}

fn analyze_entry_with_expander(
    entry: &CleanerEntry,
    global_exclusions: &[String],
    cancel: &AtomicBool,
    expander: &PathExpander,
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

    let file_exclusions = build_file_exclusions(entry, global_exclusions, expander);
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
                &resolved,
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

/// Phase 1 (lecture seule, parallèle) : analyse plusieurs entrées en partageant un seul `PathExpander`.
/// Les handlers COM (`volume_cache`) sont isolés sur un unique thread dédié.
pub fn analyze_entries_parallel<F>(
    entries: &[CleanerEntry],
    global_exclusions: &[String],
    cancel: &AtomicBool,
    on_progress: F,
) -> Vec<(String, ScanResult)>
where
    F: Fn(usize, usize, &str) + Sync,
{
    let total = entries.len();
    if total == 0 {
        return Vec::new();
    }

    let expander = PathExpander::new();
    let mut volume_indices = Vec::new();
    let mut regular_indices = Vec::new();
    for (idx, entry) in entries.iter().enumerate() {
        if entry.volume_cache.is_some() {
            volume_indices.push(idx);
        } else {
            regular_indices.push(idx);
        }
    }

    let completed = AtomicUsize::new(0);
    let next_regular = AtomicUsize::new(0);
    let results: Mutex<Vec<(usize, String, ScanResult)>> = Mutex::new(Vec::with_capacity(total));
    let max_workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 8);
    let worker_count = regular_indices.len().min(max_workers);

    std::thread::scope(|scope| {
        if !volume_indices.is_empty() {
            let vol_idx = &volume_indices;
            let exp = &expander;
            let res = &results;
            let comp = &completed;
            let prog = &on_progress;
            scope.spawn(move || {
                for &idx in vol_idx {
                    if cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    let entry = &entries[idx];
                    let scan = analyze_entry_with_expander(entry, global_exclusions, cancel, exp);
                    let done = comp.fetch_add(1, Ordering::Relaxed) + 1;
                    prog(done, total, &entry.name);
                    if let Ok(mut guard) = res.lock() {
                        guard.push((idx, entry.name.to_ascii_lowercase(), scan));
                    }
                }
            });
        }

        for _ in 0..worker_count {
            let reg_idx = &regular_indices;
            let exp = &expander;
            let res = &results;
            let comp = &completed;
            let next = &next_regular;
            let prog = &on_progress;
            scope.spawn(move || loop {
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                let pos = next.fetch_add(1, Ordering::Relaxed);
                let Some(&idx) = reg_idx.get(pos) else {
                    break;
                };
                let entry = &entries[idx];
                let scan = analyze_entry_with_expander(entry, global_exclusions, cancel, exp);
                let done = comp.fetch_add(1, Ordering::Relaxed) + 1;
                prog(done, total, &entry.name);
                if let Ok(mut guard) = res.lock() {
                    guard.push((idx, entry.name.to_ascii_lowercase(), scan));
                }
            });
        }
    });

    let mut out = results.into_inner().unwrap_or_default();
    out.sort_unstable_by_key(|(idx, _, _)| *idx);
    out.into_iter().map(|(_, key, scan)| (key, scan)).collect()
}

/// Phase 2 (suppression) : exécute le nettoyage à partir d'un `ScanResult`.
pub fn clean_entry(
    scan: &ScanResult,
    entry: &CleanerEntry,
    global_exclusions: &[String],
    cookie_domains_to_keep: &[String],
    cancel: &AtomicBool,
) -> CleanOutcome {
    let expander = PathExpander::new();
    let (outcome, touched_recycle_bin) = clean_entry_internal(
        scan,
        entry,
        global_exclusions,
        cookie_domains_to_keep,
        cancel,
        &expander,
    );
    if touched_recycle_bin {
        refresh_recycle_bin_icon();
    }
    outcome
}

fn clean_entry_internal(
    scan: &ScanResult,
    entry: &CleanerEntry,
    global_exclusions: &[String],
    cookie_domains_to_keep: &[String],
    cancel: &AtomicBool,
    expander: &PathExpander,
) -> (CleanOutcome, bool) {
    if let Some(ref handler) = scan.volume_cache {
        let freed = winsys::clean_volume_cache(handler, cancel);
        return (
            CleanOutcome {
                files_deleted: usize::from(freed > 0),
                registry_deleted: 0,
                bytes_freed: freed,
            },
            false,
        );
    }

    let file_exclusions = build_file_exclusions(entry, global_exclusions, expander);
    let reg_exclusions = build_reg_exclusions(entry, global_exclusions);

    let mut outcome = CleanOutcome::default();
    let mut touched_recycle_bin = false;

    for (file_path, known_size) in &scan.files_to_delete {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let path_lower = normalize_path_lower(file_path);
        let file_name = file_path.rsplit(['\\', '/']).next().unwrap_or(file_path);
        if is_protected_path_lower(&path_lower)
            || is_file_excluded_lower(&path_lower, file_name, &file_exclusions)
        {
            continue;
        }
        let (handled, cookies_removed, cookie_bytes) =
            try_clean_protected_cookies(file_path, &path_lower, cookie_domains_to_keep);
        if handled {
            outcome.files_deleted += cookies_removed;
            outcome.bytes_freed += cookie_bytes;
            continue;
        }
        if let Ok(freed) = clear_readonly_and_delete(file_path, Some(*known_size)) {
            outcome.files_deleted += 1;
            outcome.bytes_freed += freed;
            if path_lower.contains(r"\$recycle.bin\") {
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

    (outcome, touched_recycle_bin)
}

/// Phase 2 (suppression, parallèle) : exécute le nettoyage sur plusieurs entrées.
/// Les handlers COM (`volume_cache`) sont exécutés séquentiellement sur un unique thread dédié,
/// tandis que les règles fichiers/registre s'exécutent en parallèle en partageant un `PathExpander`.
/// Retourne `(CleanOutcome agrégé, noms d'entrées nettoyées en minuscules)`.
pub fn clean_entries_parallel<F>(
    targets: &[(CleanerEntry, Option<ScanResult>)],
    global_exclusions: &[String],
    cookie_domains_to_keep: &[String],
    cancel: &AtomicBool,
    on_progress: F,
) -> (CleanOutcome, Vec<String>)
where
    F: Fn(usize, usize, &str) + Sync,
{
    let total = targets.len();
    if total == 0 {
        return (CleanOutcome::default(), Vec::new());
    }

    let expander = PathExpander::new();
    let mut volume_indices = Vec::new();
    let mut regular_indices = Vec::new();
    for (idx, (entry, existing_scan)) in targets.iter().enumerate() {
        let is_volume = entry.volume_cache.is_some()
            || existing_scan
                .as_ref()
                .is_some_and(|s| s.volume_cache.is_some());
        if is_volume {
            volume_indices.push(idx);
        } else {
            regular_indices.push(idx);
        }
    }

    let completed = AtomicUsize::new(0);
    let next_regular = AtomicUsize::new(0);
    let any_touched_recycle_bin = AtomicBool::new(false);
    let results: Mutex<Vec<(usize, CleanOutcome, Option<String>)>> =
        Mutex::new(Vec::with_capacity(total));
    let max_workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 8);
    let worker_count = regular_indices.len().min(max_workers);

    let process_one = |idx: usize| {
        let (entry, existing_scan) = &targets[idx];
        let done = completed.fetch_add(1, Ordering::Relaxed) + 1;
        on_progress(done, total, &entry.name);

        let owned_scan;
        let scan_ref = match existing_scan {
            Some(sr) => sr,
            None => {
                owned_scan =
                    analyze_entry_with_expander(entry, global_exclusions, cancel, &expander);
                &owned_scan
            }
        };
        if cancel.load(Ordering::Relaxed) {
            return;
        }
        if scan_ref.total_bytes == 0 && scan_ref.item_count() == 0 {
            return;
        }
        let (outcome, touched_bin) = clean_entry_internal(
            scan_ref,
            entry,
            global_exclusions,
            cookie_domains_to_keep,
            cancel,
            &expander,
        );
        if touched_bin {
            any_touched_recycle_bin.store(true, Ordering::Relaxed);
        }
        if let Ok(mut guard) = results.lock() {
            guard.push((idx, outcome, Some(entry.name.to_ascii_lowercase())));
        }
    };

    std::thread::scope(|scope| {
        if !volume_indices.is_empty() {
            let vol_idx = &volume_indices;
            scope.spawn(move || {
                for &idx in vol_idx {
                    if cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    process_one(idx);
                }
            });
        }

        for _ in 0..worker_count {
            let reg_idx = &regular_indices;
            let next = &next_regular;
            scope.spawn(move || loop {
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                let pos = next.fetch_add(1, Ordering::Relaxed);
                let Some(&idx) = reg_idx.get(pos) else {
                    break;
                };
                process_one(idx);
            });
        }
    });

    if any_touched_recycle_bin.load(Ordering::Relaxed) {
        refresh_recycle_bin_icon();
    }

    let mut entries_done = results.into_inner().unwrap_or_default();
    entries_done.sort_unstable_by_key(|(idx, _, _)| *idx);

    let mut total_outcome = CleanOutcome::default();
    let mut cleaned_names = Vec::with_capacity(entries_done.len());
    for (_, o, name_opt) in entries_done {
        total_outcome.files_deleted += o.files_deleted;
        total_outcome.registry_deleted += o.registry_deleted;
        total_outcome.bytes_freed = total_outcome.bytes_freed.saturating_add(o.bytes_freed);
        if let Some(name) = name_opt {
            cleaned_names.push(name);
        }
    }

    (total_outcome, cleaned_names)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk_cleaner::parser::FileKeyEntry;

    #[test]
    fn expands_env_variables_and_handles_drive_root() {
        let exp = PathExpander::new();
        assert!(exp.expand_variables("%SystemDrive%").ends_with('\\'));
        let temp = exp.expand_variables("%Temp%");
        assert!(!temp.is_empty());
        assert!(!temp.contains("%Temp%"));
    }

    #[test]
    fn path_expander_single_pass_handles_fast_path_case_and_unknowns() {
        let exp = PathExpander::new();
        assert_eq!(exp.expand_variables(r"C:\Static\Path"), r"C:\Static\Path");
        assert_eq!(exp.expand_variables("C:"), r"C:\");
        let lower = exp.expand_variables(r"%temp%\sub");
        let upper = exp.expand_variables(r"%TEMP%\sub");
        assert_eq!(lower, upper);
        assert!(lower.ends_with(r"\sub"));
        assert_eq!(
            exp.expand_variables(r"%DFW_UNKNOWN_VAR_XYZ%\file"),
            r"%DFW_UNKNOWN_VAR_XYZ%\file"
        );
        let chained = exp.expand_variables(r"%DFW_NOPE%\%TEMP%");
        assert!(chained.starts_with(r"%DFW_NOPE%\"));
        assert!(!chained.contains("%TEMP%"));
    }

    #[test]
    fn parallel_analyze_and_clean_aggregate_results_and_respect_safety() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "dfw_optimizer_parallel_disk_test_{}_{nanos}",
            std::process::id()
        ));
        let dir_a = root.join("alpha");
        let dir_b = root.join("beta");
        let ext_dir = root.join("beta").join("IndexedDB").join("chrome-extension_xyz");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        fs::create_dir_all(&ext_dir).unwrap();

        let a_file = dir_a.join("a.tmp");
        let b_file = dir_b.join("b.log");
        let b_keep = dir_b.join("keep.log");
        let ext_file = ext_dir.join("safe.db");
        fs::write(&a_file, vec![1u8; 300]).unwrap();
        fs::write(&b_file, vec![2u8; 700]).unwrap();
        fs::write(&b_keep, vec![3u8; 50]).unwrap();
        fs::write(&ext_file, vec![4u8; 90]).unwrap();

        let entry_a = CleanerEntry {
            name: "Alpha Cache".to_string(),
            section: Some("Applications".to_string()),
            lang_sec_ref: Some(3021),
            detect_keys: Vec::new(),
            detect_files: vec![dir_a.to_string_lossy().into_owned()],
            special_detect: None,
            file_keys: vec![FileKeyEntry {
                path: dir_a.to_string_lossy().into_owned(),
                pattern: "*.tmp".to_string(),
                flag: FileKeyFlag::None,
            }],
            reg_keys: Vec::new(),
            exclude_keys: Vec::new(),
            warning: None,
            default_checked: true,
            volume_cache: None,
            source_label: "test".to_string(),
            is_custom: true,
        };
        let entry_b = CleanerEntry {
            name: "Beta Logs".to_string(),
            section: Some("Applications".to_string()),
            lang_sec_ref: Some(3021),
            detect_keys: Vec::new(),
            detect_files: vec![dir_b.to_string_lossy().into_owned()],
            special_detect: None,
            file_keys: vec![FileKeyEntry {
                path: dir_b.to_string_lossy().into_owned(),
                pattern: "*.*".to_string(),
                flag: FileKeyFlag::Recurse,
            }],
            reg_keys: Vec::new(),
            exclude_keys: vec![ExcludeKeyEntry::parse(&format!(
                "FILE|{}|keep.log",
                dir_b.to_string_lossy()
            ))],
            warning: None,
            default_checked: true,
            volume_cache: None,
            source_label: "test".to_string(),
            is_custom: true,
        };

        let entries = vec![entry_a.clone(), entry_b.clone()];
        let cancel = AtomicBool::new(false);
        let scan_ticks = AtomicUsize::new(0);
        let scans = analyze_entries_parallel(&entries, &[], &cancel, |_done, total, _name| {
            assert_eq!(total, 2);
            scan_ticks.fetch_add(1, Ordering::Relaxed);
        });
        assert_eq!(scan_ticks.load(Ordering::Relaxed), 2);
        assert_eq!(scans.len(), 2);
        assert_eq!(scans[0].0, "alpha cache");
        assert_eq!(scans[0].1.total_bytes, 300);
        assert_eq!(scans[1].0, "beta logs");
        assert_eq!(scans[1].1.total_bytes, 700);

        let targets = vec![
            (entry_a, Some(scans[0].1.clone())),
            (entry_b, Some(scans[1].1.clone())),
        ];
        let clean_ticks = AtomicUsize::new(0);
        let (outcome, cleaned_names) =
            clean_entries_parallel(&targets, &[], &[], &cancel, |_done, total, _name| {
                assert_eq!(total, 2);
                clean_ticks.fetch_add(1, Ordering::Relaxed);
            });
        assert_eq!(clean_ticks.load(Ordering::Relaxed), 2);
        assert_eq!(outcome.files_deleted, 2);
        assert_eq!(outcome.bytes_freed, 1000);
        assert_eq!(cleaned_names, vec!["alpha cache", "beta logs"]);
        assert!(!a_file.exists());
        assert!(!b_file.exists());
        assert!(b_keep.exists());
        assert!(ext_file.exists());

        let _ = fs::remove_dir_all(&root);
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
