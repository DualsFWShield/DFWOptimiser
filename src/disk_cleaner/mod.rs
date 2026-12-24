//! Nettoyeur disque 100 % Rust (portage ultra-léger de FluentCleaner).
//!
//! Charge `Winapp2.ini` (4 126 règles) depuis `rules/` si présent, sinon utilise la base
//! intégrée compacte `builtin_core.ini`. Supporte également `Winsys.ini` / `Winsys2.ini`
//! (handlers COM Windows Disk Cleanup `IEmptyVolumeCache` / `IEmptyVolumeCache2`).

pub mod describe;
pub mod engine;
pub mod parser;
pub mod winsys;

pub use describe::{describe_entry, EntryDescription};
pub use engine::{analyze_entry, clean_entry, CleanOutcome, DetectionService, PathExpander, ScanResult};
pub use parser::{parse_winapp2, resolve_category, CleanerEntry};

use crate::cli;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

const EMBEDDED_CORE_INI: &str = include_str!("../../rules/builtin_core.ini");
const EMBEDDED_WINSYS_INI: &str = include_str!("../../rules/Winsys.ini");
const EMBEDDED_WINSYS2_INI: &str = include_str!("../../rules/Winsys2.ini");

/// Configuration persistée du nettoyeur disque dans `config.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskCleanerConfig {
    /// Dossier optionnel contenant `Winapp2.ini`, `Winsys.ini`, `Winsys2.ini` ou `Custom/`.
    #[serde(default)]
    pub database_dir: Option<String>,
    /// Entrées explicitement activées (même si `Default=False`).
    #[serde(default)]
    pub enabled_entries: Vec<String>,
    /// Entrées explicitement désactivées (même si `Default=True`).
    #[serde(default)]
    pub disabled_entries: Vec<String>,
    /// Exclusions globales au format Winapp2 (`FILE|...`, `PATH|...`, `REG|...`).
    #[serde(default)]
    pub global_exclusions: Vec<String>,
    /// Domaines cookies protégés (nettoyage sélectif via `winsqlite3.dll`).
    #[serde(default)]
    pub cookie_domains_to_keep: Vec<String>,
}

impl DiskCleanerConfig {
    /// Détermine si une règle est sélectionnée (défaut strictement sûr + overrides utilisateur).
    pub fn is_selected(&self, entry: &CleanerEntry) -> bool {
        let key = entry.name.to_ascii_lowercase();
        if self
            .disabled_entries
            .iter()
            .any(|s| s.eq_ignore_ascii_case(&key))
        {
            return false;
        }
        if self
            .enabled_entries
            .iter()
            .any(|s| s.eq_ignore_ascii_case(&key))
        {
            return true;
        }
        describe_entry(entry).safe_default
    }

    /// Bascule l'état sélectionné d'une règle.
    pub fn toggle_entry(&mut self, entry: &CleanerEntry) -> bool {
        let next = !self.is_selected(entry);
        self.set_entry_selected(entry, next);
        next
    }

    /// Force l'état sélectionné d'une règle de manière propre et sans doublons.
    pub fn set_entry_selected(&mut self, entry: &CleanerEntry, selected: bool) {
        let default_on = describe_entry(entry).safe_default;
        self.enabled_entries
            .retain(|s| !s.eq_ignore_ascii_case(&entry.name));
        self.disabled_entries
            .retain(|s| !s.eq_ignore_ascii_case(&entry.name));
        if selected && !default_on {
            self.enabled_entries.push(entry.name.clone());
        } else if !selected && default_on {
            self.disabled_entries.push(entry.name.clone());
        }
    }

    /// Réinitialise vers les défauts strictement sûrs.
    pub fn reset_to_defaults(&mut self) {
        self.enabled_entries.clear();
        self.disabled_entries.clear();
    }
}

/// Résultat du chargement et de la détection des bases de règles.
#[derive(Debug, Clone)]
pub struct LoadedDatabase {
    pub entries: Vec<CleanerEntry>,
    pub source_summary: String,
    pub total_rules_parsed: usize,
}

fn candidate_dirs(config: &DiskCleanerConfig) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(ref custom_dir) = config.database_dir {
        let trimmed = custom_dir.trim();
        if !trimmed.is_empty() {
            dirs.push(PathBuf::from(trimmed));
        }
    }
    let exe_dir = cli::exe_dir();
    dirs.push(exe_dir.join("rules"));
    dirs.push(exe_dir);
    if let Ok(cwd) = std::env::current_dir() {
        dirs.push(cwd.join("rules"));
        dirs.push(cwd);
    }
    dirs
}

fn read_first_existing(dirs: &[PathBuf], file_name: &str) -> Option<(PathBuf, String)> {
    for dir in dirs {
        let candidate = dir.join(file_name);
        if candidate.is_file() {
            if let Ok(text) = fs::read_to_string(&candidate) {
                return Some((candidate, text));
            }
        }
    }
    None
}

/// Charge les bases Winapp2 / Winsys / Winsys2 / Custom et retourne uniquement les entrées installées,
/// triées par `(ordre catégorie, catégorie, nom)`.
pub fn load_installed_entries(config: &DiskCleanerConfig, elevated: bool) -> LoadedDatabase {
    let dirs = candidate_dirs(config);
    let mut raw_entries: Vec<CleanerEntry> = Vec::new();
    let mut sources: Vec<String> = Vec::new();

    // 1. Winapp2.ini externe ou base intégrée compacte
    if let Some((_path, content)) = read_first_existing(&dirs, "Winapp2.ini") {
        let parsed = parse_winapp2(&content, "Winapp2.ini", false);
        sources.push(format!("Winapp2.ini ({})", parsed.len()));
        raw_entries.extend(parsed);
    } else {
        let parsed = parse_winapp2(EMBEDDED_CORE_INI, "Intégré", false);
        sources.push(format!("Intégré ({})", parsed.len()));
        raw_entries.extend(parsed);
    }

    // 2. Winsys.ini (uniquement en mode Administrateur)
    if elevated {
        let content = read_first_existing(&dirs, "Winsys.ini")
            .map(|(_, text)| text)
            .unwrap_or_else(|| EMBEDDED_WINSYS_INI.to_string());
        let parsed = parse_winapp2(&content, "Winsys.ini", false);
        sources.push(format!("Winsys.ini ({})", parsed.len()));
        raw_entries.extend(parsed);
    }

    // 3. Winsys2.ini (fonctionne même sans Administrateur)
    let ws2_content = read_first_existing(&dirs, "Winsys2.ini")
        .map(|(_, text)| text)
        .unwrap_or_else(|| EMBEDDED_WINSYS2_INI.to_string());
    let ws2_parsed = parse_winapp2(&ws2_content, "Winsys2.ini", false);
    sources.push(format!("Winsys2.ini ({})", ws2_parsed.len()));
    raw_entries.extend(ws2_parsed);

    // 4. Règles personnalisées Custom/*.ini
    for dir in &dirs {
        let custom_dir = dir.join("Custom");
        if let Ok(read_dir) = fs::read_dir(&custom_dir) {
            for item in read_dir.flatten() {
                let path = item.path();
                let is_ini = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.eq_ignore_ascii_case("ini"))
                    .unwrap_or(false);
                if is_ini && path.is_file() {
                    if let Ok(content) = fs::read_to_string(&path) {
                        let label = path
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_else(|| "Custom.ini".to_string());
                        raw_entries.extend(parse_winapp2(&content, &label, true));
                    }
                }
            }
            break;
        }
    }

    let total_rules_parsed = raw_entries.len();
    let mut detector = DetectionService::new();
    let mut seen_names = HashSet::new();
    let mut installed = Vec::new();

    for entry in raw_entries {
        if !detector.is_installed(&entry) {
            continue;
        }
        let key = entry.name.to_ascii_lowercase();
        if !seen_names.insert(key) {
            continue;
        }
        installed.push(entry);
    }

    installed.sort_by(|a, b| {
        let (ca, oa) = resolve_category(a);
        let (cb, ob) = resolve_category(b);
        oa.cmp(&ob)
            .then_with(|| ca.to_ascii_lowercase().cmp(&cb.to_ascii_lowercase()))
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
    });

    LoadedDatabase {
        entries: installed,
        source_summary: sources.join(" · "),
        total_rules_parsed,
    }
}

/// Formate une taille en octets de façon concise en français (`o`, `Ko`, `Mo`, `Go`).
pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if bytes < 1024 {
        format!("{bytes} o")
    } else if b < MB {
        format!("{:.1} Ko", b / KB)
    } else if b < GB {
        format!("{:.1} Mo", b / MB)
    } else {
        format!("{:.2} Go", b / GB)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_byte_sizes_in_french() {
        assert_eq!(format_bytes(512), "512 o");
        assert_eq!(format_bytes(2048), "2.0 Ko");
        assert_eq!(format_bytes(5 * 1024 * 1024), "5.0 Mo");
        assert_eq!(format_bytes(2 * 1024 * 1024 * 1024), "2.00 Go");
    }

    #[test]
    fn selection_overrides_respect_defaults_and_reset() {
        let mut cfg = DiskCleanerConfig::default();
        let entry_default_on = parse_winapp2(
            "[OnEntry *]\nDetect=HKLM\\SOFTWARE\nFileKey1=%Temp%|*.tmp\n",
            "test",
            false,
        )
        .remove(0);
        let entry_default_off = parse_winapp2(
            "[OffEntry *]\nDetect=HKLM\\SOFTWARE\nDefault=False\nFileKey1=%Temp%|*.tmp\n",
            "test",
            false,
        )
        .remove(0);

        assert!(cfg.is_selected(&entry_default_on));
        assert!(!cfg.is_selected(&entry_default_off));

        assert!(!cfg.toggle_entry(&entry_default_on));
        assert!(!cfg.is_selected(&entry_default_on));
        assert!(cfg.toggle_entry(&entry_default_off));
        assert!(cfg.is_selected(&entry_default_off));

        cfg.reset_to_defaults();
        assert!(cfg.is_selected(&entry_default_on));
        assert!(!cfg.is_selected(&entry_default_off));
    }

    #[test]
    fn embedded_core_and_winsys_inis_parse_cleanly() {
        let core = parse_winapp2(EMBEDDED_CORE_INI, "Intégré", false);
        let ws = parse_winapp2(EMBEDDED_WINSYS_INI, "Winsys.ini", false);
        let ws2 = parse_winapp2(EMBEDDED_WINSYS2_INI, "Winsys2.ini", false);
        assert!(core.len() >= 10);
        assert!(ws.len() >= 10);
        assert!(ws2.len() >= 8);
    }
}
