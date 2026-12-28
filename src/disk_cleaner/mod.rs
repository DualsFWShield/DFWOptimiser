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
pub use engine::{
    analyze_entries_parallel, analyze_entry, clean_entries_parallel, clean_entry, CleanOutcome,
    DetectionService, PathExpander, ScanResult,
};
pub use parser::{parse_winapp2, resolve_category, CleanerEntry};

use crate::cli;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

const EMBEDDED_CORE_INI: &str = include_str!("../../rules/builtin_core.ini");
const EMBEDDED_WINSYS_INI: &str = include_str!("../../rules/Winsys.ini");
const EMBEDDED_WINSYS2_INI: &str = include_str!("../../rules/Winsys2.ini");

/// Préréglages de sélection des règles du nettoyeur disque, du plus prudent au plus large.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskCleanPreset {
    /// Défauts intégrés (règles strictement sûres de Winapp2 / description).
    Default,
    /// Le plus strict : temporaires, journaux et rapports de crash, sans aucun cache.
    Safe,
    /// Défaut + cookies/sessions/identifiants (peut nécessiter de se reconnecter).
    LogoffRisk,
    /// Tout sauf les règles avec avertissement explicite, volumes Windows et anti-cheat.
    Aggressive,
    /// Toutes les règles, y compris celles avec avertissement.
    All,
}

impl DiskCleanPreset {
    pub fn all() -> [Self; 5] {
        [
            Self::Default,
            Self::Safe,
            Self::LogoffRisk,
            Self::Aggressive,
            Self::All,
        ]
    }

    pub fn label(self, lang: crate::i18n::Lang) -> &'static str {
        use crate::i18n::tr;
        match self {
            Self::Default => tr(lang, "Défaut", "Default"),
            Self::Safe => "Safe",
            Self::LogoffRisk => "Logoff risk",
            Self::Aggressive => tr(lang, "Agressif", "Aggressive"),
            Self::All => tr(lang, "Tout", "All"),
        }
    }

    pub fn label_fr(self) -> &'static str {
        self.label(crate::i18n::Lang::Fr)
    }

    pub fn hint(self, lang: crate::i18n::Lang) -> &'static str {
        use crate::i18n::tr;
        match self {
            Self::Default => tr(
                lang,
                "Défauts recommandés : temporaires, journaux, crashs et caches sans risque.",
                "Recommended defaults: safe temp files, logs, crash dumps, and pure caches.",
            ),
            Self::Safe => tr(
                lang,
                "Le plus strict : uniquement temporaires, journaux et rapports de crash.",
                "Strictest preset: temporary files, logs, and crash reports only.",
            ),
            Self::LogoffRisk => tr(
                lang,
                "Défaut + cookies, sessions et identifiants (peut déconnecter des sites/apps).",
                "Default plus cookies, sessions, and logins (may sign you out).",
            ),
            Self::Aggressive => tr(
                lang,
                "Tout sauf les règles à risque, volumes Windows et anti-cheat.",
                "Everything except warned rules, Windows volume caches, and anti-cheat.",
            ),
            Self::All => tr(
                lang,
                "Toutes les règles, y compris celles avec avertissement.",
                "All rules, including entries with warnings.",
            ),
        }
    }

    pub fn hint_fr(self) -> &'static str {
        self.hint(crate::i18n::Lang::Fr)
    }
}

fn is_logoff_risk_entry(entry: &CleanerEntry, desc: &EntryDescription) -> bool {
    if desc
        .caution_reason
        .as_deref()
        .is_some_and(|c| c.to_ascii_lowercase().contains("déconnecter"))
    {
        return true;
    }
    // Règles décochées par défaut (donc avec un autre motif de prudence prioritaire)
    // qui ciblent malgré tout cookies, sessions ou identifiants.
    let name_low = entry.name.to_ascii_lowercase();
    if ["cookie", "password", "credential", "autofill", "login", "session"]
        .iter()
        .any(|needle| name_low.contains(needle))
    {
        return true;
    }
    entry.file_keys.iter().any(|fk| {
        let path_low = fk.path.to_ascii_lowercase();
        path_low.contains("\\cookies")
            || path_low.contains("login data")
            || path_low.contains("\\sessions")
            || path_low.contains("sessionstore")
    })
}

fn is_anticheat_entry(entry: &CleanerEntry) -> bool {
    const MARKERS: [&str; 6] = [
        "vanguard",
        "easyanticheat",
        "battleye",
        "faceit",
        "ricochet",
        "gameguard",
    ];
    let name_low = entry.name.to_ascii_lowercase();
    if MARKERS.iter().any(|n| name_low.contains(n)) {
        return true;
    }
    entry.file_keys.iter().any(|fk| {
        let path_low = fk.path.to_ascii_lowercase();
        MARKERS.iter().any(|n| path_low.contains(n))
    })
}

fn preset_selects_with_desc(
    entry: &CleanerEntry,
    desc: &EntryDescription,
    preset: DiskCleanPreset,
) -> bool {
    match preset {
        DiskCleanPreset::Safe => {
            if !desc.safe_default {
                return false;
            }
            let mut combined = entry.name.to_ascii_lowercase();
            combined.push(' ');
            combined.push_str(&desc.summary_fr.to_ascii_lowercase());
            for target in &desc.target_preview {
                combined.push(' ');
                combined.push_str(&target.to_ascii_lowercase());
            }
            !(combined.contains("cache")
                || combined.contains("cookie")
                || combined.contains("historique")
                || combined.contains("shader"))
        }
        DiskCleanPreset::Default => desc.safe_default,
        DiskCleanPreset::LogoffRisk => {
            desc.safe_default || is_logoff_risk_entry(entry, desc)
        }
        DiskCleanPreset::Aggressive => {
            entry.warning.is_none()
                && entry.volume_cache.is_none()
                && !is_anticheat_entry(entry)
        }
        DiskCleanPreset::All => true,
    }
}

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
        if self
            .disabled_entries
            .iter()
            .any(|s| s.eq_ignore_ascii_case(&entry.name))
        {
            return false;
        }
        if self
            .enabled_entries
            .iter()
            .any(|s| s.eq_ignore_ascii_case(&entry.name))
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

    /// Retourne le préréglage dont la sélection correspond exactement à la configuration actuelle.
    pub fn active_preset(&self, entries: &[CleanerEntry]) -> Option<DiskCleanPreset> {
        if entries.is_empty() {
            return None;
        }
        let presets = DiskCleanPreset::all();
        let mut matches = [true; 5];
        let disabled: HashSet<String> = self
            .disabled_entries
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();
        let enabled: HashSet<String> = self
            .enabled_entries
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();

        for entry in entries {
            let desc = describe_entry(entry);
            let key = entry.name.to_ascii_lowercase();
            let selected = if disabled.contains(&key) {
                false
            } else if enabled.contains(&key) {
                true
            } else {
                desc.safe_default
            };
            let mut any_left = false;
            for (idx, preset) in presets.iter().enumerate() {
                if matches[idx] {
                    if selected != preset_selects_with_desc(entry, &desc, *preset) {
                        matches[idx] = false;
                    } else {
                        any_left = true;
                    }
                }
            }
            if !any_left {
                return None;
            }
        }
        presets
            .into_iter()
            .enumerate()
            .find_map(|(idx, preset)| matches[idx].then_some(preset))
    }

    /// Applique un préréglage de sélection sur l'ensemble des règles chargées.
    /// Seuls les écarts par rapport au défaut intégré sont stockés dans `enabled_entries`
    /// et `disabled_entries`.
    pub fn apply_preset(&mut self, entries: &[CleanerEntry], preset: DiskCleanPreset) {
        self.reset_to_defaults();
        for entry in entries {
            let desc = describe_entry(entry);
            let want = preset_selects_with_desc(entry, &desc, preset);
            if want != desc.safe_default {
                if want {
                    self.enabled_entries.push(entry.name.clone());
                } else {
                    self.disabled_entries.push(entry.name.clone());
                }
            }
        }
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
    let detected = engine::filter_installed_parallel(raw_entries);
    let mut seen_names = HashSet::with_capacity(detected.len());
    let mut installed_with_key = Vec::with_capacity(detected.len());

    for entry in detected {
        let key = entry.name.to_ascii_lowercase();
        if !seen_names.insert(key.clone()) {
            continue;
        }
        let (cat, order) = resolve_category(&entry);
        installed_with_key.push((order, cat.to_ascii_lowercase(), key, entry));
    }

    installed_with_key.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });

    let installed = installed_with_key
        .into_iter()
        .map(|(_, _, _, entry)| entry)
        .collect();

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
    fn disk_presets_are_nested_and_respect_risk_levels() {
        let entries = parse_winapp2(
            "[Temp *]\nDetect=HKLM\\SOFTWARE\nFileKey1=%Temp%|*.tmp\n\n\
             [WebCache *]\nDetect=HKLM\\SOFTWARE\nFileKey1=%LocalAppData%\\App\\Cache|*\n\n\
             [Cookies *]\nDetect=HKLM\\SOFTWARE\nDefault=False\nFileKey1=%LocalAppData%\\App\\Cookies|*\n\n\
             [Shaders *]\nDetect=HKLM\\SOFTWARE\nDefault=False\nFileKey1=%LocalAppData%\\App\\ShaderCache|*\n\n\
             [Danger *]\nDetect=HKLM\\SOFTWARE\nDefault=False\nWarning=Danger\nFileKey1=%SystemRoot%\\Old|*\n\n\
             [Vanguard Cache *]\nDetect=HKLM\\SOFTWARE\nFileKey1=%ProgramData%\\Riot Games\\Vanguard|*\n",
            "test",
            false,
        );
        let find = |n: &str| entries.iter().find(|e| e.name.starts_with(n)).unwrap();
        let temp = find("Temp");
        let cache = find("WebCache");
        let cookies = find("Cookies");
        let shaders = find("Shaders");
        let danger = find("Danger");
        let anticheat = find("Vanguard");

        let mut cfg = DiskCleanerConfig::default();
        cfg.apply_preset(&entries, DiskCleanPreset::Safe);
        assert!(cfg.is_selected(temp));
        assert!(!cfg.is_selected(cache));
        assert!(!cfg.is_selected(cookies));
        assert!(!cfg.is_selected(shaders));
        assert!(!cfg.is_selected(danger));

        cfg.apply_preset(&entries, DiskCleanPreset::Default);
        assert!(cfg.is_selected(temp));
        assert!(cfg.is_selected(cache));
        assert!(!cfg.is_selected(cookies));
        assert!(!cfg.is_selected(shaders));
        assert!(!cfg.is_selected(danger));

        cfg.apply_preset(&entries, DiskCleanPreset::LogoffRisk);
        assert!(cfg.is_selected(temp));
        assert!(cfg.is_selected(cache));
        assert!(cfg.is_selected(cookies));
        assert!(!cfg.is_selected(shaders));
        assert!(!cfg.is_selected(danger));

        cfg.apply_preset(&entries, DiskCleanPreset::Aggressive);
        assert!(cfg.is_selected(safe_all(&entries)));
        assert!(cfg.is_selected(cache));
        assert!(cfg.is_selected(cookies));
        assert!(cfg.is_selected(shaders));
        assert!(!cfg.is_selected(danger));
        assert!(!cfg.is_selected(anticheat));

        cfg.apply_preset(&entries, DiskCleanPreset::All);
        for e in &entries {
            assert!(cfg.is_selected(e), "{}", e.name);
        }

        // « Défaut » ne doit stocker aucun override.
        cfg.apply_preset(&entries, DiskCleanPreset::Default);
        assert!(cfg.enabled_entries.is_empty());
        assert!(cfg.disabled_entries.is_empty());

        // Chaque préréglage appliqué est reconnu comme préréglage actif.
        for preset in DiskCleanPreset::all() {
            cfg.apply_preset(&entries, preset);
            assert_eq!(cfg.active_preset(&entries), Some(preset));
        }
        // Une sélection modifiée à la main n'est plus reconnue comme un préréglage.
        cfg.apply_preset(&entries, DiskCleanPreset::Default);
        cfg.toggle_entry(shaders);
        assert_eq!(cfg.active_preset(&entries), None);
        assert_eq!(cfg.active_preset(&[]), None);
    }

    fn safe_all(entries: &[CleanerEntry]) -> &CleanerEntry {
        entries.iter().find(|e| e.name.starts_with("Temp")).unwrap()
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
