//! Parseur Winapp2 / Winsys 100 % Rust (sans regex) et résolution des catégories.

/// Comportement d'analyse / suppression d'une directive `FileKeyN`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKeyFlag {
    None,
    Recurse,
    RemoveSelf,
}

/// Règle `FileKeyN=<chemin>|<motif(s)>[|RECURSE|REMOVESELF]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileKeyEntry {
    pub path: String,
    pub pattern: String,
    pub flag: FileKeyFlag,
}

impl FileKeyEntry {
    pub fn parse(value: &str) -> Self {
        let parts: Vec<&str> = value.split('|').collect();
        let path = parts.first().map(|s| s.trim()).unwrap_or("").to_string();
        let mut pattern = "*.*".to_string();
        let mut flag = FileKeyFlag::None;

        if parts.len() == 2 {
            let p = parts[1].trim();
            if p.eq_ignore_ascii_case("RECURSE") {
                flag = FileKeyFlag::Recurse;
            } else if p.eq_ignore_ascii_case("REMOVESELF") {
                flag = FileKeyFlag::RemoveSelf;
            } else if !p.is_empty() {
                pattern = p.to_string();
            }
        } else if parts.len() > 2 {
            let p = parts[1].trim();
            if !p.is_empty() {
                pattern = p.to_string();
            }
            let fl = parts[2].trim();
            if fl.eq_ignore_ascii_case("RECURSE") {
                flag = FileKeyFlag::Recurse;
            } else if fl.eq_ignore_ascii_case("REMOVESELF") {
                flag = FileKeyFlag::RemoveSelf;
            }
        }

        Self {
            path,
            pattern,
            flag,
        }
    }
}

/// Règle `RegKeyN=<RUCHE\SousClé>[|NomValeur]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegKeyEntry {
    pub key_path: String,
    pub value_name: Option<String>,
}

impl RegKeyEntry {
    pub fn parse(value: &str) -> Self {
        if let Some(idx) = value.find('|') {
            let key_path = value[..idx].trim().to_string();
            let val = value[idx + 1..].trim();
            Self {
                key_path,
                value_name: if val.is_empty() {
                    None
                } else {
                    Some(val.to_string())
                },
            }
        } else {
            Self {
                key_path: value.trim().to_string(),
                value_name: None,
            }
        }
    }

    pub fn display_label(&self) -> String {
        match &self.value_name {
            Some(v) => format!("{} -> {v}", self.key_path),
            None => self.key_path.clone(),
        }
    }
}

/// Type d'exclusion `ExcludeKeyN`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExcludeType {
    File,
    Path,
    Reg,
}

/// Règle `ExcludeKeyN=<FILE|PATH|REG>|<chemin>[|<motif>]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExcludeKeyEntry {
    pub kind: ExcludeType,
    pub path: String,
    pub pattern: Option<String>,
}

impl ExcludeKeyEntry {
    pub fn parse(value: &str) -> Self {
        let parts: Vec<&str> = value.split('|').collect();
        let kind = match parts
            .first()
            .map(|s| s.trim().to_ascii_uppercase())
            .as_deref()
        {
            Some("PATH") => ExcludeType::Path,
            Some("REG") => ExcludeType::Reg,
            _ => ExcludeType::File,
        };
        let path = parts.get(1).map(|s| s.trim()).unwrap_or("").to_string();
        let pattern = parts
            .get(2)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        Self {
            kind,
            path,
            pattern,
        }
    }
}

/// Entrée complète de nettoyage issue d'un fichier `.ini` (Winapp2 / Winsys / Custom).
#[derive(Debug, Clone)]
pub struct CleanerEntry {
    pub name: String,
    pub section: Option<String>,
    pub lang_sec_ref: Option<i32>,
    pub detect_keys: Vec<String>,
    pub detect_files: Vec<String>,
    pub special_detect: Option<String>,
    pub file_keys: Vec<FileKeyEntry>,
    pub reg_keys: Vec<RegKeyEntry>,
    pub exclude_keys: Vec<ExcludeKeyEntry>,
    pub warning: Option<String>,
    pub default_checked: bool,
    pub volume_cache: Option<String>,
    pub source_label: String,
    pub is_custom: bool,
}

impl CleanerEntry {
    fn new(name: String, source_label: &str, is_custom: bool) -> Self {
        Self {
            name,
            section: None,
            lang_sec_ref: None,
            detect_keys: Vec::new(),
            detect_files: Vec::new(),
            special_detect: None,
            file_keys: Vec::new(),
            reg_keys: Vec::new(),
            exclude_keys: Vec::new(),
            warning: None,
            default_checked: true,
            volume_cache: None,
            source_label: source_label.to_string(),
            is_custom,
        }
    }

    pub fn has_detection(&self) -> bool {
        !self.detect_keys.is_empty()
            || !self.detect_files.is_empty()
            || self.special_detect.is_some()
    }

    fn is_valid(&self) -> bool {
        (self.is_custom || self.has_detection())
            && (!self.file_keys.is_empty()
                || !self.reg_keys.is_empty()
                || self.volume_cache.is_some())
    }
}

fn matches_numbered_key(key: &str, prefix: &str, require_digits: bool) -> bool {
    if key.len() < prefix.len() {
        return false;
    }
    let Some(head) = key.get(..prefix.len()) else {
        return false;
    };
    if !head.eq_ignore_ascii_case(prefix) {
        return false;
    }
    let tail = &key[prefix.len()..];
    if require_digits {
        !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit())
    } else {
        tail.bytes().all(|b| b.is_ascii_digit())
    }
}

/// Parse le contenu texte d'un fichier au format Winapp2.ini / Winsys.ini.
pub fn parse_winapp2(content: &str, source_label: &str, is_custom: bool) -> Vec<CleanerEntry> {
    let mut entries = Vec::new();
    let mut current: Option<CleanerEntry> = None;

    for raw_line in content.split(['\r', '\n']) {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }

        if line.starts_with('[') && line.ends_with(']') && line.len() >= 2 {
            if let Some(entry) = current.take() {
                if entry.is_valid() {
                    entries.push(entry);
                }
            }
            let raw_name = line[1..line.len() - 1].trim();
            if raw_name.len() >= 7 && raw_name[..7].eq_ignore_ascii_case("Winapp2")
                || raw_name.len() >= 7 && raw_name[..7].eq_ignore_ascii_case("version")
            {
                continue;
            }
            let clean_name = raw_name.trim_end_matches('*').trim_end().to_string();
            if !clean_name.is_empty() {
                current = Some(CleanerEntry::new(clean_name, source_label, is_custom));
            }
            continue;
        }

        let Some(ref mut entry) = current else {
            continue;
        };
        let Some(eq_idx) = line.find('=') else {
            continue;
        };
        let key = line[..eq_idx].trim();
        let value = line[eq_idx + 1..].trim();
        if value.is_empty() {
            continue;
        }

        if key.eq_ignore_ascii_case("LangSecRef") {
            if let Ok(code) = value.parse::<i32>() {
                entry.lang_sec_ref = Some(code);
            }
        } else if key.eq_ignore_ascii_case("Section") {
            entry.section = Some(value.to_string());
        } else if key.eq_ignore_ascii_case("SpecialDetect") {
            entry.special_detect = Some(value.to_string());
        } else if key.eq_ignore_ascii_case("Warning") {
            entry.warning = Some(value.to_string());
        } else if key.eq_ignore_ascii_case("Default") {
            entry.default_checked = value.eq_ignore_ascii_case("True");
        } else if key.eq_ignore_ascii_case("VolumeCache") {
            entry.volume_cache = Some(value.to_string());
        } else if matches_numbered_key(key, "DetectFile", false) {
            entry.detect_files.push(value.to_string());
        } else if matches_numbered_key(key, "Detect", false) {
            entry.detect_keys.push(value.to_string());
        } else if matches_numbered_key(key, "FileKey", true) {
            entry.file_keys.push(FileKeyEntry::parse(value));
        } else if matches_numbered_key(key, "RegKey", true) {
            entry.reg_keys.push(RegKeyEntry::parse(value));
        } else if matches_numbered_key(key, "ExcludeKey", true) {
            entry.exclude_keys.push(ExcludeKeyEntry::parse(value));
        }
    }

    if let Some(entry) = current.take() {
        if entry.is_valid() {
            entries.push(entry);
        }
    }

    entries
}

/// Résout `(nom_de_catégorie, ordre_de_tri)` comme FluentCleaner `CategoryResolver`.
pub fn resolve_category(entry: &CleanerEntry) -> (String, u16) {
    if let Some(code) = entry.lang_sec_ref {
        let mapped = match code {
            3006 => Some(("Microsoft Edge", 5)),
            3021 => Some(("Applications", 10)),
            3022 => Some(("Internet", 20)),
            3023 => Some(("Multimedia", 30)),
            3024 => Some(("Utilities", 40)),
            3025 => Some(("Windows", 1)),
            3026 => Some(("Mozilla Firefox", 60)),
            3027 => Some(("Opera", 70)),
            3028 => Some(("Safari", 80)),
            3029 => Some(("Google Chrome", 90)),
            3030 => Some(("Thunderbird", 100)),
            3031 => Some(("Microsoft Store", 110)),
            3033 => Some(("Vivaldi", 130)),
            3034 => Some(("Brave", 140)),
            3035 => Some(("Opera GX", 150)),
            3036 => Some(("Spotify", 160)),
            3037 => Some(("Avast Secure Browser", 170)),
            3038 => Some(("AVG Secure Browser", 180)),
            3039 => Some(("Arc", 190)),
            3040 => Some(("iTunes", 200)),
            3042 => Some(("WhatsApp", 210)),
            3043 => Some(("Norton Secure Browser", 220)),
            3044 => Some(("Avira Secure Browser", 230)),
            _ => None,
        };
        if let Some((name, order)) = mapped {
            return (name.to_string(), order);
        }
    }

    if let Some(ref sec) = entry.section {
        let trimmed = sec.trim();
        if !trimmed.is_empty() {
            let order = if entry.volume_cache.is_some() { 2 } else { 1000 };
            return (trimmed.to_string(), order);
        }
    }

    ("Other Applications".to_string(), 2000)
}

/// Correspondance glob `*` / `?` itérative insensible à la casse.
/// Chemin rapide zéro-allocation pour les chaînes ASCII et les motifs `*` / `*.*`.
pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if pattern == "*.*" {
        return !text.is_empty();
    }
    if pattern.is_ascii() && text.is_ascii() {
        return wildcard_match_ascii(pattern.as_bytes(), text.as_bytes());
    }
    wildcard_match_unicode(pattern, text)
}

fn wildcard_match_ascii(p: &[u8], t: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut mark: usize = 0;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi].eq_ignore_ascii_case(&t[ti])) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            pi += 1;
            mark = ti;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn wildcard_match_unicode(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().flat_map(|c| c.to_lowercase()).collect();
    let t: Vec<char> = text.chars().flat_map(|c| c.to_lowercase()).collect();

    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut mark: usize = 0;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            pi += 1;
            mark = ti;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_file_reg_and_exclude_keys() {
        let fk1 = FileKeyEntry::parse(r"%Temp%|*.tmp;*.log|RECURSE");
        assert_eq!(fk1.path, "%Temp%");
        assert_eq!(fk1.pattern, "*.tmp;*.log");
        assert_eq!(fk1.flag, FileKeyFlag::Recurse);

        let fk2 = FileKeyEntry::parse(r"%LocalAppData%\Cache|REMOVESELF");
        assert_eq!(fk2.pattern, "*.*");
        assert_eq!(fk2.flag, FileKeyFlag::RemoveSelf);

        let fk3 = FileKeyEntry::parse(r"%LocalAppData%\App|*.bak");
        assert_eq!(fk3.pattern, "*.bak");
        assert_eq!(fk3.flag, FileKeyFlag::None);

        let rk = RegKeyEntry::parse(r"HKCU\Software\Demo|LastRun");
        assert_eq!(rk.key_path, r"HKCU\Software\Demo");
        assert_eq!(rk.value_name.as_deref(), Some("LastRun"));

        let ex = ExcludeKeyEntry::parse(r"PATH|%AppData%\App\keep\|*.db");
        assert_eq!(ex.kind, ExcludeType::Path);
        assert_eq!(ex.path, r"%AppData%\App\keep\");
        assert_eq!(ex.pattern.as_deref(), Some("*.db"));
    }

    #[test]
    fn parses_winapp2_and_skips_header_and_invalid_entries() {
        let sample = "\
[Winapp2.ini]
; comment
[Demo App *]
LangSecRef=3029
SpecialDetect=DET_CHROME
Default=False
Warning=Clears demo cache
FileKey1=%LocalAppData%\\Demo\\Cache|*|REMOVESELF
RegKey1=HKCU\\Software\\Demo|CacheVer
ExcludeKey1=FILE|%LocalAppData%\\Demo\\Cache\\|keep.dat

[Missing Detect *]
FileKey1=%Temp%|*.tmp
";
        let parsed = parse_winapp2(sample, "Winapp2.ini", false);
        assert_eq!(parsed.len(), 1);
        let e = &parsed[0];
        assert_eq!(e.name, "Demo App");
        assert!(!e.default_checked);
        assert_eq!(e.warning.as_deref(), Some("Clears demo cache"));
        assert_eq!(e.file_keys.len(), 1);
        assert_eq!(e.reg_keys.len(), 1);
        assert_eq!(e.exclude_keys.len(), 1);
        assert_eq!(resolve_category(e), ("Google Chrome".to_string(), 90));
    }

    #[test]
    fn wildcard_match_handles_stars_questions_and_case() {
        assert!(wildcard_match("*.TMP", "cache_1.tmp"));
        assert!(wildcard_match("Chrome*", "chrome beta"));
        assert!(wildcard_match("file_?.log", "FILE_A.LOG"));
        assert!(!wildcard_match("file_?.log", "file_12.log"));
        assert!(wildcard_match("*.*", "readme.txt"));
        assert!(wildcard_match("*", "noext"));
    }

    #[test]
    fn wildcard_match_fast_paths_and_unicode_fallback() {
        // Short-circuits "*" and "*.*"
        assert!(wildcard_match("*", ""));
        assert!(wildcard_match("*", "anything.bin"));
        assert!(wildcard_match("*.*", "noext"));
        assert!(wildcard_match("*.*", "a.b"));
        assert!(!wildcard_match("*.*", ""));

        // ASCII fast-path edge cases
        assert!(wildcard_match("a**b?c*", "aXXbZcDEF"));
        assert!(wildcard_match("*.cache", "APP_123.CACHE"));
        assert!(!wildcard_match("*.cache", "app.cache.bak"));
        assert!(wildcard_match("exact", "EXACT"));
        assert!(!wildcard_match("exact", "exact2"));
        assert!(wildcard_match("***", ""));

        // Non-ASCII Unicode fallback
        assert!(wildcard_match("café_*.TMP", "café_matin.tmp"));
        assert!(wildcard_match("donnée_?.log", "DONNÉE_é.LOG"));
        assert!(!wildcard_match("donnée_?.log", "donnée_ab.log"));
        assert!(wildcard_match("*résumé*", "mon_résumé_final.pdf"));
    }
}
