//! Interface ligne de commande (`clap` derive) et résolution des chemins par défaut.

use clap::{ArgGroup, Parser};
use std::path::PathBuf;

/// Outil CLI portable et local-first pour optimiser RAM/CPU/VRAM pendant le jeu sous Windows 11.
#[derive(Debug, Parser)]
#[command(
    name = "DFWOptimizer-cli",
    version,
    about = "Libère RAM, CPU et VRAM pendant qu'un jeu Steam ou Valorant tourne, puis restaure l'état précédent.",
    group(
        ArgGroup::new("mode")
            .args([
                "watch",
                "on",
                "off",
                "restore",
                "status",
                "analyze",
                "clean_memory",
                "scan_disk",
                "clean_disk",
                "net_analyze",
                "net_optimize",
                "net_restore",
                "set_relay",
                "check_update",
                "init_config",
            ])
            .multiple(false)
    )
)]
pub struct Cli {
    /// Boucle passive continue de détection Steam + watch_processes (mode par défaut).
    #[arg(long)]
    pub watch: bool,

    /// Applique immédiatement l'optimisation (test ou jeu non détecté).
    #[arg(long)]
    pub on: bool,

    /// Restaure immédiatement à partir de state.json.
    #[arg(long)]
    pub off: bool,

    /// Alias de --off : restaure immédiatement à partir de state.json.
    #[arg(long)]
    pub restore: bool,

    /// Simule entièrement l'exécution sans rien fermer, arrêter ni modifier.
    #[arg(long)]
    pub dry_run: bool,

    /// Affiche l'élévation admin, le jeu détecté, state.json et un snapshot RAM/CPU/VRAM.
    #[arg(long)]
    pub status: bool,

    /// Analyse en temps réel les apps consommant RAM/CPU/GPU/VRAM et indique celles arrêtables.
    #[arg(long)]
    pub analyze: bool,

    /// Nettoie immédiatement la RAM via les API Windows natives (portage Rust de WinMemoryCleaner).
    #[arg(long)]
    pub clean_memory: bool,

    /// Zones mémoire à nettoyer avec --clean-memory (ex: all ou standby,working_set,file_cache).
    #[arg(long, value_name = "ZONES")]
    pub areas: Option<String>,

    /// Analyse les fichiers temporaires et caches (portage Rust de FluentCleaner / Winapp2.ini).
    #[arg(long)]
    pub scan_disk: bool,

    /// Analyse puis nettoie les fichiers temporaires et caches sélectionnés (Winapp2.ini / Winsys).
    #[arg(long)]
    pub clean_disk: bool,

    /// Filtre par catégorie pour --scan-disk / --clean-disk (ex: Windows, "Google Chrome").
    #[arg(long, value_name = "NOM")]
    pub category: Option<String>,

    /// Lance un diagnostic réseau complet (liens Wi-Fi/Eth, DNS, serveurs de jeu, Path MTU).
    #[arg(long)]
    pub net_analyze: bool,

    /// Applique les optimisations réseau configurées (Admin requis) avec rollback dans state.json.
    #[arg(long)]
    pub net_optimize: bool,

    /// Restaure la configuration réseau sauvegardée dans state.json.
    #[arg(long)]
    pub net_restore: bool,

    /// Préréglage DNS pour --net-optimize (system, cloudflare, google, quad9, opendns).
    #[arg(long, value_name = "PRESET")]
    pub dns: Option<String>,

    /// Mode de routage pour --net-optimize (off, split, wifi, ethernet).
    #[arg(long, value_name = "MODE")]
    pub route: Option<String>,

    /// Configure et chiffre (DPAPI) les identifiants du relais transparent AetherRoute.
    #[arg(long)]
    pub set_relay: bool,

    /// URL HTTPS du relais Render (avec --set-relay).
    #[arg(long, value_name = "URL")]
    pub render_url: Option<String>,

    /// URL HTTPS optionnelle du Cloudflare Worker (avec --set-relay).
    #[arg(long, value_name = "URL")]
    pub worker_url: Option<String>,

    /// Clé secrète TUNNEL_KEY de 32-128 caractères (chiffrée via DPAPI avec --set-relay).
    #[arg(long, value_name = "CLE")]
    pub tunnel_key: Option<String>,

    /// Vérifie si une nouvelle version est disponible sur GitHub Releases.
    #[arg(long)]
    pub check_update: bool,

    /// Génère le fichier config.json par défaut s'il n'existe pas déjà.
    #[arg(long)]
    pub init_config: bool,

    /// Autorise --init-config à écraser un config.json existant.
    #[arg(long)]
    pub force: bool,

    /// Chemin personnalisé vers config.json (défaut : à côté de l'exécutable).
    #[arg(long, value_name = "CHEMIN")]
    pub config: Option<PathBuf>,

    /// Affiche les logs détaillés de chaque étape.
    #[arg(long)]
    pub verbose: bool,

    /// Masque la fenêtre console sous Windows (utilisé par le démarrage automatique).
    #[arg(long)]
    pub hidden: bool,
}

/// Mode d'exécution résolu depuis les flags CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Watch,
    On,
    Restore,
    Status,
    Analyze,
    CleanMemory,
    ScanDisk,
    CleanDisk,
    NetAnalyze,
    NetOptimize,
    NetRestore,
    SetRelay,
    CheckUpdate,
    InitConfig,
}

impl Cli {
    /// Détermine le mode d'exécution.
    /// - Si `--dry-run` est fourni seul, exécute une simulation ponctuelle (`Mode::On`).
    /// - Si aucun mode n'est fourni, démarre `Mode::Watch` (mode par défaut).
    pub fn resolved_mode(&self) -> Mode {
        if self.init_config {
            Mode::InitConfig
        } else if self.status {
            Mode::Status
        } else if self.analyze {
            Mode::Analyze
        } else if self.clean_memory {
            Mode::CleanMemory
        } else if self.scan_disk {
            Mode::ScanDisk
        } else if self.clean_disk {
            Mode::CleanDisk
        } else if self.net_analyze {
            Mode::NetAnalyze
        } else if self.net_optimize {
            Mode::NetOptimize
        } else if self.net_restore {
            Mode::NetRestore
        } else if self.set_relay {
            Mode::SetRelay
        } else if self.check_update {
            Mode::CheckUpdate
        } else if self.off || self.restore {
            Mode::Restore
        } else if self.on {
            Mode::On
        } else if self.watch {
            Mode::Watch
        } else if self.dry_run {
            Mode::On
        } else {
            Mode::Watch
        }
    }

    /// Chemin effectif de `config.json`.
    pub fn config_path(&self) -> PathBuf {
        self.config.clone().unwrap_or_else(default_config_path)
    }

    /// Chemin effectif de `state.json` (toujours stocké à côté de l'exécutable par défaut).
    pub fn state_path(&self) -> PathBuf {
        default_state_path()
    }
}

/// Dossier de l'exécutable courant, avec repli sur le répertoire de travail.
pub fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|dir| dir.to_path_buf()))
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Chemin par défaut de `config.json` (à côté de l'exécutable).
pub fn default_config_path() -> PathBuf {
    exe_dir().join("config.json")
}

/// Chemin par défaut de `state.json` (à côté de l'exécutable).
pub fn default_state_path() -> PathBuf {
    exe_dir().join("state.json")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_default_and_explicit_modes() {
        let cli = Cli::try_parse_from(["DFWOptimizer-cli"]).unwrap();
        assert_eq!(cli.resolved_mode(), Mode::Watch);
        assert!(!cli.dry_run);

        let cli_dry = Cli::try_parse_from(["DFWOptimizer-cli", "--dry-run"]).unwrap();
        assert_eq!(cli_dry.resolved_mode(), Mode::On);
        assert!(cli_dry.dry_run);

        let cli_watch_dry = Cli::try_parse_from(["DFWOptimizer-cli", "--watch", "--dry-run"]).unwrap();
        assert_eq!(cli_watch_dry.resolved_mode(), Mode::Watch);
        assert!(cli_watch_dry.dry_run);
        assert!(!cli_watch_dry.hidden);

        let cli_hidden = Cli::try_parse_from(["DFWOptimizer-cli", "--watch", "--hidden"]).unwrap();
        assert_eq!(cli_hidden.resolved_mode(), Mode::Watch);
        assert!(cli_hidden.hidden);

        let cli_restore = Cli::try_parse_from(["DFWOptimizer-cli", "--restore"]).unwrap();
        assert_eq!(cli_restore.resolved_mode(), Mode::Restore);

        let cli_off = Cli::try_parse_from(["DFWOptimizer-cli", "--off"]).unwrap();
        assert_eq!(cli_off.resolved_mode(), Mode::Restore);

        let cli_clean = Cli::try_parse_from([
            "DFWOptimizer-cli",
            "--clean-memory",
            "--areas",
            "standby,working_set",
        ])
        .unwrap();
        assert_eq!(cli_clean.resolved_mode(), Mode::CleanMemory);
        assert_eq!(cli_clean.areas.as_deref(), Some("standby,working_set"));

        let cli_scan_disk =
            Cli::try_parse_from(["DFWOptimizer-cli", "--scan-disk", "--category", "Windows"]).unwrap();
        assert_eq!(cli_scan_disk.resolved_mode(), Mode::ScanDisk);
        assert_eq!(cli_scan_disk.category.as_deref(), Some("Windows"));

        let cli_clean_disk = Cli::try_parse_from(["DFWOptimizer-cli", "--clean-disk"]).unwrap();
        assert_eq!(cli_clean_disk.resolved_mode(), Mode::CleanDisk);
    }

    #[test]
    fn rejects_conflicting_modes() {
        let err = Cli::try_parse_from(["DFWOptimizer-cli", "--on", "--off"]);
        assert!(err.is_err());
    }
}
