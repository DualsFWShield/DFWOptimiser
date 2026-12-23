//! Interface graphique native ultra-légère (`windows-sys` GDI/DWM/Shell, sans WebView2 ni Electron).

pub mod controller;
pub mod icon;

#[cfg(windows)]
mod win32_ui;

use std::path::PathBuf;

/// Options de lancement de `gamemode-gui`.
#[derive(Debug, Clone)]
pub struct GuiOptions {
    pub config_path: PathBuf,
    pub state_path: PathBuf,
    pub start_minimized: bool,
}

/// Démarre l'interface graphique native sous Windows.
#[cfg(windows)]
pub fn run(opts: GuiOptions) -> Result<(), String> {
    win32_ui::run(opts)
}

#[cfg(not(windows))]
pub fn run(_opts: GuiOptions) -> Result<(), String> {
    Err("L'interface graphique native gamemode-gui est disponible uniquement sous Windows.".to_string())
}
