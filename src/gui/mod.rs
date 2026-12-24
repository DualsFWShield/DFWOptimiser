//! Interface graphique moderne (`peak-rust` liquid glass) hébergée dans une fenêtre Win32 native
//! ultra-légère (sans WebView2 ni Electron, zéro surcoût VRAM).

pub mod controller;
pub mod icon;
pub mod peak_ui;

#[cfg(windows)]
mod host;

use std::path::PathBuf;

/// Options de lancement de `DFWOptimizer`.
#[derive(Debug, Clone)]
pub struct GuiOptions {
    pub config_path: PathBuf,
    pub state_path: PathBuf,
    pub start_minimized: bool,
}

/// Démarre l'interface graphique native sous Windows.
#[cfg(windows)]
pub fn run(opts: GuiOptions) -> Result<(), String> {
    host::run(opts)
}

#[cfg(not(windows))]
pub fn run(_opts: GuiOptions) -> Result<(), String> {
    Err("L'interface graphique DFWOptimizer est disponible uniquement sous Windows.".to_string())
}
