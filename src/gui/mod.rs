//! Interface graphique native pure-Rust (`iced 0.14`, `wgpu` DirectX 12 + repli `tiny-skia`,
//! zéro WebView2/Electron) avec daemon en arrière-plan et zone de notification Win32.

pub mod controller;
pub mod icon;
pub mod view_model;

#[cfg(windows)]
mod app;
#[cfg(windows)]
mod opti;
#[cfg(windows)]
mod theme;
#[cfg(windows)]
mod tray;
#[cfg(windows)]
mod widgets;

use std::path::PathBuf;

/// Options de lancement de `DFWOptimizer`.
#[derive(Debug, Clone)]
pub struct GuiOptions {
    pub config_path: PathBuf,
    pub state_path: PathBuf,
    pub start_minimized: bool,
    pub sync_os_startup: bool,
    pub updated_to: Option<String>,
}

/// Démarre l'interface graphique native sous Windows.
#[cfg(windows)]
pub fn run(opts: GuiOptions) -> Result<(), String> {
    app::run(opts)
}

#[cfg(not(windows))]
pub fn run(_opts: GuiOptions) -> Result<(), String> {
    Err("L'interface graphique DFWOptimizer est disponible uniquement sous Windows.".to_string())
}
