#![cfg_attr(windows, windows_subsystem = "windows")]

use dfw_optimizer::cli;
use dfw_optimizer::gui::{self, GuiOptions};
use std::path::PathBuf;

fn parse_args() -> GuiOptions {
    let mut opts = GuiOptions {
        config_path: cli::default_config_path(),
        state_path: cli::default_state_path(),
        start_minimized: false,
    };

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--minimized" | "--tray" => opts.start_minimized = true,
            "--config" => {
                if let Some(path) = args.next() {
                    opts.config_path = PathBuf::from(path);
                }
            }
            _ => {}
        }
    }

    opts
}

fn main() {
    let opts = parse_args();
    if let Err(err) = gui::run(opts) {
        eprintln!("[ERREUR] {err}");
        std::process::exit(1);
    }
}
