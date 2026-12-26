#![cfg_attr(windows, windows_subsystem = "windows")]

use dfw_optimizer::cli;
use dfw_optimizer::gui::{self, GuiOptions};
use dfw_optimizer::updater::{self, ApplyUpdateArgs};
use std::path::PathBuf;

enum LaunchAction {
    Gui {
        opts: GuiOptions,
        cleanup_update: Option<PathBuf>,
    },
    ApplyUpdate(ApplyUpdateArgs),
}

fn parse_args() -> Result<LaunchAction, String> {
    let mut opts = GuiOptions {
        config_path: cli::default_config_path(),
        state_path: cli::default_state_path(),
        start_minimized: false,
        sync_os_startup: true,
        updated_to: None,
    };
    let mut cleanup_update: Option<PathBuf> = None;

    let mut apply_mode = false;
    let mut parent_pid: u32 = 0;
    let mut target_exe: Option<PathBuf> = None;
    let mut staged_gui: Option<PathBuf> = None;
    let mut target_cli: Option<PathBuf> = None;
    let mut staged_cli: Option<PathBuf> = None;
    let mut relaunch_config: Option<PathBuf> = None;
    let mut relaunch_minimized = false;
    let mut updated_to: Option<String> = None;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--apply-update" => apply_mode = true,
            "--parent-pid" => {
                if let Some(v) = args.next() {
                    parent_pid = v.parse::<u32>().unwrap_or(0);
                }
            }
            "--target-exe" => target_exe = args.next().map(PathBuf::from),
            "--staged-gui" => staged_gui = args.next().map(PathBuf::from),
            "--target-cli" => target_cli = args.next().map(PathBuf::from),
            "--staged-cli" => staged_cli = args.next().map(PathBuf::from),
            "--relaunch-config" => relaunch_config = args.next().map(PathBuf::from),
            "--relaunch-minimized" => relaunch_minimized = true,
            "--cleanup-update" => cleanup_update = args.next().map(PathBuf::from),
            "--updated-to" => updated_to = args.next(),
            "--minimized" | "--tray" => opts.start_minimized = true,
            "--config" => {
                if let Some(path) = args.next() {
                    opts.config_path = PathBuf::from(path);
                }
            }
            _ => {}
        }
    }

    if apply_mode {
        let target_exe = target_exe
            .ok_or_else(|| "Argument --target-exe manquant pour --apply-update.".to_string())?;
        let staged_gui = staged_gui
            .ok_or_else(|| "Argument --staged-gui manquant pour --apply-update.".to_string())?;
        return Ok(LaunchAction::ApplyUpdate(ApplyUpdateArgs {
            parent_pid,
            target_exe,
            staged_gui,
            target_cli,
            staged_cli,
            relaunch_config,
            relaunch_minimized,
            updated_to: updated_to.unwrap_or_else(|| "dernière version".to_string()),
        }));
    }

    opts.updated_to = updated_to;
    Ok(LaunchAction::Gui {
        opts,
        cleanup_update,
    })
}

fn main() {
    match parse_args() {
        Ok(LaunchAction::ApplyUpdate(args)) => {
            if let Err(err) = updater::run_apply_update_mode(args) {
                eprintln!("[ERREUR] {err}");
                std::process::exit(1);
            }
        }
        Ok(LaunchAction::Gui {
            opts,
            cleanup_update,
        }) => {
            updater::cleanup_after_update(cleanup_update);
            if let Err(err) = gui::run(opts) {
                eprintln!("[ERREUR] {err}");
                std::process::exit(1);
            }
        }
        Err(err) => {
            eprintln!("[ERREUR] {err}");
            std::process::exit(1);
        }
    }
}
