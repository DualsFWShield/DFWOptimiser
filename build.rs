use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn find_msvc_rc() -> Option<PathBuf> {
    if let Ok(output) = Command::new("where").arg("rc.exe").output() {
        if output.status.success() {
            let text = String::from_utf8_lossy(&output.stdout);
            if let Some(first) = text.lines().map(str::trim).find(|l| !l.is_empty()) {
                return Some(PathBuf::from(first));
            }
        }
    }

    let kits_bin = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    let entries = std::fs::read_dir(kits_bin).ok()?;
    let mut versions: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_dir())
        .collect();
    versions.sort_by(|a, b| b.file_name().cmp(&a.file_name()));

    for dir in versions {
        let candidate = dir.join("x64").join("rc.exe");
        if candidate.exists() {
            return Some(candidate);
        }
    }
    None
}

fn find_windres() -> Option<&'static str> {
    for bin in ["x86_64-w64-mingw32-windres", "windres"] {
        if let Ok(status) = Command::new(bin).arg("--version").output() {
            if status.status.success() {
                return Some(bin);
            }
        }
    }
    None
}

fn resolve_git_sha() -> String {
    if let Ok(sha) = env::var("GITHUB_SHA") {
        let trimmed = sha.trim();
        if trimmed.len() >= 7 {
            return trimmed[..7].to_ascii_lowercase();
        }
    }
    if let Ok(output) = Command::new("git")
        .args(["rev-parse", "--short=7", "HEAD"])
        .output()
    {
        if output.status.success() {
            let s = String::from_utf8_lossy(&output.stdout).trim().to_ascii_lowercase();
            if s.len() >= 7 && s.chars().all(|c| c.is_ascii_hexdigit()) {
                return s[..7].to_string();
            }
        }
    }
    "dev".to_string()
}

fn emit_version_metadata() {
    println!("cargo:rerun-if-env-changed=GITHUB_SHA");
    println!("cargo:rerun-if-env-changed=GITHUB_RUN_NUMBER");
    println!("cargo:rerun-if-env-changed=DFW_RELEASE_VERSION");
    println!("cargo:rerun-if-changed=.git/HEAD");

    let pkg_version = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.1.0".to_string());
    let git_sha = resolve_git_sha();
    let build_number = env::var("GITHUB_RUN_NUMBER")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()))
        .unwrap_or_else(|| "0".to_string());

    let display_version = env::var("DFW_RELEASE_VERSION")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if build_number != "0" {
                format!("{pkg_version}-build.{build_number}")
            } else {
                format!("{pkg_version} ({git_sha})")
            }
        });

    println!("cargo:rustc-env=DFW_GIT_SHA={git_sha}");
    println!("cargo:rustc-env=DFW_BUILD_NUMBER={build_number}");
    println!("cargo:rustc-env=DFW_DISPLAY_VERSION={display_version}");
}

fn main() {
    emit_version_metadata();

    println!("cargo:rerun-if-changed=assets/app.rc");
    println!("cargo:rerun-if-changed=assets/DFWOptimizer.ico");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }

    let rc_path = Path::new("assets/app.rc");
    let ico_path = Path::new("assets/DFWOptimizer.ico");
    if !rc_path.exists() || !ico_path.exists() {
        println!("cargo:warning=Icône Windows introuvable (assets/app.rc ou DFWOptimizer.ico)");
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR manquant"));
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();

    let compiled_artifact = if target_env == "msvc" {
        let Some(rc_exe) = find_msvc_rc() else {
            println!("cargo:warning=rc.exe introuvable : icône PE non embarquée");
            return;
        };
        let res_file = out_dir.join("app_icon.res");
        let status = Command::new(rc_exe)
            .args(["/nologo", "/fo"])
            .arg(&res_file)
            .arg(rc_path)
            .status();
        match status {
            Ok(s) if s.success() => res_file,
            Ok(s) => {
                println!("cargo:warning=rc.exe a échoué (code {s}) : icône PE non embarquée");
                return;
            }
            Err(e) => {
                println!("cargo:warning=Impossible de lancer rc.exe ({e}) : icône PE non embarquée");
                return;
            }
        }
    } else if target_env == "gnu" {
        let Some(windres) = find_windres() else {
            println!("cargo:warning=windres introuvable : icône PE non embarquée");
            return;
        };
        let obj_file = out_dir.join("app_icon.o");
        let status = Command::new(windres)
            .arg("-i")
            .arg(rc_path)
            .arg("-O")
            .arg("coff")
            .arg("-o")
            .arg(&obj_file)
            .status();
        match status {
            Ok(s) if s.success() => obj_file,
            Ok(s) => {
                println!("cargo:warning=windres a échoué (code {s}) : icône PE non embarquée");
                return;
            }
            Err(e) => {
                println!("cargo:warning=Impossible de lancer windres ({e}) : icône PE non embarquée");
                return;
            }
        }
    } else {
        return;
    };

    let arg = compiled_artifact.display().to_string();
    println!("cargo:rustc-link-arg-bin=DFWOptimizer={arg}");
    println!("cargo:rustc-link-arg-bin=DFWOptimizer-cli={arg}");
}
