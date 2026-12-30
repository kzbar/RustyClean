//! Embeds `assets/app-icon.ico` into the Windows PE resource table of `rustyclean-gui.exe`.
//!
//! No-op when targeting macOS or Linux. Supports both `x86_64-pc-windows-msvc` (`rc.exe`)
//! and `x86_64-pc-windows-gnu` (`x86_64-w64-mingw32-windres` / `windres`) with zero
//! external build-dependency crates.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/app-icon.ico");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = match env::var("CARGO_MANIFEST_DIR") {
        Ok(dir) => PathBuf::from(dir),
        Err(_) => return,
    };
    let ico_path = manifest_dir.join("assets").join("app-icon.ico");
    if !ico_path.is_file() {
        println!(
            "cargo:warning=Windows icon not found at {}; skipping PE icon embedding",
            ico_path.display()
        );
        return;
    }

    let out_dir = match env::var("OUT_DIR") {
        Ok(dir) => PathBuf::from(dir),
        Err(_) => return,
    };
    let rc_path = out_dir.join("app-icon.rc");
    // Use forward slashes in the `.rc` script; both `rc.exe` and `windres` accept them.
    let ico_rc = ico_path.to_string_lossy().replace('\\', "/");
    let rc_contents = format!("1 ICON \"{ico_rc}\"\n");
    if let Err(e) = fs::write(&rc_path, rc_contents) {
        println!("cargo:warning=failed to write {}: {e}", rc_path.display());
        return;
    }

    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_env == "msvc" {
        compile_msvc(&rc_path, &out_dir);
    } else {
        compile_gnu(&rc_path, &out_dir);
    }
}

fn compile_msvc(rc_path: &Path, out_dir: &Path) {
    let Some(rc_exe) = find_rc_exe() else {
        println!(
            "cargo:warning=rc.exe not found in PATH or Windows Kits; skipping PE icon embedding"
        );
        return;
    };

    let res_path = out_dir.join("app-icon.res");
    let status = Command::new(&rc_exe)
        .arg("/nologo")
        .arg("/fo")
        .arg(&res_path)
        .arg(rc_path)
        .status();

    match status {
        Ok(st) if st.success() => {
            println!(
                "cargo:rustc-link-arg-bin=rustyclean-gui={}",
                res_path.display()
            );
        }
        Ok(st) => {
            println!(
                "cargo:warning={} failed with status {st}; skipping PE icon embedding",
                rc_exe.display()
            );
        }
        Err(e) => {
            println!(
                "cargo:warning=failed to invoke {}: {e}; skipping PE icon embedding",
                rc_exe.display()
            );
        }
    }
}

fn compile_gnu(rc_path: &Path, out_dir: &Path) {
    let obj_path = out_dir.join("app-icon.o");
    let candidates = ["x86_64-w64-mingw32-windres", "windres"];
    for tool in candidates {
        let status = Command::new(tool)
            .args(["-i"])
            .arg(rc_path)
            .args(["-o"])
            .arg(&obj_path)
            .args(["-O", "coff"])
            .status();

        if let Ok(st) = status {
            if st.success() {
                println!(
                    "cargo:rustc-link-arg-bin=rustyclean-gui={}",
                    obj_path.display()
                );
            } else {
                println!(
                    "cargo:warning={tool} failed with status {st}; skipping PE icon embedding"
                );
            }
            return;
        }
    }
    println!("cargo:warning=windres not found; skipping PE icon embedding");
}

fn find_rc_exe() -> Option<PathBuf> {
    if Command::new("rc.exe").arg("/?").output().is_ok() {
        return Some(PathBuf::from("rc.exe"));
    }

    // Standard Windows 10/11 SDK locations under Program Files (x86).
    let kits_bin = PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\bin");
    let mut versions: Vec<PathBuf> = fs::read_dir(&kits_bin)
        .ok()?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    versions.sort();
    versions.reverse();

    for ver in versions {
        let candidate = ver.join("x64").join("rc.exe");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}
