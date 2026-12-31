//! Where visipassd finds the programs it trusts with approvals, the app's
//! private channel and the Emergency Kit. Never PATH, which the caller sets,
//! and nothing else from the environment (CLAUDE.md, invariant 10).
//!
//! Unix: beside visipassd, else in the system directories.
//! Windows: VisiPass's own helpers only, `name.exe` beside visipassd.exe, else
//! in Program Files\VisiPass, and only when Authenticode says the same signer
//! signed it as signed visipassd.exe. An unsigned visipassd (a build from
//! source) accepts only unsigned helpers.

use std::path::PathBuf;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{
    Signer, browser, program_files, program_files_x86, same_path, signer, system_dir,
};

/// Beside the real visipassd, not a link to it: macOS reports the path it was
/// started by. `name` without `.exe`, on Windows too.
pub fn beside_self(name: &str) -> Option<PathBuf> {
    let exe = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .ok()?;
    let file = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    Some(exe.parent()?.join(file)).filter(|p| p.is_file())
}

/// Where VisiPass runs its own helpers from, after its own directory.
#[cfg(all(unix, not(target_os = "macos")))]
const SYSTEM_DIRS: [&str; 2] = ["/usr/bin", "/usr/local/bin"];
/// Homebrew leaves /usr/local/bin writable by the user on macOS.
#[cfg(target_os = "macos")]
const SYSTEM_DIRS: [&str; 1] = ["/usr/bin"];

/// A program the daemon trusts: beside visipassd, else in the system directories.
#[cfg(unix)]
pub fn trusted_program(name: &str) -> Option<PathBuf> {
    beside_self(name).or_else(|| {
        SYSTEM_DIRS
            .iter()
            .map(|dir| PathBuf::from(dir).join(name))
            .find(|p| p.is_file())
    })
}

/// One of VisiPass's own helpers, signed as visipassd is.
#[cfg(windows)]
pub fn trusted_program(name: &str) -> Option<PathBuf> {
    let ours = std::env::current_exe().ok().and_then(|exe| signer(&exe));
    let installed = program_files().map(|dir| dir.join("VisiPass").join(format!("{name}.exe")));
    [beside_self(name), installed.filter(|p| p.is_file())]
        .into_iter()
        .flatten()
        .find(|candidate| signer(candidate) == ours)
}
