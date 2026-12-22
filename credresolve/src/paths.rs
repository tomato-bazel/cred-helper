//! Where the Tomato Bazel tools keep their state, and the well-known paths they own.
//!
//! The names match what the `tbzl` CLI, the `tbzld` daemon and the Mac app use
//! (`fvkit::brand` in tomato-bazel/tbzl): the `tbzl` settings folder, the
//! `tbzld.sock` socket and the `TBZL_` variable prefix. Change one side and the
//! helper stops finding the registry the app wrote.
//!
//! Mirrors the `directories::ProjectDirs` convention used elsewhere in
//! the workspace (`repos/rules_runpod/cli/src/config.rs`,
//! `repos/mycelium/.../cache.rs`). Every path is overridable via an
//! env var so the daemon, CLI, tests, and the cred-helper can be
//! pointed at a scratch location.

use std::path::PathBuf;

use anyhow::{Context, Result};

/// The settings folder, and the prefix of Keychain item names.
pub const NAME: &str = "tbzl";

/// The daemon's socket file name.
pub const DAEMON_SOCKET: &str = "tbzld.sock";

fn project_dirs() -> Option<directories::ProjectDirs> {
    directories::ProjectDirs::from("", "", NAME)
}

/// Root config/state directory. Honors `$TBZL_CONFIG_DIR`.
pub fn config_dir() -> Result<PathBuf> {
    if let Ok(v) = std::env::var("TBZL_CONFIG_DIR") {
        return Ok(PathBuf::from(v));
    }
    Ok(project_dirs()
        .context("could not resolve a config directory")?
        .config_dir()
        .to_path_buf())
}

/// Create the config directory if missing and return it.
pub fn ensure_config_dir() -> Result<PathBuf> {
    let d = config_dir()?;
    std::fs::create_dir_all(&d).with_context(|| format!("create {}", d.display()))?;
    Ok(d)
}

/// The persisted connection registry (prost-encoded `ConnectionRegistry`).
/// Read by both `tbzld` and the standalone cred-helper fallback path.
pub fn registry_path() -> Result<PathBuf> {
    Ok(config_dir()?.join("connections.pb"))
}

/// Unix-domain socket `tbzld` listens on. Honors `$TBZL_SOCKET`.
pub fn socket_path() -> Result<PathBuf> {
    if let Ok(v) = std::env::var("TBZL_SOCKET") {
        return Ok(PathBuf::from(v));
    }
    if let Some(dirs) = project_dirs() {
        if let Some(rt) = dirs.runtime_dir() {
            return Ok(rt.join(DAEMON_SOCKET));
        }
    }
    Ok(config_dir()?.join(DAEMON_SOCKET))
}

/// The user's `~/.bazelrc`, which `tbzl` co-owns via a managed region.
pub fn user_bazelrc() -> Result<PathBuf> {
    Ok(directories::BaseDirs::new()
        .context("no home directory")?
        .home_dir()
        .join(".bazelrc"))
}
