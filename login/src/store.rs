//! Where a login's session is kept: the macOS Keychain for a person on a Mac, and
//! otherwise a file only the owner can read.

use std::fs::File;
use std::path::PathBuf;

use anyhow::{Context, Result};
use credresolve::login::{write_private, Login, Source};
use credresolve::{credstore, paths};
use serde_json::{json, Value};

const KEYCHAIN_SERVICE: &str = "tbzl.login";

/// `file` keeps a person's session in a file on a Mac too: for a Mac with no unlocked
/// Keychain, such as one reached over ssh, and for the tests.
const STORE_VAR: &str = "TBZL_LOGIN_STORE";

/// The secret half of a login.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Session {
    /// Renews a person's sign-in, once. Empty for a job, which asks GitHub each time.
    pub refresh_token: String,
    /// The current token.
    pub token: String,
    /// When it ends, in seconds since 1970.
    pub expires_at: u64,
}

pub fn now() -> u64 {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    since.map_or(0, |d| d.as_secs())
}

fn in_keychain(login: &Login) -> bool {
    let file = std::env::var(STORE_VAR).is_ok_and(|v| v == "file");
    cfg!(target_os = "macos") && login.source == Source::Person && !file
}

fn folder() -> Result<PathBuf> {
    let folder = paths::ensure_config_dir()?.join("logins.d");
    std::fs::create_dir_all(&folder).with_context(|| format!("create {}", folder.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(folder)
}

/// Held while a login's session changes. Dropping it, or dying, releases it.
pub fn lock(login: &Login) -> Result<File> {
    locked(folder()?.join(format!("{}.lock", login.id())))
}

/// Held while the list of logins changes.
pub fn lock_all() -> Result<File> {
    locked(paths::ensure_config_dir()?.join("logins.lock"))
}

fn locked(path: PathBuf) -> Result<File> {
    let file = File::options().create(true).append(true).open(&path);
    let file = file.with_context(|| format!("open {}", path.display()))?;
    file.lock()
        .with_context(|| format!("lock {}", path.display()))?;
    Ok(file)
}

fn file(login: &Login) -> Result<PathBuf> {
    Ok(folder()?.join(format!("{}.json", login.id())))
}

pub fn read(login: &Login) -> Result<Session> {
    let text = if in_keychain(login) {
        credstore::get_direct(KEYCHAIN_SERVICE, login.id())?
    } else {
        std::fs::read_to_string(file(login)?).ok()
    };
    let missing = || format!("the session for {} is gone; sign in again", login.id());
    let text = text.with_context(missing)?;
    // The parse error is dropped, not shown: it can quote the text, which holds tokens.
    let v: Value = serde_json::from_str(&text).ok().with_context(missing)?;
    let part = |key| {
        v.get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    Ok(Session {
        refresh_token: part("refresh_token"),
        token: part("token"),
        expires_at: v.get("expires_at").and_then(Value::as_u64).unwrap_or(0),
    })
}

pub fn write(login: &Login, session: &Session) -> Result<()> {
    let text = json!({
        "refresh_token": session.refresh_token,
        "token": session.token,
        "expires_at": session.expires_at,
    });
    if in_keychain(login) {
        credstore::set(KEYCHAIN_SERVICE, login.id(), &text.to_string())
    } else {
        write_private(&file(login)?, &text.to_string())
    }
}

pub fn delete(login: &Login) -> Result<()> {
    if in_keychain(login) {
        credstore::delete(KEYCHAIN_SERVICE, login.id())?;
    }
    // Always, in case the login was made with the other store.
    let path = file(login)?;
    match std::fs::remove_file(&path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(e).with_context(|| format!("delete {}", path.display()))
        }
        _ => Ok(()),
    }
}
