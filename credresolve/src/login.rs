//! Hosts that a person or a CI job signed in to with `tbzl-login`.
//!
//! `tbzl-login` does the network part (the browser sign-in, the refresh, the token
//! exchange) and owns the session. This module is the per-fetch half: it knows which
//! hosts have a login, from `logins.json` in the settings folder, and asks the
//! `tbzl-login` beside this binary for a token. No TLS stack enters the per-fetch helper.
//!
//! ⛔ THE PROGRAM IS NEVER NAMED BY A FILE OR A VARIABLE. It is `tbzl-login` in the
//! folder this binary runs from, so nothing that can write settings can choose what runs.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};

use crate::paths;

/// The program that signs in and refreshes, installed beside the helper.
pub const PROGRAM: &str = "tbzl-login";

/// How long before its end a token counts as used up.
pub const MARGIN_SECS: u64 = 120;

/// Who a login acts as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// A person, signed in through the browser.
    Person,
    /// The GitHub Actions job this runs in.
    GithubActions,
}

/// One login. Nothing here is secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Login {
    /// The hosts that get this login's token. Never empty; the first one names the session.
    pub hosts: Vec<String>,
    /// The token service, e.g. `https://id.tbzl.dev`.
    pub issuer: String,
    /// The team, by id or by short name.
    pub tenant: String,
    /// The scopes to ask for, separated by spaces.
    pub scope: String,
    /// The audience to ask GitHub for. Empty for a person.
    pub audience: String,
    pub source: Source,
}

impl Login {
    /// The name of this login's session.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.hosts[0]
    }

    fn to_json(&self) -> Value {
        json!({
            "hosts": self.hosts,
            "issuer": self.issuer,
            "tenant": self.tenant,
            "scope": self.scope,
            "audience": self.audience,
            "source": match self.source {
                Source::Person => "person",
                Source::GithubActions => "github-actions",
            },
        })
    }

    fn from_json(v: &Value) -> Result<Self> {
        let text = |key: &str| {
            let value = v.get(key).and_then(Value::as_str);
            value
                .map(str::to_string)
                .with_context(|| format!("a login has no {key}"))
        };
        let hosts = v.get("hosts").and_then(Value::as_array);
        let hosts = hosts.context("a login has no hosts")?.iter();
        let hosts = hosts.map(|h| normal_host(h.as_str().unwrap_or_default()));
        let hosts = hosts.collect::<Result<Vec<_>>>()?;
        ensure!(!hosts.is_empty(), "a login has no hosts");
        Ok(Self {
            hosts,
            issuer: text("issuer")?,
            tenant: text("tenant")?,
            scope: text("scope")?,
            audience: text("audience")?,
            source: match text("source")?.as_str() {
                "person" => Source::Person,
                "github-actions" => Source::GithubActions,
                other => bail!("unknown login source {other:?}"),
            },
        })
    }
}

/// A host name as Bazel's request will carry it: lowercase, no scheme and no port.
///
/// It also names a file and a Keychain item, so only host characters pass.
pub fn normal_host(host: &str) -> Result<String> {
    let host = host.to_ascii_lowercase();
    let allowed = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'.';
    ensure!(
        host.starts_with(|c: char| c.is_ascii_alphanumeric()) && host.bytes().all(allowed),
        "{host:?} is not a host name (leave out the scheme, the port and the path)"
    );
    Ok(host)
}

/// `logins.json` in the settings folder.
pub fn path() -> Result<PathBuf> {
    Ok(paths::config_dir()?.join("logins.json"))
}

/// Every login, or none when nobody signed in.
pub fn load() -> Result<Vec<Login>> {
    let p = path()?;
    let text = match std::fs::read_to_string(&p) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("read {}", p.display())),
    };
    parse(&text).with_context(|| format!("read {}", p.display()))
}

fn parse(text: &str) -> Result<Vec<Login>> {
    let v: Value = serde_json::from_str(text)?;
    let logins = v.get("logins").and_then(Value::as_array);
    logins
        .context("no `logins` list")?
        .iter()
        .map(Login::from_json)
        .collect()
}

/// Replace every login.
pub fn save(logins: &[Login]) -> Result<()> {
    paths::ensure_config_dir()?;
    let logins: Vec<Value> = logins.iter().map(Login::to_json).collect();
    let text = serde_json::to_string_pretty(&json!({ "logins": logins }))?;
    write_private(&path()?, &text)
}

/// Write a file only its owner can read, in one step, so a reader never sees half of it.
pub fn write_private(path: &Path, text: &str) -> Result<()> {
    use std::io::Write;
    let temporary = path.with_extension(format!("tmp{}", std::process::id()));
    let write = || {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&temporary)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&temporary, path)
    };
    let written = write();
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    written.with_context(|| format!("write {}", path.display()))
}

/// The login that covers `host`.
#[must_use]
pub fn find<'a>(logins: &'a [Login], host: &str) -> Option<&'a Login> {
    let covers = |login: &&Login| login.hosts.iter().any(|h| h.eq_ignore_ascii_case(host));
    logins.iter().find(covers)
}

/// Whether someone signed in for `host`, so that an anonymous request is never right.
///
/// An unreadable `logins.json` says so on stderr and counts as no login: the helper also
/// answers for public hosts, and those must keep working.
#[must_use]
pub fn covers(host: &str) -> bool {
    match load() {
        Ok(logins) => find(&logins, host).is_some(),
        Err(e) => {
            eprintln!("cred-helper: {e:#}");
            false
        }
    }
}

/// A token for `host` and the time it ends, in seconds since 1970.
pub(crate) struct Token {
    pub value: String,
    pub expires_at: u64,
}

/// Ask the `tbzl-login` beside this binary. Its own message, if it fails, goes to stderr.
pub(crate) fn token(host: &str) -> Result<Token> {
    let here = std::env::current_exe().context("find this program's folder")?;
    let program = here.with_file_name(PROGRAM);
    ensure!(
        program.is_file(),
        "{host} has a login, but {} is not there. Install {PROGRAM} beside the credential helper",
        program.display()
    );
    let out = Command::new(&program)
        .args(["token", "--host", host])
        .stdin(Stdio::null())
        .stderr(Stdio::inherit())
        .output()
        .with_context(|| format!("run {}", program.display()))?;
    ensure!(out.status.success(), "{PROGRAM} gave no token for {host}");
    parse_token(&out.stdout)
}

fn parse_token(stdout: &[u8]) -> Result<Token> {
    // The parse error is dropped, not shown: it can quote the text, which holds the token.
    let v: Value = serde_json::from_slice(stdout)
        .ok()
        .context("unreadable token")?;
    let value = v
        .get("token")
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty());
    let expires_at = v.get("expires_at").and_then(Value::as_u64);
    Ok(Token {
        value: value.context("no token")?.to_string(),
        expires_at: expires_at.context("no expiry")?,
    })
}

#[cfg(test)]
mod tests {
    use super::{find, normal_host, parse, parse_token, Login, Source};

    fn login(hosts: &[&str]) -> Login {
        Login {
            hosts: hosts.iter().map(ToString::to_string).collect(),
            issuer: "https://id.example".into(),
            tenant: "acme".into(),
            scope: "rbe:cache:read".into(),
            audience: String::new(),
            source: Source::Person,
        }
    }

    #[test]
    fn logins_survive_a_round_trip() {
        let mut job = login(&["cache.example", "rbe.example"]);
        job.source = Source::GithubActions;
        job.audience = "https://id.example".into();
        let logins = [login(&["other.example"]), job];
        let list: Vec<_> = logins.iter().map(Login::to_json).collect();
        let text = serde_json::json!({ "logins": list }).to_string();
        assert_eq!(parse(&text).unwrap(), logins);
    }

    #[test]
    fn only_the_named_hosts_match() {
        let logins = [login(&["cache.example"])];
        assert!(find(&logins, "cache.example").is_some());
        assert!(find(&logins, "CACHE.example").is_some());
        assert!(find(&logins, "x.cache.example").is_none());
        assert!(find(&logins, "example").is_none());
    }

    #[test]
    fn a_host_is_only_a_host() {
        assert_eq!(normal_host("Cache.Example").unwrap(), "cache.example");
        for bad in ["", "..", "../x", "a/b", "a:443", "https://a", "a b", "-a"] {
            assert!(normal_host(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_bad_answer_never_shows_its_text() {
        let e = parse_token(b"\"sekrit").err().unwrap();
        assert!(!format!("{e:#}").contains("sekrit"));
        assert!(parse_token(br#"{"token":"","expires_at":1}"#).is_err());
        assert!(parse_token(br#"{"token":"t"}"#).is_err());
        assert_eq!(
            parse_token(br#"{"token":"t","expires_at":9}"#)
                .unwrap()
                .expires_at,
            9
        );
    }
}
