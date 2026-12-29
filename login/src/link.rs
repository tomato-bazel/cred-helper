//! Linking a GitHub organization to a team, so that its Actions jobs can sign in.
//!
//! The token service does the checking: it asks GitHub whether the person owns the
//! organization. This side opens the two pages a person has to visit, takes the answer
//! that their browser brings back to this machine, and asks for the link.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ring::{digest, rand};
use serde_json::{json, Value};

use crate::flow::path_part;
use crate::http::{call, checked_url, field, plain, printable, Reply};

/// Where the browser comes back to. The sign-in provider has this very address on its list
/// and accepts no other, so the port is fixed.
const PORT: u16 = 47821;
const PATH: &str = "/github";
/// Another port, for the tests, which run side by side.
const PORT_VAR: &str = "TBZL_LOGIN_PORT";

/// How long a person may take for one of the two pages.
const PATIENCE: Duration = Duration::from_secs(600);
const ASK_AGAIN: Duration = Duration::from_secs(3);

/// The token service, as one person and for one team.
pub struct Client<'a> {
    pub issuer: &'a str,
    pub team: &'a str,
    /// Gives a sign-in that is good for some more minutes, renewing it if needed.
    pub access: Box<dyn FnMut() -> Result<String> + 'a>,
}

#[derive(Debug, PartialEq, Eq)]
struct Organization {
    id: u64,
    login: String,
    admin: bool,
}

/// The person's GitHub account, as far as the token service sees it.
struct Account {
    connected: bool,
    install_url: String,
    organizations: Vec<Organization>,
}

impl Client<'_> {
    fn call(&mut self, method: &str, path: &str, body: Option<&Value>) -> Result<Reply> {
        let bearer = (self.access)()?;
        call(method, &format!("{}{path}", self.issuer), &bearer, body)
    }

    /// Where the organizations of the team are.
    fn links(&self) -> Result<String> {
        Ok(format!("/v1/tenants/{}/github", path_part(self.team)?))
    }

    /// Links the organization `name`, and gives its name as GitHub writes it.
    pub fn link(&mut self, name: &str) -> Result<String> {
        let mut account = account(self.call("GET", "/v1/github", None)?)?;
        if !account.connected {
            self.connect()?;
            account = self::account(self.call("GET", "/v1/github", None)?)?;
            ensure!(
                account.connected,
                "GitHub did not stay connected; try again"
            );
        }
        let found = match find(&account.organizations, name) {
            Some(_) => account,
            None => self.wait_for_app(name, &account.install_url)?,
        };
        let found = find(&found.organizations, name).context("the organization is gone")?;
        let shown = plain(&found.login);
        ensure!(
            found.admin,
            "you are a member of {shown}, but only an owner of it can link it"
        );
        let path = format!("{}/{}", self.links()?, found.id);
        self.call("PUT", &path, None)?
            .ok(&format!("link {shown}"))?;
        // Only the link needed the person's GitHub account, so it is not kept.
        let gone = self.call("DELETE", "/v1/github", None);
        if let Err(e) = gone.and_then(|reply| reply.ok("disconnect your GitHub account")) {
            eprintln!("tbzl-login: {shown} is linked, but: {e:#}");
        }
        Ok(shown)
    }

    /// Ends the link of the organization `name`. Needs nothing from GitHub, so it also works
    /// for someone who has left the organization.
    pub fn unlink(&mut self, name: &str) -> Result<String> {
        let links = self.links()?;
        let body = self.call("GET", &links, None)?;
        let linked = organizations(&body.ok("list the team's organizations")?)?;
        let Some(found) = find(&linked, name) else {
            let names: Vec<_> = linked.iter().map(|one| plain(&one.login)).collect();
            match names.as_slice() {
                [] => bail!("the team has no linked organization"),
                names => bail!("{name:?} is not linked; these are: {}", names.join(", ")),
            }
        };
        let shown = plain(&found.login);
        self.call("DELETE", &format!("{links}/{}", found.id), None)?
            .ok(&format!("unlink {shown}"))?;
        Ok(shown)
    }

    /// Connects the person's GitHub account, in their browser.
    fn connect(&mut self) -> Result<()> {
        let port = std::env::var(PORT_VAR)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(PORT);
        // Before the page is shown, so that nothing else can be waiting there.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port));
        let listener = listener.with_context(|| {
            format!("wait for the browser on port {port}, which another program may be using")
        })?;
        let verifier = secret()?;
        let digest = digest::digest(&digest::SHA256, verifier.as_bytes());
        let begin = json!({
            "return_to": format!("http://127.0.0.1:{port}{PATH}"),
            "code_challenge": URL_SAFE_NO_PAD.encode(digest),
        });
        let begun = self.call("POST", "/v1/github/connect", Some(&begin))?;
        let begun = begun.ok("connect your GitHub account")?;
        let page = checked_url(field(&begun, "url")?)?;
        let state = field(&begun, "state")?;
        eprintln!(
            "Open this page in a browser on this machine, to show us which organizations are \
             yours:\n{}",
            printable(&page)
        );
        let code = wait_for_browser(&listener, state)?;
        let end = json!({ "connect_code": code, "code_verifier": verifier, "state": state });
        self.call("POST", "/v1/github/finish", Some(&end))?
            .ok("connect your GitHub account")?;
        Ok(())
    }

    /// GitHub shows us an organization only once our App is on it.
    fn wait_for_app(&mut self, name: &str, install_url: &str) -> Result<Account> {
        eprintln!(
            "Our GitHub App is not on {} yet, or you are not a member of it.\n\
             Open this page and install the App there:\n{}\nWaiting...",
            plain(name),
            printable(&checked_url(install_url)?)
        );
        let started = Instant::now();
        while started.elapsed() < PATIENCE {
            std::thread::sleep(ASK_AGAIN);
            // Losing the network for a moment is no reason to start again.
            let reply = match self.call("GET", "/v1/github", None) {
                Ok(reply) if reply.status < 500 => reply,
                _ => continue,
            };
            let account = account(reply)?;
            ensure!(
                account.connected,
                "GitHub is no longer connected; try again"
            );
            if find(&account.organizations, name).is_some() {
                return Ok(account);
            }
        }
        bail!(
            "the App did not appear on {}. If an owner has to approve it first, run this again \
             afterwards",
            plain(name)
        )
    }
}

fn account(reply: Reply) -> Result<Account> {
    let body = reply.ok("list your GitHub organizations")?;
    let connected = body.get("connected").and_then(Value::as_bool);
    Ok(Account {
        connected: connected.context("the answer has no connected")?,
        install_url: field(&body, "install_url")?.to_string(),
        organizations: organizations(&body)?,
    })
}

fn organizations(body: &Value) -> Result<Vec<Organization>> {
    let all = body.get("organizations").and_then(Value::as_array);
    let all = all.context("the answer has no organizations")?;
    all.iter()
        .map(|one| {
            Ok(Organization {
                id: one["id"].as_u64().context("an organization has no id")?,
                login: field(one, "login")?.to_string(),
                admin: one["admin"].as_bool().unwrap_or(false),
            })
        })
        .collect()
}

/// GitHub's names are the same in capitals and small letters.
fn find<'a>(all: &'a [Organization], name: &str) -> Option<&'a Organization> {
    all.iter().find(|one| one.login.eq_ignore_ascii_case(name))
}

/// 32 random bytes that only this process knows, so that nobody else can finish.
fn secret() -> Result<String> {
    let random = rand::generate::<[u8; 32]>(&rand::SystemRandom::new());
    let random = random
        .ok()
        .context("this machine gives no random numbers")?;
    Ok(URL_SAFE_NO_PAD.encode(random.expose()))
}

/// Answers the browser until it brings the code that belongs to `state`.
fn wait_for_browser(listener: &TcpListener, state: &str) -> Result<String> {
    listener.set_nonblocking(true)?;
    let started = Instant::now();
    while started.elapsed() < PATIENCE {
        let Ok((stream, _)) = listener.accept() else {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        };
        // A browser also opens connections that it never uses. None may hold us up.
        let Some(target) = requested(&stream) else {
            continue;
        };
        match returned(&target, state) {
            Back::Code(code) => {
                show(&stream, "200 OK", "Done. Go back to the terminal.");
                return Ok(code);
            }
            Back::Refused(why) => {
                show(&stream, "200 OK", "GitHub was not connected.");
                bail!("GitHub was not connected: {}", plain(&why));
            }
            // Not ours, so it must not end the wait either.
            Back::Stranger => show(
                &stream,
                "400 Bad Request",
                "This page belongs to another attempt. Run the command again.",
            ),
            Back::Nothing => show(&stream, "404 Not Found", "There is nothing here."),
        }
    }
    bail!("nobody came back from GitHub; run the command again")
}

/// The path and query of a request.
fn requested(stream: &TcpStream) -> Option<String> {
    stream.set_nonblocking(false).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(1))).ok()?;
    let mut reader = BufReader::new(stream.take(16 * 1024));
    let mut first = String::new();
    reader.read_line(&mut first).ok()?;
    // Read to the end: closing with something unread can lose our answer.
    let mut line = String::new();
    while reader.read_line(&mut line).ok()? > 2 {
        line.clear();
    }
    let mut words = first.split(' ');
    (words.next()? == "GET").then(|| words.next().map(str::to_string))?
}

#[derive(Debug, PartialEq, Eq)]
enum Back {
    Code(String),
    Refused(String),
    Stranger,
    Nothing,
}

fn returned(target: &str, state: &str) -> Back {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    if path != PATH {
        return Back::Nothing;
    }
    let value = |key: &str| {
        let mut pairs = query.split('&').filter_map(|pair| pair.split_once('='));
        pairs.find(|(k, _)| *k == key).map(|(_, v)| decoded(v))
    };
    if value("state").as_deref() != Some(state) {
        return Back::Stranger;
    }
    match (value("error"), value("connect_code")) {
        (Some(why), _) => Back::Refused(why),
        (None, Some(code)) if !code.is_empty() => Back::Code(code),
        _ => Back::Stranger,
    }
}

fn decoded(text: &str) -> String {
    let mut out = Vec::new();
    let mut rest = text.as_bytes();
    while let [first, tail @ ..] = rest {
        let hex = tail.get(..2).and_then(|two| std::str::from_utf8(two).ok());
        let byte = hex.and_then(|two| u8::from_str_radix(two, 16).ok());
        rest = tail;
        out.push(match (first, byte) {
            (b'%', Some(byte)) => {
                rest = &tail[2..];
                byte
            }
            (b'+', _) => b' ',
            _ => *first,
        });
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `text` is always one of ours: nothing from the request goes into the page.
fn show(mut stream: &TcpStream, status: &str, text: &str) {
    let page = format!("<!doctype html><title>tbzl-login</title><p>{text}</p>");
    // The browser may be gone already, which changes nothing.
    let _ = write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n\
         Connection: close\r\n\r\n{page}",
        page.len()
    );
}

#[cfg(test)]
mod tests {
    use super::{decoded, find, returned, secret, Back, Organization};

    #[test]
    fn only_the_answer_to_our_own_question_counts() {
        let back = |target| returned(target, "s 1");
        assert_eq!(
            back("/github?connect_code=a%2Bb&state=s%201"),
            Back::Code("a+b".into())
        );
        assert_eq!(back("/github?connect_code=c&state=other"), Back::Stranger);
        assert_eq!(back("/github?connect_code=c"), Back::Stranger);
        assert_eq!(back("/github?state=s+1"), Back::Stranger);
        assert_eq!(back("/github?connect_code=&state=s+1"), Back::Stranger);
        // Someone else's page must not be able to end the wait.
        assert_eq!(back("/github?error=access_denied"), Back::Stranger);
        assert_eq!(
            back("/github?error=access_denied&state=s+1"),
            Back::Refused("access_denied".into())
        );
        assert_eq!(back("/favicon.ico"), Back::Nothing);
    }

    #[test]
    fn broken_escapes_are_left_alone() {
        assert_eq!(decoded("a%2"), "a%2");
        assert_eq!(decoded("%zz%"), "%zz%");
        assert_eq!(decoded("%c3%a9"), "é");
        assert_eq!(decoded("%é"), "%é");
    }

    #[test]
    fn an_organization_is_found_in_any_case() {
        let all = [Organization {
            id: 1,
            login: "Acme-Inc".into(),
            admin: true,
        }];
        assert_eq!(find(&all, "acme-inc"), Some(&all[0]));
        assert_eq!(find(&all, "acme"), None);
    }

    #[test]
    fn every_secret_is_new_and_long_enough() {
        let (one, two) = (secret().unwrap(), secret().unwrap());
        assert_eq!(one.len(), 43);
        assert_ne!(one, two);
    }
}
