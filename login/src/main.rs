//! `tbzl-login` signs a person or a GitHub Actions job in to a hosted Tomato Bazel
//! service, and gives the credential helper short-lived tokens from then on.
//!
//! ```text
//! tbzl-login login  --issuer https://id.tbzl.dev --host cache.tbzl.dev
//! tbzl-login github --issuer https://id.tbzl.dev --host cache.tbzl.dev --team acme
//! ```
//!
//! After either one, `cred-helper` answers for the host by running `tbzl-login token`,
//! which renews the token when it is nearly used up. It is a separate program from the
//! helper for the reason `fastverk-oidc` is: Bazel runs the helper for every host it
//! fetches from, and that program should hold no TLS stack.
//!
//! No token is ever a command-line argument, and only `token` prints one.

mod flow;
mod http;
mod link;
mod store;

use std::time::{Duration, Instant};

use anyhow::{bail, ensure, Context, Result};
use credresolve::login::{self, Login, Source, MARGIN_SECS};

use crate::http::{checked_url, plain};
use crate::store::Session;

const USAGE: &str = "\
usage: tbzl-login <command> [options]

  login   sign in through the browser
            --issuer <url>       the token service, for example https://id.tbzl.dev
            --host <host>        a host to authenticate to; repeat it for more than one
            --team <name>        the team to act in; needed when you are in several.
                                 Naming a team that invited you accepts the invitation
            --new-team <name>    create a team and act in it (letters, digits and dashes)
            --scope <scopes>     default: rbe:cache:read
  github  sign in as this GitHub Actions job (needs `permissions: id-token: write`)
            --issuer, --host, --team and --scope as above; --team is required
            --audience <aud>     default: the issuer
  link    let the GitHub Actions jobs of an organization sign in to your team
            --org <name>         the GitHub organization, which you must own
            --host <host>        the login to use; needed when you have several
  unlink  end that: --org <name>, and --host as above
  status  list the logins
  logout  forget a login: --host <host>, or --all
  token   print a token as JSON, for the credential helper: --host <host>
";

/// What a person gets unless they ask for more: a laptop reads the shared cache.
const DEFAULT_SCOPE: &str = "rbe:cache:read";

fn main() -> std::process::ExitCode {
    match run(std::env::args().skip(1)) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("tbzl-login: {e:#}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Options {
    issuer: String,
    hosts: Vec<String>,
    team: String,
    new_team: String,
    scope: String,
    audience: String,
    org: String,
    all: bool,
}

/// Reads the options `command` takes, and refuses any other.
fn options(command: &str, mut args: impl Iterator<Item = String>) -> Result<Options> {
    let allowed: &[&str] = match command {
        "login" => &["--issuer", "--host", "--team", "--new-team", "--scope"],
        "github" => &["--issuer", "--host", "--team", "--scope", "--audience"],
        "link" | "unlink" => &["--org", "--host"],
        "logout" => &["--host", "--all"],
        "token" => &["--host"],
        _ => &[],
    };
    let mut o = Options::default();
    while let Some(flag) = args.next() {
        ensure!(
            allowed.contains(&flag.as_str()),
            "`{command}` does not take {flag:?}"
        );
        if flag == "--all" {
            o.all = true;
            continue;
        }
        let value = args.next().filter(|v| !v.is_empty());
        let value = value.with_context(|| format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--host" => {
                let host = login::normal_host(&value)?;
                if !o.hosts.contains(&host) {
                    o.hosts.push(host);
                }
            }
            "--issuer" => o.issuer = checked_url(value.trim_end_matches('/'))?,
            "--team" => o.team = value,
            "--new-team" => o.new_team = value,
            "--scope" => o.scope = value,
            "--org" => o.org = value,
            _ => o.audience = value,
        }
    }
    Ok(o)
}

fn run(mut args: impl Iterator<Item = String>) -> Result<()> {
    let command = args.next().unwrap_or_default();
    match command.as_str() {
        "login" => sign_in(options(&command, args)?),
        "github" => github(options(&command, args)?),
        "link" | "unlink" => organization(&command, &options(&command, args)?),
        "status" => {
            options(&command, args)?;
            status()
        }
        "logout" => logout(&options(&command, args)?),
        "token" => {
            let o = options(&command, args)?;
            let [host] = o.hosts.as_slice() else {
                bail!("`token` takes one --host");
            };
            token(host)
        }
        "" | "help" | "-h" | "--help" => {
            print!("{USAGE}");
            Ok(())
        }
        other => bail!("unknown command {other:?}\n\n{USAGE}"),
    }
}

/// The parts of a login that both kinds share.
fn new_login(o: Options, source: Source) -> Result<Login> {
    ensure!(!o.issuer.is_empty(), "--issuer is required");
    ensure!(!o.hosts.is_empty(), "--host is required");
    let scope = Some(o.scope).filter(|s| !s.is_empty());
    Ok(Login {
        hosts: o.hosts,
        tenant: o.team,
        scope: scope.unwrap_or_else(|| DEFAULT_SCOPE.to_string()),
        audience: match source {
            Source::Person => String::new(),
            Source::GithubActions if o.audience.is_empty() => o.issuer.clone(),
            Source::GithubActions => o.audience,
        },
        issuer: o.issuer,
        source,
    })
}

fn sign_in(mut o: Options) -> Result<()> {
    ensure!(
        o.team.is_empty() || o.new_team.is_empty(),
        "--team and --new-team exclude each other"
    );
    let new_team = std::mem::take(&mut o.new_team);
    let mut login = new_login(o, Source::Person)?;
    let provider = flow::provider(&login.issuer)?;
    let person = flow::browser_sign_in(&provider)?;
    let team = if new_team.is_empty() {
        flow::choose_team(&login.issuer, &person.access_token, &login.tenant)?
    } else {
        flow::create_team(&login.issuer, &person.access_token, &new_team)?
    };
    if !team.active {
        // Not an error: the team is there, and a second --new-team would be one.
        eprintln!(
            "The team {0} is not switched on yet. When it is, sign in again with --team {0}.",
            plain(&team.name)
        );
        return Ok(());
    }
    login.tenant = team.id;
    // Exchanged before anything is saved, so that a login that is listed is one that worked.
    let minted = flow::exchange(&login, &person.access_token)?;
    let session = Session {
        refresh_token: person.refresh_token,
        ..minted
    };
    keep(login, &session)?;
    eprintln!("Signed in to {}.", plain(&team.name));
    Ok(())
}

fn github(o: Options) -> Result<()> {
    ensure!(!o.team.is_empty(), "--team is required");
    let login = new_login(o, Source::GithubActions)?;
    let session = flow::exchange(&login, &flow::github_token(&login.audience)?)?;
    let team = login.tenant.clone();
    keep(login, &session)?;
    eprintln!("This job is signed in to {}.", plain(&team));
    Ok(())
}

/// How long to use a person's sign-in before asking for a new one. It lasts five minutes.
const FRESH: Duration = Duration::from_secs(180);

fn organization(command: &str, o: &Options) -> Result<()> {
    ensure!(!o.org.is_empty(), "--org is required");
    let logins = login::load()?;
    let login = own_login(&logins, &o.hosts)?;
    let mut sign_in: Option<(Instant, String)> = None;
    let access = || match &sign_in {
        Some((since, token)) if since.elapsed() < FRESH => Ok(token.clone()),
        _ => {
            let _one = store::lock(login)?;
            let token = sign_in_again(login, &mut store::read(login)?)?;
            sign_in = Some((Instant::now(), token.clone()));
            Ok(token)
        }
    };
    let mut client = link::Client {
        issuer: &login.issuer,
        team: &login.tenant,
        access: Box::new(access),
    };
    if command == "unlink" {
        let name = client.unlink(&o.org)?;
        eprintln!(
            "Unlinked {name}. Its jobs get no new tokens; the last ones end within the hour."
        );
        return Ok(());
    }
    let name = client.link(&o.org)?;
    eprintln!(
        "Linked {name}. Jobs in all of its repositories can now sign in with\n  \
         tbzl-login github --issuer {} --host {} --team {}",
        plain(&login.issuer),
        plain(login.id()),
        plain(&login.tenant)
    );
    Ok(())
}

/// The person's login for one of `hosts`, or the only one there is.
fn own_login<'a>(logins: &'a [Login], hosts: &[String]) -> Result<&'a Login> {
    let own = logins.iter().filter(|l| l.source == Source::Person);
    let own = own.filter(|l| hosts.is_empty() || l.hosts.iter().any(|h| hosts.contains(h)));
    match own.collect::<Vec<_>>().as_slice() {
        [one] => Ok(one),
        [] => bail!("sign in with `tbzl-login login` first"),
        several => {
            let ids: Vec<_> = several.iter().map(|l| plain(l.id())).collect();
            bail!("choose a login with --host <host>: {}", ids.join(", "))
        }
    }
}

/// Saves a login, replacing any that covered one of its hosts.
fn keep(login: Login, session: &Session) -> Result<()> {
    let _all = store::lock_all()?;
    let (replaced, mut logins): (Vec<_>, Vec<_>) = login::load()?
        .into_iter()
        .partition(|old| old.hosts.iter().any(|h| login.hosts.contains(h)));
    for old in &replaced {
        let _one = store::lock(old)?;
        store::delete(old)?;
    }
    {
        let _one = store::lock(&login)?;
        store::write(&login, session)?;
    }
    logins.push(login);
    login::save(&logins)
}

fn status() -> Result<()> {
    let logins = login::load()?;
    if logins.is_empty() {
        println!("No logins.");
    }
    for login in logins {
        let who = match login.source {
            Source::Person => "person",
            Source::GithubActions => "GitHub Actions job",
        };
        println!(
            "{}\n  team {}, as a {who}, {} from {}",
            plain(&login.hosts.join(", ")),
            plain(&login.tenant),
            plain(&login.scope),
            plain(&login.issuer)
        );
    }
    Ok(())
}

fn logout(o: &Options) -> Result<()> {
    ensure!(
        o.all != !o.hosts.is_empty(),
        "`logout` takes --host or --all"
    );
    let _all = store::lock_all()?;
    let (gone, kept): (Vec<_>, Vec<_>) = login::load()?
        .into_iter()
        .partition(|l| o.all || l.hosts.iter().any(|h| o.hosts.contains(h)));
    ensure!(o.all || !gone.is_empty(), "there is no login for that host");
    for login in &gone {
        let _one = store::lock(login)?;
        store::delete(login)?;
    }
    login::save(&kept)?;
    println!("Forgot {} login(s).", gone.len());
    Ok(())
}

/// Prints a token with some life left, renewing it if needed.
fn token(host: &str) -> Result<()> {
    let logins = login::load()?;
    let login = login::find(&logins, host);
    let login = login.with_context(|| format!("there is no login for {host}"))?;
    // Held through the renewal: a refresh token works once, so two builds that renew
    // together would otherwise sign each other out.
    let _one = store::lock(login)?;
    let mut session = store::read(login)?;
    let now = store::now();
    if session.expires_at <= now + MARGIN_SECS {
        match renew(login, &mut session) {
            Ok(()) => {}
            // The old token is still good for a moment, which may outlast the trouble.
            Err(e) if session.expires_at > now + 10 => eprintln!("tbzl-login: {e:#}"),
            Err(e) => return Err(e),
        }
    }
    let answer = serde_json::json!({
        "token": session.token,
        "expires_at": session.expires_at,
    });
    println!("{answer}");
    Ok(())
}

fn renew(login: &Login, session: &mut Session) -> Result<()> {
    let proof = match login.source {
        Source::GithubActions => flow::github_token(&login.audience)?,
        Source::Person => sign_in_again(login, session)?,
    };
    let minted = flow::exchange(login, &proof)?;
    session.token = minted.token;
    session.expires_at = minted.expires_at;
    store::write(login, session)
}

/// A new sign-in for a person, from the one that is kept. The caller holds the login's lock.
fn sign_in_again(login: &Login, session: &mut Session) -> Result<String> {
    let provider = flow::provider(&login.issuer)?;
    let person = flow::refresh(&provider, &session.refresh_token)
        .with_context(|| format!("renew the sign-in for {}", login.id()))?;
    // Saved before it is used: the old refresh token no longer works.
    session.refresh_token = person.refresh_token;
    store::write(login, session)?;
    Ok(person.access_token)
}

#[cfg(test)]
mod tests {
    use super::{new_login, options, Options};
    use credresolve::login::Source;

    fn parse(command: &str, args: &[&str]) -> anyhow::Result<Options> {
        options(command, args.iter().map(ToString::to_string))
    }

    #[test]
    fn options_are_checked_per_command() {
        let o = parse(
            "login",
            &[
                "--issuer",
                "https://id.example/",
                "--host",
                "A.example",
                "--host",
                "a.example",
            ],
        );
        let o = o.unwrap();
        assert_eq!(o.issuer, "https://id.example");
        assert_eq!(o.hosts, ["a.example"]);
        assert!(parse("login", &["--audience", "x"]).is_err());
        assert!(parse("login", &["--host"]).is_err());
        assert!(parse("login", &["--host", "https://a.example"]).is_err());
        assert!(parse("status", &["--host", "a.example"]).is_err());
        assert!(parse("github", &["--issuer", "http://id.example"]).is_err());
        assert_eq!(parse("link", &["--org", "acme"]).unwrap().org, "acme");
        assert!(parse("link", &["--all"]).is_err());
        assert!(parse("login", &["--org", "acme"]).is_err());
    }

    #[test]
    fn defaults_are_the_smallest_ones() {
        let args = [
            "--issuer",
            "https://id.example",
            "--host",
            "a.example",
            "--team",
            "t",
        ];
        let job = new_login(parse("github", &args).unwrap(), Source::GithubActions).unwrap();
        assert_eq!(job.audience, "https://id.example");
        assert_eq!(job.scope, "rbe:cache:read");
        let person = new_login(parse("login", &args).unwrap(), Source::Person).unwrap();
        assert_eq!(person.audience, "");
        assert!(new_login(Options::default(), Source::Person).is_err());
    }
}
