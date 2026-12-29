//! The sign-in, the renewal and the exchange.
//!
//! A person signs in with the OAuth device flow (RFC 8628) at the provider the token
//! service names. A job proves itself with GitHub's OIDC token. Either proof is then
//! exchanged at the token service (RFC 8693) for a token that acts in one team.

use std::time::{Duration, Instant};

use anyhow::{bail, ensure, Context, Result};
use credresolve::login::Login;
use serde_json::{json, Value};

use crate::http::{checked_url, field, get, plain, post_form, post_json};
use crate::store::{now, Session};

const DEVICE_CODE: &str = "urn:ietf:params:oauth:grant-type:device_code";
const TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const TOKEN_TYPE_JWT: &str = "urn:ietf:params:oauth:token-type:jwt";

/// Where people sign in, as the token service publishes it.
pub struct Provider {
    client_id: String,
    device_endpoint: String,
    token_endpoint: String,
}

/// A person's sign-in at the provider.
pub struct Person {
    pub access_token: String,
    pub refresh_token: String,
}

pub struct Team {
    pub id: String,
    pub name: String,
    /// New teams wait until the operator switches them on.
    pub active: bool,
}

impl Team {
    fn read(body: &Value) -> Result<Self> {
        Ok(Self {
            id: field(body, "tenant_id")?.to_string(),
            name: field(body, "slug")?.to_string(),
            active: field(body, "state")? == "active",
        })
    }
}

pub fn provider(issuer: &str) -> Result<Provider> {
    let what = "ask the token service where to sign in";
    let body = get(&format!("{issuer}/.well-known/tbzl-login"), None)?.ok(what)?;
    Ok(Provider {
        client_id: field(&body, "client_id")?.to_string(),
        device_endpoint: checked_url(field(&body, "device_authorization_endpoint")?)?,
        token_endpoint: checked_url(field(&body, "token_endpoint")?)?,
    })
}

/// Shows a code, and waits for the person to approve it in their browser.
pub fn browser_sign_in(provider: &Provider) -> Result<Person> {
    let form = [("client_id", provider.client_id.as_str())];
    let body = post_form(&provider.device_endpoint, &form)?.ok("start the sign-in")?;
    let seconds = |key| body.get(key).and_then(Value::as_u64);
    let device_code = field(&body, "device_code")?;
    let page = field(&body, "verification_uri_complete");
    let page = checked_url(page.or_else(|_| field(&body, "verification_uri"))?)?;
    eprintln!(
        "Open {}\nand check that it shows this code: {}",
        plain(&page),
        plain(field(&body, "user_code")?)
    );
    let lifetime = Duration::from_secs(seconds("expires_in").unwrap_or(300).min(3600));
    let started = Instant::now();
    let mut wait = seconds("interval").unwrap_or(5).clamp(1, 60);
    while started.elapsed() < lifetime {
        std::thread::sleep(Duration::from_secs(wait));
        let form = [
            ("grant_type", DEVICE_CODE),
            ("device_code", device_code),
            ("client_id", &provider.client_id),
        ];
        // Losing the network for a moment is no reason to start again.
        let Ok(reply) = post_form(&provider.token_endpoint, &form) else {
            continue;
        };
        let error = reply.body.get("error").and_then(Value::as_str);
        match next_wait(error, wait) {
            Some(next) => wait = next,
            None => return person(&reply.ok("sign in")?),
        }
    }
    bail!("the code ran out before it was approved; run the command again")
}

/// How long to wait before asking again, or `None` when the answer is final.
fn next_wait(error: Option<&str>, wait: u64) -> Option<u64> {
    match error {
        Some("authorization_pending") => Some(wait),
        Some("slow_down") => Some(wait + 5),
        _ => None,
    }
}

fn person(body: &Value) -> Result<Person> {
    Ok(Person {
        access_token: field(body, "access_token")?.to_string(),
        refresh_token: field(body, "refresh_token")?.to_string(),
    })
}

/// Trades the refresh token for a new sign-in. The old refresh token stops working.
pub fn refresh(provider: &Provider, refresh_token: &str) -> Result<Person> {
    let form = [
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
        ("client_id", &provider.client_id),
    ];
    let reply = post_form(&provider.token_endpoint, &form)?;
    if reply.body.get("error").and_then(Value::as_str) == Some("invalid_grant") {
        bail!("the sign-in has ended; run `tbzl-login login` again");
    }
    person(&reply.ok("renew the sign-in")?)
}

/// The team to act in: the one asked for, or the only one there is.
pub fn choose_team(issuer: &str, access_token: &str, wanted: &str) -> Result<Team> {
    let me = get(&format!("{issuer}/v1/me"), Some(access_token))?.ok("list your teams")?;
    let teams = me.get("tenants").and_then(Value::as_array);
    let entry = pick(teams.context("the answer has no teams")?, wanted)?;
    let team = Team::read(entry)?;
    if invited(entry) {
        accept(issuer, access_token, &team.id)?;
    }
    Ok(team)
}

fn invited(team: &Value) -> bool {
    team.get("invited")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn pick<'a>(teams: &'a [Value], wanted: &str) -> Result<&'a Value> {
    let name = |team: &Value| plain(field(team, "slug").unwrap_or("?"));
    if !wanted.is_empty() {
        let is = |team: &&Value| ["tenant_id", "slug"].iter().any(|k| team[k] == wanted);
        return teams
            .iter()
            .find(is)
            .with_context(|| format!("you are not in a team {wanted:?}"));
    }
    // An invitation is only accepted by naming the team.
    let (invitations, joined): (Vec<_>, Vec<_>) = teams.iter().partition(|t| invited(t));
    let list = |teams: &[&Value]| teams.iter().map(|t| name(t)).collect::<Vec<_>>().join(", ");
    match (joined.as_slice(), invitations.as_slice()) {
        ([team], _) => Ok(team),
        ([], []) => bail!("you are in no team yet; create one with --new-team <name>"),
        ([], invitations) => bail!(
            "you are in no team yet, but you are invited to: {}. Accept with --team <name>",
            list(invitations)
        ),
        (teams, _) => bail!("choose a team with --team <name>: {}", list(teams)),
    }
}

/// Checks an id before it becomes part of an address.
pub fn path_part(id: &str) -> Result<&str> {
    let safe = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
    let usable = !id.is_empty() && id.bytes().all(safe);
    ensure!(usable, "the team has an unusable id");
    Ok(id)
}

fn accept(issuer: &str, access_token: &str, id: &str) -> Result<()> {
    let url = format!("{issuer}/v1/tenants/{}/accept", path_part(id)?);
    post_json(&url, access_token, &json!({}))?.ok("accept the invitation")?;
    Ok(())
}

pub fn create_team(issuer: &str, access_token: &str, name: &str) -> Result<Team> {
    let body = json!({ "slug": name, "display_name": name });
    let reply = post_json(&format!("{issuer}/v1/tenants"), access_token, &body)?;
    Team::read(&reply.ok("create the team")?)
}

/// Trades a proof of who this is for a token that acts in the login's team.
pub fn exchange(login: &Login, proof: &str) -> Result<Session> {
    let asked = now();
    let form = [
        ("grant_type", TOKEN_EXCHANGE),
        ("subject_token", proof),
        ("subject_token_type", TOKEN_TYPE_JWT),
        ("tenant", &login.tenant),
        ("scope", &login.scope),
    ];
    let body = post_form(&format!("{}/token", login.issuer), &form)?;
    let body = body.ok(&format!("get a token for team {}", login.tenant))?;
    let lifetime = body.get("expires_in").and_then(Value::as_u64);
    Ok(Session {
        refresh_token: String::new(),
        token: field(&body, "access_token")?.to_string(),
        expires_at: asked + lifetime.context("the answer has no expires_in")?,
    })
}

/// This job's OIDC token, from the endpoint GitHub gives a job with `id-token: write`.
pub fn github_token(audience: &str) -> Result<String> {
    let var = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
    let url = var("ACTIONS_ID_TOKEN_REQUEST_URL");
    let bearer = var("ACTIONS_ID_TOKEN_REQUEST_TOKEN");
    let (Some(url), Some(bearer)) = (url, bearer) else {
        bail!("GitHub gives this job no identity; add `permissions: id-token: write` to it");
    };
    let join = if url.contains('?') { '&' } else { '?' };
    let url = format!("{url}{join}audience={}", encoded(audience));
    let body = get(&url, Some(&bearer))?.ok("ask GitHub for this job's identity")?;
    Ok(field(&body, "value")?.to_string())
}

fn encoded(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{encoded, next_wait, pick};
    use serde_json::json;

    #[test]
    fn polling_follows_the_servers_pace() {
        assert_eq!(next_wait(Some("authorization_pending"), 5), Some(5));
        assert_eq!(next_wait(Some("slow_down"), 5), Some(10));
        assert_eq!(next_wait(Some("access_denied"), 5), None);
        assert_eq!(next_wait(None, 5), None);
    }

    #[test]
    fn a_team_is_only_guessed_when_there_is_one() {
        let team = |slug: &str, invited: bool| json!({"tenant_id": format!("id-{slug}"), "slug": slug, "invited": invited});
        let (a, b, inv) = (team("a", false), team("b", false), team("inv", true));
        assert!(pick(&[], "")
            .unwrap_err()
            .to_string()
            .contains("--new-team"));
        assert_eq!(pick(&[a.clone(), inv.clone()], "").unwrap(), &a);
        assert!(pick(&[a.clone(), b.clone()], "")
            .unwrap_err()
            .to_string()
            .contains("a, b"));
        // An invitation is never accepted by default, only by name.
        assert!(pick(std::slice::from_ref(&inv), "").is_err());
        assert_eq!(pick(&[a.clone(), inv.clone()], "inv").unwrap(), &inv);
        assert_eq!(pick(&[a, b.clone()], "id-b").unwrap(), &b);
        assert!(pick(&[b], "zzz").is_err());
    }

    #[test]
    fn an_audience_is_escaped() {
        assert_eq!(encoded("https://id.example"), "https%3A%2F%2Fid.example");
    }
}
