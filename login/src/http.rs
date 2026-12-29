//! The few HTTP requests a login needs.

use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use serde_json::Value;

/// Bazel gives the credential helper ten seconds, and a renewal is up to three requests.
const TIMEOUT: Duration = Duration::from_secs(5);
/// For a request that a person waits for, and that the server answers by asking others.
const PATIENT: Duration = Duration::from_secs(30);
const RETRY_AFTER: Duration = Duration::from_millis(300);

/// A server's answer. Every server here speaks JSON, errors included.
pub struct Reply {
    pub status: u16,
    pub body: Value,
}

impl Reply {
    /// The body of a success, or an error naming `what` and the server's reason.
    pub fn ok(self, what: &str) -> Result<Value> {
        if (200..300).contains(&self.status) {
            return Ok(self.body);
        }
        let text = |key| self.body.get(key).and_then(Value::as_str);
        let reason = text("error_description").or_else(|| text("error"));
        let reason = reason
            .or_else(|| text("message"))
            .unwrap_or("no reason given");
        bail!("{what}: {} (HTTP {})", plain(reason), self.status)
    }
}

/// `url` if it is https, or plain http to this machine, which only tests use.
///
/// Tokens go to these addresses, and some of them come from a server's answer.
pub fn checked_url(url: &str) -> Result<String> {
    let local = ["http://127.0.0.1:", "http://localhost:", "http://[::1]:"];
    let local = local.iter().any(|start| {
        let rest = url.strip_prefix(start).unwrap_or_default();
        let port = rest.split('/').next().unwrap_or_default();
        !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit())
    });
    ensure!(
        local || url.starts_with("https://"),
        "{:?} is not an https address",
        plain(url)
    );
    Ok(url.to_string())
}

/// Text from a server, safe to print on a terminal: no control characters, bounded.
pub fn plain(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(300).collect()
}

/// The same for an address that is to be opened, which would be useless when cut.
pub fn printable(url: &str) -> String {
    url.chars().filter(|c| !c.is_control()).collect()
}

/// A string field that must be there. The error names the field, never the contents.
pub fn field<'a>(body: &'a Value, key: &str) -> Result<&'a str> {
    let value = body
        .get(key)
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty());
    value.with_context(|| format!("the answer has no {key}"))
}

pub fn get(url: &str, bearer: Option<&str>) -> Result<Reply> {
    send("GET", url, bearer, |request| request.call())
}

pub fn post_form(url: &str, form: &[(&str, &str)]) -> Result<Reply> {
    send("POST", url, None, |request| request.send_form(form))
}

pub fn post_json(url: &str, bearer: &str, body: &Value) -> Result<Reply> {
    let text = body.to_string();
    // Sent once: a repeat of a request that did go through would fail as a duplicate.
    once("POST", url, Some(bearer), TIMEOUT, |request| {
        request
            .set("Content-Type", "application/json")
            .send_string(&text)
    })
}

/// One request, sent once, with time for the server to ask others before it answers.
pub fn call(method: &str, url: &str, bearer: &str, body: Option<&Value>) -> Result<Reply> {
    let text = body.map(Value::to_string);
    once(method, url, Some(bearer), PATIENT, |request| match &text {
        Some(text) => request
            .set("Content-Type", "application/json")
            .send_string(text),
        None => request.call(),
    })
}

/// Sends a request, and once more if the server was out of reach or failing.
fn send(
    method: &str,
    url: &str,
    bearer: Option<&str>,
    call: impl Fn(ureq::Request) -> Result<ureq::Response, ureq::Error>,
) -> Result<Reply> {
    match once(method, url, bearer, TIMEOUT, &call) {
        Ok(reply) if reply.status < 500 => Ok(reply),
        _ => {
            std::thread::sleep(RETRY_AFTER);
            once(method, url, bearer, TIMEOUT, &call)
        }
    }
}

fn once(
    method: &str,
    url: &str,
    bearer: Option<&str>,
    timeout: Duration,
    call: impl Fn(ureq::Request) -> Result<ureq::Response, ureq::Error>,
) -> Result<Reply> {
    let url = checked_url(url)?;
    let agent = ureq::AgentBuilder::new()
        .timeout(timeout)
        // A redirect could carry a token to another server.
        .redirects(0)
        // The usual HTTPS_PROXY variables, but never for this machine.
        .try_proxy_from_env(url.starts_with("https://"))
        .build();
    let mut request = agent
        .request(method, &url)
        .set("Accept", "application/json");
    if let Some(bearer) = bearer {
        request = request.set("Authorization", &format!("Bearer {bearer}"));
    }
    let response = match call(request) {
        Ok(response) | Err(ureq::Error::Status(_, response)) => response,
        Err(e) => return Err(e).with_context(|| format!("cannot reach {}", origin(&url))),
    };
    let status = response.status();
    let text = response.into_string();
    let text = text.with_context(|| format!("read the answer of {}", origin(&url)))?;
    // An empty or non-JSON body becomes null; `field` and `ok` then say what is missing.
    let body = serde_json::from_str(&text).unwrap_or(Value::Null);
    Ok(Reply { status, body })
}

fn origin(url: &str) -> &str {
    let start = url.find("://").map_or(0, |i| i + 3);
    let end = url[start..]
        .find(['/', '?'])
        .map_or(url.len(), |i| start + i);
    &url[..end]
}

#[cfg(test)]
mod tests {
    use super::{checked_url, origin, plain, Reply};
    use serde_json::json;

    #[test]
    fn tokens_only_travel_over_https_or_to_this_machine() {
        for good in [
            "https://id.example/x",
            "http://127.0.0.1:80/x",
            "http://[::1]:8",
        ] {
            assert!(checked_url(good).is_ok(), "{good}");
        }
        for bad in [
            "http://id.example",
            "http://127.0.0.1:80@evil.example/",
            "http://localhost.evil.example:80",
            "http://localhost:",
            "file:///etc/passwd",
            "",
        ] {
            assert!(checked_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_server_cannot_write_to_the_terminal() {
        assert_eq!(plain("a\x1b[2Jb\r\nc"), "a[2Jbc");
        assert_eq!(plain(&"x".repeat(1000)).len(), 300);
    }

    #[test]
    fn a_refusal_gives_the_reason() {
        let body = json!({"error": "invalid_scope", "error_description": "no write"});
        let e = Reply { status: 400, body }.ok("get a token").unwrap_err();
        assert_eq!(e.to_string(), "get a token: no write (HTTP 400)");
        assert_eq!(origin("https://a.example:1/b?c"), "https://a.example:1");
    }
}
