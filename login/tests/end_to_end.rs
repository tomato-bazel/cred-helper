//! Runs the real `tbzl-login` and `cred-helper` against a fake sign-in provider, token
//! service and GitHub, all on this machine.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::{json, Value};

/// What the fake servers know.
#[derive(Default)]
struct World {
    /// How long the tokens it gives out last.
    lifetime: u64,
    /// How often the device code is still to be answered with "not yet".
    pending: u32,
    /// The one refresh token that works now.
    refresh: u32,
    /// Tokens given out so far.
    minted: u32,
    /// The forms sent to the token service.
    exchanges: Vec<HashMap<String, String>>,
    down: bool,
    /// The challenge of a GitHub connection that has begun.
    challenge: Option<String>,
    connected: bool,
    /// The organizations with our App that the person is in: number, name, owner.
    organizations: Vec<(u64, &'static str, bool)>,
    linked: Vec<u64>,
}

struct Fake {
    url: String,
    world: Arc<Mutex<World>>,
}

impl Fake {
    fn start(lifetime: u64) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let world = Arc::new(Mutex::new(World {
            lifetime,
            pending: 1,
            ..World::default()
        }));
        let (shared, base) = (world.clone(), url.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let (shared, base) = (shared.clone(), base.clone());
                std::thread::spawn(move || serve(&stream.unwrap(), &base, &shared));
            }
        });
        Self { url, world }
    }

    fn set(&self, change: impl FnOnce(&mut World)) {
        change(&mut self.world.lock().unwrap());
    }

    fn minted(&self) -> u32 {
        self.world.lock().unwrap().minted
    }
}

fn serve(mut stream: &TcpStream, base: &str, world: &Mutex<World>) {
    let mut reader = BufReader::new(stream);
    let mut first = String::new();
    reader.read_line(&mut first).unwrap();
    let (mut length, mut bearer) = (0, String::new());
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let Some((name, value)) = line.trim().split_once(": ") else {
            break;
        };
        match name.to_ascii_lowercase().as_str() {
            "content-length" => length = value.parse().unwrap(),
            "authorization" => bearer = value.to_string(),
            _ => {}
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
    let path = first.split(' ').nth(1).unwrap_or_default();
    let body = String::from_utf8(body).unwrap();
    let (status, answer) = {
        let world = &mut world.lock().unwrap();
        // A sign-in that was renewed since is refused, as one that ended would be.
        let current = bearer == format!("Bearer person-{}", world.refresh);
        match github(first.split(' ').next().unwrap(), path, &body, base, world) {
            Some(_) if !current => (401, r#"{"error":"sign in first"}"#.into()),
            Some((status, body)) => (status, body.to_string()),
            None => answer(path, &bearer, form(&body), base, world),
        }
    };
    let _ = write!(
        stream,
        "HTTP/1.1 {status} x\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{answer}",
        answer.len()
    );
}

/// The part about GitHub organizations.
fn github(
    method: &str,
    path: &str,
    body: &str,
    base: &str,
    world: &mut World,
) -> Option<(u16, Value)> {
    let team = path.strip_prefix("/v1/tenants/t-1/github");
    if team.is_none() && !path.starts_with("/v1/github") {
        return None;
    }
    let body: Value = serde_json::from_str(body).unwrap_or(Value::Null);
    let all = &world.organizations;
    Some(match (method, path, team) {
        ("POST", "/v1/github/connect", _) => {
            assert!(body["return_to"].as_str().unwrap().ends_with("/github"));
            world.challenge = body["code_challenge"].as_str().map(str::to_string);
            // Longer than what `plain` lets through, as the real ones are.
            let url = format!("{base}/connect?{}", "x".repeat(400));
            (200, json!({"url": url, "state": "st at"}))
        }
        ("POST", "/v1/github/finish", _) => {
            let verifier = body["code_verifier"].as_str().unwrap();
            let digest = ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes());
            let fits = world.challenge.take() == Some(URL_SAFE_NO_PAD.encode(digest));
            assert!(fits && body["connect_code"] == "co/de" && body["state"] == "st at");
            world.connected = true;
            (204, Value::Null)
        }
        ("GET", "/v1/github", _) => {
            let all = all.iter().filter(|_| world.connected);
            let all =
                all.map(|(id, login, admin)| json!({"id": id, "login": login, "admin": admin}));
            let install = format!("{base}/install");
            (
                200,
                json!({"connected": world.connected, "install_url": install,
                       "organizations": all.collect::<Vec<_>>()}),
            )
        }
        ("DELETE", "/v1/github", _) => {
            world.connected = false;
            (204, Value::Null)
        }
        ("GET", _, Some("")) => {
            let all = all.iter().filter(|(id, ..)| world.linked.contains(id));
            let all = all.map(|(id, login, _)| json!({"id": id, "login": login}));
            (200, json!({"organizations": all.collect::<Vec<_>>()}))
        }
        ("PUT", _, Some(id)) => {
            assert!(world.connected);
            world.linked.push(id[1..].parse().unwrap());
            (200, json!({}))
        }
        ("DELETE", _, Some(id)) => {
            let id: u64 = id[1..].parse().unwrap();
            world.linked.retain(|one| *one != id);
            (204, Value::Null)
        }
        _ => (404, json!({"error": "no such page"})),
    })
}

fn form(body: &str) -> HashMap<String, String> {
    let decode = |s: &str| {
        let (mut out, mut bytes) = (Vec::new(), s.bytes());
        while let Some(b) = bytes.next() {
            out.push(match b {
                b'+' => b' ',
                b'%' => {
                    let hex = [bytes.next().unwrap(), bytes.next().unwrap()];
                    u8::from_str_radix(std::str::from_utf8(&hex).unwrap(), 16).unwrap()
                }
                b => b,
            });
        }
        String::from_utf8(out).unwrap()
    };
    body.split('&')
        .filter_map(|p| p.split_once('='))
        .map(|(k, v)| (decode(k), decode(v)))
        .collect()
}

fn answer(
    path: &str,
    bearer: &str,
    form: HashMap<String, String>,
    base: &str,
    world: &mut World,
) -> (u16, String) {
    let is = |key: &str, value: &str| form.get(key).is_some_and(|v| v == value);
    if world.down {
        return (503, "{}".into());
    }
    match path {
        "/.well-known/tbzl-login" => (
            200,
            format!(
                r#"{{"client_id":"client_1","device_authorization_endpoint":"{base}/device",
                    "token_endpoint":"{base}/authenticate"}}"#
            ),
        ),
        "/device" if is("client_id", "client_1") => (
            200,
            format!(
                r#"{{"device_code":"dc","user_code":"ABCD-EFGH","interval":1,"expires_in":60,
                    "verification_uri":"{base}/go"}}"#
            ),
        ),
        "/authenticate" => {
            let current = format!("refresh-{}", world.refresh);
            if is("device_code", "dc") && world.pending > 0 {
                world.pending -= 1;
                return (400, r#"{"error":"authorization_pending"}"#.into());
            }
            if !is("device_code", "dc") && !is("refresh_token", &current) {
                return (400, r#"{"error":"invalid_grant"}"#.into());
            }
            world.refresh += 1;
            let n = world.refresh;
            (
                200,
                format!(r#"{{"access_token":"person-{n}","refresh_token":"refresh-{n}"}}"#),
            )
        }
        "/v1/me" if bearer.starts_with("Bearer person-") => (
            200,
            r#"{"tenants":[{"tenant_id":"t-1","slug":"acme","state":"active","invited":false}]}"#
                .into(),
        ),
        "/v1/tenants" if bearer.starts_with("Bearer person-") => (
            201,
            r#"{"tenant_id":"t-2","slug":"beta","state":"pending"}"#.into(),
        ),
        "/github?v=1&audience=http%3A%2F%2Faud" if bearer == "Bearer job-secret" => {
            (200, r#"{"value":"job-proof"}"#.into())
        }
        "/token" => {
            let proof = form["subject_token"].clone();
            world.exchanges.push(form);
            if proof != format!("person-{}", world.refresh) && proof != "job-proof" {
                return (400, r#"{"error":"invalid_grant"}"#.into());
            }
            world.minted += 1;
            let (n, life) = (world.minted, world.lifetime);
            (
                200,
                format!(r#"{{"access_token":"minted-{n}","expires_in":{life}}}"#),
            )
        }
        _ => (404, r#"{"error":"no such page"}"#.into()),
    }
}

/// Both programs in one folder, as they are installed, and an empty settings folder.
struct Machine {
    folder: PathBuf,
}

impl Machine {
    fn new(name: &str) -> Self {
        let folder = PathBuf::from(std::env::var("TEST_TMPDIR").unwrap()).join(name);
        std::fs::create_dir_all(&folder).unwrap();
        for (var, file) in [("LOGIN", "tbzl-login"), ("HELPER", "cred-helper")] {
            std::fs::copy(std::env::var(var).unwrap(), folder.join(file)).unwrap();
        }
        Self { folder }
    }

    fn command(&self, program: &str) -> Command {
        let mut command = Command::new(self.folder.join(program));
        command
            .env("TBZL_CONFIG_DIR", self.folder.join("settings"))
            // Never this machine's Keychain.
            .env("TBZL_LOGIN_STORE", "file")
            .env("TBZL_NO_DAEMON", "1");
        command
    }

    fn login(&self, args: &[&str]) -> Output {
        self.command("tbzl-login").args(args).output().unwrap()
    }

    fn sign_in(&self, fake: &Fake) {
        let args = ["login", "--issuer", &fake.url, "--host", "cache.example"];
        let out = self.login(&args);
        assert!(out.status.success(), "{}", text(&out.stderr));
        assert!(
            text(&out.stderr).contains("ABCD-EFGH"),
            "{}",
            text(&out.stderr)
        );
        assert_eq!(text(&out.stdout), "");
    }

    /// Asks the helper as Bazel does.
    fn ask(&self, host: &str, env: &[(&str, &str)]) -> Output {
        let mut child = self
            .command("cred-helper")
            .arg("get")
            .envs(env.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let request = format!(r#"{{"uri":"https://{host}/"}}"#);
        child
            .stdin
            .take()
            .unwrap()
            .write_all(request.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn assert_token(out: &Output, token: &str) {
    let answer = text(&out.stdout);
    let want = format!(r#"{{"headers":{{"Authorization":["Bearer {token}"]}},"expires":""#);
    assert!(answer.starts_with(&want), "{answer} {}", text(&out.stderr));
}

#[test]
fn a_person_signs_in_once_and_the_helper_reuses_the_token() {
    let (fake, machine) = (Fake::start(900), Machine::new("person"));
    machine.sign_in(&fake);
    assert_token(&machine.ask("cache.example", &[]), "minted-1");
    assert_token(&machine.ask("cache.example", &[]), "minted-1");
    let exchanges = &fake.world.lock().unwrap().exchanges;
    assert_eq!(exchanges.len(), 1);
    assert_eq!(exchanges[0]["tenant"], "t-1");
    assert_eq!(exchanges[0]["scope"], "rbe:cache:read");
}

#[test]
fn other_hosts_stay_anonymous_and_a_variable_wins() {
    let (fake, machine) = (Fake::start(900), Machine::new("others"));
    machine.sign_in(&fake);
    let public = machine.ask("public.example", &[]);
    assert!(public.status.success());
    assert_eq!(text(&public.stdout).trim(), r#"{"headers":{}}"#);
    let set = machine.ask("cache.example", &[("TBZL_TOKEN_CACHE_EXAMPLE", "mine")]);
    assert!(text(&set.stdout).contains("Bearer mine"));
}

#[test]
fn a_new_team_waits_to_be_switched_on() {
    let (fake, machine) = (Fake::start(900), Machine::new("new"));
    let args = [
        "login",
        "--issuer",
        &fake.url,
        "--host",
        "cache.example",
        "--new-team",
        "beta",
    ];
    let out = machine.login(&args);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("beta is not switched on yet"));
    assert_eq!(fake.minted(), 0);
    assert_eq!(text(&machine.login(&["status"]).stdout), "No logins.\n");
}

#[test]
fn builds_that_renew_together_do_not_sign_each_other_out() {
    // Tokens shorter than the margin are used up at once, so every question renews.
    let (fake, machine) = (Fake::start(60), Machine::new("together"));
    machine.sign_in(&fake);
    std::thread::scope(|scope| {
        let ask = || scope.spawn(|| machine.ask("cache.example", &[]));
        for asked in [ask(), ask(), ask(), ask()] {
            let out = asked.join().unwrap();
            assert!(out.status.success(), "{}", text(&out.stderr));
        }
    });
    assert_eq!(fake.minted(), 5);
    assert_token(&machine.ask("cache.example", &[]), "minted-6");
}

#[test]
fn a_login_that_ended_is_an_error_and_not_an_anonymous_answer() {
    let (fake, machine) = (Fake::start(5), Machine::new("ended"));
    machine.sign_in(&fake);
    fake.set(|world| world.refresh = 100);
    let out = machine.ask("cache.example", &[]);
    assert!(!out.status.success());
    assert_eq!(text(&out.stdout), "");
    let message = text(&out.stderr);
    assert!(
        message.contains("run `tbzl-login login` again"),
        "{message}"
    );
    assert!(
        !message.contains("refresh-") && !message.contains("minted-"),
        "{message}"
    );
}

#[test]
fn a_short_outage_does_not_stop_a_build() {
    let (fake, machine) = (Fake::start(60), Machine::new("outage"));
    machine.sign_in(&fake);
    fake.set(|world| world.down = true);
    assert_token(&machine.ask("cache.example", &[]), "minted-1");
}

#[test]
fn a_github_job_signs_in_and_renews_without_a_stored_secret() {
    let (fake, machine) = (Fake::start(60), Machine::new("github"));
    let args = [
        "github",
        "--issuer",
        &fake.url,
        "--host",
        "cache.example",
        "--team",
        "acme",
    ];
    let more = [
        "--audience",
        "http://aud",
        "--scope",
        "rbe:cache:read rbe:cache:write",
    ];
    let args: Vec<_> = args.into_iter().chain(more).collect();
    let without = machine.login(&args);
    assert!(text(&without.stderr).contains("id-token: write"));

    let url = format!("{}/github?v=1", fake.url);
    let job = [
        ("ACTIONS_ID_TOKEN_REQUEST_URL", url.as_str()),
        ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "job-secret"),
    ];
    let out = machine
        .command("tbzl-login")
        .args(&args)
        .envs(job)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_token(&machine.ask("cache.example", &job), "minted-2");
    let exchanges = &fake.world.lock().unwrap().exchanges;
    assert_eq!(exchanges[1]["tenant"], "acme");
    assert_eq!(exchanges[1]["scope"], "rbe:cache:read rbe:cache:write");
}

#[test]
fn logging_out_forgets_everything() {
    let (fake, machine) = (Fake::start(900), Machine::new("logout"));
    machine.sign_in(&fake);
    let session = machine.folder.join("settings/logins.d/cache.example.json");
    private(&session);
    private(&machine.folder.join("settings/logins.json"));
    assert!(text(&machine.login(&["status"]).stdout).contains("cache.example"));
    assert!(machine
        .login(&["logout", "--host", "cache.example"])
        .status
        .success());
    assert!(!session.exists());
    let out = machine.ask("cache.example", &[]);
    assert_eq!(text(&out.stdout).trim(), r#"{"headers":{}}"#);
}

fn private(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600, "{}", path.display());
}

#[test]
fn a_missing_login_program_is_named() {
    let (fake, machine) = (Fake::start(900), Machine::new("missing"));
    machine.sign_in(&fake);
    std::fs::remove_file(machine.folder.join("tbzl-login")).unwrap();
    let out = machine.ask("cache.example", &[]);
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("Install tbzl-login beside the credential helper"));
}

/// Runs `link`, visits its page like a browser with `query`, and calls `meanwhile` when the
/// program waits for the App.
fn link(machine: &Machine, org: &str, query: &str, meanwhile: impl Fn()) -> (bool, String) {
    // Free again at the end of this line, and nothing else asks for it by number.
    let free = |listener: TcpListener| listener.local_addr().unwrap().port();
    let port = free(TcpListener::bind("127.0.0.1:0").unwrap());
    let mut child = machine
        .command("tbzl-login")
        .args(["link", "--org", org])
        .env("TBZL_LOGIN_PORT", port.to_string())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut shown = String::new();
    for line in BufReader::new(child.stderr.take().unwrap()).lines() {
        let line = line.unwrap();
        if line.contains("/connect?") {
            assert!(line.ends_with(&"x".repeat(400)), "{line}");
            // A connection that a browser opens and never uses, and two that are not ours.
            let _idle = TcpStream::connect(("127.0.0.1", port)).unwrap();
            assert!(visit(port, "/favicon.ico").starts_with("HTTP/1.1 404"));
            let other = visit(port, "/github?connect_code=theirs&state=other");
            assert!(other.starts_with("HTTP/1.1 400"), "{other}");
            assert!(visit(port, query).starts_with("HTTP/1.1 200"));
        }
        if line.contains("Waiting") {
            meanwhile();
        }
        shown += &(line + "\n");
    }
    (child.wait().unwrap().success(), shown)
}

fn visit(port: u16, target: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(stream, "GET {target} HTTP/1.1\r\nhost: x\r\n\r\n").unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    answer
}

const BACK: &str = "/github?connect_code=co%2Fde&state=st%20at";

#[test]
fn an_owner_links_an_organization_and_unlinks_it() {
    let (fake, machine) = (Fake::start(900), Machine::new("link"));
    let before = machine.login(&["link", "--org", "acme-inc"]);
    assert!(text(&before.stderr).contains("sign in with `tbzl-login login` first"));
    machine.sign_in(&fake);

    // The App is installed only when the program asks for it.
    let (ok, shown) = link(&machine, "acme-inc", BACK, || {
        fake.set(|world| world.organizations = vec![(7, "Acme-Inc", true), (8, "other", false)]);
    });
    assert!(ok, "{shown}");
    assert!(
        shown.contains("/install") && shown.contains("Linked Acme-Inc"),
        "{shown}"
    );
    assert!(shown.contains("--host cache.example --team t-1"), "{shown}");
    for secret in ["person-", "refresh-", "co/de"] {
        assert!(!shown.contains(secret), "{shown}");
    }
    {
        let world = fake.world.lock().unwrap();
        assert_eq!(world.linked, [7]);
        assert!(!world.connected, "the GitHub account is not kept");
    }
    // The login still works after its sign-in was renewed.
    assert_token(&machine.ask("cache.example", &[]), "minted-1");

    let wrong = machine.login(&["unlink", "--org", "other"]);
    assert!(text(&wrong.stderr).contains("these are: Acme-Inc"));
    let out = machine.login(&["unlink", "--org", "ACME-inc"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(fake.world.lock().unwrap().linked.is_empty());
}

#[test]
fn a_member_who_is_no_owner_cannot_link() {
    let (fake, machine) = (Fake::start(900), Machine::new("member"));
    machine.sign_in(&fake);
    fake.set(|world| world.organizations = vec![(8, "other", false)]);
    let (ok, shown) = link(&machine, "other", BACK, || ());
    assert!(!ok && shown.contains("only an owner of it"), "{shown}");
    assert!(fake.world.lock().unwrap().linked.is_empty());
}

#[test]
fn refusing_at_github_ends_the_command() {
    let (fake, machine) = (Fake::start(900), Machine::new("refused"));
    machine.sign_in(&fake);
    let refused = "/github?error=access_denied&state=st+at";
    let (ok, shown) = link(&machine, "other", refused, || ());
    assert!(!ok && shown.contains("access_denied"), "{shown}");
    assert!(!fake.world.lock().unwrap().connected);
}
