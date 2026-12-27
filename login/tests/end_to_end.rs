//! Runs the real `tbzl-login` and `cred-helper` against a fake sign-in provider, token
//! service and GitHub, all on this machine.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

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
    let form = form(&String::from_utf8(body).unwrap());
    let (status, answer) = answer(path, &bearer, form, base, &mut world.lock().unwrap());
    let _ = write!(
        stream,
        "HTTP/1.1 {status} x\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{answer}",
        answer.len()
    );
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
