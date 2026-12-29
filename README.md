# tomato-bazel/cred-helper

The Tomato Bazel **universal Bazel credential helper** and its reusable
`credresolve` core. Resolves the auth header for a Bazel fetch URI from a
host→connection registry, through pluggable secret backends — **keychain**
(local/mac), **env vars** (CI), and **file** — degrading to anonymous on any
miss so a fetch never fails the build.


## ⛔ Making a miss loud, for the hosts that must authenticate

This helper **fails open by design**: any miss yields `{"headers":{}}` and exit 0, so a fetch
degrades to anonymous rather than failing the build. That is correct for the common case —
most fetches in a Bazel build go to public hosts (BCR, crates.io, a public ghcr) that need no
credential, and a helper that errored on those would break every build immediately.

⛔ It has a cost, and this estate has paid it twice. A dead-code-eliminated config feature made
every private-ECR pull 401 and read as *"the C++ toolchain is broken"*; a helper timeout under
ECR minting read as *"RBE is starved"*. In both, the helper answered `{"headers":{}}` with exit
0, Bazel sent no `Authorization` header, and the far end returned `UNAUTHENTICATED` — so the
symptom named the wrong system entirely.

⭐ **`TBZL_CRED_REQUIRE` names the hosts that must authenticate**, comma-separated. For
those hosts only, a miss is a non-zero exit with a message naming the variable the helper
actually looks up:

```console
$ TBZL_CRED_REQUIRE=rbe.tbzl.dev cred-helper get <<<'{"uri":"https://rbe.tbzl.dev/"}'
cred-helper: no credential resolved for rbe.tbzl.dev, which TBZL_CRED_REQUIRE lists as requiring one.
...
Check that TBZL_TOKEN_FILE_RBE_TBZL_DEV names a readable, non-empty file
$ echo $?
1
```

⭐ **The asymmetry is what makes this safe.** Anonymous is a legitimate answer for a host nobody
said had to authenticate, and never a legitimate answer for one somebody did. So this is
**opt-in per host, never global** — a global strict mode is the version of this idea that gets
reverted the first afternoon.

⚠ Unset means today's behavior, exactly. Matching is exact and case-insensitive on the host,
with **no wildcards**, so `*` cannot sneak in as "require everything".


## Surfaces

| What | Where |
|---|---|
| **`credresolve`** (library) | the contract: `connection.proto` schema, the read/resolve path, and the `SecretStore` backends. `prost`-only, dependency-light. The single source of truth (`fvkit` in tomato-bazel/tbzl layers `connect`/OAuth on top). |
| **`cred-helper`** (binary) | a thin wrapper implementing the Bazel credential-helper protocol over `credresolve::resolve`. |
| **`fastverk-oidc`** (binary) | the keyless CI path for the fastverk identity broker: trades a GitHub Actions OIDC token for a short-lived fastverk token (RFC 8693) and exports it as `TBZL_TOKEN_<HOST>`, the variable this helper reads. Kept a separate crate so its TLS stack never enters the per-fetch helper. It keeps its name because it is that broker's client. |
| **`tbzl-login`** (binary) | signs a person or a GitHub Actions job in to a hosted Tomato Bazel service, and renews the token for `cred-helper` (see [Signing in](#signing-in-to-a-hosted-service)). A separate crate for the same reason. |
| **Prebuilt release artifacts** | see below — published per commit, credential-free. |

## Release artifacts

Every commit to `main` publishes both a rolling `credhelper-latest` and an
**immutable** `credhelper-<sha>`:

| Artifact | Platform |
|---|---|
| `cred-helper-darwin-arm64` | macOS, Apple silicon |
| `cred-helper-linux-amd64` | Linux x86-64 |
| `cred-helper-linux-arm64` | Linux aarch64 (Graviton runners, arm64 dev boxes) |
| `cred-helper-linux-amd64-layer.tar` | OCI layer installing `/usr/local/bin/cred-helper`, 0755 |
| `fastverk-oidc-linux-amd64` | Linux x86-64 |
| `fastverk-oidc-linux-arm64` | Linux aarch64 |
| `tbzl-login-darwin-arm64`, `tbzl-login-linux-amd64`, `tbzl-login-linux-arm64` | the sign-in, for the same three platforms |
| `cred-helper-sha256.txt` | sha256 of every artifact above |

## Consume the prebuilt helper

Public releases — fetch with **no auth**.

⚠ Pin the **immutable** `credhelper-<sha>` tag, never the rolling
`credhelper-latest`: its bytes change under you every build. ⭐ Note the reason
is *only* that — `credhelper-latest`'s assets are always current. Its
`publishedAt` is frozen at the day the tag was created and `gh release list`
sorts by it, which has already caused it to be read as stale when it was not.
**A release's `publishedAt` is not its assets' freshness.**

```starlark
http_file(
    name = "tbzl_cred_helper_layer",
    urls = ["https://github.com/tomato-bazel/cred-helper/releases/download/credhelper-<sha>/cred-helper-linux-amd64-layer.tar"],
    sha256 = "<from cred-helper-sha256.txt>",
    downloaded_file_path = "cred-helper-linux-amd64-layer.tar",
)
```

⚠ `tomato-bazel`, not `fastverk` — the repo was transferred. GitHub redirects
the old org today, but a redirect is not a contract, and an `http_file` pinned
by `sha256` against one that stops redirecting is a fleet-wide fetch failure.

Add `@tbzl_cred_helper_layer//file` to your image `tars`, keep an unscoped
`--credential_helper=/usr/local/bin/cred-helper`.

## Runtime auth (credential-free artifacts)

Tokens are injected as **environment variables** per consuming CI job; the
helper resolves them at runtime. First non-empty wins:

- GitHub hosts → `GITHUB_TOKEN` / `GH_TOKEN` → `Authorization: Bearer`
- GitLab (gitlab.com) → `GITLAB_TOKEN` → `Authorization: Bearer`
- canonical form for any built-in connection: `TBZL_TOKEN_<ID>`
- **any other host** (e.g. a self-hosted GitLab) → `TBZL_TOKEN_<HOST>` (host
  uppercased, non-alphanumerics → `_`, e.g. `TBZL_TOKEN_GIT_EXAMPLE_COM`) →
  `Authorization: Bearer`. Nothing host-specific is baked into the tool.

On mac/local the helper reads the OS **Keychain** (via the connection registry
the Tomato Bazel app and the `tbzl` CLI write, in the `tbzl` settings folder),
which takes precedence over env.

## Signing in to a hosted service

`tbzl-login` gets short-lived tokens from a Tomato Bazel token service. Install it as
`tbzl-login` in the same folder as the helper, which runs it from there and nowhere else.

```sh
# On a laptop: prints a link and a code, and waits for you to approve it.
tbzl-login login --issuer https://id.tbzl.dev --host cache.tbzl.dev

# In a GitHub Actions job with `permissions: id-token: write`: no stored secret.
tbzl-login github --issuer https://id.tbzl.dev --host cache.tbzl.dev --team acme \
  --scope "rbe:cache:read rbe:cache:write"
```

⚠ These are the intended addresses. The token service is not deployed yet.

After that, `cred-helper` answers for the host. A token lasts minutes. Two minutes before
it ends Bazel asks again, and the helper runs `tbzl-login token`, which renews it: from the
sign-in on a laptop, from GitHub in a job. Builds that renew at once wait for each other.

- **Team.** With one team, `login` uses it. With several, name one with `--team`. Naming a
  team that invited you accepts the invitation. `--new-team <name>` creates one, which
  works once we switch it on.
- **Access.** `rbe:cache:read` unless `--scope` asks for more. The token service gives all of
  what is asked for or refuses.
- **A host with a login never goes out anonymous.** If there is no token, the helper exits
  non-zero and says why, as it does for `TBZL_CRED_REQUIRE`.
- **Precedence.** A `TBZL_TOKEN_*` variable or a connection for the host still wins.
- **Where the sign-in is kept.** On a Mac, in the login Keychain (service `tbzl.login`), so
  macOS may ask once after `tbzl-login` is updated. Elsewhere, and for a job, in a file only
  you can read, `logins.d/<host>.json` in the settings folder. `logins.json` beside it lists
  the logins and holds no secret.
- `tbzl-login status` lists the logins. `tbzl-login logout --host <host>` forgets one on this
  machine; it does not end the sign-in at the provider.

### Linking a GitHub organization

A job can only sign in once its organization is linked to your team. An owner of the
organization does this once, after `tbzl-login login`, on a machine with a browser:

```sh
tbzl-login link --org acme-inc
```

It prints a page on which to connect your GitHub account, and, if our GitHub App is not on the
organization yet, a second one to install it. The token service asks GitHub whether you own the
organization, and forgets your GitHub account once the link is made.

⚠ A link covers every repository of the organization and every branch, pull requests included.

`tbzl-login unlink --org acme-inc` ends it. Uninstalling the App does not.

The browser comes back to `http://127.0.0.1:47821/github`. That address is on a list at the
sign-in provider, so it cannot change without changing the list first.

## Names

Everything the helper reads is named for Tomato Bazel. The names are a contract
with whoever sets them, and nothing checks that the two sides agree: a variable
with one wrong byte is a variable nobody reads, and the fetch goes out anonymous.

| Name | What it is |
|---|---|
| `TBZL_TOKEN_<ID>` | the token for a built-in connection (`TBZL_TOKEN_GITHUB`) or for any host (`TBZL_TOKEN_GIT_EXAMPLE_COM`) |
| `TBZL_TOKEN_FILE_<HOST>` | path of a file holding the host's token, read fresh on every call so a producer can refresh it |
| `TBZL_TOKEN_FILE_TTL_SECS` | how long a file token is advertised as valid (default 600) |
| `TBZL_CRED_CONFIG` | path of the rendered `credentials.json` arms |
| `TBZL_CRED_REQUIRE` | hosts that must authenticate (see above) |
| `TBZL_CONFIG_DIR` | overrides the settings folder, which is `tbzl` under the OS config directory |
| `TBZL_LOGIN_STORE` | `file` keeps a sign-in in a file on a Mac too, for a Mac with no unlocked Keychain |
| `TBZL_SOCKET` | overrides the daemon socket, which is `tbzld.sock` |
| `TBZL_NO_DAEMON` | `1` skips the daemon and reads the Keychain directly |
| Keychain service `tbzl.<id>` | where a connection's secret lives on a Mac |

`<ID>` and `<HOST>` are uppercased, with every non-alphanumeric byte as `_`.

⛔ **These were `FASTVERK_*`, the `fastverk` folder, `fvd.sock` and Keychain
`fastverk.<id>` in every release up to `credhelper-b7a4935d982e`.** The switch
is clean: this helper does not read the old names. Whoever sets the variables
(`tomato-bazel/setup-tbzl`, the build operator, a runner image's entrypoint, a
workflow) has to move in the same step that takes a newer helper.

## Build

⛔ **Bazel only.** A `cargo`-only path is treated as a defect here.

```sh
bazel test //... --keep_going                                      # host

# Cross-compile to either linux triple via the zig hermetic cc toolchain — this
# works from a mac, no linux builder needed. Same two platforms CI publishes.
bazel build //cred-helper:cred_helper_layer --platforms=//tools/oci:linux_amd64
bazel build //cred-helper:cred_helper       --platforms=//tools/oci:linux_arm64
bazel build //oidc:fastverk-oidc            --platforms=//tools/oci:linux_amd64
bazel build //login:tbzl-login              --platforms=//tools/oci:linux_amd64
```
