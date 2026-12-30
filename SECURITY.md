# Security notes

webmux serves your local `tmux` sessions to a browser on `127.0.0.1`. It runs as
the logged-in user and gives that user a terminal on their own machine. An optional
remote listener, off by default, lets a device on the home network sign in over
HTTPS; see [Remote access](#remote-access). A machine can also join a hub, which is
off until you paste a join code; see [Hub](#hub).

## Properties

| Property | How it is implemented |
|---|---|
| **Loopback main listener** | `HOST = "127.0.0.1"` as a literal. Nothing is ever bound to `0.0.0.0`. |
| **Peer checked** | `check_auth()` reads `request.remote` from the socket, never a header. A loopback peer passes; any other peer needs remote access enabled, an address inside the allowed network and a valid login token. |
| **Origin-checked** | `_reject_cross_origin()` guards the WebSocket and every state-changing route. On `terminal_ws` the check runs before `ws.prepare()`. The origin is parsed with `urlparse` and its hostname matched against a fixed set; an absent `Origin` is allowed (curl, native clients, plain navigations) and `"null"` is refused. |
| **Validated input** | Every request-supplied value is checked at the handler entry, before it can reach an argument list — see the table below. |
| **No shell** | Every subprocess call is list-form. `shell=True`, `os.system`, `os.popen`, `eval` and `exec` do not appear in this file. |
| **No plaintext secrets** | The remote password is stored only as a PBKDF2 hash, login tokens only as SHA-256 hashes, both in files with mode `600`. Neither is printed or logged. No telemetry. The only outbound connection is to a hub you joined; `git fetch`/`push` run by Auto-sync (off by default) are the only other network use, and terminal content is not logged. |
| **Nothing destructive** | No DELETE route exists. Close (hub page only) types `/exit`, waits for Claude to finish, then `exit`. It never kills a tmux session, and a busy Claude needs a second confirmation. |

## Remote access

Off unless `WEBMUX_REMOTE=1`, and it will not start without a password and an
allowed network.

| Rule | How it is implemented |
|---|---|
| **Home network only** | The listener binds only to interface addresses inside `WEBMUX_REMOTE_ALLOW`, which must be a private IPv4 range of /16 or narrower. Bindings are re-checked every 30 seconds, so on any other network (office, hotel) no remote listener exists. A peer outside the range is refused before the login page. |
| **Home VPN clients** | `WEBMUX_REMOTE_VPN` optionally adds the client range of a VPN that terminates on the home router. It only widens which peers may connect. It is never used to choose a bind address, so the machine landing on a matching network elsewhere opens nothing. |
| **HTTPS** | TLS 1.2 or newer. Unless a certificate is uploaded, the leaf is issued by a local CA that is **name-constrained** to the allowed network and `*.local`, so a phone can trust it without trusting anything else: a certificate for any other address or domain fails verification even if the CA key leaks. The CA key is mode `600`, only the CA certificate is downloadable (`/ca.crt`, after sign-in), and the leaf is reissued automatically when the address changes or within 30 days of expiry. |
| **Install as an app** | The web manifest and icons are the only resources served without sign-in, because Chrome fetches them with no session cookie. They are static and are still refused outside the allowed networks. |
| **Real login** | Each sign-in issues a random 256-bit token as an `HttpOnly`, `Secure`, `SameSite=Strict` cookie, valid for `WEBMUX_SESSION_DAYS`. Changing the password revokes every token. Five failed attempts lock that address out for five minutes. |
| **Host-only controls** | Settings, Update and Restart all return `403` to a remote peer even after sign-in. |
| **Same-origin** | A remote request with an `Origin` must match `https://` plus its own `Host`. The loopback listener keeps its own fixed list of local origins. |

## Hub

`webmux_hub.py` runs on one always-on box and shows every joined machine on one page.

**What joining means:** whoever can sign in to the hub can type into a terminal on every
joined machine, as you. Treat the hub login like an SSH key to all of them.

| Rule | How it is implemented |
|---|---|
| **Machines dial out** | A machine opens one WebSocket to the hub. The hub never connects to a machine, and joining opens no port on it. |
| **Fixed list of requests** | The hub can ask only for the operations in `_AGENT_OPS`: list, open, close, sync, send a message, upload, terminal, and whether a given connection to the hub is this machine's (yes or no, never a list). Settings, Update and Restart are not among them. Directories come from the machine's own project list, never from the hub. |
| **TLS always verified** | The join code pins the hub's CA, or uses the system trust store when the hub has a public certificate. There is no way to turn verification off. |
| **Separate credentials** | Each machine has its own 256-bit token. The hub stores only its SHA-256; removing a device ends its access at once. A device token opens no page, and a login opens no `/agent/` route. |
| **Messages between machines** | A joined machine can put a message in the inbox of a Claude session on another (`webmux send`), so any process running as you on one machine can address Claude on all of them. It goes through Claude Code's own inbox socket, never the terminal, under Claude Code's rules: the text is marked as not from you, cannot answer a permission prompt, and `crossSessionInbound` decides whether you are asked first. webmux never claims a permission mode for the sender. The hub sets the sending machine from its token. A machine can also list the names, projects, branches and states of all sessions, never their content. With `webmux new` it can also open a new, empty Claude session in one of the other's projects, started with that machine's own `WEBMUX_CLAUDE_FLAGS`. `WEBMUX_RECEIVE=off` refuses both. A message for a session at its usage limit is kept until the reset in `~/.config/webmux/mail.json` (mode `600`) on the receiving machine. |
| **One-time connections** | Each terminal and upload is a connection the machine opens back with a single-use id, valid only for the machine that was asked. |
| **Nothing stored** | Uploads and terminal output pass through. The hub keeps the device list and sign-ins only. |
| **Private by default** | The same rules as [Remote access](#remote-access): allowed networks only, before the login page. |
| **Public address** | `WEBMUX_HUB_PUBLIC` lifts the network rule for the hub only. It refuses to start without a TOTP secret and a real certificate. Codes work once, count toward the five-attempt lockout, and a failure does not say which factor was wrong. A machine's own webmux has no such setting. |

## Input validation

| Input | Validator | Guarantee |
|---|---|---|
| `directory` | `safe_dir` | Resolved first, then confined to the projects root, so `../..` cannot escape it. Anything outside returns `400`. |
| `branch` | `safe_ref` | Must match `(?!-)[A-Za-z0-9._/-]{1,255}`; `..`, `.lock`, `@{` and a leading or trailing `./` are refused. |
| `session` | `safe_session` | Reduced to `[A-Za-z0-9_-]`; an empty result is refused rather than passed through. |
| upload filename | `Path(name).name` | Directory components are discarded, so an upload cannot choose its location. |

The leading-dash rejection matters: `git checkout <branch>` or
`tmux send-keys -t <name>` with a value starting `-` makes the value a flag rather
than data. List-form `subprocess` does not prevent that on its own, which is why
the validators run first.

## Subprocess use

Driving `tmux`, `git` and `claude` is the feature, so this file runs subprocesses.
Every call is list-form, and the one `exec` is
`os.execvpe("tmux", ["tmux", "-T", "hyperlinks", "attach-session", "-t", name], env)` after
`pty.fork()`, which is what provides a real terminal; its single variable argument
has already been through `safe_session`, and the environment is constructed rather
than inherited wholesale.

Executable names are resolved through `PATH` rather than hardcoded, because `tmux`,
`git` and `claude` live in different prefixes per machine (Homebrew arm64 vs
x86_64, pyenv shims, `~/.local/bin`). The service definition sets that `PATH`
explicitly.

`--dangerously-skip-permissions` is not hardcoded. Whether to bypass an assistant's
permission prompts is the operator's decision about their own machine, so it is
opt-in via `WEBMUX_CLAUDE_FLAGS` and empty by default.

## Enforcement

Each property above has a test, and the test suite is the deploy gate rather than a
checklist:

```bash
python3 webmux_restore_test.py     # 179 tests, no test dependencies, a few seconds
python3 webmux_hub_test.py         # the hub, and a machine's side of it
ruff check .                       # S (flake8-bandit), F, B, E9 — passes clean
```

`POST /api/update` pulls `--ff-only`, runs the whole suite, and restarts only if it
passes, returning the checkout to the previous commit if it does not. The remote and
branch are fixed in code, nothing is read from the request body, and a dirty
checkout is refused with `409`.

Relevant tests: `TestRemoteAccess`, `TestHubGate`, `TestSecondFactor`, `TestAutoSync`, `TestEveryStateChangingRouteIsOriginGuarded`,
`TestNoWebmuxOwnedSessionState`, `TestUpdateEndpoint`, `TestPtyBackpressure`.

## Reporting

This is a personal utility with a single operator. Raise anything found directly
with the repository owner.
