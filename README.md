# webmux

Browser-based tmux terminal client.

## Why

Claude Code runs in the terminal — close the terminal and the session is gone. tmux solves this by keeping sessions alive in the background, but it introduces new problems: no scrollback visibility, no easy way to manage multiple sessions or agents, and a clunky workflow switching between them.

webmux gives you a browser UI on top of tmux, organized around your **Claude Code sessions**: projects grouped into categories, one row per live session showing its Claude conversation name, a command palette to jump to any conversation, native text selection and scroll, and drag-and-drop file upload. Built for engineers running many Claude Code agents in parallel. Desktop is the primary experience; a phone works for viewing and light interaction.

**Local by default.** The main listener is bound to `127.0.0.1`. Remote access from
another device on the home network is optional and off until you enable it in
Settings; it needs a password and an allowed network. See [SECURITY.md](SECURITY.md).

## Install

```bash
git clone https://github.com/LeoTiunn/webmux.git
cd webmux
python3 -m venv .venv && .venv/bin/pip install -q aiohttp
.venv/bin/python3 webmux.py       # http://localhost:3033
```

Then open **http://localhost:3033**.

To keep it running across logins, point a service manager (launchd on macOS,
systemd elsewhere) at `webmux.py` and give it an explicit `PATH` — webmux resolves
`tmux`, `git` and `claude` through it, and a service manager's default `PATH`
usually omits the prefix they live in.

### Prerequisites

- **Python 3.9+** and **aiohttp** — the only runtime dependency
- **tmux**
- **Claude Code** (optional) — webmux is a viewer for whatever runs in tmux; Claude Code is just what it was built around

> Set `WEBMUX_CMD=""` in Settings to use without Claude Code (plain shell).

### Native mouse scroll (Claude Code)

By default Claude Code runs its **classic** renderer, which stays in the normal
screen buffer. Inside tmux that means the mouse wheel triggers tmux copy-mode (a
yellow `[x/y]` bar hijacks the scroll) instead of scrolling Claude's own history.

To get native wheel scroll / drag-select in the browser, run Claude in its
**fullscreen** renderer so it takes the alternate screen and handles the mouse
itself. Add to `~/.claude/settings.json`:

```json
{ "env": { "CLAUDE_CODE_NO_FLICKER": "1" } }
```

(equivalent to running `/tui fullscreen` in a session). Recommended tmux config
so fullscreen + mouse work cleanly:

```tmux
set -g allow-passthrough on
set -s extended-keys on
set -as terminal-features 'xterm*:extkeys'

# Lets an application's OSC 52 selection reach your clipboard. `external` sets the
# terminal clipboard but IGNORES OSC 52 from applications, which is how the
# selection arrives, so `on` is the value that works.
set -g set-clipboard on
```

Set `set-clipboard` in your `tmux.conf`, not just at runtime — a tmux server
restart reverts a runtime-only value to the `external` default and copy silently
stops working again.

Restart existing Claude sessions to pick it up; new sessions get it
automatically. `CLAUDE_CODE_DISABLE_ALTERNATE_SCREEN=1` forces the classic
renderer back.

## Features

- **Projects** — sidebar groups live-tmux repos by name; drag to reorder or into custom categories (synced server-side). Click a project to attach its latest session; click **+** to pick which of its conversations to open — live ones attach, past ones resume — with "New session" as the explicit alternative.
- **Sessions, 1:1** — one row per live tmux session; the row shows its Claude Code conversation name (read live from Claude's own session registry). Switch between a session's conversations with Claude Code's `←` key in the terminal — webmux just reflects the current one faithfully. Rename with Claude's `/rename`; webmux picks it up automatically. Each row also carries its branch, transcript size and short conversation hash, because names collide constantly — a dozen `main`s tell you nothing, but `238KB` vs `134MB` tells you which one holds the work.
- **Survives reboots** — the session list (tmux name + cwd + Claude conversation id) is snapshotted every 60s to `~/.config/webmux/sessions.json`. On startup, if tmux has no sessions at all (i.e. the machine just booted), each one is recreated and resumed with `claude --resume <id>`, so your conversations come back intact. Staggered ~1.5s apart to avoid a CPU spike. Toggle in Settings; a manual restore button appears in the sidebar if anything saved is missing.
- **Command palette** — Cmd/Ctrl+K to search every conversation (live + resumable history) by name and jump to it.
- **Terminal** — xterm.js (Canvas renderer) over a WebSocket per session; 256-color, attaches at the right size instantly.
- **CJK alignment on phones** — ordinary monospace fonts advance Latin at ~0.6em while a CJK glyph is a 1.0em square, and xterm gives a wide glyph two cells: 0.6 × 2 = 1.2em of space for a 1.0em character, so every Chinese character trails ~3.6px of dead gap. Touch devices therefore load Sarasa Mono, which is exactly 0.5em/1.0em — two cells equal one glyph with Latin at its natural width, so nothing is stretched and nothing is squeezed. Loaded only under `pointer: coarse` and split by `unicode-range`, so a desktop fetches none of it and a phone fetches only the shards it draws.
- **File upload** — drag-and-drop or 📎 button; multiple/large files supported (up to 200MB), saved to `/tmp/webmux-uploads/` (override with `WEBMUX_UPLOAD_DIR`) and the paths sent to the session. Kept out of `~/Downloads` so a background service can actually read them (macOS TCC-protects `~/Downloads`); `/tmp` is ephemeral, so treat uploads as transient.
- **Native selection & scroll** — with Claude Code's fullscreen renderer (see above), the mouse wheel scrolls and text selects/copies natively in the browser; no copy-mode toggle needed. `http://localhost` counts as a secure context for the clipboard API, so copy works without a certificate.
- **In-app updates** — Settings shows how far behind the remote the checkout is, and an Update button that pulls, runs the test suite, and restarts *only if the tests pass* — rolling the checkout back if they don't. The git remote and branch are fixed in code; nothing is taken from the page.
- **Theme** — dark/light toggle (light theme keeps terminal text readable via contrast adjustment).
- **Settings** — web config page (port, projects root, start command, restore-on-boot, updates).
- **Mobile** — the phone runs the *same* UI as the desktop, deliberately: no phone-only font size, no phone-only status bar, no parallel input widget. Only what physically must differ does — the sidebar becomes an overlay and closes once you pick a session (a 260px drawer is two thirds of a 393px screen), tap targets grow to ~40px, drags scroll the terminal (there is no wheel), and the layout tracks `visualViewport` so the keyboard doesn't cover the prompt.
- **Keyboard: not managed** — tap the terminal to type, use the browser's own hide-keyboard control to put it away. webmux deliberately doesn't intercept this: xterm keeps focus in a hidden textarea and refocuses it on `mousedown`, so anything that blurs to dismiss the keyboard is also fighting the terminal for the focus you need in order to type. Pressing Return does blur, since nothing is competing at that moment and it stops the reply arriving behind the keyboard.
- **Touch key row** — the one thing a phone gets that a desktop doesn't, because a soft keyboard has no `Esc`, `Ctrl`, `Tab` or arrows: an 11-key row (`Esc C-c C-b Tab ⇧Tab Ent ⌫ ← ↑ ↓ →`) above the status bar. Pressing a key doesn't toggle the keyboard.
- **Auto-reconnect** — a dropped WebSocket reconnects on its own with backoff (1s → 30s), and immediately when a suspended tab becomes visible again. Mostly a phone concern (lock the screen and the browser suspends the tab) but it fixes desktop sleep and flaky networks too; tmux keeps the session alive, so everything is still there.

## Install on a phone

With remote access on, webmux can be installed as an app on Android (Chrome) and
iOS (Safari, Add to Home Screen). Chrome only offers Install over trusted HTTPS,
so trust the local CA once:

1. On the phone, sign in at `https://<this-machine>:3034` and open `/ca.crt`.
2. Android: Settings → Security → Encryption & credentials → Install a
   certificate → CA certificate, then pick `webmux-ca.crt`. iOS: install the
   profile, then enable it under Settings → General → About → Certificate Trust
   Settings.
3. Reload webmux and choose **Install app** (Android) or **Add to Home Screen** (iOS).

The CA can only vouch for the allowed network and `*.local`, so trusting it does
not let it impersonate any other site.

## Hub: every machine on one page

Optional. Each machine keeps running its own webmux at `localhost:3033`, with or without
the hub. Joined machines report to it, so one bookmark lists every session on every
machine, and a phone can reach a laptop without knowing where it is.

```
phone / any Mac ──HTTPS──> hub (NAS) <──WebSocket── webmux on each Mac
```

- The same repo on several machines is one project (matched by its git `origin`); its
  sessions show which machine they run on.
- Open, continue, close, upload and read `progress/` on any connected machine. Machines
  that are asleep or off are greyed out with what was last running there.
- **Local** marks the machine this browser is on: the hub asks the machines at your address
  which of them owns the browser's connection. If a proxy hides that, open the link in that
  machine's **Settings → Hub** once.

**Deploy** (Docker on a NAS; edit `DIR` in the script for another path):

```bash
nas/deploy.sh                                               # home network and VPN only
nas/deploy.sh hub.example.com fullchain.pem privkey.pem     # reachable from the internet
```

The second form turns on 6-digit codes and needs a real certificate and a router
port-forward of 9487. Read [SECURITY.md](SECURITY.md#hub) first.

**Join a machine:** on the hub open ⚙ → Devices, name it, and paste the code into that
machine's `localhost:3033/settings` under **Hub**.

**Auto-sync** (Settings, off by default) fetches every 5 minutes for repos open in tmux,
fast-forwards clean ones, and pushes commits already made. It never commits, merges,
stashes or forces.

**Sessions that work together:** Claude Code sessions on one machine can message each other.
`webmux send` does the same between machines: through the hub, into the other session's inbox.

```bash
webmux sessions                                      # every session, its state and address
webmux send --notify air-13/webmux request.md        # or paste the session's web address
echo "tests pass" | webmux send mac-mini/webmux
webmux new                                           # every computer and its repos
webmux new webmux --on air13 --name "fix login"      # open a new session there
```

A session that stopped at its usage limit shows `limit 12:30` instead of `idle`. A message for it
waits on that machine and is handed over once, a minute after the reset, or as soon as the session
answers again. The state comes from the record Claude Code writes, so it costs no tokens; a spend
limit without a reset time is not shown.

- New sessions are named `<name> @<computer> · <repo>`, so they can be told apart in the Claude
  app too. Claude's `/rename` still changes it.
- Nothing is typed: the other terminal, and a prompt half written there, stay as they are.
  Claude reads the message when it can, also in the middle of its work.
- Claude Code may ask you on that machine before it reads one. To always deliver:
  `/config` → **Messages from your other sessions** → `accept`.
- `--notify` tells the sender when the other session finishes without answering, stops to ask
  you something, or its machine goes offline.
- A machine that is offline is reported at once; nothing is kept for it.
- Only text travels. Push code first. The sessions need a Claude Code with
  [cross-session messaging](https://code.claude.com/docs/en/cross-session-messaging), and each
  machine webmux 2.7.0. To refuse messages from other machines, turn off **Settings → Messages**.

**Clients:** a native client signs in with `POST /login` (`username`, `password`, `code`)
and keeps the `webmux_session` cookie. Session names are `<device>/<name>`.
`/ws/terminal?session=&cols=&rows=` carries raw bytes in binary frames and
`{"type":"resize","cols":,"rows":}` / `{"type":"live"}` (leave scrollback) in text frames.
[ClaudeRemote](https://github.com/LeoTiunn/ClaudeRemote) is the Android one.

## Configuration

All settings at **http://localhost:3033/settings**. Stored in `~/.config/webmux/env`.

| Var | Default | Purpose |
|-----|---------|---------|
| `WEBMUX_PORT` | 3033 | HTTP port on `127.0.0.1` |
| `WEBMUX_DEV_ROOT` | ~/Developer | Projects root for New Session. Also the boundary a request-supplied directory is confined to |
| `WEBMUX_CMD` | `claude ...` | Command run in new sessions (empty = shell) |
| `WEBMUX_CLAUDE_FLAGS` | *(empty)* | Extra flags appended to every `claude` invocation. Empty by default: bypassing an assistant's permission prompts is the operator's decision, not this tool's |
| `WEBMUX_UPLOAD_DIR` | /tmp/webmux-uploads | Where attached files are saved (ephemeral) |
| `WEBMUX_RESTORE` | on | Recreate saved sessions at startup after a reboot |
| `WEBMUX_SNAPSHOT_INTERVAL` | 60 | Seconds between session-list snapshots |
| `WEBMUX_RESTORE_STAGGER` | 1.5 | Seconds between each session resume |
| `WEBMUX_ARCHIVE_CLOSES` | on | A session archived in the Claude app is closed here too, once it is idle with an empty prompt and no background job. The conversation stays and can be resumed. Three or more at once are left open |
| `WEBMUX_RECEIVE` | on | Accept `webmux send` and `webmux new` from other machines on the hub |
| `WEBMUX_REMOTE` | *(off)* | `1` enables the HTTPS listener for other devices |
| `WEBMUX_REMOTE_PORT` | 3034 | Port of that listener |
| `WEBMUX_REMOTE_ALLOW` | *(empty)* | Allowed network, e.g. `192.168.1.0/24`. Required; must be a private range |
| `WEBMUX_REMOTE_VPN` | *(empty)* | Optional client range of a home VPN, e.g. `10.10.10.0/24`. Lets those clients connect; never used to choose where to listen |
| `WEBMUX_USER` | admin | Sign-in username |
| `WEBMUX_PASS_HASH` | *(empty)* | Written by Settings when you set a password. Never store the password itself |
| `WEBMUX_SESSION_DAYS` | 7 | How long a sign-in lasts |
| `WEBMUX_CERT` / `WEBMUX_KEY` | self-signed | Certificate and key for the remote listener |

## Update

Use the **Update** button in Settings, or do the same thing by hand:

```bash
git pull --ff-only
python3 webmux_restore_test.py     # the button runs this before restarting
# then restart however you run it
```

Updating from a checkout is deliberate. A packaged install puts a *second* copy on
the machine, and two copies drift: a packaged build once sat installed and several
versions behind while a newer copy ran from the checkout.

## Development

```bash
python3 webmux.py                  # run
python3 webmux_restore_test.py     # 179 tests, no test dependencies
python3 webmux_hub_test.py         # hub tests
ruff check .                       # security lint (flake8-bandit family)
```

See [SECURITY.md](SECURITY.md) for the security properties and the
input-validation boundary.

## License

MIT
