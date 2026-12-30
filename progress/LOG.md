# LOG

Newest first. Format: `## YYYY-MM-DD · <device> · <title>`, then bullets with commit shas.

## 2026-12-30 · KGTEH2HXKQ · webmux 2.11.0: usage limit as a state, messages wait for the reset
- Asked for by Leo through `mac-mini/dotfiles`: sends to sessions at their limit looked like "not started" or "finished without a reply".
- Claude Code ends the turn with a transcript record `error: rate_limit` that has `quotaLimits.resetsAt` (epoch, so no time zone). Only that record counts, and only while no real answer follows. Another account in `~/.claude.json` lifts it.
- A message for a limited session is held in `mail.json` on its Mac and handed over once, 60 s after the reset. If a delivered request (`--notify`) hits the limit, the sender is told the time, and the session gets one reminder after the reset if nobody continued.
- Tested: 203 + 79 tests, ruff; live with a real Claude and a real limit record with a short reset time written into its transcript: held, arrived once. Not tested: a real limit reaching its reset; the Airs.
- Not covered: spend limits without a reset time; sessions that share an account but have not hit the limit themselves.

## 2026-12-30 · KGTEH2HXKQ · Hub public again
- Leo weighed the risk (password, 6-digit code and lockout; what is left is a hole in webmux itself) and chose the public address again. Restored the hub's `.env` and the mini's `hub.json` from the backups; the public certificate verifies.
- Leo added the router forward again; the login page answers from the public address with a valid certificate. All three Macs came back by themselves, Air 15 last.
- The forward (`webmux-hub`, TCP 9487 -> NAS 9487) was added by Claude in the router web page with the login Leo gave; the 8123 and 443 forwards are unchanged. The router login is not in `~/.secrets`.

## 2026-12-30 · KGTEH2HXKQ · Hub on the home network only
- Page kept reconnecting: Leo removed the router forward 9487 on 12-29 for safety, but every Mac still dialed the public address (connection refused). The hub itself was fine.
- Removed `WEBMUX_HUB_PUBLIC`, `WEBMUX_CERT` and `WEBMUX_KEY` from the hub's `.env` (backup `.env.bak-public` beside it). Password and 6-digit codes stay. The hub now uses its own CA.
- Mini: `hub.json` has the inside address and that CA (backup `hub.json.bak-public`); connected, 11 tmux sessions kept. No code change.
- Not done: both Airs, VPN range, the address in ClaudeRemote.

## 2026-12-26 · KGTEH2HXKQ · v2.10.1: archived in the Claude app closes it here
- Leo wants both sides in sync. Claude Code has no setting for it, so webmux watches for its "ended or archived from another device" line in the transcript and closes the session the usual way (`_archive_loop`). Only when idle, with an empty prompt and no background job; three or more at once are left open, because Claude Code can archive sessions by itself. Off with `WEBMUX_ARCHIVE_CLOSES=off`.
- 2.10.0 missed it: the line is written about 10 s before `bridgeSessionId` is cleared, and was taken for an old one. Fixed in 2.10.1; then archiving in the app closed a test session on the mini by itself. 203 + 61 tests.
- Both Airs were asked to update. The hub stays on 2.9.1, nothing in it changed.

## 2026-12-26 · KGTEH2HXKQ · Closing a session: webmux against the Claude app
- Tried with two empty sessions. Closed in webmux: it is gone from the app's list too. Archived in the app: Claude keeps running on the Mac and only Remote Control stops (code 4090); `/rc` there brings it back. So close in webmux. Delete in the app was not tried.
- All 26 sessions of the three Macs have the new names. The mini's `game-consoles` stayed "Chat on kgteh2hxkq-local" in the app after `/rename` and `--remote-control <name>`; renaming it in the app was the way.

## 2026-12-26 · KGTEH2HXKQ · v2.9.1: the computer before the repo in session names
- The Claude app's list cuts long names off, and `home-automation · main @...` lost the computer (Leo's iPad screenshot). Names are now `<name> @<computer> · <repo>`; the app shows the folder itself. The repo stays in the name because Claude Code adds a random suffix to equal names.
- The mini's 11 sessions are renamed, without a restart (`app_all.py rename mini` in dotfiles). Both Airs were asked to update and do the same.

## 2026-12-26 · KGTEH2HXKQ · v2.9.0: name field in New Session
- Leo wants to choose the name from webmux's + too. The field was removed earlier because Claude Code overwrote names; `claude -n` keeps them now. Optional: blank gives `main`, 2, 3. Repo and computer are added. The hub passes it on; Macs on 2.8.0 already accept it.
- Return while a Chinese word is being picked does not press Create. 193 + 61 tests, and the dialog in WebKit at iPhone size with a Chinese name.

## 2026-12-26 · KGTEH2HXKQ · v2.8.0: `webmux new`, names with repo and computer
- Leo wants every session of all three Macs in the Claude app, in order, and to open new ones from there. The app lists all computers together by name only, so new sessions are named `<repo> · <name> @<computer>` (313d9ea). Claude Code keeps a name given with `-n`; the old note that it overwrites it no longer holds (2.1.356).
- `webmux new [repo] [--on computer] [--name name]` opens a session in tmux on any joined Mac, through the hub. The `open` skill (dotfiles, `common/`) lets any session do it from plain speech. Not `claude remote-control`: sessions it starts are not in tmux, so webmux would not show them.
- Mini: all 11 sessions renamed, restarted and in the app, `xbee` and `solaredge` too; those two were asked to start their background jobs again. Tried for real: a session asked by plain speech opened one in dotfiles. 193 + 60 tests; hub and tap on 2.8.0.
- Airs: `common/claude/app_all.py` in dotfiles does one Mac. The Air 15 was asked to run it; the Air 13 was offline. Not tried yet: `webmux new --on` another Mac.
- Later the same day: the Air 15 reported 8 of 8 in the app, the Air 13 6 of 7. Its `dotfiles` was left alone because something was at its prompt; `/rc` there is enough, that Mac never had the blocking variable. `webmux new --on air15` from the mini worked.
- Finished: Leo answered the open questions on the Air 13, and its last check shows 7 of 7. All 26 sessions of the three Macs are in the app.

## 2026-12-26 · KGTEH2HXKQ · Claude app tried as the phone screen
- Leo asked whether the Claude app can replace webmux. Not fully: it shows the conversation, not a terminal, and nothing in its docs covers restore after a reboot or repo auto-sync. It can cover the phone while webmux keeps running the sessions.
- This reopens the 2026-12-23 decision to leave Remote Control off. On the mini, with Leo's yes, `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` (it blocks Remote Control) was replaced in `~/.claude/settings.json` by `DISABLE_TELEMETRY`, `DISABLE_ERROR_REPORTING`, `DISABLE_FEEDBACK_COMMAND` and `DISABLE_AUTOUPDATER`. Backup: `settings.json.bak-rc`. Both Airs are unchanged.
- `/rc` in this session connected, and voice from the app arrived once, without repeats (in Simplified Chinese). Transcripts of connected sessions are stored by Anthropic.
- Leo then asked for all of it: `remoteControlAtStartup: true` on the mini, so every session webmux starts or resumes shows up in the app by itself (backup `settings.json.bak-rcauto`). Eight idle sessions were restarted with `/exit` and `--resume` on their own conversation; all connected. `xbee` and `solaredge` had background jobs running and were left alone; they connect after their next restart.
- The app groups by repo itself: Code → ⋯ → Filter → Group by → Folder. webmux's own categories and order can't be sent there. No webmux change was needed. Not checked: what the app shows after a session is closed in webmux.

## 2026-12-25 · KGTEH2HXKQ · Phone message box replaces the voice input patch
- Leo asked for a native solution instead of more patches. ✎ in the key row opens a normal text field; iOS handles voice, correction and Chinese itself, and the finished text goes to the terminal once (4d4954d). The xterm patch (013db5a) is removed: it still repeated on Leo's phone, and whether that was an old page was never settled.
- An always-visible compose bar was removed before for taking room, so this one is closed until asked for and closes after sending. Return, Ent, ↑ and C-xs send its text. Drafts stay with their session; not connected keeps the text.
- Talking straight into the terminal still repeats. That is known; use ✎.
- After a hub deploy, open pages now reload themselves. iPhone pages from before this get a "reload" notice instead of a session. The hub log prints each page's build.
- Checked: WebKit on the real page (16 checks) and a real Claude in tmux (long text, two lines, slash command, C-b C-b moves a command to the background). Not yet used on a real iPhone.

## 2026-12-25 · KGTEH2HXKQ · Phone key row: C-bb and C-xs
- Leo's two most used combos with Claude, C-b C-b (background) and C-x C-s, replace plain C-b and Tab (ba28f85). ⇧Tab stays. On the hub.
- Checked with a real Claude on tmux: C-x C-s sent the typed text at once and moved the running command to the background; the C-b C-b button sends both bytes, its effect was not seen live because nothing was running by then.
- Open pages don't reload after a hub deploy, they only reconnect. Leo's dictation right after the deploy still repeated; not known yet whether that was an old page. The new buttons show which page a phone has. `/mobile-debug` now logs keydown/keyup too.

## 2026-12-25 · KGTEH2HXKQ · iPhone voice input repeated the sentence
- Why: iOS dictation has no key events and replaces its own text as it listens; xterm 5.5.0 sent every guess in full ("小小心，不要改小心…"). `installVoiceInputFix` in `webmux.py` now sends DEL plus the new tail (013db5a). Touch only, and only when no key is down, so typing, Chinese IME, paste and desktop keep xterm's path.
- Checked in Playwright WebKit against the real page: the old page gave Leo's exact repeated string, the new one a single sentence; the other input paths sent the same bytes as before. Claude Code handles DEL and text arriving in one chunk.
- On the hub (`nas/deploy.sh --update`). Macs still serve 2.7.0's page on localhost; no release needed for phones. Not yet confirmed on a real iPhone.

## 2026-12-23 · KGTEH2HXKQ · All three Macs accept messages without asking
- `"crossSessionInbound": "accept"` is in `~/.claude/settings.json` on each Mac, with Leo's yes given in a session on that Mac. Each has a backup next to it. Before this, Claude Code held each message from webmux for approval, because webmux does not state the sender's permission mode.
- To undo it: `/config` → Messaging → Messages from your other sessions.

## 2026-12-23 · KGTEH2HXKQ · Messages between Macs checked on 2.7.0
- Both Airs upgraded to 2.7.0 on request. A test from the mini reached each of them as a message from another session, not as typed text, and their answers reached the mini's inbox the same way. This closes what the v2.7.0 entry left unverified.
- Remote Control stays off on all three; Leo answered "no need" on both Airs.
- Not tried: a message directly between the two Airs, and the notice for a Mac that goes offline mid-task (unit tests only).

## 2026-12-23 · KGTEH2HXKQ · v2.7.0: messages use Claude's inbox, no typing
- Leo: typing disturbs the window being worked in; do it the way Claude Code does it between sessions on one Mac. That is an inbox socket per session (`messagingSocketPath` in `~/.claude/sessions/<pid>.json`); a script may post `{"type":"user","message":{"role":"user","content":"..."}}` to it. The format is in Claude Code's own help text, the socket in its cross-session-messaging docs.
- So the hub carries the message between Macs, and webmux there posts it to the socket (9ce4f50, tag v2.7.0, tap 4c4a638, hub deployed). The queue, typing check and hourly limit were removed; Claude Code does its own throttling.
- Remote Control was dropped: not needed, it goes through Anthropic, and `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` on the mini blocks it. The setting added for it was removed again.
- webmux does not claim a permission mode for the sender, so a session that bypasses permissions asks first unless `crossSessionInbound` is `accept`.
- Verified with real Claudes on the mini: idle, busy (read mid-work) and ask-first; a half-typed draft stayed in all of them. 182 + 54 tests. Not verified yet: 2.7.0 on both ends of two Macs.
- The first hub deploy failed because the NAS refused the SSH login once; the second went through.

## 2026-12-23 · KGTEH2HXKQ · All three Macs on 2.6.1, upgraded by message
- Both Airs upgraded themselves on request from the mini and reported back: 2.6.1, HTTP 200, tmux sessions kept. The 13 also saved the `/kt` skill; on the 15 auto mode blocked it.
- The 13's first silence is explained: 2.5.0 messages didn't say how to reply.
- Leo wants the behavior to be 100% that of sessions on one Mac. The Claude Code docs (cross-session-messaging) say Remote Control does this between machines with the same tools, through Anthropic's servers; the notice when a session goes idle stays local-only. `webmux send` types into the terminal, so it can't be identical.

## 2026-12-23 · KGTEH2HXKQ · v2.6.1: messages reach a working Claude
- First real use between Macs: the mini asked both Airs to upgrade 2.5.0 → 2.6.0. The 15 did it and sent the result back. The 13 took the request but had not answered by the time of this entry.
- Leo's requirement: work like sessions on the same Mac. So a message is typed in while Claude works too; waiting for idle was too careful. It waits only at a question or while someone types there (e361b6b, tag v2.6.1, tap 2783623, hub deployed).
- Bug found: at "Trust this folder?" Claude reports no state yet, and the Enter chose "No, exit". No state now means wait.
- Verified with a real Claude on the mini: queued at the trust question, delivered after it, and a second message picked up in the middle of its work. 182 + 57 tests.

## 2026-12-23 · KGTEH2HXKQ · v2.6.0: sessions on different Macs work together
- Leo wants sessions on different Macs to collaborate like those on one Mac. Added `webmux sessions`, a reply command in every message, a queue, `--notify`, and a limit of 10 messages an hour per direction (6ac6d7e, tag v2.6.0, tap 3cf3550, hub deployed with `--update`).
- Leo's rule for a sleeping Mac: don't retry, tell the caller. A target that is offline is reported at once; one that goes offline while working is reported by the hub after 1 minute. The only retry is a notice whose receiver, the caller's own Mac, is asleep (each minute, 1 hour).
- The queue waits while Claude works, asks the user something, or someone typed in that session in the last 15 seconds (tmux `client_activity`; checked that output and resizing don't count). Kept in `~/.config/webmux/mail.json`.
- Remote Control was considered as the alternative and not tried: it must be on in each session and goes through Anthropic.
- Verified with two real Claudes on the mini: question and answer that stopped by itself, a queued message, the finished notice; the live hub lists all three Macs. 182 + 55 tests. Not verified: a delivery between two Macs, and the offline notice for real (unit tests only).

## 2026-12-23 · KGTEH2HXKQ · v2.5.0: `webmux send`, and /kt
- Leo wants to say "kt to <hub link>" in any session and have the handover arrive on another Mac. Claude Code's own session messaging listed only sessions on the same Mac here.
- Path: `webmux send` → this Mac's webmux → hub `/agent/send` (device token, so no password or code) → the target Mac types it into the session (c72f2c0, tag v2.5.0, tap 3422a83, hub deployed with `--update`).
- It simulates typing, so it sends only when Claude is `idle` or `shell`. Checked with a real Claude: a question and the `/model` menu both report `waiting`, and both are refused; so is `busy`. A `--wait` option was left out until it is needed.
- A draft in the target's input box is cleared before the message is pasted (`C-u`, as Close and Sync do).
- Accepted risk: a process on one joined Mac can now instruct Claude on the others. Settings → Messages turns receiving off per Mac (SECURITY.md).
- Verified: 182 + 44 tests; a message from the mini through the live hub back to a session on the mini. Not verified: a delivery between two different Macs, because the Airs are still on an older version (the hub reports that correctly).

## 2026-12-22 · KGTEH2HXKQ · v2.4.2: sessions follow /clear
- Symptom: a session renamed "webmux server" showed as `webmux-73fe91`. `/clear` keeps the claude process but changes `sessionId` in `~/.claude/sessions/<pid>.json`; webmux cached the id per pid and never read it again.
- Worse than the name: restart-all and the reboot snapshot used the same id, so they would have reopened the conversation from before the `/clear`.
- Fix: read the record every time; the cache is only for a record that can't be read (73e9d5c, tag v2.4.2, tap 8480362). 3 new tests; 182 + 34 pass.
- Mac mini upgraded: 10 sessions kept, name correct, hub connected. Not tried: a live `/clear` on 2.4.2 (covered by the unit test only).

## 2026-12-22 · KGTEH2HXKQ · ClaudeRemote v10.0.0 works on the Pixel 10
- The Pixel had no ClaudeRemote, so App Update wasn't an option: the first install is the APK from the GitHub release (`app-debug.apk`). Later versions come through Settings → App Update.
- Leo reported typing, scrolling, reconnecting from Wi-Fi to mobile data, and upload as working. On the Mac, a phone-sized tmux client (51x32) appeared at the same time; the hub log doesn't record sign-ins or device models.

## 2026-12-22 · KGTEH2HXKQ · CLAUDE.md written on this Mac
- It holds the architecture, rules, test and deploy steps, and new sessions on this Mac load it by themselves. `.gitignore` keeps it out of the public repo, so the other Macs don't have it. `progress/` keeps the state and history.
- Checked while writing: the hub's files match the repo byte for byte; 179 + 34 tests and ruff pass.
- NAS work other than the hub moved to home-automation.

## 2026-12-22 · KGTEH2HXKQ · Hub page on a phone browser
- Moving from Wi-Fi to mobile data can leave a socket that says OPEN but is dead. The hub page now pings the hub (on `online`, on return to the tab, every 15 s while visible) and reconnects after 4 s of silence. The hub answers in `_pump`; the ping never reaches a Mac. Hub only.
- Phone layout: the sidebar button no longer covers the status text and stays above the keyboard; key row is taller; text fields are 16px so iOS doesn't zoom in.
- Checked on the live hub with Playwright WebKit (iPhone 15): typing, key row, drawer, simulated dead socket. Leo then used it on the iPhone over T-Mobile 5G, with and without iCloud Private Relay (the hub sees a relay address when it is on), and called it alright.
- Typing lag: echo is 1 ms on the Mac mini, 13 ms through the hub, but over 10% of keys take about 100 ms. The spikes are the Mac mini's Wi-Fi (pinging the router shows them too); keep-awake traffic did not help. A network cable is the likely fix; Leo is fine with it as is.
- Chrome's phone emulation (`setDeviceMetricsOverride`) draws the terminal at twice its size. WebKit does not; test the terminal's look there.

## 2026-12-22 · KGTEH2HXKQ · Remote copy works; local copy untouched
- Copying from a session through the hub never reached the clipboard. tmux sends OSC 52 with an empty target (`52;;<base64>`), and xterm's clipboard addon 0.1.0 accepts only `c` and drops the rest silently. Replaced it with our own handler; programs can no longer read the browser's clipboard.
- Safari may refuse a write that comes back after the click; the text is then written on the next click or key.
- `localhost` keeps its old path (Leo asked for that). Deployed to the hub only, not tagged.
- Verified in headless Chrome on the real hub: copy with Chinese text, a refused write, and paste. Not verified: Safari, a phone.

## 2026-12-22 · KGTEH2HXKQ · Hub: choosing a device reopens its last session
- Leo: switching devices did not remember the last session. The rack only filtered the list. Now each browser remembers the last session per device and attaches to it. On a phone the list stays open.
- Deployed to the hub with `--update`. Not tagged: only the hub uses it, so the hub's code is ahead of the 2.4.1 tag.
- Verified in headless Chrome on the real hub with all three Macs, desktop and phone width.

## 2026-12-22 · MacBook Air M2 15 · On 2.4.1, joined the hub
- `brew upgrade` took webmux 2.3.3 → 2.4.1, restarted with `brew services`; tmux sessions survived. Leo joined it through the hub's public address.
- Verified: `localhost:3033/settings` → Hub says "connected", with live connections to port 9487. Not checked: the hub's own session list, and use away from home.
- All three Macs are now joined.

## 2026-12-22 · MacBook Air M2 15 · State of this Air before joining the hub
- Late entry for work done here on 2026-12-07 and 12-09, not logged at the time. This is "the other Air" in NOW.
- Removed this Air's own `com.webmux.tunnel` LaunchAgent and the ssh forward that held :3033 (backup of the ssh config: `~/.ssh/config.bak.20261207122106`). webmux moved from port 13033 to 3033.
- Upgraded by brew 1.19.0 → 2.3.2 → 2.3.3; runs with `brew services` (`sh.brew.webmux`). Checked today: still 2.3.3, :3033 → 200. Not on 2.4.x, not joined to the hub.
- `WEBMUX_CLAUDE_FLAGS` is not set in `~/.config/webmux/env` here, so resumed and restarted sessions do not get the bypass flag (see 2026-12-21, KGTEH2HXKQ).

## 2026-12-22 · KGTEH2HXKQ · Hub and this Mac on 2.4.1
- Redeployed the hub with the public address, and upgraded and restarted webmux here. Verified through the public address: Mac mini and Macbook Air 13 online on 2.4.1, and a client on the mini that never used `?here=` got `local_sure: true`.
- The merged script also completed a run with `--update`; the public address stayed on.
- The first deploy left the hub down for about 2 minutes: `up --force-recreate` hit a container name conflict because the Air was deploying at the same moment (see the next entry), and ended with no container, while the script still reported 200 from the old one. `nas/deploy.sh` now builds, then downs and ups, and fails if the running version is not the one deployed. Ran it again to confirm.
- The NAS `.env` was mode 777 (the share's ACLs ignore umask); the script now sets 600.
- For a redeploy without a new certificate, the current files can be read back from the NAS: `/volume1/docker/webmux-hub/data/cert/` (sudo).

## 2026-12-22 · MacBook Air M4 13 (5) · Hub is on 2.4.1
- The hub runs the v2.4.1 code (md5 of the container's files matches the repo), still on its public address.
- Two deploys ran at once: `nas/deploy.sh --update` from this Air and a full one, apparently from KGTEH2HXKQ, which rewrote `.env`. The Air's failed at the restart step and the hub was down for about a minute; the other one brought it up. Deploy from one machine at a time.
- New `nas/deploy.sh --update` (ef54d86): code only, needs only `NAS_*` in `~/.secrets`. Do not run a plain deploy on a Mac without `WEBMUX_HUB_*`: it generates a new login. `--update` has not yet completed a run by itself.
- The router keeps source ports: all 5 of this Air's connections showed the same port on the NAS. So auto "Local" should work; not yet seen in Leo's browser.

## 2026-12-22 · MacBook Air M4 13 (5) · v2.4.1: the hub finds the browser's Mac by itself
- Why: at home the Air and the mini share one public address, so the hub marked neither as Local. Leo found opening the `?here=` link once "not smart".
- Released v2.4.1 (8eee47d, tap 45ffda2). The hub asks the machines at the browser's address whether the connection's source port is theirs (`_op_browser_here`, lsof). Rejected: the page probing `localhost:3033` (Chrome asks permission, Safari may block it).
- Verified: 209 tests, and a local hub + agent + fresh Chrome showed Local without the link. NOT verified: the real hub, which still runs 2.4.0. If the router or Docker rewrites source ports it falls back to the old rule.
- This Air runs 2.4.1 and is connected.

## 2026-12-22 · MacBook Air M4 13 (5) · Upgraded to 2.4.0, joined the hub
- `brew upgrade` took webmux 2.3.3 → 2.4.0 and tmux 3.8 → 3.8a; existing tmux sessions survived. This Mac runs webmux with `brew services` (`sh.brew.webmux`), not `local.webmux`.
- Leo joined it through the hub's public address, so it should also work away from home (not tested). Verified: `localhost:3033/settings` → Hub says "connected". The hub's own session list was not checked.

## 2026-12-22 · KGTEH2HXKQ · Hub login changed, ClaudeRemote v10 published
- Leo chose a new hub username and password. Both are in `~/.secrets` (`WEBMUX_HUB_USER`, `WEBMUX_HUB_PASSWORD`), and `nas/deploy.sh` now reads the username from there (aa6cc60). Changing it signs out every browser and phone; joined Macs stay joined.
- The change was made in the NAS `.env` directly, because running `nas/deploy.sh` without the certificate files would have turned the public address off.
- ClaudeRemote v10.0.0 is on GitHub releases. The first CI run failed because Google removed the Android `tools` package; fixed in that repo's workflow.
- Leo signed in to the hub from a browser and saw the Mac mini.

## 2026-12-22 · KGTEH2HXKQ · Hub on its public address
- At Leo's request, added router forward `webmux-hub` TCP 9487 → NAS 9487 (the 8123 and 443/80 forwards are unchanged) and exported the router's Let's Encrypt certificate (`/cert_key.tar`, ends 2027-02-26). After it renews: export again, then `nas/deploy.sh <host> cert.pem key.pem`.
- Hub redeployed in public mode. Code secret in `~/.secrets` (`WEBMUX_HUB_TOTP`). Checked from home through the public address: certificate valid, no code refused, code accepted, terminal works. Not checked from outside the house.
- Mac mini joined again with the public address. ClaudeRemote v10.0.0 pushed to its `main`.

## 2026-12-22 · KGTEH2HXKQ · v2.4.0 released, hub live at home
- Released v2.4.0 (b14498b, tag v2.4.0, tap fe04680). Hub container `webmux-hub` runs on the NAS at `https://192.168.50.248:9487`, home network only. Login `leo`; password in `~/.secrets` (`WEBMUX_HUB_PASSWORD`).
- Mac mini upgraded and joined: 9 sessions listed, terminal through the hub works.
- Leo chose the public address with 6-digit codes. The mini joined with the hub's own CA, so it must join again after the switch to the public certificate. Join the Airs after the switch, so they work away from home too.
- Router SSH refused this Mac's key, so the certificate has to come from the web UI export.

## 2026-12-22 · KGTEH2HXKQ · Hub on the NAS, ClaudeRemote v10 (not deployed)
- Decision (Leo): the server is on the NAS and optional; Macs never connect to each other, and nothing connects into a Mac. Each webmux dials out to the hub. The first plan (peer-to-peer) was dropped.
- `webmux_hub.py` serves the same page and API with sessions named `<device>/<name>`; projects are matched by git `origin`. Deploy with `nas/deploy.sh`.
- Close and Auto-sync (off by default) are new in `webmux.py`. "Restart all" stays per Mac.
- Apple's Python (LibreSSL) rejects a CA with IP name constraints, so join codes carry an unconstrained copy of the hub CA (`machine_ca()`).
- ClaudeRemote v10 replaces SSH with the hub. A push to its `main` publishes the release phones update to, so the hub must be live first.
- Verified: unit tests, a hub with two simulated Macs, and the app in an emulator (sign-in, terminal, reconnect, new, close, upload). Not verified: the real NAS, real Airs, a Pixel, mobile data.
- A copied router certificate needs `nas/deploy.sh` run again after each renewal (current one ends 2027-02-26).

## 2026-12-22 · KGTEH2HXKQ · Restarted sessions follow the latest Opus
- Why: ↻ restart-all uses `claude --resume`, and a resumed session keeps the model it was saved on, so a new default never reached existing sessions.
- Fix is per machine, not in the repo: `"ANTHROPIC_DEFAULT_MODEL": "opus"` under `env` in `~/.claude/settings.json` (backup `settings.json.bak-model`). Other devices need the same line.
- It only works while no `model` is saved in settings: saving a default with `/model` overrides it. For one session only, press `s` in the `/model` picker.
- Verified with `claude -p`: a new session ran on claude-opus-5-6, and a session saved on Sonnet used claude-opus-5-6 after `--resume`.

## 2026-12-21 · KGTEH2HXKQ · Installed 2.3.3
- Leo ran `brew upgrade webmux && launchctl kickstart -k gui/$UID/local.webmux`. Verified: `brew list` 2.3.3, `local.webmux` running CLT Python on the brew libexec, :3033 → 200.

## 2026-12-21 · KGTEH2HXKQ · progress/ created; /sync logs per repo
- Added this `progress/` (c2878e9). Leo's rule: every repo keeps its own progress; never log one repo's work in another's.
- The webmux entry first went to home-automation's progress by mistake; reverted there (home-automation 2ff6891).
- Global `/sync` skill (`~/.claude/skills/sync/SKILL.md`, not in any repo) now logs only into the synced repo and creates `progress/` when it's missing.

## 2026-12-21 · KGTEH2HXKQ · Bypass flag after v2.3.x, repo synced to v2.3.3
- v2.3.1 (d8085a4) stopped hardcoding `--dangerously-skip-permissions`, so resume / new session / restart-all started Claude in auto mode ("ccx gone"). `WEBMUX_CMD` only covers the first launch. Fix: `WEBMUX_CLAUDE_FLAGS=--dangerously-skip-permissions` in `~/.config/webmux/env` (the /settings form keeps it on save). Already-open sessions need ↻ restart-all.
- Repo synced to v2.3.3 (e034678). The installed brew formula is still 2.3.2.
- This Mac runs webmux as the `local.webmux` LaunchAgent (`~/.local/bin/webmux-lan`, CLT Python 3.9, because Homebrew Python can't reach 192.168.50.x). After `brew upgrade webmux`, restart with `launchctl kickstart -k gui/$UID/local.webmux`, not `brew services`.
- Same session, outside the repo: Claude Code /doctor disabled 9 unused plugins and 10 unused MCP servers (backups `~/.claude/settings.json.bak-doctor`, `~/.claude.json.bak-doctor`); `brew upgrade node` 26.10 → 26.14 fixed the playwright MCP (llhttp 9.4 dylib was gone); statusline shows ctx % of the 400k auto-compact window plus 5h/7d limits.

## 2026-12-08 · MacBook Air M4 13 (5) · v2.3.3: clickable OSC 8 links, sidebar button order
- Why links failed: tmux strips OSC 8 hyperlinks (Claude Code's labelled file/PR links) unless the client declares the `hyperlinks` feature, and xterm-256color doesn't. Plain URLs always worked. Fix attaches with `tmux -T hyperlinks` (per client, no global `terminal-features` change) and a `linkHandler` opens http(s) in a new tab without xterm's confirm(); other schemes are ignored (c7f79e4).
- Sidebar: A-/A+ (hover-only) now sit before the always-visible ▾ ▸, which stay flush right (c7f79e4).
- Released v2.3.3 (335456a, tag v2.3.3) by hand, since upstream removed `scripts/release.sh`: bump `__version__` + pyproject, run `webmux_restore_test` (179 OK), tag, push, then edit tag/revision in homebrew-tap `Formula/webmux.rb` (tap 7b1ca2e). Leo confirmed both changes work in the browser.
- Verified in headless Chrome over CDP against a spare-port copy: plain URL, wrapped 150-char URL, OSC 8 https link open; `file://` OSC 8 is ignored.
- Same session: removed the `com.webmux.tunnel` ssh forward to KGTDH2HXKJ.local that held :3033 (already gone when checked); statusline made one line without cost.
