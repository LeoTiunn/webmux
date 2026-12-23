# NOW

_Last updated: 2026-12-23 · KGTEH2HXKQ_

## In progress
- The `/kt` skill is on the mini and the Air 13. On the Air 15, Claude's auto mode blocked saving it; Leo decides there, in the `dotfiles` session. Don't resend it.
- Remote Control on all Macs, so sessions message each other exactly as on one Mac: proposed, waiting for Leo (see below).

## Watching
- The hub's certificate ends 2027-02-26. After the router renews it: export it again (web UI, WAN → DDNS), then `nas/deploy.sh <host> cert.pem key.pem`. Without those arguments the script turns the public address off.

## Done recently
- 2026-12-23: webmux 2.6.1 released; messages reach a working Claude. First request and answer between two Macs. → [LOG.md](LOG.md)
- 2026-12-23: webmux 2.6.0 released; list, reply, queue and notices between sessions on all Macs. → [LOG.md](LOG.md)
- 2026-12-23: webmux 2.5.0 released; a Claude session can message one on another Mac through the hub. → [LOG.md](LOG.md)
- 2026-12-22: webmux 2.4.2 released; a session keeps its name after `/clear`. → [LOG.md](LOG.md)
- 2026-12-22: ClaudeRemote v10.0.0 works on the Pixel 10. → [LOG.md](LOG.md)

## Open questions for Leo
- Turn on Remote Control for all sessions (`remoteControlAtStartup`)? Messages then use Claude Code's own inbox instead of typing, but every session connects to claude.ai. The Air 15 may hold messages from the mini for approval, because their permission modes differ.
