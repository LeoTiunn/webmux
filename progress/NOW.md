# NOW

_Last updated: 2026-12-23 · KGTEH2HXKQ_

## In progress
- The `/kt` skill is on the mini and the Air 13. On the Air 15, Claude's auto mode blocked saving it; Leo decides there, in the `dotfiles` session. Don't resend it.
- webmux 2.7.0 is on the mini and the hub; both Airs were asked by message to upgrade. Next: read their replies in the "webmux server" session. Until an Air is on 2.7.0, messages to it are still typed into its window.

## Watching
- The hub's certificate ends 2027-02-26. After the router renews it: export it again (web UI, WAN → DDNS), then `nas/deploy.sh <host> cert.pem key.pem`. Without those arguments the script turns the public address off.

## Done recently
- 2026-12-23: webmux 2.7.0 released; messages go to Claude's inbox, nothing is typed. → [LOG.md](LOG.md)
- 2026-12-23: webmux 2.6.1 released; messages reach a working Claude. First request and answer between two Macs. → [LOG.md](LOG.md)
- 2026-12-23: webmux 2.6.0 released; list, reply, queue and notices between sessions on all Macs. → [LOG.md](LOG.md)
- 2026-12-23: webmux 2.5.0 released; a Claude session can message one on another Mac through the hub. → [LOG.md](LOG.md)
- 2026-12-22: webmux 2.4.2 released; a session keeps its name after `/clear`. → [LOG.md](LOG.md)

## Open questions for Leo
- On each Mac: `/config` → Messages from your other sessions → `accept`? Without it, a session that bypasses permissions asks before it reads each message. Leo sets it himself; a Claude may not do it because another one asked.
