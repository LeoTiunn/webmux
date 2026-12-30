# NOW

_Last updated: 2026-12-30 · KGTEH2HXKQ_

## In progress
- The hub is on the home network only since 2026-12-30 (Leo closed the router forward). The mini is connected; both Airs must join again: hub ⚙ → Devices, remove and add with the same name, paste the code in `localhost:3033/settings`.
- VPN: clients are refused until their range is in `WEBMUX_REMOTE_VPN` in the hub's `.env`; range not known yet. ClaudeRemote on the Pixel still needs the inside address.
- The `/kt` skill is on all three Macs (Air 15 since 2026-12-26, Leo agreed there).

## Watching
- All 26 sessions of the three Macs are in the Claude app; new ones connect by themselves. Closing in webmux removes a session from the app; archiving in the app closes it in webmux (2.10.1).
- Phone message box (✎) is on the hub; Leo to confirm voice input on the iPhone. The Macs' own page has it from 2.8.0.
- The hub uses its own certificate now and renews it itself; the 2027-02-26 date no longer matters. Don't run `nas/deploy.sh` with a host name: that makes it public again.

## Done recently
- 2026-12-30: hub moved to the inside address, mini reconnected. → [LOG.md](LOG.md)
- 2026-12-26: webmux 2.10.1 released: archived in the app = closed here. → [LOG.md](LOG.md)
- 2026-12-26: webmux 2.9.1 released: session names are `<name> @<computer> · <repo>`. → [LOG.md](LOG.md)
- 2026-12-26: webmux 2.9.0 released: name field in New Session. → [LOG.md](LOG.md)
- 2026-12-26: webmux 2.8.0 released: `webmux new`, names with repo and computer; on the mini and the hub. → [LOG.md](LOG.md)
- 2026-12-26: Remote Control works on the mini; voice from the Claude app does not repeat. → [LOG.md](LOG.md)
- 2026-12-25: phone message box ✎ for voice, keys C-bb and C-xs, pages reload after a hub update. → [LOG.md](LOG.md)
- 2026-12-23: all three Macs on webmux 2.7.0; messages between them checked in both directions. → [LOG.md](LOG.md)
- 2026-12-23: webmux 2.7.0 released; messages go to Claude's inbox, nothing is typed. → [LOG.md](LOG.md)
- 2026-12-23: webmux 2.6.1 released; messages reach a working Claude. First request and answer between two Macs. → [LOG.md](LOG.md)
- 2026-12-23: webmux 2.6.0 released; list, reply, queue and notices between sessions on all Macs. → [LOG.md](LOG.md)

## Open questions for Leo
