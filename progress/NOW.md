# NOW

_Last updated: 2026-12-25 · KGTEH2HXKQ_

## In progress
- The `/kt` skill is on the mini and the Air 13. On the Air 15, Claude's auto mode blocked saving it; Leo decides there, in the `dotfiles` session. Don't resend it.

## Watching
- iPhone voice input still repeated for Leo right after the hub deploy, maybe on an old page. Next: reload until the key row shows `C-bb`, dictate again. If it still repeats: dictate in the test box on the hub's `/mobile-debug` and read its event log. To undo: revert 013db5a, then `nas/deploy.sh --update`.
- The hub's certificate ends 2027-02-26. After the router renews it: export it again (web UI, WAN → DDNS), then `nas/deploy.sh <host> cert.pem key.pem`. Without those arguments the script turns the public address off.

## Done recently
- 2026-12-25: phone keys C-bb and C-xs, and a voice input fix (not confirmed yet), on the hub. → [LOG.md](LOG.md)
- 2026-12-23: all three Macs on webmux 2.7.0; messages between them checked in both directions. → [LOG.md](LOG.md)
- 2026-12-23: webmux 2.7.0 released; messages go to Claude's inbox, nothing is typed. → [LOG.md](LOG.md)
- 2026-12-23: webmux 2.6.1 released; messages reach a working Claude. First request and answer between two Macs. → [LOG.md](LOG.md)
- 2026-12-23: webmux 2.6.0 released; list, reply, queue and notices between sessions on all Macs. → [LOG.md](LOG.md)

## Open questions for Leo
