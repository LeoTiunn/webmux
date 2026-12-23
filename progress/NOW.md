# NOW

_Last updated: 2026-12-22 · KGTEH2HXKQ_

## In progress
- webmux 2.4.2 (`/clear` fix) is on the Mac mini only. Next: Leo runs `brew update && brew upgrade webmux && brew services restart webmux` on both MacBook Airs. Until then, don't use Restart all there after a `/clear`.

## Watching
- The hub runs the current repo code, which is newer than the last release. Its page changes since 2.4.1 (remote copy, reconnect, last session per device) are served by the hub itself, so the Macs don't need a new release for them.
- The hub's certificate ends 2027-02-26. After the router renews it: export it again (web UI, WAN → DDNS), then `nas/deploy.sh <host> cert.pem key.pem`. Without those arguments the script turns the public address off.

## Done recently
- 2026-12-22: webmux 2.4.2 released; a session keeps its name after `/clear`. → [LOG.md](LOG.md)
- 2026-12-22: ClaudeRemote v10.0.0 works on the Pixel 10. → [LOG.md](LOG.md)
- 2026-12-22: hub page works on the iPhone over T-Mobile 5G. → [LOG.md](LOG.md)
- 2026-12-22: copying from a remote session through the hub works. → [LOG.md](LOG.md)
- 2026-12-22: choosing a device on the hub reopens its last session. → [LOG.md](LOG.md)
- 2026-12-22: hub and KGTEH2HXKQ on 2.4.1; auto Local works on the real hub. → [LOG.md](LOG.md)
- 2026-12-22: MacBook Air M2 15 on 2.4.1 and joined; all three Macs are on the hub. → [LOG.md](LOG.md)
- 2026-12-22: webmux 2.4.1 released (hub finds the browser's Mac); installed on MacBook Air M4 13 (5). → [LOG.md](LOG.md)
- 2026-12-22: MacBook Air M4 13 (5) on 2.4.0 and joined to the hub. → [LOG.md](LOG.md)
- 2026-12-22: webmux 2.4.0 released; hub live on the NAS at its public address with 6-digit codes; Mac mini joined. → [LOG.md](LOG.md)

## Open questions for Leo
