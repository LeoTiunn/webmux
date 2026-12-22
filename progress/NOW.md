# NOW

_Last updated: 2026-12-22 · MacBook Air M2 15_

## In progress
- Hub and MacBook Air M4 13 (5) are on 2.4.1. Left: `brew upgrade` + restart on KGTEH2HXKQ if not done, and check that a browser that never opened the `?here=` link shows Local.
- Join MacBook Air M2 15 to the hub (still on 2.3.3; MacBook Air M4 13 (5) is joined). Needs Leo at that Air: `brew update && brew upgrade webmux`, `brew services restart webmux`, add the device on the hub's `/devices`, paste its code into that Air's `localhost:3033/settings` → Hub.
- ClaudeRemote v10.0.0 is released but untested on a real phone. Next: Leo updates the Pixel 10 (Settings → App Update), signs in, and opens a session.

## Watching
- The hub's certificate ends 2027-02-26. After the router renews it: export it again, then `nas/deploy.sh <host> cert.pem key.pem`. Without those arguments the script turns the public address off.

## Done recently
- 2026-12-22: webmux 2.4.1 released (hub finds the browser's Mac); installed on MacBook Air M4 13 (5). → [LOG.md](LOG.md)
- 2026-12-22: MacBook Air M4 13 (5) on 2.4.0 and joined to the hub. → [LOG.md](LOG.md)
- 2026-12-22: webmux 2.4.0 released; hub live on the NAS at its public address with 6-digit codes; Mac mini joined. → [LOG.md](LOG.md)
- 2026-12-22: restarted sessions follow the latest Opus via `ANTHROPIC_DEFAULT_MODEL` (per machine). → [LOG.md](LOG.md)
- 2026-12-21: brew install upgraded to 2.3.3 and `local.webmux` restarted. → [LOG.md](LOG.md)
- 2026-12-21: sessions back to bypass mode via `WEBMUX_CLAUDE_FLAGS`; repo synced to v2.3.3. → [LOG.md](LOG.md)

## Open questions for Leo
