# NOW

_Last updated: 2026-12-23 · KGTEH2HXKQ_

## In progress
- webmux 2.5.0 (`webmux send`, and the `/clear` fix from 2.4.2) is on the Mac mini and the hub only. Next: Leo runs `brew update && brew upgrade webmux && brew services restart webmux` on both MacBook Airs. Until then they can't get messages, and don't use Restart all there after a `/clear`.
- The `/kt` skill is only on the Mac mini (`~/.claude/skills/kt/SKILL.md`). Next: after the Airs are on 2.5.0, copy it to them.

## Watching
- The hub's certificate ends 2027-02-26. After the router renews it: export it again (web UI, WAN → DDNS), then `nas/deploy.sh <host> cert.pem key.pem`. Without those arguments the script turns the public address off.

## Done recently
- 2026-12-23: webmux 2.5.0 released; a Claude session can message one on another Mac through the hub. → [LOG.md](LOG.md)
- 2026-12-22: webmux 2.4.2 released; a session keeps its name after `/clear`. → [LOG.md](LOG.md)
- 2026-12-22: ClaudeRemote v10.0.0 works on the Pixel 10. → [LOG.md](LOG.md)
- 2026-12-22: hub page works on the iPhone over T-Mobile 5G. → [LOG.md](LOG.md)
- 2026-12-22: copying from a remote session through the hub works. → [LOG.md](LOG.md)

## Open questions for Leo
