# LOG

Newest first. Format: `## YYYY-MM-DD · <device> · <title>`, then bullets with commit shas.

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
