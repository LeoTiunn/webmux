# progress/: shared work state across devices

Claude's memory and chat history stay on the machine where they were made. Git is the only thing every device shares, so webmux's work state lives here.

- `NOW.md`: one-screen board: in progress, watching, done recently, open questions. Edit in place; keep it short.
- `LOG.md`: dated log of finished work, newest first. Add entries at the top; never rewrite old ones.

Entry format: `## YYYY-MM-DD · <device> · <title>`, then bullets with commit shas. The device tag is `scutil --get ComputerName` on a Mac, `hostname` elsewhere.

Never put passwords, tokens or keys here. They live in `~/.config/webmux/env`; write where a secret lives, never its value.
