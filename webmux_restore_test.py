#!/usr/bin/env python3
"""Tests for session snapshot/restore across reboots.

Run: python3 webmux_restore_test.py
(No pytest dependency — webmux ships as a single file with no test deps.)
"""

import asyncio
import importlib.util
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock


def _load_webmux():
    """Import webmux.py with CONFIG_DIR pointed at a temp dir.

    webmux reads ~/.config/webmux/env at import time and would otherwise write
    the snapshot into the real config dir during tests.
    """
    here = Path(__file__).resolve().parent
    spec = importlib.util.spec_from_file_location("webmux_under_test", here / "webmux.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["webmux_under_test"] = mod
    spec.loader.exec_module(mod)
    return mod


wm = _load_webmux()

UUID_A = "11111111-2222-3333-4444-555555555555"
UUID_B = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"


class SnapshotTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        d = Path(self.tmp.name)
        # Redirect every path the snapshot code touches.
        self._patches = [
            mock.patch.object(wm, "CONFIG_DIR", d),
            mock.patch.object(wm, "SNAPSHOT_FILE", d / "sessions.json"),
        ]
        for p in self._patches:
            p.start()
            self.addCleanup(p.stop)

    def live(self, name, cwd, conv_id, claude_name="", activity=0):
        return {"name": name, "cwd": cwd, "conv_id": conv_id,
                "claude_name": claude_name, "activity": activity,
                "status": "active", "command": "node", "branch": "", "busy": False}


class TestSaveSnapshot(SnapshotTestCase):
    def test_saves_only_sessions_with_valid_conv_id(self):
        sessions = [
            self.live("webmux", "/tmp", UUID_A),
            self.live("no-conv", "/tmp", None),          # no conversation to resume
            self.live("bad-conv", "/tmp", "not-a-uuid"),  # malformed
        ]
        res = wm.save_snapshot(sessions)
        self.assertTrue(res["ok"])
        self.assertEqual(res["count"], 1)
        saved = json.loads(wm.SNAPSHOT_FILE.read_text())
        self.assertEqual([e["name"] for e in saved["sessions"]], ["webmux"])
        self.assertEqual(saved["version"], wm.SNAPSHOT_VERSION)

    def test_records_cwd_and_claude_name(self):
        wm.save_snapshot([self.live("dotfiles", "/Users/x/dotfiles", UUID_A, "main", 42)])
        e = json.loads(wm.SNAPSHOT_FILE.read_text())["sessions"][0]
        self.assertEqual(e["cwd"], "/Users/x/dotfiles")
        self.assertEqual(e["claude_name"], "main")
        self.assertEqual(e["activity"], 42)

    def test_empty_does_not_clobber_existing_snapshot(self):
        """The whole point of the feature: an empty tmux (just booted, or tmux
        briefly unreachable) must NOT erase the list we restore from."""
        wm.save_snapshot([self.live("webmux", "/tmp", UUID_A)])
        res = wm.save_snapshot([])
        self.assertTrue(res["ok"])
        self.assertEqual(len(wm.load_snapshot()), 1, "snapshot was wiped by an empty save")

    def test_empty_writes_when_no_previous_snapshot(self):
        res = wm.save_snapshot([])
        self.assertTrue(res["ok"])
        self.assertEqual(res["count"], 0)

    def test_write_is_atomic_no_tmp_left_behind(self):
        wm.save_snapshot([self.live("webmux", "/tmp", UUID_A)])
        leftovers = list(Path(self.tmp.name).glob("*.tmp"))
        self.assertEqual(leftovers, [], "temp file left behind: %s" % leftovers)


class TestLoadSnapshot(SnapshotTestCase):
    def write(self, payload):
        wm.SNAPSHOT_FILE.write_text(json.dumps(payload))

    def test_missing_file_returns_empty(self):
        self.assertEqual(wm.load_snapshot(), [])

    def test_corrupt_json_returns_empty(self):
        wm.SNAPSHOT_FILE.write_text("{not json")
        self.assertEqual(wm.load_snapshot(), [])

    def test_wrong_version_returns_empty(self):
        self.write({"version": 999, "sessions": [
            {"name": "a", "cwd": "/tmp", "conv_id": UUID_A}]})
        self.assertEqual(wm.load_snapshot(), [])

    def test_rejects_malformed_conv_id_on_read(self):
        """The file is user-editable and conv_id is interpolated into a shell
        command, so it must be re-validated on the way out, not just on write."""
        self.write({"version": wm.SNAPSHOT_VERSION, "sessions": [
            {"name": "evil", "cwd": "/tmp", "conv_id": "$(rm -rf /)"},
            {"name": "good", "cwd": "/tmp", "conv_id": UUID_A},
        ]})
        got = wm.load_snapshot()
        self.assertEqual([e["name"] for e in got], ["good"])

    def test_skips_entries_missing_name_or_cwd(self):
        self.write({"version": wm.SNAPSHOT_VERSION, "sessions": [
            {"name": "", "cwd": "/tmp", "conv_id": UUID_A},
            {"name": "x", "cwd": "", "conv_id": UUID_A},
            {"name": "ok", "cwd": "/tmp", "conv_id": UUID_B},
        ]})
        self.assertEqual([e["name"] for e in wm.load_snapshot()], ["ok"])

    def test_sorted_most_recently_active_first(self):
        self.write({"version": wm.SNAPSHOT_VERSION, "sessions": [
            {"name": "old", "cwd": "/tmp", "conv_id": UUID_A, "activity": 10},
            {"name": "new", "cwd": "/tmp", "conv_id": UUID_B, "activity": 99},
        ]})
        self.assertEqual([e["name"] for e in wm.load_snapshot()], ["new", "old"])

    def test_roundtrip(self):
        wm.save_snapshot([
            {"name": "a", "cwd": "/tmp", "conv_id": UUID_A, "claude_name": "n", "activity": 1},
            {"name": "b", "cwd": "/tmp", "conv_id": UUID_B, "claude_name": "m", "activity": 2},
        ])
        got = wm.load_snapshot()
        self.assertEqual([e["name"] for e in got], ["b", "a"])  # activity desc


class TestRestoreSnapshot(SnapshotTestCase):
    def setUp(self):
        super().setUp()
        self.created = []

        def fake_create(name, directory, resume_id=None, fresh=False,
                        claude_name=None, branch=None):
            self.created.append({"name": name, "cwd": directory, "resume_id": resume_id})
            return {"ok": True, "name": name}

        p = mock.patch.object(wm, "create_session", side_effect=fake_create)
        p.start()
        self.addCleanup(p.stop)
        # Don't actually sleep between resumes.
        p2 = mock.patch.object(wm, "RESTORE_STAGGER", 0)
        p2.start()
        self.addCleanup(p2.stop)

    def run_restore(self, force=False):
        return asyncio.get_event_loop().run_until_complete(wm.restore_snapshot(force=force))

    def seed(self, entries):
        wm.SNAPSHOT_FILE.write_text(json.dumps(
            {"version": wm.SNAPSHOT_VERSION, "saved_at": 0, "sessions": entries}))

    def test_no_snapshot_is_a_noop(self):
        with mock.patch.object(wm, "tmux_session_names", return_value=[]):
            res = self.run_restore()
        self.assertEqual(res["restored"], [])
        self.assertEqual(self.created, [])

    def test_restores_each_session_with_resume_id(self):
        self.seed([
            {"name": "webmux", "cwd": self.tmp.name, "conv_id": UUID_A, "activity": 2},
            {"name": "dotfiles", "cwd": self.tmp.name, "conv_id": UUID_B, "activity": 1},
        ])
        with mock.patch.object(wm, "tmux_session_names", return_value=[]):
            res = self.run_restore()
        self.assertEqual(res["restored"], ["webmux", "dotfiles"])
        self.assertEqual([c["resume_id"] for c in self.created], [UUID_A, UUID_B])

    def test_does_nothing_when_tmux_already_has_sessions(self):
        """webmux restarting (not a reboot) must not resurrect closed sessions."""
        self.seed([{"name": "webmux", "cwd": self.tmp.name, "conv_id": UUID_A}])
        with mock.patch.object(wm, "tmux_session_names", return_value=["something"]):
            res = self.run_restore()
        self.assertEqual(res["restored"], [])
        self.assertEqual(self.created, [])
        self.assertIn("already has sessions", res["reason"])

    def test_force_restores_even_when_tmux_has_sessions(self):
        self.seed([{"name": "webmux", "cwd": self.tmp.name, "conv_id": UUID_A}])
        with mock.patch.object(wm, "tmux_session_names", return_value=["other"]):
            res = self.run_restore(force=True)
        self.assertEqual(res["restored"], ["webmux"])

    def test_never_duplicates_an_existing_session(self):
        self.seed([{"name": "webmux", "cwd": self.tmp.name, "conv_id": UUID_A}])
        with mock.patch.object(wm, "tmux_session_names", return_value=["webmux"]):
            res = self.run_restore(force=True)
        self.assertEqual(res["restored"], [])
        self.assertEqual(res["skipped"], ["webmux"])
        self.assertEqual(self.created, [])

    def test_skips_session_whose_directory_is_gone(self):
        self.seed([{"name": "gone", "cwd": "/nonexistent/path/xyz", "conv_id": UUID_A}])
        with mock.patch.object(wm, "tmux_session_names", return_value=[]):
            res = self.run_restore()
        self.assertEqual(res["restored"], [])
        self.assertEqual(res["skipped"], ["gone"])

    def test_reports_failures_as_skipped(self):
        self.seed([{"name": "boom", "cwd": self.tmp.name, "conv_id": UUID_A}])
        with mock.patch.object(wm, "tmux_session_names", return_value=[]), \
             mock.patch.object(wm, "create_session",
                               return_value={"ok": False, "error": "tmux died"}):
            res = self.run_restore()
        self.assertEqual(res["restored"], [])
        self.assertEqual(res["skipped"], ["boom"])

    def test_sanitizes_session_name_before_recreating(self):
        """A '.' in a tmux name makes every later `tmux -t <name>` fail."""
        self.seed([{"name": "has.dot", "cwd": self.tmp.name, "conv_id": UUID_A}])
        with mock.patch.object(wm, "tmux_session_names", return_value=[]):
            self.run_restore()
        self.assertEqual(self.created[0]["name"], "has-dot")


class TestRebootScenario(SnapshotTestCase):
    """End-to-end: snapshot 3 live sessions, simulate reboot, restore."""

    def test_full_cycle(self):
        live = [
            {"name": "webmux", "cwd": self.tmp.name, "conv_id": UUID_A,
             "claude_name": "webmux-ui", "activity": 300},
            {"name": "dotfiles", "cwd": self.tmp.name, "conv_id": UUID_B,
             "claude_name": "main", "activity": 200},
            {"name": "shell-only", "cwd": self.tmp.name, "conv_id": None,
             "claude_name": "", "activity": 100},
        ]
        self.assertEqual(wm.save_snapshot(live)["count"], 2)

        created = []
        with mock.patch.object(wm, "tmux_session_names", return_value=[]), \
             mock.patch.object(wm, "RESTORE_STAGGER", 0), \
             mock.patch.object(wm, "create_session",
                               side_effect=lambda n, d, resume_id=None, **k:
                                   (created.append((n, resume_id)) or {"ok": True, "name": n})):
            res = asyncio.get_event_loop().run_until_complete(wm.restore_snapshot())

        self.assertEqual(res["restored"], ["webmux", "dotfiles"])
        self.assertEqual(created, [("webmux", UUID_A), ("dotfiles", UUID_B)])


class TestConversationSummary(unittest.TestCase):
    """Summaries are the resume picker's row labels, so machine-generated noise
    must not win over a real human prompt — otherwise every long conversation in
    a project looks identical and you can't tell which one to resume."""

    def setUp(self):
        self.proj = tempfile.TemporaryDirectory()
        self.addCleanup(self.proj.cleanup)
        p = mock.patch.object(wm, "find_project_dir", return_value=Path(self.proj.name))
        p.start()
        self.addCleanup(p.stop)
        p2 = mock.patch.object(wm, "session_meta", return_value={})
        p2.start()
        self.addCleanup(p2.stop)

    def write_conv(self, sid, user_texts, branch="main"):
        lines = []
        for t in user_texts:
            lines.append(json.dumps({"type": "user", "gitBranch": branch,
                                     "message": {"content": t}}))
        (Path(self.proj.name) / (sid + ".jsonl")).write_text("\n".join(lines) + "\n")

    def summary_of(self, sid):
        for c in wm.list_conversations("/whatever"):
            if c["id"] == sid:
                return c["summary"]
        self.fail("conversation %s not listed" % sid)

    def test_prefers_real_prompt_over_compaction_handoff(self):
        self.write_conv("aaa", [
            "This session is being continued from a previous conversation that ran out of context.",
            "fix the login bug",
        ])
        self.assertEqual(self.summary_of("aaa"), "fix the login bug")

    def test_skips_pasted_claude_command(self):
        self.write_conv("bbb", [
            "claude --continue",
            "add a dark mode toggle",
        ])
        self.assertEqual(self.summary_of("bbb"), "add a dark mode toggle")

    def test_skips_shell_prompt_paste(self):
        self.write_conv("ccc", ["$ npm run build", "why is the build slow?"])
        self.assertEqual(self.summary_of("ccc"), "why is the build slow?")

    def test_falls_back_to_noise_when_there_is_nothing_else(self):
        """A bare hashcode is useless in the picker — a noisy label beats none."""
        self.write_conv("ddd", ["claude --continue"])
        self.assertTrue(self.summary_of("ddd").startswith("claude --"))

    def test_existing_noise_filters_still_apply(self):
        self.write_conv("eee", ["<command-name>/foo</command-name>",
                                "Caveat: some system note",
                                "real question here"])
        self.assertEqual(self.summary_of("eee"), "real question here")

    def test_summary_is_truncated(self):
        self.write_conv("fff", ["x" * 200])
        self.assertEqual(len(self.summary_of("fff")), 80)


class TestResumePickerRows(unittest.TestCase):
    """Exercise the REAL frontend functions (extracted from the HTML blob and run
    in node) rather than reimplementing them, so these can't drift from what the
    browser actually executes. Skipped if node isn't installed."""

    @classmethod
    def setUpClass(cls):
        import shutil
        if not shutil.which("node"):
            raise unittest.SkipTest("node not available")
        src = (Path(__file__).resolve().parent / "webmux.py").read_text()
        # The main app JS is the largest <script> block, but it has top-level
        # browser code (window/document), so pull out ONLY the functions under
        # test. Brace-matching from the declaration keeps them verbatim.
        blob = max(re.findall(r"<script>(.*?)</script>", src, re.S), key=len)
        cls.js = "\n".join(cls._extract(blob, name) for name in
                           ("resumePickerSource", "humanSize", "timeAgo"))

    @staticmethod
    def _extract(blob, name):
        start = blob.find("function %s(" % name)
        if start == -1:
            raise unittest.SkipTest("function %s not found" % name)
        i = blob.index("{", start)
        depth = 0
        for j in range(i, len(blob)):
            if blob[j] == "{":
                depth += 1
            elif blob[j] == "}":
                depth -= 1
                if depth == 0:
                    return blob[start:j + 1]
        raise unittest.SkipTest("unbalanced braces in %s" % name)

    def run_picker(self, sessions, convs, cwd="/p"):
        """Call resumePickerSource() for real, with globals it reads stubbed."""
        harness = """
        %s
        // --- globals resumePickerSource() reads ---
        sessions = %s;
        convCache = %s;
        activeSession = null;
        var __out = resumePickerSource(%s);
        console.log(JSON.stringify(__out));
        """ % (self.js, json.dumps(sessions),
               json.dumps({cwd: convs} if convs is not None else {}),
               json.dumps(cwd))
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as f:
            f.write(harness)
            path = f.name
        try:
            r = subprocess.run(["node", path], capture_output=True, text=True, timeout=30)
        finally:
            os.unlink(path)
        if r.returncode != 0:
            self.fail("node failed: %s" % r.stderr[-800:])
        return json.loads(r.stdout.strip().splitlines()[-1])

    def test_past_row_shows_size(self):
        out = self.run_picker([], [{"id": UUID_A, "summary": "fix bug",
                                    "branch": "main", "mtime": 0, "size": 26511}])
        self.assertIn("26KB", out["items"][0]["sub"])

    def test_live_row_borrows_size_via_conv_id(self):
        """/api/sessions has no size field — a live row must look it up by its
        conversation id, or the row you're most likely to pick shows no size."""
        out = self.run_picker(
            [{"name": "s1", "cwd": "/p", "conv_id": UUID_A, "claude_name": "live one",
              "branch": "main", "activity": 0, "busy": False}],
            [{"id": UUID_A, "summary": "x", "branch": "main", "mtime": 0,
              "size": 95271838}])
        live = [i for i in out["items"] if i["kind"] == "live"]
        self.assertEqual(len(live), 1)
        self.assertIn("90.9MB", live[0]["sub"])

    def test_no_size_leaves_no_dangling_separator(self):
        out = self.run_picker([], [{"id": UUID_A, "summary": "x", "branch": "main",
                                    "mtime": 0, "size": 0}])
        sub = out["items"][0]["sub"]
        self.assertNotIn("·  ·", sub)
        self.assertFalse(sub.strip().endswith("·"), sub)

    def test_live_without_conv_id_still_renders(self):
        out = self.run_picker(
            [{"name": "shell", "cwd": "/p", "conv_id": None, "claude_name": "",
              "branch": "", "activity": 0, "busy": False}], [])
        self.assertEqual(len(out["items"]), 1)
        self.assertEqual(out["items"][0]["label"], "shell")

    def test_live_conversation_not_duplicated_as_past(self):
        out = self.run_picker(
            [{"name": "s1", "cwd": "/p", "conv_id": UUID_A, "claude_name": "n",
              "branch": "", "activity": 0, "busy": False}],
            [{"id": UUID_A, "summary": "same", "branch": "", "mtime": 0, "size": 10},
             {"id": UUID_B, "summary": "other", "branch": "", "mtime": 0, "size": 20}])
        kinds = [(i["kind"], i.get("id")) for i in out["items"]]
        self.assertEqual(kinds, [("live", None), ("past", UUID_B)])

    def test_rows_from_other_projects_excluded(self):
        out = self.run_picker(
            [{"name": "mine", "cwd": "/p", "conv_id": None, "claude_name": "",
              "branch": "", "activity": 0, "busy": False},
             {"name": "theirs", "cwd": "/other", "conv_id": None, "claude_name": "",
              "branch": "", "activity": 0, "busy": False}], [])
        self.assertEqual([i["label"] for i in out["items"]], ["mine"])

    def test_loading_flag_when_history_not_fetched_yet(self):
        out = self.run_picker(
            [{"name": "s", "cwd": "/p", "conv_id": None, "claude_name": "",
              "branch": "", "activity": 0, "busy": False}], None)
        self.assertTrue(out["loading"])
class TestMobileScoping(unittest.TestCase):
    """The mobile work must not change desktop. Every layout/touch rule has to
    stay behind a media query — a bare rule would shrink the desktop UI too."""

    def setUp(self):
        src = (Path(__file__).resolve().parent / "webmux.py").read_text()
        # webmux.py holds three <style> blocks (settings page, login page, main
        # app). The main app's is the largest — picking the first one silently
        # tested the wrong stylesheet.
        blocks = re.findall(r"<style>(.*?)</style>", src, re.S)
        self.css = max(blocks, key=len)
        self.src = src

    def _media_blocks(self):
        """Return the text inside each @media block."""
        out, i = [], 0
        while True:
            i = self.css.find("@media", i)
            if i == -1:
                return out
            j = self.css.index("{", i)
            depth, k = 0, j
            while k < len(self.css):
                if self.css[k] == "{":
                    depth += 1
                elif self.css[k] == "}":
                    depth -= 1
                    if depth == 0:
                        break
                k += 1
            out.append(self.css[i:k + 1])
            i = k

    def test_touch_target_sizing_is_inside_a_media_query(self):
        blocks = "".join(self._media_blocks())
        # The enlarged tap targets must only exist under a coarse pointer.
        self.assertIn("min-height: 36px", blocks)
        outside = self.css
        for b in self._media_blocks():
            outside = outside.replace(b, "")
        self.assertNotIn("min-height: 36px", outside,
                         "touch sizing leaked outside a media query — desktop affected")

    def test_sidebar_autocollapse_is_width_gated(self):
        # Width, not pointer: a touch tablet is wide enough for the split view.
        self.assertIn("SIDEBAR_OVERLAY_MAX = 768", self.src)
        self.assertIn("window.innerWidth <= SIDEBAR_OVERLAY_MAX", self.src)

    def test_webmux_does_not_manage_the_on_screen_keyboard(self):
        """webmux must not try to control the keyboard. Four attempts failed the
        same structural way: xterm keeps focus in a hidden textarea and refocuses
        it on `mousedown`, which the browser synthesises AFTER touchend. Any blur
        we do is undone, and suppressing that mousedown to prevent it also
        suppresses the focus needed to type — we were fighting the terminal's own
        input element for focus. Every gesture built on top felt finicky
        (tap-to-hide, tap-outside-to-hide, double-tap-to-show, tap-to-toggle).

        Assert the ABSENCE of the machinery, since the temptation is to re-add a
        "small" piece of it.
        """
        # No inferred keyboard visibility.
        self.assertNotIn("keyboardUp", self.src)
        self.assertNotIn("_fullH", self.src)
        # No gesture state or timing window.
        self.assertNotIn("wantKeyboard", self.src)
        self.assertNotIn("lastTapAt", self.src)
        # No focus-stealing suppression: a capture-phase mousedown preventDefault
        # is what broke typing.
        self.assertNotIn("showKeyboard", self.src)
        # Scope to the keyboard section only — the sidebar's own "tap outside to
        # close" touchend handler follows it and is unrelated.
        i = self.src.index("--- On-screen keyboard: we do NOT manage it ---")
        j = self.src.index("Tapping outside an open sidebar", i)
        seg = self.src[i:j]
        self.assertNotIn("addEventListener('mousedown'", seg)
        self.assertNotIn("addEventListener('touchend'", seg)
        # ...and no capture-phase mousedown suppression anywhere; that is what
        # broke typing, and it was the only such handler.
        self.assertNotIn("addEventListener('mousedown'", self.src)
        # No hide on tab switch.
        self.assertNotIn("visibilityState === 'hidden'", self.src)

    def test_key_row_still_does_not_steal_focus(self):
        """Independent of the above: a tap's default action moves focus, which
        closes the keyboard. That's the browser's behaviour, so the key row still
        needs pointerdown + preventDefault or pressing Esc costs you the
        keyboard."""
        i = self.src.index("var row = document.getElementById('key-row')")
        seg = self.src[i:i + 500]
        self.assertIn("pointerdown", seg)
        self.assertIn("preventDefault", seg)

    def test_submitting_a_line_hides_the_keyboard(self):
        i = self.src.index("term.onData(function(data)")
        seg = self.src[i:i + 600]
        self.assertIn("window.onSubmitLine", seg,
                      "Return should dismiss the keyboard on touch devices")
        # Must be touch-only: onSubmitLine is defined inside the coarse guard.
        g = self.src.index("matchMedia('(pointer: coarse)')")
        self.assertGreater(self.src.index("window.onSubmitLine = function", g), g)

    def test_alternate_screen_scroll_is_forwarded_as_wheel(self):
        """Claude Code's fullscreen renderer uses the ALTERNATE screen, where
        xterm's scrollback is empty (buffer.type 'alternate', baseY 0), so
        term.scrollLines() does nothing — dragging appeared dead on a phone.
        Forward the drag as wheel events so the app scrolls its own history,
        which is exactly what the desktop wheel already does."""
        i = self.src.index("document.addEventListener('touchmove'")
        j = self.src.index("touchend", i)
        seg = self.src[i:j]
        self.assertIn("'alternate'", seg)
        self.assertIn("WheelEvent", seg)
        self.assertIn("deltaY", seg)

    def test_tap_outside_closes_the_sidebar_on_mobile(self):
        i = self.src.index("Tapping outside an open sidebar")
        seg = self.src[i:i + 800]
        self.assertIn("if (!isSidebarOverlay()) return", seg,
                      "must be width-gated so desktop/tablet are unaffected")
        self.assertIn("closest('#sidebar')", seg)
        self.assertIn("closeSidebarIfOverlay()", seg)


class TestReconnectLogic(unittest.TestCase):
    """A dropped socket must reconnect, but must never chase a session the user
    deliberately left — that would yank them back to the wrong terminal."""

    def setUp(self):
        self.src = (Path(__file__).resolve().parent / "webmux.py").read_text()

    def test_deliberate_close_clears_the_handler(self):
        """Switching sessions closes the socket on purpose, so onclose must be
        nulled first or the drop handler starts reconnecting to the session you
        just navigated away from. (There used to be a second such close, for
        killing a session from the sidebar; that was removed — ending a session
        is now `/exit` in the terminal, so webmux never tears one down.)"""
        i = self.src.index("if (!isRetry) cancelReconnect()")
        seg = self.src[i:i + 400]
        self.assertIn("ws.onclose = null", seg)
        self.assertLess(seg.index("ws.onclose = null"), seg.index("ws.close()"))

    def test_reconnect_only_targets_the_active_session(self):
        self.assertIn("if (activeSession === name) scheduleReconnect(name)", self.src)

    def test_backoff_is_capped(self):
        self.assertIn("RECONNECT_MAX", self.src)
        self.assertIn("Math.min(reconnectDelay * 2, RECONNECT_MAX)", self.src)

    def test_successful_open_resets_backoff(self):
        i = self.src.index("ws.onopen = function()")
        j = self.src.index("ws.onmessage", i)
        self.assertIn("reconnectDelay = 0", self.src[i:j])

    def test_visibility_handler_checks_socket_state(self):
        # Returning to a live tab must not tear down a healthy socket.
        i = self.src.index("document.addEventListener('visibilitychange'")
        seg = self.src[i:i + 700]
        self.assertIn("WebSocket.OPEN", seg)
        self.assertIn("WebSocket.CONNECTING", seg)


class TestMobileDebugPage(unittest.TestCase):
    """/mobile-debug is a live on-device readout. Emulated phones get keyboard
    timing, viewport resize and dynamic browser chrome wrong, so a fix that
    measures clean in Playwright can still be broken on a real phone.

    Verified live: returns 200 and renders 24 rows with zero JS errors at both
    1440x900 and 393x852.
    """

    def setUp(self):
        self.src = (Path(__file__).resolve().parent / "webmux.py").read_text()

    def test_route_is_registered_and_authed(self):
        self.assertIn('add_get("/mobile-debug", handle_mobile_debug)', self.src)
        i = self.src.index("async def handle_mobile_debug")
        body = self.src[i:i + 700]
        # Must gate like every other route, or a remote deploy exposes it.
        self.assertIn("check_auth(request)", body)
        self.assertIn("401", body)

    def test_page_does_not_load_xterm(self):
        """It's a plain diagnostic page. Pulling in the terminal would make it a
        second thing to keep in sync with the real client."""
        # Anchor on the ASSIGNMENT, not the first mention — `text=MOBILE_DEBUG_HTML`
        # in the handler appears earlier in the file, and slicing from there swept
        # in the settings page.
        i = self.src.index('MOBILE_DEBUG_HTML = r"""')
        j = self.src.index('"""', i + len('MOBILE_DEBUG_HTML = r"""'))
        html = self.src[i:j]
        # Assert it doesn't LOAD or INSTANTIATE xterm. Matching the bare word also
        # matched prose explaining why the page exists, which is not a regression.
        self.assertNotIn("xterm.js", html)
        self.assertNotIn("xterm.css", html)
        self.assertNotIn("new Terminal", html)
        self.assertNotIn("@xterm/", html)


class TestMissingInputFix(unittest.TestCase):
    """webmux sends only what xterm demonstrably DROPPED, and only on touch.

    Background — two separate bugs, do not conflate them:

    1. The deleted installInputFix() computed its own diff and BLANKED xterm's
       textarea in `beforeinput`. That defeated
       CompositionHelper._finalizeComposition, which reads `textarea.value` after a
       setTimeout(..., 0), so text typed after a Chinese composition was swallowed.
       Removing only the blanking was worse: xterm's independent `compositionend`
       path fired too and "測試" arrived 3x. Three variants failed because none
       could tell whether xterm had already sent the text.

    2. known-bugs #4: with a Chinese IME, iOS reports keyCode 229 for EVERY key, so
       space takes CompositionHelper.keydown's 229 branch into
       _handleAnyTextareaChanges(). That diffs two reads of an accumulating
       textarea and, on device, finds them equal (measured lens "0>0") — so it
       emits nothing at all. 23 onData on device, ZERO carrying a space.

    installMissingInputFix resolves (1) by having the signal the earlier attempts
    lacked: `keydown` precedes `beforeinput`, so xterm's setTimeout(0) is
    registered first and runs first; a setTimeout(0) from our beforeinput handler
    therefore observes whether xterm emitted. It never preventDefaults, never
    touches textarea.value, and is gated on IS_TOUCH so the desktop is untouched.

    Verified in a browser against a deliberately broken xterm (its
    _handleAnyTextareaChanges neutered and keyCode forced to 229, reproducing the
    device defect): space arrives once. Against a healthy xterm: still once, not
    twice. Desktop typing `ls -la`+Space+DEL+TAB+ArrowUp produced exactly
    108,115,32,45,108,97,32,127,9,27,79,65 — no extra bytes.
    """

    def setUp(self):
        self.src = (Path(__file__).resolve().parent / "webmux.py").read_text()
        # Assert presence explicitly rather than letting str.index raise: a
        # ValueError out of setUp fails every case with the same opaque message,
        # which hides WHICH property regressed.
        self.assertIn("function installMissingInputFix", self.src,
                      "the fix for known-bugs #4 is gone; CJK space will not send")
        i = self.src.index("function installMissingInputFix")
        j = self.src.find("\nfunction ", i + 10)
        self.body = self.src[i:j if j != -1 else len(self.src)]
        self.code = "\n".join(ln for ln in self.body.splitlines()
                              if not ln.lstrip().startswith("//"))

    def test_the_old_broken_hook_stays_gone(self):
        self.assertNotIn("function installInputFix", self.src)
        self.assertNotIn("installInputFix(term)", self.src)

    def test_never_blanks_the_terminal_textarea(self):
        """THE load-bearing rule. xterm reads textarea.value after a deferred
        timeout, so clearing it synchronously destroys state it still needs — that
        is exactly what swallowed input before."""
        self.assertNotIn("ta.value = ''", self.code)
        self.assertNotIn('ta.value = ""', self.code)
        self.assertNotIn("textarea.value = ''", self.code)

    def test_never_preventdefaults_the_input(self):
        """preventDefault here suppresses the focus/typing xterm needs, and made
        the earlier attempts send text two and three times."""
        self.assertNotIn("preventDefault", self.code)

    def test_is_gated_on_touch_so_desktop_is_untouched(self):
        self.assertIn("if (IS_TOUCH) installMissingInputFix(term)", self.src)

    def test_skips_composition_entirely(self):
        """Composition is the one thing xterm gets right; touching it is what
        broke CJK input before."""
        self.assertIn("isComposing", self.code)
        self.assertIn("insertText", self.code)

    def test_defers_so_xterm_gets_first_chance(self):
        """The whole design rests on ordering: keydown precedes beforeinput, so
        xterm's setTimeout(0) runs before ours and we can observe what it sent."""
        self.assertIn("setTimeout(", self.code)
        # The onData observation must exist, or there is no "did xterm send it?"
        # signal and this becomes the old duplicate-producing hook.
        self.assertIn("term.onData", self.code)
        self.assertIn("lastSent", self.code)

    def test_normalises_the_ios_nobreak_space(self):
        """iOS inserts U+00A0 while a CJK IME is active; a shell needs U+0020.
        Assert the literal code points — a visually similar plain space here would
        make the replace a silent no-op, which is easy to introduce and invisible
        in review."""
        m = re.search(r"replace\(/(.)/g, '(.)'\)", self.body)
        self.assertIsNotNone(m, "no nbsp normalisation found")
        self.assertEqual(ord(m.group(1)), 0x00A0,
                         "left side is U+%04X, not U+00A0 — the replace does nothing"
                         % ord(m.group(1)))
        self.assertEqual(ord(m.group(2)), 0x0020)

class TestMessageBox(unittest.TestCase):
    """Phones type and talk into a normal field; the terminal gets finished text.

    iOS voice input rewrites its sentence as it listens and xterm forwarded every
    guess ("小" + "小心，不要改"). Patching xterm's input did not fix it on the phone.
    """

    def setUp(self):
        self.src = (Path(__file__).resolve().parent / "webmux.py").read_text()

    def test_return_does_not_send_while_choosing_a_word(self):
        self.assertIn("e.isComposing || e.keyCode === 229) return;", self.src)

    def test_text_is_kept_when_not_connected(self):
        i = self.src.index("function composeSend(key)")
        body = self.src[i:i + 900]
        self.assertLess(body.index("readyState !== WebSocket.OPEN) return"), body.index("composeBox.value = ''"))

    def test_drafts_stay_with_their_session(self):
        i = self.src.index("composeSwitch(name);\n")
        self.assertLess(i, self.src.index("activeSession = name;", i))

    def test_xterm_input_patch_is_gone(self):
        self.assertNotIn("installVoiceInputFix", self.src)


class TestNoWebmuxOwnedSessionState(unittest.TestCase):
    """webmux must not keep its own idea of what sessions exist.

    tmux already knows which sessions are alive (`list-sessions`), and Claude Code
    already keeps both the conversation history (`~/.claude/projects/*.jsonl`) and
    the live registry (`~/.claude/sessions/<pid>.json`). A third, webmux-owned
    copy is another layer to keep in sync, and drifting out of sync with the other
    two was the recurring cause of the pairing/duplicate bugs.
    """

    def setUp(self):
        self.src = (Path(__file__).resolve().parent / "webmux.py").read_text()

    def test_no_localstorage_session_history(self):
        """The sidebar used to keep a localStorage list of sessions it had killed,
        rendered as a "History" section. It was fed by exactly one thing — the
        kill button — and duplicated what the resume picker reads from Claude's
        own transcripts, only less accurately."""
        for token in ("webmux-session-history", "getSessionHistory",
                      "saveSessionHistory", "renderHistory", "history-item",
                      "restoreFromHistory"):
            self.assertNotIn(token, self.src, "webmux-owned session state: %s" % token)

    def test_webmux_cannot_kill_a_tmux_session(self):
        """`tmux kill-session` SIGHUPs Claude Code rather than letting it exit, so
        the transcript is left unfinished and ~/.claude/sessions/<pid>.json goes
        stale. Sessions end the way they start: `/exit`, then `exit`."""
        # Match the actual subprocess argument, not the words — the comment that
        # records WHY this was removed mentions `tmux kill-session` on purpose.
        self.assertNotIn('"kill-session"', self.src)
        self.assertNotIn("'kill-session'", self.src)
        self.assertNotIn("def kill_session", self.src)
        self.assertNotIn("api_kill_session", self.src)

    def test_webmux_cannot_delete_a_transcript(self):
        """Irreversible file deletion behind a one-click × in a 50-row list."""
        self.assertNotIn("def delete_conversation", self.src)
        self.assertNotIn("api_delete_conversation", self.src)

    def test_no_delete_routes_at_all(self):
        """Belt and braces: no DELETE endpoint should exist, so neither capability
        can be reached even if some caller is reintroduced."""
        self.assertNotIn("add_delete", self.src)

    def test_no_row_actions_in_the_sidebar(self):
        self.assertNotIn("session-kill", self.src)
        self.assertNotIn("confirm-popup", self.src)


class TestNoMobileOnlyUI(unittest.TestCase):
    """Mobile must not grow UI that desktop doesn't have.

    The always-visible compose bar and the on-screen key row (Esc/Tab/arrows/...) were
    both removed for this reason: they existed ONLY on phones, so the two
    platforms behaved differently and the phone screen lost space to controls.
    Fix input on the real input path instead of bolting on a phone-only widget.
    """

    def setUp(self):
        self.src = (Path(__file__).resolve().parent / "webmux.py").read_text()

    def test_message_box_takes_no_room_until_opened(self):
        """An always-visible compose bar was removed for the reasons above. The box is
        back, since 2026-12-25, for one thing the terminal cannot take: voice input,
        which rewrites text it already gave. It must stay closed until asked for."""
        self.assertIn("  .compose { display: none; }", self.src)
        self.assertIn(".compose.open {", self.src)
        self.assertIn('<div class="compose" id="compose">', self.src)

    def test_key_row_is_the_one_sanctioned_touch_only_control(self):
        """DELIBERATE EXCEPTION to the no-phone-only-UI rule, approved 2026-08-09.

        Unlike the divergences that were removed (font size, letter spacing,
        status bar) — which were phone RESTYLINGS of things desktop already had —
        this is a missing CAPABILITY: a soft keyboard has no Esc/Ctrl/Tab/arrows,
        so without the row a phone cannot send them at all. Mirrors
        ClaudeRemote's TerminalKeysBar so muscle memory carries across clients.

        Guarded rather than banned: it must stay display:none off-touch, so a
        desktop pays nothing for it.
        """
        self.assertIn('id="key-row"', self.src)
        i = self.src.index(".key-row { display: none; }")
        self.assertTrue(i > 0, "key row must be hidden by default, shown only on touch")
        # The visible rule has to live inside the touch media query.
        j = self.src.index("@media (pointer: coarse)", i)
        depth, k = 1, self.src.index("{", j) + 1
        while depth and k < len(self.src):
            if self.src[k] == "{":
                depth += 1
            elif self.src[k] == "}":
                depth -= 1
            k += 1
        self.assertIn(".key-row", self.src[j:k],
                      "key row's visible styling escaped the touch media query")

    def test_key_row_sequences_are_real_control_bytes(self):
        """An HTML attribute is literal text, so data-seq="\\x1b" would send the
        four characters backslash-x-1-b instead of one ESC byte — the row would
        look right and emit garbage. Character references are required."""
        # Only real attributes on key buttons — the surrounding comment mentions
        # the broken form on purpose, as the reason this test exists.
        seqs = re.findall(r'<span class="key-btn" data-seq="([^"]*)"', self.src)
        self.assertGreaterEqual(len(seqs), 11)
        for s in seqs:
            self.assertNotIn("\\x", s, "JS escape in an HTML attribute: %r" % s)
            self.assertNotIn("\\t", s, "JS escape in an HTML attribute: %r" % s)
            self.assertTrue(s.startswith("&#"), "not a character reference: %r" % s)
        self.assertIn("&#2;&#2;", seqs)      # C-b C-b
        self.assertIn("&#24;&#19;", seqs)    # C-x C-s

    def test_key_row_does_not_steal_focus(self):
        """A tap's default action moves focus, which blurs xterm's textarea and
        closes the on-screen keyboard — so pressing Esc would cost you the
        keyboard. Must be pointerdown + preventDefault (ClaudeRemote achieves the
        same with focusable(false))."""
        i = self.src.index("var row = document.getElementById('key-row')")
        body = self.src[i:i + 600]
        self.assertIn("pointerdown", body)
        self.assertIn("preventDefault", body)
        self.assertNotIn("addEventListener('click'", body)

    def test_no_phone_device_class_variable(self):
        """`IS_PHONE` was a fourth, JS-side device check layered on top of three
        CSS ones. Every new symptom got its own check, and that whipsaw IS what
        made the phone unpredictable. One source of truth: no device branching."""
        self.assertNotIn("IS_PHONE", self.src)
        self.assertNotIn("innerWidth <= 768", self.src)

    def test_font_size_is_not_per_device(self):
        """A separate phone key and a smaller phone default meant the same
        control did different things depending on the screen."""
        self.assertNotIn("webmux-font-size-mobile", self.src)
        i = self.src.index("var FONT_KEY")
        self.assertIn("'webmux-font-size'", self.src[i:i + 120])

    def test_cjk_alignment_uses_a_font_not_tracking(self):
        """CJK alignment has no tracking solution — it's arithmetic.

        Ordinary monospace fonts put ASCII at ~0.6em (measured: Menlo 1233/2048 =
        0.602em) while a CJK glyph is a 1.0em square, and xterm gives a wide glyph
        TWO cells. So cell width can satisfy ASCII (0.602em → 3.6px gap after every
        CJK char at 18px) or CJK (0.5em → ASCII squeezed 1.63px), never both, and
        negative tracking only slides along that trade-off. The shipped -4 device
        px reached gap 0 by compressing ASCII 17%, which read as "too tight" with
        CJK glyphs touching.

        Sarasa Mono is exactly 0.5em/1.0em (verified against the woff2), so two
        cells equal one CJK glyph with ASCII at natural width. letterSpacing must
        therefore be 0 — if tracking comes back, the font isn't doing its job.
        """
        self.assertNotIn("cjkTracking", self.src)
        i = self.src.index("letterSpacing:")
        self.assertIn("letterSpacing: 0", self.src[i:i + 40])
        self.assertIn("SarasaMonoCL-Regular", self.src)

    def test_terminal_waits_for_the_font(self):
        """xterm freezes cell width at construction, so the terminal must not be
        built until the font has loaded. Opening first and re-fitting afterwards
        (v1.25.1) meant the first paint used fallback metrics and every shard that
        landed later re-flowed text already on screen — measured as cell width
        jumping 10.8px → 10.657px mid-session, which read as mixed Latin/CJK
        looking "很亂" with spacing alternately too wide and too narrow.
        """
        i = self.src.index("function connectSession")
        seg = self.src[i:self.src.index("\n}", i)]
        self.assertIn("window.fontReady", seg,
                      "connectSession must gate on the font before building the terminal")
        # The gate has to precede terminal construction, not follow it.
        self.assertLess(seg.index("window.fontReady"), seg.index("activeSession"),
                        "font gate must come first in connectSession")

    def test_font_load_waits_for_the_stylesheet(self):
        """document.fonts.load() before the stylesheet has loaded finds no matching
        @font-face, so it resolves instantly having fetched NOTHING — measured: zero
        sarasa responses, ASCII at 0.889em (last-resort font), and fonts.check()
        still true, which is what made it look correct. Must chain on the link
        element's own load event."""
        i = self.src.index("if (IS_TOUCH) {")
        # Slice to the end of the block, not a fixed length — the comments in here
        # are long and a short window silently misses the code being asserted.
        block = self.src[i:self.src.index("\nif (!window.fontReady)", i)]
        self.assertIn("fl.addEventListener('load'", block)
        # And a failed CDN must not hang the terminal forever.
        self.assertIn("fl.addEventListener('error'", block)
        self.assertIn("setTimeout(res, 3000)", block)
        # Assert the STRUCTURE, not string order. Earlier attempts compared the
        # first textual occurrence of "document.fonts.load", which matched (a) the
        # explanatory comments and then (b) the `document.fonts && document.fonts
        # .load` capability check — both of which precede the real call, inverting
        # the result. Third substring-vs-property mistake this session.
        # What matters: the actual load() call sits inside a .then() chained off the
        # link's load event, so it cannot run before the @font-face rules exist.
        chain = block[block.index("fl.addEventListener('load'"):]
        self.assertIn(".then(", chain)
        self.assertLess(chain.index(".then("),
                        chain.index("document.fonts.load(termFontSize"),
                        "the real fonts.load() call must be inside a .then() after "
                        "the stylesheet load event")

    def test_font_is_never_fetched_on_desktop(self):
        """The whole justification for a touch-only font is that a desktop pays
        nothing. It must be injected under an IS_TOUCH guard — a plain <link> in
        the HTML head would download it everywhere."""
        self.assertNotIn(
            '<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/sarasa',
            self.src, "font linked unconditionally in the document head")
        i = self.src.index("if (IS_TOUCH) {")
        block = self.src[i:i + 900]
        self.assertIn("sarasa-mono-web", block,
                      "font must be injected inside the IS_TOUCH branch")
        self.assertIn("TERM_FONT", block)
        # And re-fit once the face loads, or xterm keeps the fallback's metrics.
        self.assertIn("document.fonts", block)

    def test_status_bar_shows_the_same_information_everywhere(self):
        """The bar used to HIDE the session name and terminal size on phones, so
        the same bar reported different things depending on the screen."""
        self.assertNotIn("#conn-session, #term-size", self.src)

    def test_status_bar_scroll_rule_is_not_device_gated(self):
        """The eight controls need ~412px, so on a 393px phone the last one is
        off-screen; the row scrolls to reach it. That rule must be UNCONDITIONAL —
        it's inert on a desktop (412px of content in a 1180px bar never scrolls),
        and a phone-only variant is exactly the divergence being removed here."""
        i = self.src.index(".terminal-status {")
        block = self.src[i:self.src.index("}", i)]
        self.assertIn("overflow-x: auto", block)
        self.assertIn("flex-wrap: nowrap", block)
        # ...and not inside any @media block.
        for q in re.finditer(r"@media [^{]+\{", self.src):
            depth, j = 1, q.end()
            while depth and j < len(self.src):
                if self.src[j] == "{":
                    depth += 1
                elif self.src[j] == "}":
                    depth -= 1
                j += 1
            self.assertNotIn("overflow-x: auto", self.src[q.end():j],
                             "status-bar scrolling was re-gated behind a media query")

    def test_spacer_can_collapse_so_controls_stay_reachable(self):
        """`flex-shrink: 0` on every child is what makes the row scroll instead of
        squashing — but the spacer must stay exempt, or it eats the whole scroll
        width and pushes the controls back out of reach (the original bug)."""
        self.assertIn(".terminal-status > .status-spacer", self.src)
        i = self.src.index(".terminal-status > .status-spacer")
        self.assertIn("flex: 1 1 0", self.src[i:i + 90])

    def test_only_layout_touch_and_a11y_media_queries_remain(self):
        """What legitimately stays: the sidebar overlay (a 260px sidebar cannot
        share a 393px screen), `pointer: coarse` touch target sizing, and
        `prefers-reduced-motion`. The first two are physical constraints and the
        third is a user preference — none of them is behavioural divergence
        between phone and desktop. Anything else is drift."""
        queries = set(re.findall(r"@media ([^{]+)\{", self.src))
        allowed = {"(max-width: 768px) ", "(pointer: coarse) ",
                   "(prefers-reduced-motion: reduce) "}
        self.assertEqual(queries, allowed, "unexpected media query: %s" % (queries - allowed))


class TestTouchScrollGating(unittest.TestCase):
    """Alt-screen touch scrolling must match xterm's own upstream fix
    (MouseService._handleTouchChange, PR #5685) — which is absent from the 5.5.0
    we pin, hence the hand-rolled version."""

    def setUp(self):
        self.src = (Path(__file__).resolve().parent / "webmux.py").read_text()

    def test_gates_on_scrollback_not_just_alternate(self):
        i = self.src.index("document.addEventListener('touchmove'")
        body = self.src[i:i + 2600]
        self.assertIn("noScrollback", body)
        # hasScrollback is the property that actually decides whether
        # scrollLines() can do anything; 'alternate' is only the usual cause.
        self.assertIn("buf.length <= term.rows", body)

    def test_accumulates_against_cell_height_not_a_constant(self):
        """A hardcoded pixel threshold makes drag distance mean different numbers
        of lines at different font sizes."""
        i = self.src.index("document.addEventListener('touchmove'")
        body = self.src[i:i + 2600]
        self.assertIn("_scrollAccum", body)
        self.assertIn("term.rows", body)

    def test_scroll_accumulator_resets_on_touch_boundaries(self):
        # Leftover distance from a previous drag must not leak into the next one.
        self.assertIn("_scrollAccum = 0", self.src)
        i = self.src.index("document.addEventListener('touchend', function() { _touchY = null")
        self.assertIn("_scrollAccum = 0", self.src[i:i + 160])


class TestViewportAndTracking(unittest.TestCase):
    def setUp(self):
        self.src = (Path(__file__).resolve().parent / "webmux.py").read_text()

    def test_main_viewport_has_interactive_widget(self):
        tags = re.findall(r'<meta name="viewport"[^>]*>', self.src)
        self.assertTrue(tags)
        self.assertTrue(
            any("interactive-widget=resizes-content" in t for t in tags),
            "no viewport opts into keyboard layout resize")

    def test_zoom_is_never_blocked(self):
        """MDN and WCAG 1.4.4 both treat blocking zoom as an accessibility
        failure, and iOS 10+ ignores it anyway. wetty and sshx both ship it;
        we deliberately do not."""
        for tag in re.findall(r'<meta name="viewport"[^>]*>', self.src):
            self.assertNotIn("user-scalable=no", tag)
            self.assertNotIn("maximum-scale", tag)

    def test_visual_viewport_handler_uses_offset_top(self):
        """iOS scrolls the visual viewport inside the layout viewport when the
        keyboard opens; without offsetTop the app is the right height but shifted
        off the top of the screen."""
        i = self.src.index("var applyViewport")
        seg = self.src[i:i + 700]
        self.assertIn("offsetTop", seg)
        self.assertIn("vv.height", seg)

class TestParseConversationMemory(unittest.TestCase):
    """`parse_conversation` used to do `read_text().splitlines()`, materialising
    the whole file and then a second full copy. Measured on a real 103 MB
    transcript: 923 MB peak — 9× the file — of which 96.8% was discarded, because
    the only caller wants the last 500 messages. With 263 MB transcripts on disk
    and CPython not returning freed arenas to the OS, the footprint ratcheted up
    to 24 GB, filling swap and slowing the whole machine.
    (RSS hides this — it read 172 MB against that 24 GB; use `footprint -p`.)
    """

    def make_transcript(self, path, n, text=lambda i: "msg-%06d" % i):
        with open(path, "w") as fh:
            for i in range(n):
                fh.write(json.dumps({"type": "user",
                                     "message": {"content": text(i)}}) + "\n")

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(self.dir, ignore_errors=True))
        self.path = Path(self.dir) / "conv.jsonl"

    def test_returns_at_most_keep_messages(self):
        self.make_transcript(self.path, 1000)
        msgs, _ = wm.parse_conversation(self.path, keep=10)
        self.assertEqual(len(msgs), 10)

    def test_returns_the_LAST_keep_in_file_order(self):
        """A deque with maxlen keeps the tail; the order must still be oldest to
        newest, or the UI renders the conversation backwards."""
        self.make_transcript(self.path, 1000)
        msgs, _ = wm.parse_conversation(self.path, keep=10)
        self.assertEqual([m["text"] for m in msgs],
                         ["msg-%06d" % i for i in range(990, 1000)])

    def test_total_is_the_real_count_not_the_kept_count(self):
        """The endpoint reports `total`. A bounded deque no longer knows it, so
        it's counted while streaming — silently reporting min(total, keep) would
        be a regression, not a fix."""
        self.make_transcript(self.path, 1000)
        _, total = wm.parse_conversation(self.path, keep=10)
        self.assertEqual(total, 1000)

    def test_peak_memory_stays_far_below_file_size(self):
        """The actual defect. Build a file much larger than the retention window
        and assert we never hold anything close to it."""
        import tracemalloc
        # ~2 KB per message x 20k = ~40 MB, big enough that a full read is obvious.
        self.make_transcript(self.path, 20000, text=lambda i: "x" * 2000)
        size = self.path.stat().st_size
        self.assertGreater(size, 20 * 1024 * 1024, "test file too small to be meaningful")
        tracemalloc.start()
        msgs, total = wm.parse_conversation(self.path, keep=500)
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        self.assertEqual(total, 20000)
        self.assertEqual(len(msgs), 500)
        # 500 messages x 2 KB is ~1 MB; allow generous headroom but stay far
        # under the file size. The old code peaked at ~9x the file.
        self.assertLess(peak, size / 4,
                        "peak %.1f MB against a %.1f MB file — looks like the whole "
                        "file is being held again" % (peak / 1048576, size / 1048576))

    def test_streams_rather_than_reading_whole_file(self):
        """Guard the implementation too: read_text() on a 263 MB transcript is the
        bug, and it's an easy edit to reintroduce."""
        src = (Path(__file__).resolve().parent / "webmux.py").read_text()
        i = src.index("def parse_conversation")
        # Stop at the next TOP-LEVEL def (column 0). A nested `def` inside the
        # function would otherwise end the slice early / late.
        m = re.search(r"\n(?=\S)", src[i + 10:])
        body = src[i:i + 10 + (m.start() if m else len(src))]
        # Strip the docstring: it describes the old read_text().splitlines() bug
        # on purpose, which would match these assertions.
        code = body.split('"""', 2)[-1]
        self.assertNotIn("read_text()", code)
        self.assertNotIn("splitlines()", code)
        self.assertIn("deque(maxlen=", code)
        self.assertIn("for line in fh", code, "not streaming line by line")

    def test_missing_file_returns_empty_not_raises(self):
        msgs, total = wm.parse_conversation(Path(self.dir) / "nope.jsonl", keep=10)
        self.assertEqual((msgs, total), ([], 0))

    def test_malformed_lines_are_skipped(self):
        self.make_transcript(self.path, 100)
        with open(self.path, "a") as fh:
            fh.write("{not json\n\n")
        _, total = wm.parse_conversation(self.path, keep=10)
        self.assertEqual(total, 100)

    def test_api_messages_caps_the_limit(self):
        """`limit=0` used to mean "everything", which on a 263 MB transcript is
        what filled swap. A client must not be able to ask for unbounded
        retention."""
        src = (Path(__file__).resolve().parent / "webmux.py").read_text()
        i = src.index("async def api_messages")
        body = src[i:src.index("\nasync def ", i + 10)]
        self.assertIn("limit", body)
        self.assertIn("5000", body, "no upper bound on the caller-supplied limit")
        # Retention must be bounded in the parser, not by slicing afterwards.
        self.assertIn("keep=limit", body)
        self.assertNotIn("msgs[-limit:]", body)


class TestPtyBackpressure(unittest.TestCase):
    """The second leak: the PTY->WebSocket queue was unbounded.

    `on_pty_read` is a synchronous add_reader callback using put_nowait, while the
    consumer must `await ws.send_bytes()`. Any client that drains slower than the
    pane produces — a phone, a remote origin, a backgrounded tab, `cat` on a big
    file — grew the queue without limit. Measured on the running v1.25.2:
    phys_footprint 13 GB with a core at 66%, all of it MALLOC_SMALL and 100%
    dirty (live Python objects, not fragmentation). Reproduced standalone against
    a deliberately slow consumer: 939,537 queued 64 KB chunks in 6 seconds.

    Dropping data cannot be the fix — the stream carries escape sequences, so a
    hole corrupts the screen rather than losing a line. Stop reading the PTY
    instead and let the kernel buffer apply backpressure to tmux.
    """

    @classmethod
    def setUpClass(cls):
        src = (Path(__file__).resolve().parent / "webmux.py").read_text()
        i = src.index("async def ws_handler") if "async def ws_handler" in src \
            else src.index("master_fd, slave_fd = pty.openpty()")
        cls.body = src[i:src.index("\n# --- HTTP Handlers ---", i)]
        # Strip comments: this block deliberately DESCRIBES the unbounded bug,
        # which would otherwise satisfy assertions about the code itself.
        cls.code = "\n".join(ln for ln in cls.body.splitlines()
                             if not ln.lstrip().startswith("#"))

    def test_reader_is_paused_at_a_high_water_mark(self):
        self.assertIn("PTY_HIGH_WATER", self.code)
        self.assertIn("remove_reader", self.code,
                      "nothing stops reading the PTY, so the queue is still unbounded")

    def test_reader_resumes_so_output_does_not_stall_forever(self):
        """Pausing without resuming would hang the terminal — worse than the leak."""
        self.assertIn("PTY_LOW_WATER", self.code)
        self.assertIn("resume_reading", self.code)

    def test_resume_is_driven_by_the_consumer(self):
        """The only thing that knows the client caught up is the sender loop, so
        the resume check must live there — a timer would either lag or spin."""
        send = self.code[self.code.index("async def send_to_ws"):]
        self.assertIn("resume_reading", send)

    def test_never_re_registers_the_reader_after_teardown(self):
        """master_fd is closed in `finally`, and the fd number can be reused by
        the next connection's PTY. Re-registering then would attach this session
        to someone else's terminal."""
        self.assertIn("closed[0] = True", self.code)
        resume = self.code[self.code.index("def resume_reading"):]
        guard = resume[:resume.index("add_reader")]
        self.assertIn("closed[0]", guard,
                      "resume_reading must bail out once the socket is torn down")

    def test_data_is_never_dropped(self):
        """A bounded queue that discards would corrupt the screen. The fix must
        throttle the producer, not sample the stream."""
        self.assertNotIn("get_nowait()", self.code)
        self.assertNotIn("Queue(maxsize", self.code,
                         "maxsize would make put_nowait raise QueueFull inside a "
                         "sync callback, losing the chunk")

    def test_high_water_is_bounded_and_above_the_low_water(self):
        m_hi = re.search(r"PTY_HIGH_WATER\s*=\s*(\d+)", self.body)
        m_lo = re.search(r"PTY_LOW_WATER\s*=\s*(\d+)", self.body)
        self.assertTrue(m_hi and m_lo)
        hi, lo = int(m_hi.group(1)), int(m_lo.group(1))
        self.assertGreater(hi, lo, "hysteresis inverted: would thrash add/remove_reader")
        # 64 KB per chunk: keep the ceiling in the tens of MB, not GB.
        self.assertLessEqual(hi * 65536, 64 * 1024 * 1024,
                             "high-water mark allows %d MB in flight" % (hi * 65536 // 1048576))

    def test_backpressure_actually_bounds_the_queue(self):
        """Behavioural, and it must exercise the SHIPPED code, not a re-implementation.

        A first version of this test hand-wrote the producer/consumer pattern and
        so passed against the unbounded original too — it proved only that the
        test author could write a bounded loop. Instead, `exec` the real
        `on_pty_read`/`send_to_ws` block out of webmux.py with os.read and the
        websocket stubbed, so reverting the fix fails this.
        """
        import asyncio

        src = (Path(__file__).resolve().parent / "webmux.py").read_text()
        i = src.index("    loop = asyncio.get_event_loop()\n    queue = asyncio.Queue()")
        j = src.index("    sender = asyncio.create_task(send_to_ws())", i)
        block = textwrap.dedent(src[i:j])

        CHUNK = 65536
        state = {"reads": 0, "sent": 0}

        async def scenario():
            master_fd = 4242                      # never touched; os.read is stubbed

            class FakeWs(object):
                async def send_bytes(self, data):
                    state["sent"] += 1
                    await asyncio.sleep(0.001)     # a slow client

            class FakeLoop(object):
                """Records reader registration instead of touching a real fd, and
                pumps the reader so the producer can outrun the consumer."""
                def __init__(self):
                    self.registered = False
                    self.cb = None

                def add_reader(self, fd, cb):
                    self.registered = True
                    self.cb = cb

                def remove_reader(self, fd):
                    was = self.registered
                    self.registered = False
                    return was

            fake_loop = FakeLoop()
            ws = FakeWs()

            def fake_read(fd, n):
                state["reads"] += 1
                return b"x" * CHUNK

            # ONE namespace for globals and locals: the block defines nested
            # functions that close over `queue`, and with two dicts those names
            # resolve as globals against the wrong mapping (NameError: queue).
            ns = {
                "__builtins__": __builtins__,
                "asyncio": asyncio,
                "os": type("os", (), {"read": staticmethod(fake_read)}),
                "ws": ws,
                "master_fd": master_fd,
                "FAKE_LOOP": fake_loop,
            }
            exec(block.replace("loop = asyncio.get_event_loop()", "loop = FAKE_LOOP"), ns)

            queue = ns["queue"]
            sender = asyncio.ensure_future(ns["send_to_ws"]())

            # Drive the reader as fast as it is allowed to be registered. This is
            # what the event loop would do while the pane floods output.
            for _ in range(200000):
                if fake_loop.registered and fake_loop.cb:
                    fake_loop.cb()
                else:
                    await asyncio.sleep(0)
                if state["reads"] % 256 == 0:
                    await asyncio.sleep(0)
                if state["sent"] >= 150:
                    break

            peak = queue.qsize()
            sender.cancel()
            return peak, state["reads"]

        loop = asyncio.new_event_loop()
        try:
            peak, reads = loop.run_until_complete(scenario())
        finally:
            loop.close()

        # Enough reads to prove the producer ran, but BELOW the high-water mark:
        # throttling correctly stops the reader at the ceiling, so demanding more
        # than that would fail precisely because the fix works.
        self.assertGreater(reads, 100, "producer never ran; test is vacuous")
        self.assertLessEqual(
            peak, 1024,
            "queue reached %d chunks (~%d MB) — the PTY reader is not being "
            "throttled" % (peak, peak * CHUNK // 1048576))


class TestNoHardcodedOrgOrSessionName(unittest.TestCase):
    """Two dialogs were asking for things they could not deliver.

    1. **New Session had a name field that never took effect.** The sidebar shows
       Claude Code's own session name, and Claude titles the session itself (or via
       /rename), overwriting whatever was passed at creation. So the field only
       ever collected a value that was discarded. Removed — a new session is
       created without asking.

    2. **New Project forced a bare name under a hardcoded "leo-chang" org.** Wrong
       twice: it buried the project a level deeper than requested, and on anyone
       else's machine it invents a directory named after someone else.

    Fixing (2) required fixing `list_projects` at the same time: it scanned exactly
    depth 2, so a project created directly under DEV_ROOT would not have appeared
    in the sidebar at all. That invisibility is what made the hardcoded org look
    necessary in the first place.
    """

    def setUp(self):
        self.src = (Path(__file__).resolve().parent / "webmux.py").read_text()
        self.code = "\n".join(
            ln for ln in self.src.splitlines()
            if not ln.lstrip().startswith(("#", "//", "<!--"))
        )

    def test_no_hardcoded_username_as_an_org(self):
        """The actual defect: a name in code that is only right on one machine."""
        self.assertNotIn('parts = ["leo-chang"', self.code)
        self.assertNotIn("var org = 'leo-chang'", self.code)
        # Check the RENDERED hint, not the whole file: the prose explaining why
        # the hardcode was wrong legitimately contains the old path, and a
        # start-of-line comment strip does not remove a docstring line.
        i = self.src.index('id="np-hint"')
        hint = self.src[i:self.src.index("</div>", i)]
        self.assertNotIn("leo-chang", hint,
                         "the New Project dialog still shows a hardcoded org")

    def test_new_session_offers_a_name(self):
        """It was removed while Claude Code overwrote the name; `claude -n` now keeps it."""
        self.assertIn('id="ns-name"', self.src)

    def test_new_session_still_offers_the_branch(self):
        """Branch is NOT cosmetic — it checks out or creates one, so it must stay."""
        self.assertIn("ns-branch", self.src)

    def test_create_session_sends_the_name(self):
        i = self.code.index("function submitNewSession")
        body = self.code[i:self.code.index("\nfunction ", i + 10)]
        self.assertIn("claude_name: label", body)
        self.assertIn("branch:", body)

    def test_project_hint_is_not_a_hardcoded_path(self):
        """The dialog must show the configured root (WEBMUX_DEV_ROOT), not a guess."""
        self.assertIn("DEV_ROOT_LABEL", self.code)
        self.assertIn("/api/dev-root", self.code)

    def test_list_projects_finds_depth_1_and_depth_2(self):
        """Behavioural. A bare-name project lands at depth 1; the org layout is at
        depth 2. Both must be listed, or "New Project" creates something invisible.
        """
        import shutil
        d = tempfile.mkdtemp()
        self.addCleanup(lambda: shutil.rmtree(d, ignore_errors=True))
        root = Path(d)
        (root / "solo").mkdir()                      # depth 1, empty (just created)
        (root / "repo-at-root" / ".git").mkdir(parents=True)   # depth 1, real repo
        (root / "repo-at-root" / "src").mkdir()      # must NOT be listed as a project
        (root / "MyOrg" / "alpha").mkdir(parents=True)         # depth 2
        (root / "MyOrg" / "beta").mkdir()
        (root / ".hidden").mkdir()

        real = wm.DEV_ROOT
        wm.DEV_ROOT = root
        try:
            got = {(p["org"], p["name"]) for p in wm.list_projects()}
        finally:
            wm.DEV_ROOT = real

        self.assertIn(("", "solo"), got, "a bare-name project is invisible")
        self.assertIn(("", "repo-at-root"), got, "a repo checked out at the root is invisible")
        self.assertIn(("MyOrg", "alpha"), got, "the org layout regressed")
        self.assertIn(("MyOrg", "beta"), got)
        self.assertNotIn(("repo-at-root", "src"), got,
                         "a repo's own subdirectory was listed as a project")
        self.assertNotIn((".hidden", ""), got)
        self.assertFalse(any(o == ".hidden" for o, _ in got))

    def test_bare_name_creates_at_the_root_not_under_an_org(self):
        """Guard the server side of the same rule."""
        i = self.code.index("async def api_create_project")
        body = self.code[i:self.code.index("\nasync def ", i + 10)]
        self.assertIn("DEV_ROOT.joinpath(*parts)", body)
        self.assertNotIn("leo-chang", body)
        # The escape check must survive — it is what stops "../.." reaching outside.
        self.assertIn("relative_to", body)

class TestRemoteAccess(unittest.TestCase):
    """Remote access is optional, OFF by default, and limited to the home network.

    Each test pins one rule from the Remote access block in webmux.py, driving the
    real middleware and handlers with a mocked LAN peer rather than asserting on
    source text.
    """

    LAN = "192.168.50.20"
    HOST = "192.168.50.83:3034"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        d = Path(self.tmp.name)
        self.pw_hash = wm.hash_password("correct horse")
        for name, val in (("REMOTE", True), ("REMOTE_ALLOW", "192.168.50.0/24"),
                          ("REMOTE_VPN", ""),
                          ("AUTH_USER", "admin"), ("AUTH_PASS_HASH", self.pw_hash),
                          ("AUTH_SESSIONS_FILE", d / "auth-sessions.json"),
                          ("CONFIG_DIR", d), ("_auth_sessions", None),
                          ("_login_failures", {})):
            p = mock.patch.object(wm, name, val)
            p.start()
            self.addCleanup(p.stop)

    # -- helpers ------------------------------------------------------------
    def req(self, method, path, peer=LAN, headers=None, cookies=None):
        from aiohttp.test_utils import make_mocked_request
        t = mock.Mock()
        t.get_extra_info.side_effect = (
            lambda k, d=None: (peer, 5555) if k == "peername" else d)
        h = {"Host": self.HOST}
        h.update(headers or {})
        if cookies:
            h["Cookie"] = "; ".join("%s=%s" % kv for kv in cookies.items())
        return make_mocked_request(method, path, headers=h, transport=t)

    def run_async(self, coro):
        loop = asyncio.new_event_loop()
        try:
            return loop.run_until_complete(coro)
        finally:
            loop.close()

    def gate(self, request):
        """Run the middleware; return (status, handler_was_called)."""
        called = []

        async def handler(r):
            called.append(r)
            return wm.web.Response(text="ok")
        resp = self.run_async(wm._remote_gate(request, handler))
        return resp.status, bool(called)

    def login(self, user, pwd, peer=LAN):
        r = self.req("POST", "/login", peer=peer,
                     headers={"Origin": "https://" + self.HOST})
        with mock.patch.object(wm.web.Request, "post",
                               new=mock.AsyncMock(return_value={"username": user,
                                                                "password": pwd})):
            return self.run_async(wm.handle_login(r))

    # -- off by default -------------------------------------------------------
    def test_off_unless_enabled(self):
        src = (Path(__file__).resolve().parent / "webmux.py").read_text()
        self.assertIn('REMOTE = os.environ.get("WEBMUX_REMOTE", "").strip().lower() in '
                      '("1", "true", "yes", "on")', src)
        with mock.patch.object(wm, "REMOTE", False):
            self.assertEqual(self.gate(self.req("GET", "/")), (403, False))

    def test_main_loopback_listener_is_unchanged_when_off(self):
        src = (Path(__file__).resolve().parent / "webmux.py").read_text()
        i = src.index("def main():")
        body = src[i:src.index("\nasync def _sync_remote_sites", i)]
        self.assertIn("if not REMOTE:\n        web.run_app(app, host=HOST, port=PORT", body)
        self.assertIn('HOST = "127.0.0.1"', src)
        self.assertNotIn('"0.0.0.0"', src, "the remote listener must never bind 0.0.0.0")

    def test_will_not_start_without_a_password(self):
        with mock.patch.object(wm, "AUTH_PASS_HASH", ""):
            self.assertIn("no password set", wm.remote_problems())
        self.assertEqual(wm.remote_problems(), [])

    # -- network allow-list ---------------------------------------------------
    def test_allowed_network_must_be_a_narrow_private_range(self):
        self.assertIsNotNone(wm._allowed_network("192.168.50.0/24"))
        self.assertIsNotNone(wm._allowed_network("192.168.50.83"))
        for bad in ("8.8.8.0/24", "10.0.0.0/8", "0.0.0.0/0", "nonsense", "", "::1/128"):
            self.assertIsNone(wm._allowed_network(bad), bad)

    def test_peer_outside_the_network_is_refused_before_login(self):
        for peer in ("10.20.30.40", "192.168.51.9", "203.0.113.5"):
            self.assertEqual(self.gate(self.req("GET", "/login", peer=peer)),
                             (403, False), peer)

    def test_binds_only_to_addresses_inside_the_network(self):
        with mock.patch.object(wm, "_local_ipv4_addresses",
                               return_value=["127.0.0.1", "192.168.50.83", "10.1.2.3"]):
            self.assertEqual(wm.remote_bind_addresses(), ["192.168.50.83"])
        # On the office network or VPN there is nothing to bind: no listener at all.
        with mock.patch.object(wm, "_local_ipv4_addresses",
                               return_value=["127.0.0.1", "10.1.2.3"]):
            self.assertEqual(wm.remote_bind_addresses(), [])

    # -- VPN client network (peer allow only, never a bind target) -------------
    def test_vpn_clients_are_refused_until_their_network_is_configured(self):
        with mock.patch.object(wm, "REMOTE_VPN", ""):
            self.assertEqual(self.gate(self.req("GET", "/login", peer="10.10.10.5")),
                             (403, False))

    def test_vpn_clients_are_allowed_once_configured(self):
        with mock.patch.object(wm, "REMOTE_VPN", "10.10.10.0/24"):
            self.assertEqual(self.gate(self.req("GET", "/login", peer="10.10.10.5")),
                             (200, True))
            # Still not a free pass: no token, no terminal.
            self.assertEqual(self.gate(self.req("GET", "/api/sessions", peer="10.10.10.5")),
                             (401, False))
            # Outside both networks is still refused.
            self.assertEqual(self.gate(self.req("GET", "/login", peer="10.10.11.5")),
                             (403, False))

    def test_the_vpn_network_is_never_used_to_choose_where_to_listen(self):
        """If the laptop itself lands on a 10.10.10.x network (office, hotel), that
        must not open a listener there. Only the home LAN decides the bind."""
        with mock.patch.object(wm, "REMOTE_VPN", "10.10.10.0/24"), \
             mock.patch.object(wm, "_local_ipv4_addresses",
                               return_value=["127.0.0.1", "10.10.10.40"]):
            self.assertEqual(wm.remote_bind_addresses(), [])

    def test_vpn_network_must_be_a_narrow_private_range(self):
        for bad in ("8.8.8.0/24", "10.0.0.0/8", "garbage"):
            self.assertTrue(wm._remote_settings_errors({"WEBMUX_REMOTE_VPN": bad}, []), bad)
        self.assertEqual(wm._remote_settings_errors(
            {"WEBMUX_REMOTE_VPN": "10.10.10.0/24"}, []), [])

    def test_settings_offers_the_vpn_field(self):
        with mock.patch.object(wm, "_local_ipv4_addresses", return_value=[]):
            self.assertIn('name="WEBMUX_REMOTE_VPN"', wm._settings_html())

    # -- login ------------------------------------------------------------------
    def test_unauthenticated_page_redirects_to_login(self):
        resp = self.run_async(wm._remote_gate(self.req("GET", "/"), None))
        self.assertEqual((resp.status, resp.headers.get("Location")), (302, "/login"))

    def test_unauthenticated_api_and_websocket_get_401(self):
        for path in ("/api/sessions", "/ws/terminal?session=a"):
            self.assertEqual(self.gate(self.req("GET", path)), (401, False), path)

    def test_login_page_itself_is_reachable(self):
        self.assertEqual(self.gate(self.req("GET", "/login")), (200, True))

    def test_a_guessable_cookie_value_does_nothing(self):
        for name in ("webmux_auth", wm.AUTH_COOKIE):
            r = self.req("GET", "/api/sessions", cookies={name: "1"})
            self.assertEqual(self.gate(r), (401, False), name)

    def test_correct_login_issues_a_working_random_token(self):
        resp = self.login("admin", "correct horse")
        self.assertEqual(resp.status, 302)
        morsel = resp.cookies[wm.AUTH_COOKIE]
        token = morsel.value
        self.assertGreaterEqual(len(token), 40)
        self.assertTrue(morsel["httponly"] and morsel["secure"])
        self.assertEqual(morsel["samesite"], "Strict")
        r = self.req("GET", "/api/sessions", cookies={wm.AUTH_COOKIE: token})
        self.assertEqual(self.gate(r), (200, True))
        # Two logins never share a token.
        other = self.login("admin", "correct horse").cookies[wm.AUTH_COOKIE].value
        self.assertNotEqual(token, other)

    def test_wrong_password_or_user_issues_nothing(self):
        for user, pwd in (("admin", "wrong"), ("root", "correct horse"), ("", "")):
            resp = self.login(user, pwd)
            self.assertEqual(resp.status, 200)
            self.assertNotIn(wm.AUTH_COOKIE, resp.cookies)

    def test_lockout_after_five_failures(self):
        for _ in range(5):
            self.login("admin", "wrong")
        self.assertEqual(self.login("admin", "correct horse").status, 429)

    def test_login_refuses_a_cross_origin_post(self):
        r = self.req("POST", "/login", headers={"Origin": "https://evil.example"})
        self.assertEqual(self.run_async(wm.handle_login(r)).status, 403)

    # -- secrets at rest --------------------------------------------------------
    def test_password_is_hashed_and_verifies(self):
        self.assertTrue(self.pw_hash.startswith("pbkdf2_sha256:"))
        self.assertNotIn("$", self.pw_hash, "a $ is expanded by a shell that sources the env file")
        self.assertNotIn("correct horse", self.pw_hash)
        self.assertTrue(wm.verify_password("correct horse", self.pw_hash))
        self.assertFalse(wm.verify_password("correct horsE", self.pw_hash))
        self.assertFalse(wm.verify_password("x", "garbage"))
        self.assertNotEqual(wm.hash_password("same"), wm.hash_password("same"))

    def test_only_token_hashes_are_stored(self):
        token = wm.new_auth_session()
        stored = wm.AUTH_SESSIONS_FILE.read_text()
        self.assertNotIn(token, stored)
        self.assertEqual(oct(wm.AUTH_SESSIONS_FILE.stat().st_mode & 0o777), "0o600")
        self.assertTrue(wm.valid_auth_session(token))
        wm.revoke_all_auth_sessions()
        self.assertFalse(wm.valid_auth_session(token))

    def test_expired_token_is_rejected(self):
        token = wm.new_auth_session()
        with mock.patch.object(wm.time, "time", return_value=wm.time.time() + 400 * 86400):
            self.assertFalse(wm.valid_auth_session(token))

    def test_password_is_never_written_or_printed_in_plaintext(self):
        src = (Path(__file__).resolve().parent / "webmux.py").read_text()
        self.assertNotIn('os.environ.get("WEBMUX_PASS"', src)
        self.assertNotIn('f"WEBMUX_PASS={', src)
        self.assertIn('"WEBMUX_PASS_HASH=" + hash_password(new_pass)', src)
        for line in src.splitlines():
            if "print(" in line:
                self.assertNotIn("PASS", line, line.strip())

    # -- what a remote peer can reach -------------------------------------------
    def test_settings_update_and_restart_are_refused_even_when_logged_in(self):
        token = wm.new_auth_session()
        for method, path in (("GET", "/settings"), ("POST", "/settings"),
                             ("POST", "/api/update"), ("GET", "/api/update/check"),
                             ("POST", "/api/sessions/restart-all")):
            r = self.req(method, path, cookies={wm.AUTH_COOKIE: token})
            self.assertEqual(self.gate(r), (403, False), path)

    def test_loopback_is_never_asked_to_log_in(self):
        for path in ("/", "/settings", "/api/update"):
            self.assertEqual(self.gate(self.req("GET", path, peer="127.0.0.1")),
                             (200, True), path)

    def test_check_auth_requires_a_token_for_remote_peers(self):
        self.assertTrue(wm.check_auth(self.req("GET", "/", peer="127.0.0.1")))
        self.assertFalse(wm.check_auth(self.req("GET", "/")))
        token = wm.new_auth_session()
        self.assertTrue(wm.check_auth(self.req("GET", "/", cookies={wm.AUTH_COOKIE: token})))
        with mock.patch.object(wm, "REMOTE", False):
            self.assertFalse(wm.check_auth(
                self.req("GET", "/", cookies={wm.AUTH_COOKIE: token})))

    # -- origin -------------------------------------------------------------------
    def test_remote_requests_must_be_same_origin(self):
        ok = self.req("POST", "/api/upload", headers={"Origin": "https://" + self.HOST})
        self.assertIsNone(wm._reject_cross_origin(ok))
        for origin in ("https://evil.example", "http://" + self.HOST,
                       "https://192.168.50.83:9999", "null"):
            bad = self.req("POST", "/api/upload", headers={"Origin": origin})
            self.assertEqual(wm._reject_cross_origin(bad).status, 403, origin)

    def test_loopback_origin_rules_are_unchanged(self):
        r = self.req("POST", "/api/upload", peer="127.0.0.1",
                     headers={"Origin": "https://" + self.HOST})
        self.assertEqual(wm._reject_cross_origin(r).status, 403,
                         "a LAN origin must not be accepted on the loopback listener")

    # -- settings form ----------------------------------------------------------
    def test_settings_offers_the_remote_controls(self):
        with mock.patch.object(wm, "_local_ipv4_addresses", return_value=[]):
            html = wm._settings_html()
        for marker in ('enctype="multipart/form-data"', 'name="WEBMUX_REMOTE"',
                       'name="WEBMUX_REMOTE_PORT"', 'name="WEBMUX_REMOTE_ALLOW"',
                       'name="WEBMUX_USER"', 'name="WEBMUX_PASS"',
                       'name="WEBMUX_SESSION_DAYS"', 'name="cert_file"',
                       'name="key_file"'):
            self.assertIn(marker, html)
        self.assertNotIn("%s", html, "a format placeholder was left unfilled")

    def test_enabling_requires_a_password_and_a_network(self):
        errs = wm._remote_settings_errors({"WEBMUX_REMOTE": "1"}, [])
        self.assertTrue(any("password" in e for e in errs))
        self.assertTrue(any("network" in e for e in errs))
        self.assertEqual(wm._remote_settings_errors(
            {"WEBMUX_REMOTE": "1", "WEBMUX_PASS": "pw",
             "WEBMUX_REMOTE_ALLOW": "192.168.50.0/24"}, []), [])
        self.assertTrue(wm._remote_settings_errors(
            {"WEBMUX_REMOTE_ALLOW": "8.8.8.0/24"}, []))


class TestUpdateEndpoint(unittest.TestCase):
    """The Update button fetches code and then runs it, so its constraints are
    load-bearing rather than stylistic.

    Four of them, each guarded below:

    1. The remote and branch are HARDCODED. If either could come from the request,
       the endpoint becomes "download from a URL of my choosing and execute it".
    2. `--ff-only`. A rewritten remote history must fail loudly, not be merged.
    3. The test suite runs BEFORE the restart, and a failure rolls the checkout
       back. Deploying a build whose own tests fail is worse than not updating —
       and once the process exits to restart, nobody is left to report the problem.
    4. Origin guard + auth on the POST. Without them any page you visit could make
       your browser update and restart your webmux.
    """

    def setUp(self):
        self.src = (Path(__file__).resolve().parent / "webmux.py").read_text()
        self.code = "\n".join(
            ln for ln in self.src.splitlines()
            if not ln.lstrip().startswith(("#", "//", "<!--"))
        )
        i = self.code.index("async def api_update(request)")
        self.body = self.code[i:self.code.index("\ndef _schedule_restart", i)]

    def test_remote_and_branch_are_hardcoded(self):
        self.assertIn('UPDATE_REMOTE = "origin"', self.code)
        self.assertIn('UPDATE_BRANCH = "main"', self.code)
        # Scope this to the UPDATE handler, not the whole file: `api_create_session`
        # legitimately accepts a `branch` to check out, and asserting file-wide
        # flagged that instead of a real problem.
        for taken in ('request.query.get(', 'body.get(', 'data.get(',
                      'await request.json()', 'await request.post()'):
            self.assertNotIn(taken, self.body,
                             "the update handler reads %r from the request" % taken)

    def test_pull_is_ff_only(self):
        self.assertIn('"pull", "--ff-only"', self.body)
        self.assertNotIn('"merge"', self.body)
        self.assertNotIn('"rebase"', self.body)

    def test_tests_run_before_restart_and_failure_rolls_back(self):
        """Ordering matters, so assert on POSITIONS, not mere presence."""
        run = self.body.index("_run_tests")
        reset = self.body.index('"reset", "--hard"')
        restart = self.body.index("_schedule_restart()")
        self.assertLess(run, restart, "restart is scheduled before the tests run")
        self.assertLess(reset, restart, "no rollback path before the restart")
        self.assertIn("trc != 0", self.body, "the test result is not branched on")
        # `trc != 0` surviving is NOT enough: stubbing the CALL to `_run_tests`
        # while leaving the branch in place kept this test green, which is the
        # weak-assertion trap this project keeps hitting. Assert the invocation.
        self.assertIn("run_in_executor(None, _run_tests)", self.body,
                      "_run_tests is no longer actually invoked")
        self.assertLess(self.body.index("run_in_executor(None, _run_tests)"),
                        restart, "tests are invoked after the restart is scheduled")

    def test_post_is_origin_guarded_and_authenticated(self):
        self.assertIn("_reject_cross_origin(request)", self.body)
        self.assertIn("check_auth(request)", self.body)
        guard = self.body.index("_reject_cross_origin(request)")
        pull = self.body.index('"pull", "--ff-only"')
        self.assertLess(guard, pull, "the guard runs after the pull")

    def test_check_endpoint_is_read_only(self):
        i = self.code.index("async def api_update_check(request)")
        body = self.code[i:self.code.index("\nasync def api_update(request)", i)]
        self.assertIn("check_auth(request)", body)
        for mutating in ('"pull"', '"reset"', "_schedule_restart", "os._exit"):
            self.assertNotIn(mutating, body,
                             "the check endpoint mutates state: %s" % mutating)

    def test_a_dirty_tree_blocks_the_update(self):
        """Otherwise the pull fails halfway or silently discards local edits."""
        self.assertIn('st["dirty"]', self.body)

    def test_routes_registered(self):
        self.assertIn('app.router.add_get("/api/update/check", api_update_check)', self.code)
        self.assertIn('app.router.add_post("/api/update", api_update)', self.code)
class TestChildReaping(unittest.TestCase):
    """The pty child (`tmux attach-session`) must be reaped, or every closed
    terminal connection leaks a zombie.

    MEASURED 2026-08-12: 113 zombies, all with ppid = the webmux pid, after
    17h28m uptime. Cause was the race in the cleanup path:

        os.kill(pid, signal.SIGHUP)
        os.waitpid(pid, os.WNOHANG)   # returns immediately; child not dead yet

    SIGHUP is asynchronous, so WNOHANG almost always returns (0, 0) before the
    child has actually exited — and nothing ever waits again. Zombies hold no
    memory (RSS 0) but they consume PID table entries against
    kern.maxprocperuid (6000), so an always-on server accumulates them until
    fork() starts failing.
    """

    def setUp(self):
        self.src = (Path(__file__).resolve().parent / "webmux.py").read_text()

    def test_reap_helper_exists(self):
        """There must be a dedicated reap function, not an inline WNOHANG."""
        self.assertIn("def _reap_child", self.src,
                      "expected a _reap_child() helper that actually waits")

    def test_cleanup_does_not_use_bare_wnohang(self):
        """The old racy pattern must not come back.

        Checked against the AST, not the raw text: _reap_child's docstring
        quotes the buggy two-liner on purpose (that's the record of what went
        wrong), and a plain regex over the source matches that quote — a false
        positive that would make this guard permanently red.
        """
        import ast
        tree = ast.parse(self.src)
        # Strip every docstring so only executable code is examined.
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef, ast.Module)):
                body = node.body
                if (body and isinstance(body[0], ast.Expr)
                        and isinstance(body[0].value, ast.Constant)
                        and isinstance(body[0].value.value, str)):
                    node.body = body[1:] or [ast.Pass()]
        code = ast.unparse(tree)

        self.assertNotRegex(
            code,
            r"os\.kill\(pid, signal\.SIGHUP\)\s*\n\s*os\.waitpid\(pid, os\.WNOHANG\)",
            "the SIGHUP-then-WNOHANG race is back; it leaks a zombie per connection")
        # The teardown must call the reaper rather than waiting inline.
        self.assertIn("_reap_child(pid)", code,
                      "WebSocket teardown should delegate to _reap_child()")

    def test_reaper_escalates_to_sigkill(self):
        """A child ignoring SIGHUP must still be killed, or it is never reaped."""
        self.assertIn("SIGKILL", self.src,
                      "reaping must escalate to SIGKILL if SIGHUP is ignored")

    def test_sigchld_handler_installed(self):
        """Belt-and-braces: a SIGCHLD handler reaps anything the explicit path
        misses (e.g. a child that dies while the request task is cancelled)."""
        self.assertIn("SIGCHLD", self.src,
                      "expected a SIGCHLD handler as a backstop")

    def test_reaper_is_blocking_with_timeout(self):
        """The reap must actually wait, but must not hang the event loop
        forever — so it needs a bounded retry, not a plain blocking waitpid."""
        m = re.search(r"def _reap_child.*?(?=\ndef |\nclass |\nasync def )",
                      self.src, re.S)
        self.assertIsNotNone(m, "could not locate _reap_child body")
        body = m.group(0)
        self.assertIn("WNOHANG", body,
                      "should poll with WNOHANG in a bounded loop")
        self.assertRegex(body, r"(time\.sleep|for _ in range)",
                         "should retry over a bounded interval, not spin or block forever")

class TestEveryStateChangingRouteIsOriginGuarded(unittest.TestCase):
    """Enumerate the POST routes from the router and require a guard in each.

    The previous version of this check asserted the guard was present at the seven
    call sites it knew about. That is a list I wrote by hand, so it could only ever
    confirm what I had already thought of — and it missed three: `api_restore`,
    `api_snapshot` and `api_groups`. `/api/restore` spawns tmux sessions and
    `claude --resume` processes, so a page in this machine's own browser could have
    triggered a full session replay.

    `check_auth` cannot cover this. The browser IS on 127.0.0.1, so `request.remote`
    is loopback and the peer check passes. The Origin header is the only thing that
    distinguishes "the webmux page" from "some other site using your browser".

    So this test derives the list from the router instead of from memory: every
    `add_post` handler must reach `_reject_cross_origin` on the path that mutates.
    """

    def setUp(self):
        self.src = (Path(__file__).resolve().parent / "webmux.py").read_text()
        self.code = "\n".join(
            ln for ln in self.src.splitlines()
            if not ln.lstrip().startswith(("#", "//", "<!--"))
        )

    def _post_handlers(self):
        return sorted(set(re.findall(r'add_post\(\s*"[^"]+"\s*,\s*(\w+)\s*\)', self.code)))

    def _handler_body(self, name):
        i = self.code.index("async def %s(request)" % name)
        nxt = re.search(r"\n(?:async )?def \w+\(", self.code[i + 10:])
        return self.code[i:i + 10 + nxt.start()] if nxt else self.code[i:]

    def test_the_router_exposes_the_handlers_we_think_it_does(self):
        """If this list changes, the guard test below must have seen it."""
        self.assertEqual(self._post_handlers(), [
            "api_close_session", "api_create_project", "api_create_session", "api_groups", "api_new",
            "api_restart_all", "api_restore", "api_send", "api_snapshot", "api_sync_session",
            "api_update", "api_upload", "handle_hub_join", "handle_login",
            "handle_settings",
        ])

    def test_every_post_handler_guards_its_mutating_path(self):
        missing = [h for h in self._post_handlers()
                   if "_reject_cross_origin(request)" not in self._handler_body(h)]
        self.assertEqual(missing, [], "POST handlers with no Origin guard: %s" % missing)

    def test_the_websocket_is_guarded_before_the_upgrade(self):
        """Closing after `ws.prepare()` is not equivalent — output can already have
        reached the peer."""
        body = self._handler_body("terminal_ws")
        self.assertLess(body.index("_reject_cross_origin(request)"),
                        body.index("ws.prepare("),
                        "the WebSocket guard runs after the upgrade is accepted")

    def test_the_guard_compares_a_parsed_hostname(self):
        """`endswith("localhost")` accepts `evil-localhost`; `"127.0.0.1" in origin`
        accepts `127.0.0.1.evil.com`. Both are the usual way this is written wrong.
        Port is deliberately NOT compared, so an SSH port-forward on any local port
        still works."""
        i = self.code.index("def _same_origin(origin)")
        body = self.code[i:self.code.index("\ndef _reject_cross_origin", i)]
        self.assertIn("urlparse(origin).hostname", body)
        self.assertIn("in _LOCAL_HOSTS", body)
        self.assertNotIn(".endswith(", body)
        self.assertIn('origin == "null"', body, "a sandboxed/file:// origin is trusted")


class TestEveryTestClassActuallyRuns(unittest.TestCase):
    """The runner must be the LAST statement in this file.

    It sat mid-file for a while, above `TestChildReaping`. Running the script
    executes top to bottom, so the runner fired before that class was even defined:
    `python3 webmux_restore_test.py` collected 118 tests while
    `python3 -m unittest webmux_restore_test` collected 123. The five missing ones
    guard the pty-child reaping fix.

    That mattered because the script form is what the deploy gate runs — `_run_tests`
    shells out to `[sys.executable, webmux_restore_test.py]` — so the gate was
    silently checking a subset and reporting OK.
    """

    RUNNER = "if __name__ == " + '"__main__":'

    def test_the_runner_is_the_last_statement(self):
        src = (Path(__file__).resolve().parent / "webmux_restore_test.py").read_text()
        after = src[src.rindex(self.RUNNER):]
        self.assertNotIn("\nclass ", after,
                         "a test class is defined after the runner and will never "
                         "be collected by the script form")

    def test_the_loader_finds_every_test_method_in_the_file(self):
        """Same property, checked in-process.

        Do NOT verify this by shelling out to the suite: the child would run this
        very test and spawn another child, forever. That was tried and it forked
        until the run had to be killed. Compare the loader's view against the source
        text instead — no subprocess, and it also catches silent skips from a
        duplicate class name or a method that stops matching the `test*` prefix.
        """
        src = (Path(__file__).resolve().parent / "webmux_restore_test.py").read_text()
        in_source = len(re.findall(r"^    def (test_\w+)", src, re.M))

        loaded = 0
        for suite in unittest.defaultTestLoader.loadTestsFromModule(
                sys.modules[__name__]):
            loaded += suite.countTestCases()

        self.assertEqual(loaded, in_source,
                         "%d test methods in the file, %d collected by the loader"
                         % (in_source, loaded))



class TestRestartWaitsForANewProcess(unittest.TestCase):
    """After a restart the page must reload itself, and it must wait for the RIGHT
    thing to do so.

    Both restart paths — the Update button and the Settings save — used to poll for
    any 200 and reload on the first one. That does not work, and the symptom was
    having to refresh by hand: the exit is scheduled one second out
    (`_schedule_restart` / `_delayed_restart` both `time.sleep(1)` first), so the
    first poll is answered by the process that is about to die. `r.ok` is true
    immediately, the page reloads into a socket that is closing, and the browser
    shows an error instead of the new version.

    The fix is a signal that distinguishes the old process from the new one, so the
    status payload carries `pid` and each waiter reloads only when it CHANGES.
    """

    def setUp(self):
        self.src = (Path(__file__).resolve().parent / "webmux.py").read_text()

    def test_status_reports_the_process_id(self):
        i = self.src.index("def _update_status(")
        body = self.src[i:self.src.index("\nasync def api_update_check", i)]
        self.assertIn('"pid": os.getpid()', body)
        # Both returns need it: the packaged install cannot update but still restarts
        # on a Settings save, and its page waits on the same field.
        self.assertEqual(body.count('"pid": os.getpid()'), 2,
                         "one of the _update_status returns omits pid")

    def test_the_update_button_waits_for_a_different_pid(self):
        i = self.src.index("function waitForRestart(")
        body = self.src[i:self.src.index("function doUpdate()", i)]
        self.assertIn("d.pid !== was", body,
                      "the waiter does not compare pids")
        self.assertNotIn("if (r.ok) { location.reload(); }", body,
                         "reloading on the first 200 is the bug this replaced")
        # The KICK-OFF must not be immediate, or it races the 1s exit. Match the
        # last occurrence, not the first: the first `setTimeout(poll, ...)` in the
        # text is the 500ms retry INSIDE poll(), and asserting on it fails against
        # correct code. (Same first-textual-match trap this project keeps hitting.)
        delays = [int(n) for n in re.findall(r"setTimeout\(poll, (\d+)\)", body)]
        self.assertTrue(delays, "no delayed first poll")
        self.assertGreater(delays[-1], 1000,
                           "the kick-off poll runs inside the 1s exit window")
        self.assertLessEqual(min(delays), 1000,
                             "the retry interval should be short once waiting")

    def test_the_update_waiter_is_bounded(self):
        """An unbounded poll leaves the status stuck on 'restarting' forever."""
        i = self.src.index("function waitForRestart(")
        body = self.src[i:self.src.index("function doUpdate()", i)]
        self.assertIn("deadline", body)
        self.assertIn("giveUp", body)
        self.assertIn("location.reload();return false", body,
                      "no manual reload offered when the wait times out")

    def test_doUpdate_delegates_to_the_waiter(self):
        i = self.src.index("function doUpdate()")
        body = self.src[i:self.src.index("updCheck();\n  </script>", i)]
        self.assertIn("waitForRestart(", body)
        self.assertNotIn("function ping()", body,
                         "the old racy ping is back in doUpdate")

    def test_the_settings_save_waits_the_same_way(self):
        """It had the same bug, with a 2s delay that merely made it less likely."""
        i = self.src.index("restart_msg = (")
        body = self.src[i:self.src.index("_settings_html(restart_msg)", i)]
        self.assertIn("d.pid!==was", body, "the settings waiter ignores the pid")
        self.assertIn("Date.now()+60000", body, "the settings waiter is unbounded")
        self.assertNotIn('if(r.ok){location.href=location.origin;}', body,
                         "the old first-200 reload is back in the settings path")

    def test_the_pid_is_captured_before_the_update_is_requested(self):
        """`updPid` has to be set by the periodic check, not read after the restart —
        by then the answer comes from the new process and nothing looks changed."""
        decl = self.src.index("var updPid = null;")
        capture = self.src.index("if (d.pid) { updPid = d.pid; }")
        used = self.src.index("var was = updPid;")
        self.assertLess(decl, capture)
        self.assertLess(capture, used)



class TestRestartResumesEachPaneOwnConversation(unittest.TestCase):
    """Restart-all must put every pane back on ITS OWN conversation.

    It used to send CLAUDE_CMD, i.e. `claude --continue`, to every pane. That flag
    means "the newest conversation in this directory", so every pane sharing a
    project came back on the same one: on 2026-10-07 lap-sox-console's second pane
    attached to a conversation another live process already held, and Claude Code
    renamed it `...-resilient-flute`. The id each pane was on is known before it
    exits, so resume by that id and nothing else.
    """

    UUID_C = "cccccccc-1111-2222-3333-444444444444"

    def _sess(self, name, cwd, conv_id, pid):
        return {"name": name, "cwd": cwd, "conv_id": conv_id, "claude_pid": pid,
                "status": "active", "command": "node", "activity": 0,
                "branch": "", "busy": False, "claude_name": "", "size": 0}

    def _run(self, sessions, alive=()):
        sent = []

        def fake_run(argv, **kw):
            if argv[:2] == ["tmux", "send-keys"]:
                sent.append((argv[3], argv[4]))
            return mock.Mock(returncode=0, stdout="", stderr="")

        with mock.patch.object(wm, "get_tmux_sessions", return_value=sessions), \
             mock.patch.object(wm.subprocess, "run", side_effect=fake_run), \
             mock.patch.object(wm, "_pid_alive", side_effect=lambda p: p in alive), \
             mock.patch.object(wm, "RESTART_EXIT_TIMEOUT", 0.01), \
             mock.patch.object(wm.asyncio, "sleep", new=mock.AsyncMock()):
            # A private loop, NOT asyncio.run(): that clears the current loop on
            # exit, and the older restore tests call get_event_loop() after us.
            loop = asyncio.new_event_loop()
            try:
                res = loop.run_until_complete(wm.restart_all_sessions())
            finally:
                loop.close()
        return res, sent

    def test_two_panes_in_one_directory_keep_their_own_conversations(self):
        res, sent = self._run([
            self._sess("sox", "/repo", UUID_A, 101),
            self._sess("sox-2", "/repo", UUID_B, 102),
        ])
        launches = {name: cmd for name, cmd in sent if cmd.startswith("claude")}
        self.assertIn("--resume " + UUID_A, launches["sox"])
        self.assertIn("--resume " + UUID_B, launches["sox-2"])
        self.assertEqual(sorted(res["restarted"]), ["sox", "sox-2"])

    def test_never_sends_continue(self):
        _, sent = self._run([self._sess("a", "/repo", UUID_A, 101)])
        for _, cmd in sent:
            self.assertNotIn("--continue", cmd)

    def test_flags_are_kept(self):
        with mock.patch.object(wm, "_F", " --dangerously-skip-permissions"):
            _, sent = self._run([self._sess("a", "/repo", UUID_A, 101)])
        launch = [c for _, c in sent if c.startswith("claude")][0]
        self.assertTrue(launch.endswith("--dangerously-skip-permissions"), launch)

    def test_a_pane_that_does_not_exit_is_not_relaunched(self):
        """Starting a second claude on a conversation that is still open is exactly
        the duplicate this fixes. If the old process is still alive, leave it."""
        res, sent = self._run([self._sess("stuck", "/repo", UUID_A, 101),
                               self._sess("ok", "/repo", UUID_B, 102)], alive={101})
        launched = [n for n, c in sent if c.startswith("claude")]
        self.assertEqual(launched, ["ok"])
        self.assertIn("stuck", res["skipped"])

    def test_panes_without_claude_are_left_alone(self):
        """`/exit` typed into a plain shell is a 'command not found', and there is
        no conversation to bring back."""
        shell = self._sess("terminal", "/repo", None, None)
        _, sent = self._run([shell, self._sess("a", "/repo", self.UUID_C, 101)])
        self.assertNotIn("terminal", [n for n, _ in sent])

    def test_exit_is_sent_before_any_relaunch(self):
        _, sent = self._run([self._sess("a", "/repo", UUID_A, 101),
                             self._sess("b", "/repo", UUID_B, 102)])
        cmds = [c for _, c in sent]
        last_exit = max(i for i, c in enumerate(cmds) if c == "/exit")
        first_launch = min(i for i, c in enumerate(cmds) if c.startswith("claude"))
        self.assertLess(last_exit, first_launch)


class TestClearSwitchesConversation(unittest.TestCase):
    """`/clear` starts a new conversation inside the SAME claude process, so a pid
    does not pin a conversation. A cached id lost the session's name and made
    restart-all and restore reopen the conversation from before the /clear."""

    OLD = "11111111-1111-4111-8111-111111111111"
    NEW = "22222222-2222-4222-8222-222222222222"
    PID = 4242

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.rec = Path(tmp.name) / ("%d.json" % self.PID)
        for p in (mock.patch.object(wm, "SESSIONS_DIR", Path(tmp.name)),
                  mock.patch.dict(wm._CONV_ID_CACHE, clear=True)):
            p.start()
            self.addCleanup(p.stop)

    def resolve(self):
        return wm._resolve_conv_id(self.PID, "claude --resume " + self.OLD)

    def test_clear_moves_the_pane_to_the_new_conversation(self):
        self.rec.write_text(json.dumps({"sessionId": self.OLD}))
        self.assertEqual(self.resolve(), self.OLD)
        self.rec.write_text(json.dumps({"sessionId": self.NEW}))
        self.assertEqual(self.resolve(), self.NEW)

    def test_an_unreadable_record_keeps_the_last_known_id(self):
        self.rec.write_text(json.dumps({"sessionId": self.NEW}))
        self.assertEqual(self.resolve(), self.NEW)
        self.rec.write_text("{")   # caught mid-write
        self.assertEqual(self.resolve(), self.NEW)

    def test_a_cmdline_guess_does_not_outlive_the_real_record(self):
        self.assertEqual(self.resolve(), self.OLD)
        self.rec.write_text(json.dumps({"sessionId": self.NEW}))
        self.assertEqual(self.resolve(), self.NEW)


class TestSessionTitle(unittest.TestCase):
    """The Claude app shows sessions of every computer in one list, by name only."""

    def test_repo_label_and_computer(self):
        self.assertEqual(wm.session_title("/d/L/webmux", None, set(), "mac-mini"),
                         "main @mini \u00b7 webmux")
        self.assertEqual(wm.session_title("/d/L/webmux/", "fix login", set(), "macbook-air-13"),
                         "fix login @air13 \u00b7 webmux")
        self.assertEqual(wm.session_title("/d/webmux", None, set(), ""), "main \u00b7 webmux")

    def test_a_second_one_gets_a_number(self):
        used = {"main @mini \u00b7 webmux", "2 @mini \u00b7 webmux"}
        self.assertEqual(wm.session_title("/d/webmux", None, used, "mac-mini"),
                         "3 @mini \u00b7 webmux")

    def test_nothing_in_a_title_can_reach_the_shell(self):
        for bad in ("a'; rm -rf ~; '", "$(id)", "`id`", "a\nb", "a\x1b[0m", "--resume x", "a!b\\"):
            t = wm.clean_title(bad)
            self.assertNotRegex(t, r"['\"`$;!\\\n\x1b()]", bad)
            self.assertFalse(t.startswith("-"), bad)
        self.assertEqual(wm.clean_title("\u8a9e\u97f3 test"), "\u8a9e\u97f3 test")

    def typed(self, **kw):
        with mock.patch.object(wm.subprocess, "run") as r:
            self.assertTrue(wm.create_session("s", "/d/webmux", **kw)["ok"])
        return r.call_args_list[-1][0][0][4]

    def test_the_title_is_typed_quoted(self):
        cmd = self.typed(fresh=True, claude_name="webmux \u00b7 main @mini")
        self.assertIn("claude -n 'webmux \u00b7 main @mini'", cmd)

    def test_a_resumed_conversation_keeps_its_own_name(self):
        cmd = self.typed(resume_id="232d77ac-18b8-42c1-a162-3e7d3ffb2ea1", claude_name="x")
        self.assertNotIn("-n ", cmd)


class TestArchivedInTheApp(unittest.TestCase):
    CUT = "Remote Control disconnected \u2014 this session was ended or archived from another device or app (code 4090)"

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir, self.seen, self.now = Path(d.name), {}, 1000.0
        self.rows, self.empty = [], True
        for k, v in (("SESSIONS_DIR", self.dir), ("find_project_dir", lambda cwd: self.dir),
                     ("get_tmux_sessions", lambda: self.rows),
                     ("_prompt_is_empty", lambda name: self.empty)):
            p = mock.patch.object(wm, k, v)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch("sys.stderr")
        p.start()
        self.addCleanup(p.stop)

    def session(self, pid):
        self.rows.append({"name": "s%d" % pid, "claude_pid": pid, "conv_id": "c%d" % pid,
                          "cwd": "/d", "claude_status": "idle"})
        self.bridge(pid, "session_x")

    def bridge(self, pid, to):
        (self.dir / ("%d.json" % pid)).write_text(json.dumps({"bridgeSessionId": to}))

    def cut(self, pid, said=CUT, uuid="u1"):
        with open(self.dir / ("c%d.jsonl" % pid), "a") as f:
            f.write(json.dumps({"type": "system", "subtype": "informational", "content": said,
                                "uuid": uuid}) + "\n")
        self.bridge(pid, None)

    def step(self, after=5):
        self.now += after
        return wm._archive_step(self.seen, self.now)

    def test_archived_is_closed_after_a_moment(self):
        self.session(1)
        self.assertEqual(self.step(), [])
        self.cut(1)
        self.assertEqual(self.step(), [])
        self.assertEqual(self.step(30), ["s1"])

    def test_the_notice_comes_before_the_connection_drops(self):
        """Seen for real: written at 08:21:39, `bridgeSessionId` cleared at 08:21:49."""
        self.session(1)
        self.step()
        self.cut(1)
        self.bridge(1, "session_x")
        self.assertEqual(self.step() + self.step(), [])
        self.bridge(1, None)
        self.assertEqual(self.step(), [])
        self.assertEqual(self.step(30), ["s1"])

    def test_a_connection_that_outlives_the_notice(self):
        self.session(1)
        self.step()
        self.cut(1)
        self.bridge(1, "session_x")      # back before we looked
        self.step()
        self.step(130)
        self.bridge(1, None)
        self.step()
        self.assertEqual(self.step(60), [])

    def test_only_that_reason(self):
        self.session(1)
        self.step()
        self.cut(1, "Remote Control disconnected \u2014 could not reach the server")
        self.step()
        self.assertEqual(self.step(60), [])

    def test_never_connected_or_no_reason(self):
        self.session(1)
        self.bridge(1, None)
        self.session(2)
        self.step()
        self.bridge(2, None)
        self.step()
        self.assertEqual(self.step(60), [])

    def test_text_in_the_conversation_is_not_a_notice(self):
        self.session(1)
        self.step()
        with open(self.dir / "c1.jsonl", "w") as f:
            f.write(json.dumps({"type": "user", "message": {"content": self.CUT + '"informational"'}}))
        self.bridge(1, None)
        self.step()
        self.assertEqual(self.step(60), [])

    def test_waits_until_nothing_can_be_lost(self):
        self.session(1)
        self.step()
        self.cut(1)
        self.step()
        for status in ("busy", "shell", "waiting", ""):
            self.rows[0]["claude_status"] = status
            self.assertEqual(self.step(60), [], status)
        self.rows[0]["claude_status"], self.empty = "idle", False
        self.assertEqual(self.step(60), [])
        self.empty = True
        self.assertEqual(self.step(), ["s1"])

    def test_connected_again_is_left_open(self):
        self.session(1)
        self.step()
        self.cut(1)
        self.step()
        self.bridge(1, "session_y")
        self.assertEqual(self.step(60), [])
        self.bridge(1, None)          # cut for no known reason; the old notice is still there
        self.step()
        self.assertEqual(self.step(60), [])

    def test_many_at_once_are_left_open(self):
        for pid in (1, 2, 3):
            self.session(pid)
        self.step()
        for pid in (1, 2, 3):
            self.cut(pid)
        self.step()
        self.assertEqual(self.step(60), [])
        self.assertEqual(self.step(600), [])

    def test_what_counts_as_typed(self):
        for line, want in (("\x1b[39m\u276f\u00a0\x1b[7m \x1b[0m", ""),
                           ("\u276f\u00a0\x1b[38;5;2mgreen\x1b[38;2;7;2;2m too\x1b[7m \x1b[0m", "green too"),
                           ("\u276f\u00a0half a\x1b[7m \x1b[0m", "half a"),
                           ("\u276f\u00a0\x1b[7mt\x1b[0;2mry this\x1b[0m", ""),
                           ("\u276f\u00a0\x1b[7mt\x1b[27;2mry this\x1b[0m", "")):
            self.assertEqual(wm._typed_text("\u276f old\n" + line + "\n  status"), want, line)
        self.assertIsNone(wm._typed_text("$ ls"))


class TestPickPlace(unittest.TestCase):
    def setUp(self):
        def p(org, name):
            return {"org": org, "name": name, "key": "github.com/%s/%s" % (org, name)}
        self.places = {"device": "mac-mini", "devices": [
            {"id": "mac-mini", "name": "Mac mini", "online": True,
             "projects": [p("L", "webmux"), p("L", "dup"), p("M", "dup")]},
            {"id": "macbook-air-13", "name": "Air", "online": True,
             "projects": [p("L", "webmux"), p("L", "only")]},
            {"id": "macbook-air-15", "name": "Air 15", "online": False,
             "projects": [p("L", "only"), p("L", "far")]}]}

    def pick(self, repo, on=""):
        return wm.pick_place(self.places, repo, on)

    def test_this_computer_first(self):
        self.assertEqual(self.pick("WebMux"), ("mac-mini", "github.com/L/webmux", ""))

    def test_a_named_computer(self):
        for on in ("air13", "@air13", "macbook-air-13", "Air"):
            self.assertEqual(self.pick("webmux", on)[0], "macbook-air-13", on)

    def test_no_guessing(self):
        self.assertIn("more than one repo", self.pick("dup")[2])
        self.assertEqual(self.pick("M/dup")[1], "github.com/M/dup")
        self.assertIn("more than one computer", self.pick("only")[2])
        self.assertIn("offline", self.pick("far")[2])
        self.assertIn("no repo", self.pick("nope")[2])
        self.assertIn("no computer", self.pick("webmux", "imac")[2])


class TestNewSessionNeverContinues(unittest.TestCase):
    """The non-fresh New Session path already works out which conversation it would
    land on (the directory's newest) for its duplicate guard, then threw that away
    and sent `claude --continue` anyway. Pass the id it computed."""

    def setUp(self):
        src = (Path(__file__).resolve().parent / "webmux.py").read_text()
        i = src.index("async def api_create_session(request)")
        self.body = src[i:src.index("\nasync def api_restart_all", i)]

    def test_resolved_conversation_is_passed_as_resume_id(self):
        self.assertIn("resume_id=target_conv", self.body)

    def test_no_conversation_means_a_fresh_session(self):
        self.assertIn("fresh=fresh or not target_conv", self.body)

    def test_session_dict_carries_the_claude_pid(self):
        """restart-all waits on this pid before relaunching."""
        src = (Path(__file__).resolve().parent / "webmux.py").read_text()
        i = src.index("def get_tmux_sessions()")
        body = src[i:src.index("\n# --- Session snapshot", i)]
        self.assertIn('"claude_pid":', body)



class TestInstallableApp(unittest.TestCase):
    """Chrome on Android installs a site as an app only when the page is served over
    TRUSTED https and has a manifest with a name, start_url, standalone display and
    192/512 icons. Both halves are tested here: the manifest and icons, and the local
    CA that makes the remote listener's certificate trustable on the phone."""

    LAN = "192.168.50.20"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.d = Path(self.tmp.name)
        for name, val in (("REMOTE", True), ("REMOTE_ALLOW", "192.168.50.0/24"),
                          ("REMOTE_VPN", ""), ("CONFIG_DIR", self.d),
                          ("CA_DIR", self.d / "ca"), ("_auth_sessions", None),
                          ("AUTH_SESSIONS_FILE", self.d / "auth-sessions.json")):
            p = mock.patch.object(wm, name, val)
            p.start()
            self.addCleanup(p.stop)

    def req(self, method, path, peer=LAN):
        from aiohttp.test_utils import make_mocked_request
        t = mock.Mock()
        t.get_extra_info.side_effect = (
            lambda k, d=None: (peer, 5555) if k == "peername" else d)
        return make_mocked_request(method, path, headers={"Host": "192.168.50.83:3034"},
                                   transport=t)

    def run_async(self, coro):
        loop = asyncio.new_event_loop()
        try:
            return loop.run_until_complete(coro)
        finally:
            loop.close()

    def gate_status(self, request):
        async def handler(r):
            return wm.web.Response(text="ok")
        return self.run_async(wm._remote_gate(request, handler)).status

    # -- manifest and icons -------------------------------------------------
    def test_manifest_meets_chrome_install_criteria(self):
        resp = self.run_async(wm.handle_manifest(self.req("GET", "/manifest.webmanifest")))
        m = json.loads(resp.text)
        self.assertEqual(resp.content_type, "application/manifest+json")
        self.assertTrue(m["name"] and m["short_name"])
        self.assertEqual((m["start_url"], m["scope"], m["display"]), ("/", "/", "standalone"))
        sizes = {(i["sizes"], i.get("purpose", "any")) for i in m["icons"]}
        self.assertIn(("192x192", "any"), sizes)
        self.assertIn(("512x512", "any"), sizes)
        self.assertIn(("512x512", "maskable"), sizes)

    def test_every_declared_icon_is_a_png_of_the_declared_size(self):
        m = json.loads(self.run_async(wm.handle_manifest(self.req("GET", "/m"))).text)
        paths = [i["src"] for i in m["icons"]] + ["/apple-touch-icon.png"]
        for path in paths:
            resp = self.run_async(wm.handle_icon(self.req("GET", path)))
            body = resp.body
            self.assertEqual(body[:8], b"\x89PNG\r\n\x1a\n", path)
            w, h = struct.unpack(">II", body[16:24])
            declared = next((i["sizes"] for i in m["icons"] if i["src"] == path), "180x180")
            self.assertEqual("%dx%d" % (w, h), declared, path)

    def test_manifest_and_icons_load_without_login(self):
        """Chrome fetches the manifest WITHOUT the session cookie, so a login wall in
        front of it makes install fail with no explanation."""
        for path in ("/manifest.webmanifest", "/icon-192.png", "/icon-512.png",
                     "/icon-maskable-512.png", "/apple-touch-icon.png"):
            self.assertEqual(self.gate_status(self.req("GET", path)), 200, path)

    def test_public_assets_are_still_refused_outside_the_network(self):
        self.assertEqual(self.gate_status(self.req("GET", "/manifest.webmanifest",
                                                   peer="10.20.30.40")), 403)

    def test_nothing_else_became_public(self):
        for path in ("/", "/api/sessions", "/ca.crt", "/settings"):
            self.assertNotEqual(self.gate_status(self.req("GET", path)), 200, path)

    def test_main_page_links_the_manifest(self):
        self.assertIn('<link rel="manifest" href="/manifest.webmanifest">', wm.HTML)
        self.assertIn('<meta name="theme-color"', wm.HTML)
        self.assertIn('<link rel="apple-touch-icon" href="/apple-touch-icon.png">', wm.HTML)

    # -- local CA ---------------------------------------------------------------
    def openssl(self, *args):
        return subprocess.run(["openssl", *args], capture_output=True, text=True, timeout=30)

    def test_ca_is_name_constrained_to_the_home_network(self):
        wm.ensure_managed_cert(["192.168.50.83"])
        txt = self.openssl("x509", "-in", str(wm.CA_DIR / "ca.crt"), "-noout", "-text").stdout
        self.assertIn("CA:TRUE", txt)
        self.assertIn("Name Constraints: critical", txt)
        self.assertIn("IP:192.168.50.0/255.255.255.0", txt)
        self.assertIn("DNS:local", txt)
        self.assertEqual(oct((wm.CA_DIR / "ca.key").stat().st_mode & 0o777), "0o600")

    def test_ca_cannot_sign_for_an_address_outside_the_network(self):
        """The property that makes installing this CA on a phone safe: even with its
        private key, a certificate for any other site fails verification."""
        wm.ensure_managed_cert(["192.168.50.83"])
        ca, cakey = wm.CA_DIR / "ca.crt", wm.CA_DIR / "ca.key"
        for san in ("IP:8.8.8.8", "DNS:www.google.com", "IP:192.168.51.1"):
            k, csr, crt, ext = (self.d / n for n in ("e.key", "e.csr", "e.crt", "e.ext"))
            ext.write_text("subjectAltName=%s\nbasicConstraints=CA:FALSE\n" % san)
            self.openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", str(k),
                         "-out", str(csr), "-subj", "/CN=evil")
            self.openssl("x509", "-req", "-in", str(csr), "-CA", str(ca), "-CAkey",
                         str(cakey), "-set_serial", "7", "-days", "30",
                         "-extfile", str(ext), "-out", str(crt))
            v = self.openssl("verify", "-CAfile", str(ca), str(crt))
            self.assertNotEqual(v.returncode, 0, "%s verified: %s" % (san, v.stdout))
            self.assertIn("permitted subtree", v.stdout + v.stderr, san)

    def test_leaf_verifies_and_names_this_machine(self):
        wm.ensure_managed_cert(["192.168.50.83"])
        cert = wm.CONFIG_DIR / "cert.pem"
        v = self.openssl("verify", "-CAfile", str(wm.CA_DIR / "ca.crt"), str(cert))
        self.assertEqual(v.returncode, 0, v.stdout + v.stderr)
        txt = self.openssl("x509", "-in", str(cert), "-noout", "-text").stdout
        self.assertIn("IP Address:192.168.50.83", txt)
        self.assertIn("DNS:%s" % wm._local_dns_name(), txt)
        self.assertIn("TLS Web Server Authentication", txt)
        self.assertIn("CA:FALSE", txt)
        # Under 398 days, or Chrome refuses it.
        end = self.openssl("x509", "-in", str(cert), "-noout", "-checkend",
                           str(398 * 86400))
        self.assertNotEqual(end.returncode, 0, "leaf is valid for more than 397 days")
        self.assertEqual(oct((wm.CONFIG_DIR / "key.pem").stat().st_mode & 0o777), "0o600")

    def test_new_address_reissues_the_leaf_but_keeps_the_ca(self):
        """If DHCP moves the machine, the phone must NOT have to reinstall anything."""
        wm.ensure_managed_cert(["192.168.50.83"])
        ca_before = (wm.CA_DIR / "ca.crt").read_bytes()
        self.assertFalse(wm.ensure_managed_cert(["192.168.50.83"]), "reissued for no reason")
        self.assertTrue(wm.ensure_managed_cert(["192.168.50.91"]))
        self.assertEqual((wm.CA_DIR / "ca.crt").read_bytes(), ca_before)
        txt = self.openssl("x509", "-in", str(wm.CONFIG_DIR / "cert.pem"),
                           "-noout", "-text").stdout
        self.assertIn("IP Address:192.168.50.91", txt)

    @unittest.skipUnless(Path("/usr/bin/openssl").exists(), "no system openssl")
    def test_an_unchanged_leaf_is_not_reissued_with_libressl_either(self):
        """macOS's /usr/bin/openssl is LibreSSL, which has no `x509 -ext`. Reading the
        SAN with it used to fail silently, so the leaf looked stale on every 30-second
        sync and was reissued forever. Run the whole cycle on that binary."""
        real = wm._openssl

        def libressl(*args, **kw):
            return subprocess.run(["/usr/bin/openssl", *args], capture_output=True,
                                  text=True, timeout=30, **kw)
        with mock.patch.object(wm, "_openssl", side_effect=libressl):
            self.assertTrue(wm.ensure_managed_cert(["192.168.50.83"]))
            self.assertFalse(wm.ensure_managed_cert(["192.168.50.83"]),
                             "an unchanged leaf was reissued")
            self.assertTrue(wm.ensure_managed_cert(["192.168.50.91"]))
        self.assertIs(wm._openssl, real)

    def test_ca_download_serves_the_certificate_never_the_key(self):
        wm.ensure_managed_cert(["192.168.50.83"])
        resp = self.run_async(wm.handle_ca_cert(self.req("GET", "/ca.crt", peer="127.0.0.1")))
        body = resp.body.decode()
        self.assertIn("BEGIN CERTIFICATE", body)
        self.assertNotIn("PRIVATE KEY", body)
        self.assertEqual(resp.content_type, "application/x-x509-ca-cert")

    def test_an_uploaded_certificate_is_left_alone(self):
        with mock.patch.dict(os.environ, {"WEBMUX_CERT": str(self.d / "mine.pem")}):
            self.assertFalse(wm.cert_is_managed())


if __name__ == "__main__":
    unittest.main(verbosity=2)
