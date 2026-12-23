#!/usr/bin/env python3
"""Tests for the hub and the machine side of it. Run: python3 webmux_hub_test.py"""

import asyncio
import base64
import inspect
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from aiohttp.test_utils import make_mocked_request

import webmux as wm
import webmux_hub as hub

LAN = "192.168.50.20"
HOST = "192.168.50.248:9487"


def run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


class HubCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        for obj, name, val in (
                (hub, "DEVICES_FILE", self.dir / "devices.json"), (hub, "_devices", {}),
                (hub, "_dialbacks", {}), (hub, "_here_cache", {}), (hub, "_conv_device", {}),
                (hub, "_totp_used", [0]),
                (wm, "HUB_FILE", self.dir / "hub.json"), (wm, "CONFIG_DIR", self.dir),
                (wm, "AUTH_SESSIONS_FILE", self.dir / "s.json"), (wm, "_auth_sessions", None),
                (wm, "REMOTE", True), (wm, "REMOTE_ALLOW", "192.168.50.0/24"),
                (wm, "REMOTE_VPN", ""), (wm, "_login_failures", {}),
                (wm, "AUTH_USER", "leo"), (wm, "AUTH_PASS_HASH", wm.hash_password("pw"))):
            p = mock.patch.object(obj, name, val)
            p.start()
            self.addCleanup(p.stop)

    def req(self, method, path, peer=LAN, **headers):
        t = mock.Mock()
        t.get_extra_info.side_effect = lambda k, d=None: (peer, 1) if k == "peername" else d
        return make_mocked_request(method, path, headers=dict({"Host": HOST}, **headers),
                                   transport=t)

    def gate(self, request):
        async def handler(r):
            return wm.web.Response(text="ok")
        return run(hub._hub_gate(request, handler)).status


class TestHubGate(HubCase):
    def test_device_token_and_login_do_not_cross(self):
        _, token = hub.add_device("Air")
        auth = {"Authorization": "Bearer " + token}
        self.assertEqual(self.gate(self.req("GET", "/agent/ws", **auth)), 200)
        self.assertEqual(self.gate(self.req("GET", "/api/sessions", **auth)), 401)
        cookie = {"Cookie": "%s=%s" % (wm.AUTH_COOKIE, wm.new_auth_session())}
        self.assertEqual(self.gate(self.req("GET", "/api/sessions", **cookie)), 200)
        self.assertEqual(self.gate(self.req("GET", "/agent/ws", **cookie)), 401)

    def test_removed_device_is_refused(self):
        did, token = hub.add_device("Air")
        wm._write_private_json(hub.DEVICES_FILE, {})
        self.assertEqual(self.gate(self.req("GET", "/agent/ws",
                                            Authorization="Bearer " + token)), 401)

    def test_only_a_hash_of_the_token_is_stored(self):
        _, token = hub.add_device("Air")
        self.assertNotIn(token, hub.DEVICES_FILE.read_text())
        self.assertEqual(hub.DEVICES_FILE.stat().st_mode & 0o777, 0o600)

    def test_outside_peer_refused_unless_public(self):
        self.assertEqual(self.gate(self.req("GET", "/login", peer="8.8.8.8")), 403)
        self.assertEqual(self.gate(self.req("GET", "/agent/ws", peer="8.8.8.8")), 403)
        with mock.patch.object(wm, "REMOTE_PUBLIC", True):
            self.assertEqual(self.gate(self.req("GET", "/login", peer="8.8.8.8")), 200)
            self.assertEqual(self.gate(self.req("GET", "/api/sessions", peer="8.8.8.8")), 401)
            self.assertEqual(self.gate(self.req("GET", "/agent/ws", peer="8.8.8.8")), 401)

    def test_a_machine_cannot_be_made_public(self):
        """The flag has no setting; only webmux_hub.py turns it on."""
        src = Path(wm.__file__).read_text()
        self.assertEqual(re.findall(r"^\s*REMOTE_PUBLIC = .*$", src, re.M), ["REMOTE_PUBLIC = False"])

    def test_every_post_route_checks_the_origin(self):
        for r in hub._build_hub_app().router.routes():
            if r.method == "POST":
                self.assertIn("_reject_cross_origin(request)", inspect.getsource(r.handler),
                              r.handler.__name__)
        src = inspect.getsource(hub.hub_terminal_ws)
        self.assertLess(src.index("_reject_cross_origin"), src.index("ws.prepare"))


class TestSecondFactor(HubCase):
    SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # noqa: S105  (RFC 6238 test vector)

    def test_rfc6238_vectors(self):
        for t, want in ((59, "287082"), (1111111109, "081804"), (2000000000, "279037")):
            self.assertEqual(hub.totp_code(self.SECRET, t // 30), want)

    def login(self, pw, code):
        r = self.req("POST", "/login", Origin="https://" + HOST)
        with mock.patch.object(hub, "TOTP_SECRET", self.SECRET), mock.patch.object(
                wm.web.Request, "post", new=mock.AsyncMock(
                    return_value={"username": "leo", "password": pw, "code": code})):
            return run(hub.hub_login(r))

    def test_both_factors_needed_and_a_code_works_once(self):
        code = hub.totp_code(self.SECRET, int(time.time() // 30))
        bad_code, bad_pw = self.login("pw", "000000"), self.login("no", code)
        self.assertEqual((bad_code.status, bad_pw.status), (200, 200))
        self.assertEqual(bad_code.text, bad_pw.text, "the reply says which factor was wrong")
        self.assertEqual(self.login("pw", code).status, 302)
        self.assertEqual(self.login("pw", code).status, 200, "a used code was accepted again")

    def test_wrong_codes_lock_out(self):
        for _ in range(wm._MAX_ATTEMPTS):
            self.login("pw", "000000")
        self.assertEqual(self.login("pw", hub.totp_code(self.SECRET, int(time.time() // 30))).status, 429)

    def test_public_needs_a_code_and_a_real_certificate(self):
        with mock.patch.object(hub, "PUBLIC_HOST", "x:1"), mock.patch.object(hub, "TOTP_SECRET", ""):
            self.assertEqual(len(hub.hub_problems()), 2)
        self.assertEqual(hub.hub_problems(), [])


class TestRouting(HubCase):
    def device(self, name, state, online=True):
        did, _ = hub.add_device(name)
        d = hub._device(did)
        d.state = state
        d.ws = mock.Mock(closed=False) if online else None
        d.ask = mock.AsyncMock(return_value={"ok": True, "name": "p"})
        return d

    def test_same_name_on_two_devices_stays_separate(self):
        s = {"name": "p", "project": "github.com/L/p"}
        self.device("A", {"sessions": [s]})
        self.device("B", {"sessions": [s]}, online=False)
        rows = json.loads(run(hub.hub_sessions(self.req("GET", "/"))).body)
        self.assertEqual([(r["name"], r["cwd"], r["online"]) for r in rows],
                         [("a/p", "github.com/L/p", True), ("b/p", "github.com/L/p", False)])

    def test_unknown_device_is_not_created_by_asking(self):
        self.assertEqual(hub._split_session("ghost/x"), (None, "x"))
        self.assertEqual(hub._split_session("noslash"), (None, ""))

    def test_dialback_is_single_owner(self):
        fut = asyncio.new_event_loop().create_future()
        hub._dialbacks["r"] = ("a", fut)
        for did, want in (("b", None), ("a", fut)):
            r = self.req("GET", "/agent/terminal?id=r")
            r["device"] = did
            self.assertIs(hub._claim_dialback(r), want)

    def test_local_only_when_unambiguous(self):
        a, b = self.device("A", {}), self.device("B", {})
        a.peer, b.peer = LAN, "192.168.50.21"
        got = json.loads(run(hub.hub_devices(self.req("GET", "/"))).body)
        self.assertEqual([d["local"] for d in got], [True, False])
        b.peer = LAN
        got = json.loads(run(hub.hub_devices(self.req("GET", "/"))).body)
        self.assertEqual([d["local"] for d in got], [False, False])

    def local(self, *replies):
        """Marks for machines at the browser's own address that answer like this."""
        hub._devices.clear()
        hub._here_cache.clear()
        wm._write_private_json(hub.DEVICES_FILE, {})
        for i, r in enumerate(replies):
            d = self.device("M%d" % i, {})
            d.peer, d.ask = LAN, mock.AsyncMock(return_value=r)
        got = json.loads(run(hub.hub_devices(self.req("GET", "/"))).body)
        return [(d["local"], d["local_sure"]) for d in got]

    def test_the_machine_that_owns_the_connection_is_local(self):
        yes, no = ({"ok": True, "known": True, "here": h} for h in (True, False))
        blind = {"ok": True, "known": False, "here": False}
        old = {"ok": False, "error": "unknown operation"}
        none, sure, guess = (False, False), (True, True), (True, False)
        self.assertEqual(self.local(no, yes), [none, sure])
        self.assertEqual(self.local(old, yes), [none, sure])
        self.assertEqual(self.local(no), [none], "a phone at home is not the Mac")
        self.assertEqual(self.local(no, old), [none, none])
        self.assertEqual(self.local(blind), [guess])
        self.assertEqual(self.local(old), [guess])
        self.assertEqual(self.local(blind, blind), [none, none])
        self.assertEqual(self.local(dict(yes, known=False)), [guess])

    def test_a_polling_page_is_asked_about_once(self):
        d = self.device("A", {})
        d.peer = LAN
        for _ in range(3):
            run(hub.hub_devices(self.req("GET", "/")))
        self.assertEqual(d.ask.await_count, 1)


class TestLastSessionPerDevice(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "needs node")
    def test_choosing_a_device_goes_back_to_its_last_session(self):
        src = Path(wm.__file__).read_text()
        fns = src[src.index("function lastByDevice()"):src.index("function renderDevices()")]
        js = """var store={},activeSession='',opened=[];
var localStorage={getItem:k=>store[k]||null,setItem:(k,v)=>{store[k]=v}};
var sessions=[{name:'air/a',online:true},{name:'mini/b',online:true},{name:'off/c',online:false}];
function connectSession(n,r,keep){activeSession=n;rememberForDevice(n);opened.push(n+(keep?'+':''));}
""" + fns + """
['air/a','mini/b','off/c'].forEach(n=>connectSession(n)); opened=[];
openLastOn('air'); openLastOn('air'); openLastOn('mini'); openLastOn('off'); openLastOn('new'); openLastOn('');
sessions=[{name:'mini/b',online:true}]; openLastOn('air');
console.log(opened.join(' '));"""
        out = subprocess.run(["node", "-e", js], capture_output=True, text=True)
        self.assertEqual(out.stdout.strip(), "air/a+ mini/b+", out.stderr)


class TestConnectionCheck(unittest.TestCase):
    def test_hub_answers_ping_and_never_forwards_it(self):
        class WS:
            def __init__(self, msgs):
                self.msgs, self.sent, self.closed = msgs, [], False

            async def __aiter__(self):
                for m in self.msgs:
                    yield mock.Mock(type=wm.web.WSMsgType.TEXT, data=m)
                await asyncio.sleep(0.01)

            async def send_str(self, d):
                self.sent.append(d)

            async def close(self):
                self.closed = True
        phone, mac = WS(['{"type":"ping"}', '{"type":"live"}']), WS([])
        run(wm._pump(phone, mac))
        self.assertEqual(phone.sent, ['{"type":"pong"}'])
        self.assertEqual(mac.sent, ['{"type":"live"}'])

    @unittest.skipUnless(shutil.which("node"), "needs node")
    def test_silent_socket_reconnects_and_a_live_one_does_not(self):
        src = Path(wm.__file__).read_text()
        fn = src[src.index("var lastHeard = 0"):src.index("if (HUB) {\n  window.addEventListener('online'")]
        js = """var HUB=true,WebSocket={OPEN:1},document={visibilityState:'visible'},activeSession='air/a',
wsConnected=true,out=[],fire,now=1000; Date.now=()=>now; setTimeout=f=>{fire=f;return 1};
function cancelReconnect(){} function connectSession(n){out.push('re:'+n)}
var sock=()=>({readyState:1,send:d=>out.push('ping'),close:()=>out.push('close')}),ws=sock();
""" + fn + """
probeConnection(); lastHeard=900; probeConnection(); lastHeard=1100; fire();
now=2000; probeConnection(); probeConnection(); fire(); console.log(out.join(' '));"""
        out = subprocess.run(["node", "-e", js], capture_output=True, text=True)
        self.assertEqual(out.stdout.strip(), "ping ping close re:air/a", out.stderr)


class TestRemoteCopy(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "needs node")
    def test_osc52_forms(self):
        """tmux sends an empty target; a read request must never be answered."""
        src = Path(wm.__file__).read_text()
        fn = src[src.index("function osc52Text("):src.index("// Safari only allows")]
        b64 = base64.b64encode("複製 ok".encode()).decode()
        js = fn + "console.log(JSON.stringify([';%s','c;%s','?','c;?',';?',';%%%%',';'].map(osc52Text)))" % (b64, b64)
        out = subprocess.run(["node", "-e", js], capture_output=True, text=True)
        self.assertEqual(json.loads(out.stdout or "0"), ["複製 ok", "複製 ok", "", "", "", "", ""], out.stderr)
        self.assertNotIn("clipboard.readText", src)


class TestMachineSide(HubCase):
    def test_join_code_round_trip_and_rejects(self):
        code = wm.encode_join("https://h:1", "tok", "")
        self.assertEqual(wm.decode_join(code[:20] + "\n " + code[20:])["token"], "tok")
        for bad in ("", "x", "webmux-join:!!", wm.encode_join("http://h", "t", ""),
                    wm.encode_join("https://h/path", "t", ""), wm.encode_join("https://h", "", ""),
                    wm.encode_join("https://h", "t", "not a cert")):
            self.assertIsNone(wm.decode_join(bad), bad)

    def test_the_hub_cannot_ask_for_anything_else(self):
        self.assertEqual(sorted(wm._AGENT_OPS), ["browser_here", "close", "conversations", "create",
                         "create_project", "progress", "send", "sync", "terminal", "upload"])
        ws = mock.Mock(closed=False, send_json=mock.AsyncMock())
        run(wm._agent_answer(ws, None, None, "", {"op": "settings", "id": "1"}))
        self.assertFalse(ws.send_json.call_args[0][0]["data"]["ok"])

    def test_browser_here_from_real_sockets(self):
        """Our own connection proves ports survive; another process's is a browser."""
        srv = socket.create_server(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        own = socket.create_connection(("127.0.0.1", port))
        child = subprocess.Popen(
            [sys.executable, "-c", "import socket,sys;s=socket.create_connection(('127.0.0.1',%d));"
             "print(s.getsockname()[1],flush=True);sys.stdin.read()" % port],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        try:
            theirs, mine = int(child.stdout.readline()), own.getsockname()[1]

            def ask(p, o):
                r = run(wm._op_browser_here(None, None, "https://h:%d" % port,
                                            {"port": p, "own": o}))
                return r["known"], r["here"]
            self.assertEqual(ask(theirs, mine), (True, True))
            self.assertEqual(ask(1, mine), (True, False))
            self.assertEqual(ask(mine, mine), (True, False))
            self.assertEqual(ask(theirs, 1), (False, True))
        finally:
            child.communicate()
            own.close()
            srv.close()

    def test_a_project_the_machine_does_not_have(self):
        res = run(wm._op_create(None, None, "", {"project": "/etc", "fresh": True}))
        self.assertFalse(res["ok"])

    def test_tls_is_always_verified(self):
        src = inspect.getsource(wm._agent_connect)
        self.assertIn("create_default_context", src)
        self.assertNotRegex(src, "CERT_NONE|check_hostname|ssl=False")

    def test_remote_forms_are_one_project(self):
        for u in ("git@github.com:Leo/x.git", "https://github.com/Leo/x/",
                  "https://user:tok@github.com/Leo/x.git", "ssh://git@github.com:22/Leo/x"):
            self.assertEqual(wm.normalize_remote(u), "github.com/Leo/x")
        self.assertEqual(wm.normalize_remote("garbage"), "")


class TestSendMessage(HubCase):
    """A fake tmux: Enter makes the session busy, and `status` is what Claude reports."""

    def setUp(self):
        super().setUp()
        self.rows = {"s": {"name": "s", "claude_pid": 1, "claude_status": "idle"}}
        self.keys, self.pasted, self.typing, self.starts = [], [], False, True

        def send_keys(name, *k):
            self.keys.append(k)
            if k == ("Enter",) and self.starts:
                self.rows[name]["claude_status"] = "busy"

        def tmux(cmd, **kw):
            if cmd[1] == "load-buffer":
                self.pasted.append(kw["input"])
            return mock.Mock(stdout="")
        for p in (mock.patch.object(wm, "MAIL_FILE", self.dir / "mail.json"),
                  mock.patch.object(wm, "_mail_lock", None),
                  mock.patch.dict(wm._mail_times, clear=True),
                  mock.patch.dict(wm._agent_status, device="mini", out=None),
                  mock.patch.object(wm, "get_tmux_sessions",
                                    side_effect=lambda: [dict(r) for r in self.rows.values()]),
                  mock.patch.object(wm, "_send_keys", side_effect=send_keys),
                  mock.patch.object(wm, "leave_copy_mode"),
                  mock.patch.object(wm, "_someone_typing", side_effect=lambda n: self.typing),
                  mock.patch.object(wm.subprocess, "run", side_effect=tmux),
                  mock.patch.object(wm.asyncio, "sleep", mock.AsyncMock())):
            p.start()
            self.addCleanup(p.stop)

    def on_loop(self, coro):
        wm._mail_lock = None        # each run() here is a new event loop
        return run(coro)

    def send(self, text="hi", sender="air/x", **kw):
        return self.on_loop(wm.deliver_message("s", text, sender, **kw))

    def step(self, reply=None):
        """One pass of the mail loop -> what was sent to other sessions."""
        with mock.patch.object(wm, "_post_message", mock.AsyncMock(
                return_value=reply or {"ok": True})) as post:
            self.on_loop(wm._mail_step())
        return [(c[0][0], c[0][1], c[0][2]) for c in post.call_args_list]

    def status(self, value):
        self.rows["s"]["claude_status"] = value

    def test_links(self):
        for raw, want in (
                ("https://h.example:9487/#air-13%2Fwebmux", ("https://h.example:9487", "air-13", "webmux")),
                ("http://localhost:3033/#webmux", ("", "", "webmux")),
                ("air-13/webmux", ("", "air-13", "webmux")), ("webmux", ("", "", "webmux")),
                ("https://h.example:9487/#webmux", ("", "", "")),
                ("https://h.example:9487/", ("", "", "")), ("https://h:bad/#a%2Fb", ("", "", "")),
                ("-t", ("", "", "")), ("a/b/c", ("", "", "")), ("", ("", "", ""))):
            self.assertEqual(wm.parse_session_link(raw), want, raw)

    def test_typed_like_a_person_would_and_waits_otherwise(self):
        for status in ("idle", "shell"):
            self.status(status)
            self.assertEqual(self.send(), {"ok": True, "started": True})
            self.assertEqual(self.keys[-1], ("Enter",))
        self.assertTrue(self.send()["working"])
        self.keys.clear()
        self.status("waiting")
        self.assertTrue(self.send()["queued"])
        self.step()
        self.status("idle")
        self.typing = True
        self.step()
        self.assertEqual(self.keys, [])

    def test_refused_when_there_is_no_claude(self):
        self.rows["s"]["claude_pid"] = None
        self.assertFalse(self.send()["ok"])
        self.rows.clear()
        self.assertFalse(self.send()["ok"])
        self.assertEqual(self.keys, [])

    def test_no_enter_when_a_question_comes_up_after_the_paste(self):
        def ask(*a):
            self.status("waiting")
        self.status("busy")
        with mock.patch.object(wm.asyncio, "sleep", mock.AsyncMock(side_effect=ask)):
            self.assertTrue(self.send(notify=True)["queued"])
        self.assertNotIn(("Enter",), self.keys)
        self.status("busy")
        with mock.patch.object(wm.asyncio, "sleep", mock.AsyncMock(side_effect=ask)):
            self.step()
        self.assertNotIn(("Enter",), self.keys)
        self.status("busy")
        self.step()
        self.assertEqual(self.keys.count(("Enter",)), 1)
        self.assertEqual(wm._mail()["queue"], [])

    def test_no_enter_at_a_start_up_question(self):
        self.status("")             # "Trust this folder?": no state yet, and Enter is No
        self.assertIn("not started", self.send()["why"])
        self.assertEqual(self.keys, [])

    def test_queue_keeps_order_and_types_once(self):
        self.status("waiting")
        self.send("one")
        self.send("two")
        self.status("idle")
        self.assertEqual(self.send("three")["why"], "other messages are waiting")
        self.assertEqual(wm.MAIL_FILE.stat().st_mode & 0o777, 0o600)
        for n in (1, 2, 3, 3):
            self.status("idle")
            self.step()
            self.assertEqual(len(self.pasted), n)
        self.assertEqual([p.split()[-1] for p in self.pasted], ["one", "two", "three"])

    def test_a_message_that_waited_too_long_is_reported(self):
        self.status("waiting")
        self.send()
        with mock.patch.object(wm, "MAIL_KEEP", -1):
            (to, frm, said), = self.step()
        self.assertEqual((to, frm), ("air/x", "mini/s"))
        self.assertIn("never delivered", said)
        self.assertEqual(self.pasted, [])

    def test_notify_when_done(self):
        self.send(notify=True)
        self.assertEqual(self.step(), [])
        self.status("waiting")
        self.assertIn("ask the user", self.step()[0][2])
        self.assertEqual(self.step(), [], "asked twice")
        self.status("idle")
        self.assertEqual(self.step(), [], "idle for a moment is not done")
        self.assertIn("finished", self.step()[0][2])
        self.assertEqual(self.step(), [])

    def test_a_reply_replaces_the_notice(self):
        self.send(notify=True)
        r = self.req("POST", "/api/send", peer="127.0.0.1")
        r.json = mock.AsyncMock(return_value={"to": "air/x", "from": "s", "text": "done"})
        with mock.patch.object(wm, "_post_message", mock.AsyncMock(return_value={"ok": True})):
            self.on_loop(wm.api_send(r))
        self.status("idle")
        self.assertEqual(self.step(), [])

    def test_a_notice_waits_for_a_sleeping_machine(self):
        self.send(notify=True)
        self.status("idle")
        self.step()
        self.assertEqual(len(self.step({"ok": False, "error": "that device is offline"})), 1)
        self.assertEqual(self.step(), [], "tried again at once")
        later = time.time() + 61
        with mock.patch.object(wm.time, "time", return_value=later):
            self.assertEqual(len(self.step()), 1)
            self.assertEqual(self.step(), [])

    def test_a_notice_is_given_up_after_the_limit(self):
        self.send(notify=True)
        self.status("idle")
        offline = {"ok": False, "error": "that device is offline"}
        self.step()
        self.step(offline)
        with mock.patch.object(wm.time, "time", return_value=time.time() + wm.MAIL_KEEP + 61), \
                mock.patch("sys.stderr"):
            self.assertEqual(len(self.step(offline)), 1)
        self.assertEqual(wm._mail()["out"], [])

    def test_two_claudes_cannot_go_on_for_ever(self):
        for _ in range(wm.MAIL_PER_HOUR):
            self.status("idle")
            self.assertTrue(self.send()["ok"])
        self.assertIn("limit", self.send()["error"])
        self.assertTrue(self.send(sender="air/other")["ok"])

    def test_not_to_itself(self):
        self.assertFalse(self.send(sender="mini/s")["ok"])

    def test_text_cannot_leave_the_paste(self):
        self.send("a\x1b[201~\r!rm\x03\x9b\n\tb")
        typed, = self.pasted
        self.assertTrue(typed.startswith("[webmux] Message from the Claude session air/x,"))
        self.assertIn("webmux send air/x <file>", typed)
        self.assertTrue(typed.endswith("a[201~\n!rm\n\tb"), repr(typed))
        self.status("idle")
        self.send("done", notice=True)
        self.assertNotIn("webmux send", self.pasted[-1])

    def test_not_started_is_not_reported_as_started(self):
        self.starts = False
        self.assertEqual(self.send(), {"ok": True, "started": False})

    def test_empty_and_too_long(self):
        for text in ("", " \n", "\x1b", "x" * (wm.SEND_MAX + 1)):
            self.assertFalse(self.send(text)["ok"])

    def test_receiving_can_be_turned_off(self):
        with mock.patch.object(wm, "RECEIVE", False):
            self.assertFalse(run(wm._op_send(None, None, "", {"session": "s", "text": "x"}))["ok"])
        self.assertEqual(self.keys, [])

    def test_the_list_has_states_but_no_content(self):
        did, _ = hub.add_device("Air")
        hub._device(did).state = {"sessions": [{
            "name": "p", "project": "github.com/L/p", "status": "active", "claude_name": "t",
            "claude_status": "idle", "branch": "main", "conv_id": "secret"}]}
        got = json.loads(run(hub.hub_agent_sessions(self.req("GET", "/agent/sessions"))).body)
        self.assertEqual(got["sessions"], [{
            "name": "air/p", "title": "t", "online": False, "claude": True, "status": "idle",
            "project": "github.com/L/p", "branch": "main"}])

    def relay(self, body, reply):
        did, _ = hub.add_device("Air")
        dev = hub._device(did)
        dev.ask = mock.AsyncMock(return_value=reply)
        r = self.req("POST", "/agent/send")
        r["device"] = "mini"
        r.json = mock.AsyncMock(return_value=body)
        return json.loads(run(hub.hub_agent_send(r)).body), dev.ask

    def test_the_hub_names_the_sending_machine(self):
        res, ask = self.relay({"to": "air/s", "from": "x", "text": "t", "device": "fake"}, {"ok": True})
        self.assertTrue(res["ok"])
        self.assertEqual(ask.call_args[1]["sender"], "mini/x")

    def test_an_older_machine_is_named_as_the_reason(self):
        res, _ = self.relay({"to": "air/s"}, {"ok": False, "error": "unknown operation"})
        self.assertIn("update it", res["error"])
        res, ask = self.relay({"to": "ghost/s"}, {"ok": True})
        self.assertFalse(res["ok"])
        ask.assert_not_called()

    def test_a_machine_that_falls_asleep_is_reported_once(self):
        for answered, awake, want in ((False, False, 1), (True, False, 0), (False, True, 0)):
            hub._devices.clear()
            hub._awaited.clear()
            wm._write_private_json(hub.DEVICES_FILE, {})
            for name in ("Air", "Mini"):
                hub._device(hub.add_device(name)[0]).ask = mock.AsyncMock(return_value={"ok": True})

            def post(me, body):
                r = self.req("POST", "/agent/send")
                r["device"] = me
                r.json = mock.AsyncMock(return_value=body)
                run(hub.hub_agent_send(r))
            post("mini", {"to": "air/s", "from": "m", "text": "t", "notify": True})
            if answered:
                post("air", {"to": "mini/m", "from": "s", "text": "done"})
            hub._device("air").ws = mock.Mock(closed=False) if awake else None
            told = hub._device("mini").ask
            told.reset_mock()
            run(hub._tell_offline(hub._device("air")))
            run(hub._tell_offline(hub._device("air")))
            self.assertEqual(told.call_count, want)
            if want:
                self.assertEqual((told.call_args[1]["session"], told.call_args[1]["sender"]),
                                 ("m", "air/s"))
                self.assertTrue(told.call_args[1]["notice"])

    def test_our_token_goes_only_to_our_hub(self):
        wm._write_private_json(wm.HUB_FILE, {"url": "https://h.example:9487"})
        out = mock.Mock(closed=False)
        r = self.req("POST", "/api/send", peer="127.0.0.1")
        r.json = mock.AsyncMock(return_value={"to": "https://evil.example:9487/#air%2Fs", "text": "x"})
        with mock.patch.dict(wm._agent_status, out=out, device="mini"):
            self.assertFalse(json.loads(self.on_loop(wm.api_send(r)).body)["ok"])
        out.request.assert_not_called()

    def test_send_is_refused_to_a_remote_page(self):
        self.assertIn("/api/send", wm._LOCAL_ONLY_PATHS)
        self.assertIn("/api/peers", wm._LOCAL_ONLY_PATHS)


class TestCloseSession(unittest.TestCase):
    def close(self, session, force=False, alive=False):
        keys = []
        with mock.patch.object(wm, "get_tmux_sessions", return_value=[session]), \
                mock.patch.object(wm, "_send_keys", side_effect=lambda *a: keys.append(a[1:])), \
                mock.patch.object(wm, "_pid_alive", return_value=alive), \
                mock.patch.object(wm, "RESTART_EXIT_TIMEOUT", 0.1), \
                mock.patch.object(wm, "tmux_session_names", return_value=[]):
            return run(wm.close_session("s", force)), keys

    def test_busy_needs_force(self):
        s = {"name": "s", "claude_pid": 1, "claude_status": "busy", "command": "zsh"}
        res, keys = self.close(s)
        self.assertTrue(res["busy"])
        self.assertEqual(keys, [])
        self.assertTrue(self.close(s, force=True)[0]["ok"])

    def test_claude_that_will_not_exit_is_left_alone(self):
        s = {"name": "s", "claude_pid": 1, "claude_status": "idle", "command": "zsh"}
        res, keys = self.close(s, alive=True)
        self.assertFalse(res["ok"])
        self.assertNotIn(("exit", "Enter"), keys)

    def test_another_program_is_not_typed_into(self):
        res, keys = self.close({"name": "s", "claude_pid": None, "command": "vim"})
        self.assertFalse(res["ok"])
        self.assertEqual(keys, [])


class TestAutoSync(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.d = Path(tmp.name).resolve()
        env = {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
               "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
        p = mock.patch.dict(os.environ, env)
        p.start()
        self.addCleanup(p.stop)
        self.git(self.d, "init", "-q", "--bare", "-b", "main", "o.git")
        self.git(self.d, "clone", "-q", "o.git", "a")
        self.a, self.b = self.d / "a", self.d / "b"
        self.git(self.a, "checkout", "-q", "-B", "main")
        self.commit(self.a, "one")
        self.git(self.a, "push", "-q", "-u", "origin", "main")
        self.git(self.d, "clone", "-q", "o.git", "b")

    def git(self, cwd, *a):
        return subprocess.run(["git", "-C", str(cwd), *a], check=True, capture_output=True,
                              text=True).stdout.strip()

    def commit(self, repo, name):
        (repo / name).write_text(name)
        self.git(repo, "add", name)
        self.git(repo, "commit", "-q", "-m", name)

    def test_push_then_update_the_other_machine(self):
        self.commit(self.a, "two")
        self.assertEqual(wm.autosync_repo(str(self.a)), "pushed")
        self.assertEqual(wm.autosync_repo(str(self.b)), "updated")
        self.assertTrue((self.b / "two").exists())
        self.assertEqual(wm.autosync_repo(str(self.b)), "current")

    def test_uncommitted_work_is_not_touched(self):
        self.commit(self.a, "two")
        wm.autosync_repo(str(self.a))
        (self.b / "one").write_text("mine")
        head = self.git(self.b, "rev-parse", "HEAD")
        self.assertEqual(wm.autosync_repo(str(self.b)), "dirty")
        self.assertEqual(((self.b / "one").read_text(), self.git(self.b, "rev-parse", "HEAD")),
                         ("mine", head))

    def test_diverged_busy_and_no_upstream_do_nothing(self):
        self.commit(self.a, "two")
        self.assertEqual(wm.autosync_repo(str(self.a), [str(self.a / "sub")]), "busy")
        wm.autosync_repo(str(self.a))
        self.commit(self.b, "three")
        head = self.git(self.b, "rev-parse", "HEAD")
        self.assertEqual(wm.autosync_repo(str(self.b)), "diverged")
        self.assertEqual(self.git(self.b, "rev-parse", "HEAD"), head)
        self.git(self.b, "checkout", "-q", "-b", "local-only")
        self.assertEqual(wm.autosync_repo(str(self.b)), "no upstream")

    def test_never_anything_stronger_than_a_fast_forward(self):
        src = inspect.getsource(wm.autosync_repo)
        self.assertNotRegex(src, r'"(commit|stash|rebase|reset|--force|-f)"')

    def test_off_by_default(self):
        self.assertIn('os.environ.get("WEBMUX_AUTOSYNC", "").lower() in', Path(wm.__file__).read_text())


if __name__ == "__main__":
    unittest.main()
