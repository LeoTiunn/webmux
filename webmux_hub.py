#!/usr/bin/env python3
"""webmux hub — one page for every machine that runs webmux. Runs on the NAS.

  browser / phone / app ──HTTPS──> hub <──WebSocket, dialled out by each Mac── webmux ─ tmux

It has no sessions of its own. It serves the webmux page and API, answered by the
machines that joined it. Machines never depend on it: with the hub down, webmux on
each of them works as it always has.

It stores device names and token hashes. What sessions exist is only ever the last
thing each machine reported, held in memory.
"""

import asyncio
import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import sys
import time
from html import escape
from typing import Dict, Optional, Tuple  # noqa: F401  (type comments)

from aiohttp import web

import webmux as wm

DEVICES_FILE = wm.CONFIG_DIR / "devices.json"
# host[:port] this hub is reached at from the internet, or empty for LAN/VPN only.
PUBLIC_HOST = os.environ.get("WEBMUX_HUB_PUBLIC", "").strip()
TOTP_SECRET = os.environ.get("WEBMUX_TOTP_SECRET", "").strip()


# --- Second factor (required when the hub is public) ---

_totp_used = [0]


def totp_code(secret, step):
    # type: (str, int) -> str
    """RFC 6238: SHA-1, 6 digits, 30 seconds, which is what authenticator apps use."""
    import base64
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    h = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)


def check_totp(code, now=None):
    # type: (str, Optional[float]) -> int
    """The matching time step, or 0. A step already used is refused, so a code seen
    over someone's shoulder cannot be replayed."""
    step = int((time.time() if now is None else now) // 30)
    code = re.sub(r"\s", "", code)
    for s in (step, step - 1, step + 1):
        if s > _totp_used[0] and hmac.compare_digest(totp_code(TOTP_SECRET, s).encode(),
                                                     code.encode()):
            return s
    return 0


async def hub_login(request):
    if request.method == "POST" and TOTP_SECRET:
        bad = wm._reject_cross_origin(request)
        if bad is not None:
            return bad
        data = await request.post()
        step = check_totp(str(data.get("code", "")))
        if not step:
            # Same counter and same message as a wrong password: which of the two was
            # wrong is not for the caller to learn.
            ip, now = request.remote, time.time()
            count, last = wm._login_failures.get(ip, (0, 0.0))
            if count < wm._MAX_ATTEMPTS or now - last >= wm._LOCKOUT_SECS:
                wm._login_failures[ip] = (count + 1, now)
                return wm._login_page("Invalid username or password")
        resp = await wm.handle_login(request)
        if resp.status == 302:
            _totp_used[0] = step
        return resp
    return await wm.handle_login(request)


# --- Devices ---

class _Device:
    """A joined machine's live connection and the last state it reported."""

    def __init__(self, did):
        self.id = did
        self.ws = None
        self.seen = 0
        self.peer = ""       # address it dialled from
        self.port = 0        # and the source port, as seen here
        self.state = {}      # type: Dict
        self.replies = {}    # type: Dict[str, asyncio.Future]

    @property
    def online(self):
        return self.ws is not None and not self.ws.closed

    async def ask(self, op, timeout=15, **args):
        if not self.online:
            return {"ok": False, "error": "that device is offline"}
        rid = secrets.token_hex(8)
        fut = self.replies[rid] = asyncio.get_event_loop().create_future()
        try:
            await self.ws.send_json(dict(args, op=op, id=rid))
            return await asyncio.wait_for(fut, timeout)
        except asyncio.TimeoutError:
            return {"ok": False, "error": "that device did not answer"}
        except ConnectionError:
            return {"ok": False, "error": "that device is offline"}
        finally:
            self.replies.pop(rid, None)


_devices = {}        # type: Dict[str, _Device]
_conv_device = {}    # type: Dict[str, str]   # conversation id -> device id
_here_cache = {}     # type: Dict[Tuple[str, int], Tuple[float, Dict]]  # browser -> replies
# Who waits for whom: (device, session) working -> {(device, session) asking: since}.
_awaited = {}        # type: Dict[Tuple[str, str], Dict[Tuple[str, str], float]]
_tasks = set()       # keeps background tasks alive
OFFLINE_GRACE = 60   # a network change or a webmux restart is back well before this
_dialbacks = {}      # type: Dict[str, Tuple[str, asyncio.Future]]  # one-time id -> waiter


def _device_registry():
    # type: () -> Dict
    return wm._read_json(DEVICES_FILE, {})


def add_device(name):
    # type: (str) -> Tuple[str, str]
    reg = _device_registry()
    base = wm.clean_name(name, fallback="device").lower()
    did, n = base, 2
    while did in reg:
        did, n = "%s-%d" % (base, n), n + 1
    token = secrets.token_urlsafe(32)
    reg[did] = {"name": name.strip()[:40] or did, "added": int(time.time()),
                "token": hashlib.sha256(token.encode()).hexdigest()}
    wm._write_private_json(DEVICES_FILE, reg)
    return did, token


def device_for_token(header):
    # type: (Optional[str]) -> Optional[str]
    if not (header or "").startswith("Bearer "):
        return None
    h = hashlib.sha256(header[7:].encode()).hexdigest()
    found = None
    for did, d in _device_registry().items():
        if hmac.compare_digest(h, str(d.get("token", ""))):
            found = did
    return found


def _device(did):
    if did not in _devices:
        _devices[did] = _Device(did)
    return _devices[did]


def _split_session(raw):
    """`<device>/<tmux session>` → (joined device or None, tmux name)."""
    did, _, name = (raw or "").partition("/")
    return (_device(did) if did in _device_registry() else None), name


@web.middleware
async def _hub_gate(request, handler):
    """/agent/* is for joined machines, by token. Everything else is the normal
    sign-in gate, so a device token opens no page and a login opens no agent route."""
    if not request.path.startswith("/agent/"):
        return await wm._remote_gate(request, handler)
    if not wm._peer_allowed(request.remote):
        return web.Response(status=403, text="forbidden")
    did = device_for_token(request.headers.get("Authorization"))
    if did is None:
        return web.json_response({"error": "unauthorized"}, status=401)
    request["device"] = did
    return await handler(request)


async def hub_agent_ws(request):
    ws = web.WebSocketResponse(heartbeat=20, max_msg_size=wm._AGENT_MAX_MSG)
    await ws.prepare(request)
    dev = _device(request["device"])
    old, dev.ws = dev.ws, ws
    if old is not None and not old.closed:
        await old.close()
    dev.seen = int(time.time())
    dev.peer, dev.port = request.remote or "", _peer_port(request)
    await ws.send_json({"t": "hello", "device": dev.id})
    try:
        async for msg in ws:
            dev.seen = int(time.time())
            if msg.type != web.WSMsgType.TEXT:
                break
            m = json.loads(msg.data)
            if m.get("t") == "state":
                dev.state = m
            elif m.get("t") == "reply":
                fut = dev.replies.get(m.get("id"))
                if fut and not fut.done():
                    fut.set_result(m.get("data"))
    finally:
        if dev.ws is ws:
            dev.ws = None
            dev.seen = int(time.time())
            for fut in dev.replies.values():
                if not fut.done():
                    fut.set_result({"ok": False, "error": "that device went offline"})
            task = asyncio.ensure_future(_tell_offline(dev))
            _tasks.add(task)
            task.add_done_callback(_tasks.discard)
    return ws


async def _dial_back(dev, op, timeout, **args):
    """Ask a machine to open a connection to us, and wait for it to arrive."""
    rid = secrets.token_urlsafe(24)
    fut = asyncio.get_event_loop().create_future()
    _dialbacks[rid] = (dev.id, fut)
    asked = asyncio.ensure_future(dev.ask(op, rid=rid, timeout=timeout, **args))
    try:
        await asyncio.wait([asked, fut], timeout=10, return_when=asyncio.FIRST_COMPLETED)
        return (fut.result() if fut.done() else None), asked
    finally:
        _dialbacks.pop(rid, None)


def _claim_dialback(request):
    """One use, and only by the machine that was asked."""
    did, fut = _dialbacks.get(request.query.get("id", ""), (None, None))
    if did != request["device"] or fut.done():
        return None
    return fut


async def hub_agent_terminal(request):
    fut = _claim_dialback(request)
    if fut is None:
        return web.Response(status=404)
    ws = web.WebSocketResponse(heartbeat=20, max_msg_size=0)
    await ws.prepare(request)
    if fut.done():
        await ws.close()
        return ws
    done = asyncio.Event()
    fut.set_result((ws, done))
    await done.wait()
    return ws


async def hub_terminal_ws(request):
    bad = wm._reject_cross_origin(request)
    if bad is not None:
        return bad
    ws = web.WebSocketResponse(heartbeat=30)
    await ws.prepare(request)
    if await _page_is_old(request, ws):
        return ws
    dev, name = _split_session(request.query.get("session", ""))
    try:
        cols = max(2, min(500, int(request.query.get("cols", "80"))))
        rows = max(1, min(300, int(request.query.get("rows", "24"))))
    except ValueError:
        cols, rows = 80, 24
    if dev is None or not name or not dev.online:
        await ws.close(code=4004, message=b"device offline")
        return ws
    got, asked = await _dial_back(dev, "terminal", None, session=name, cols=cols, rows=rows)
    try:
        if got is None:
            await ws.close(code=4004, message=b"device did not answer")
            return ws
        up, done = got
        try:
            await wm._pump(ws, up)
        finally:
            done.set()
    finally:
        asked.cancel()
    return ws


async def _tell_offline(dev):
    """A machine that took a request went to sleep: tell the sessions that wait for it.
    It cannot tell them itself."""
    await asyncio.sleep(OFFLINE_GRACE)
    if dev.online:
        return
    for (did, name) in [k for k in _awaited if k[0] == dev.id]:
        for (asker, session), since in _awaited.pop((did, name)).items():
            if time.time() - since < wm.MAIL_KEEP:
                await _device(asker).ask(
                    "send", timeout=30, session=session, sender="%s/%s" % (did, name), notice=True,
                    text="Its Mac went offline (asleep?) before it answered. It can only go on "
                         "when that Mac is awake again.")


async def hub_agent_send(request):
    """One machine's message for a session on another. Not stored here."""
    bad = wm._reject_cross_origin(request)
    if bad is not None:
        return bad
    b = await request.json()
    dev, name = _split_session(b.get("to"))
    if dev is None or not name:
        return web.json_response({"ok": False, "error": "no such device on the hub"})
    sender = "%s/%s" % (request["device"], b.get("from") or "unknown")
    res = await dev.ask("send", timeout=30, session=name, sender=sender, text=b.get("text"),
                        notify=bool(b.get("notify")), notice=bool(b.get("notice")))
    me, them = (request["device"], b.get("from") or ""), (dev.id, name)
    if res.get("ok"):
        _awaited.get(me, {}).pop(them, None)        # this is the answer they waited for
        if b.get("notify"):
            _awaited.setdefault(them, {})[me] = time.time()
    if res.get("error") == "unknown operation":
        res = {"ok": False, "error": "webmux on that machine is too old; update it to 2.5.0"}
    return web.json_response(res)


async def hub_agent_sessions(request):
    """Where a machine can send a message: names and states, no terminal content."""
    out = []
    for d in _hub_devices():
        for s in _device(d["id"]).state.get("sessions") or []:
            out.append({"name": d["id"] + "/" + s["name"], "title": s.get("claude_name") or "",
                        "online": d["online"], "claude": s.get("status") == "active",
                        "status": s.get("claude_status") or "", "project": s["project"],
                        "limit_until": s.get("limit_until") or 0,
                        "branch": s.get("branch") or ""})
    return web.json_response({"ok": True, "sessions": out})


async def hub_agent_projects(request):
    """`webmux new`: which projects are on which machine."""
    return web.json_response({"ok": True, "devices": [
        {"id": d["id"], "name": d["name"], "online": d["online"],
         "projects": [{k: p[k] for k in ("org", "name", "key")}
                      for p in _device(d["id"]).state.get("projects") or []]}
        for d in _hub_devices()]})


async def hub_agent_create(request):
    """`webmux new` on one machine opens an empty session on another."""
    bad = wm._reject_cross_origin(request)
    if bad is not None:
        return bad
    b = await request.json()
    if b.get("device") not in _device_registry():
        return web.json_response({"ok": False, "error": "no such device on the hub"})
    dev = _device(b["device"])
    return _qualified(dev, await dev.ask(
        "create", timeout=30, project=b.get("project") or "", fresh=True,
        branch=b.get("branch"), label=b.get("label"), by=request["device"]))


async def hub_agent_upload(request):
    """The machine collects the browser's upload; the body is never stored here."""
    fut = _claim_dialback(request)
    if fut is None:
        return web.Response(status=404)
    src = asyncio.get_event_loop().create_future()
    fut.set_result(src)
    browser = await src
    resp = web.StreamResponse(headers={"Content-Type": browser.headers["Content-Type"]})
    await resp.prepare(request)
    async for chunk in browser.content.iter_chunked(65536):
        await resp.write(chunk)
    await resp.write_eof()
    return resp


async def hub_upload(request):
    bad = wm._reject_cross_origin(request)
    if bad is not None:
        return bad
    dev = _device(request.query.get("device", "")) \
        if request.query.get("device") in _device_registry() else None
    if dev is None or not (request.content_type or "").startswith("multipart/"):
        return web.json_response({"ok": False, "error": "unknown device"}, status=400)
    src, asked = await _dial_back(dev, "upload", 600)
    if src is None:
        res = asked.result() if asked.done() else {"ok": False, "error": "device did not answer"}
        asked.cancel()
        return web.json_response(res, status=502)
    src.set_result(request)
    return web.json_response(await asked)


def _hub_devices():
    return [{"id": did, "name": d.get("name", did), "online": _device(did).online,
             "last_seen": _device(did).seen, "version": _device(did).state.get("version", "")}
            for did, d in sorted(_device_registry().items())]


def _peer_port(request):
    peer = request.transport.get_extra_info("peername") if request.transport else None
    return peer[1] if peer else 0


async def _ask_browser_here(request, dids):
    """Ask machines at this browser's address whether its connection is theirs.
    Remembered briefly: the page polls, and each answer runs lsof."""
    key, now = (request.remote or "", _peer_port(request)), time.monotonic()
    for k in [k for k, v in _here_cache.items() if v[0] < now]:
        del _here_cache[k]
    known = _here_cache.setdefault(key, (now + 30, {}))[1]
    ask = [i for i in dids if i not in known]
    for did, r in zip(ask, await asyncio.gather(*[
            _device(i).ask("browser_here", timeout=2, port=key[1], own=_device(i).port)
            for i in ask])):
        known[did] = r if isinstance(r, dict) and r.get("ok") and r.get("known") else {}
    return known


async def hub_devices(request):
    """`local`: this browser is on that machine. Machines at the browser's address
    (several, behind NAT) are asked if the connection is theirs: `local_sure`. One that
    can't tell (older webmux, or a proxy or NAT that rewrites ports) counts as local
    only when it is alone at that address."""
    devs = _hub_devices()
    here = [d["id"] for d in devs if d["online"] and _device(d["id"]).peer == request.remote]
    replies = await _ask_browser_here(request, here)
    sure = [i for i in here if replies[i].get("here")]
    guess = here if len(here) == 1 and not replies[here[0]] else []
    for d in devs:
        d["local_sure"] = sure == [d["id"]]
        d["local"] = d["local_sure"] or guess == [d["id"]]
    return web.json_response(devs)


async def hub_sessions(request):
    out = []
    for d in _hub_devices():
        for s in _device(d["id"]).state.get("sessions") or []:
            row = {k: v for k, v in s.items() if k != "project"}
            row.update(name=d["id"] + "/" + s["name"], cwd=s["project"], device=d["id"],
                       device_name=d["name"], online=d["online"], last_seen=d["last_seen"])
            out.append(row)
    return web.json_response(out)


async def hub_projects(request):
    out = []
    for d in _hub_devices():
        if d["online"]:
            for p in _device(d["id"]).state.get("projects") or []:
                out.append({"org": p["org"], "name": p["name"], "path": p["key"],
                            "device": d["id"], "device_name": d["name"]})
    out.sort(key=lambda p: (p["name"].lower(), p["device"]))
    return web.json_response(out)


def _devices_with(key):
    """(device, name) for online machines that have this project."""
    return [(_device(d["id"]), d["name"]) for d in _hub_devices() if d["online"] and any(
        x.get(f) == key for part, f in (("projects", "key"), ("sessions", "project"))
        for x in _device(d["id"]).state.get(part) or [])]


async def hub_conversations(request):
    key = request.query.get("cwd", "")
    devs = _devices_with(key)
    out = []
    for (dev, name), res in zip(devs, await asyncio.gather(
            *[dev.ask("conversations", project=key) for dev, _ in devs])):
        for c in (res or {}).get("items") or []:
            _conv_device[c["id"]] = dev.id
            out.append(dict(c, device=dev.id, device_name=name))
    out.sort(key=lambda c: c.get("mtime") or 0, reverse=True)
    return web.json_response(out)


async def hub_progress(request):
    """Machines can hold different versions; show the most recent one."""
    key = request.query.get("cwd", "")
    devs = _devices_with(key)
    best = {"ok": True, "text": "", "updated": 0}
    for (_, name), res in zip(devs, await asyncio.gather(
            *[dev.ask("progress", project=key) for dev, _ in devs])):
        if res and res.get("text") and res.get("updated", 0) > best["updated"]:
            best = dict(res, device_name=name)
    return web.json_response(best)


def _qualified(dev, res):
    if res.get("ok") and res.get("name"):
        res = dict(res, name=dev.id + "/" + res["name"])
    return web.json_response(res)


async def hub_create_session(request):
    bad = wm._reject_cross_origin(request)
    if bad is not None:
        return bad
    b = await request.json()
    # A conversation lives on one machine, so resuming it decides the device.
    did = _conv_device.get(b.get("resume_id")) if b.get("resume_id") else b.get("device")
    if did not in _device_registry():
        return web.json_response({"ok": False, "error": "choose a device"}, status=400)
    dev = _device(did)
    return _qualified(dev, await dev.ask(
        "create", timeout=30, project=b.get("directory") or "", resume_id=b.get("resume_id"),
        fresh=bool(b.get("fresh")), branch=b.get("branch"), label=b.get("claude_name")))


async def hub_create_project(request):
    bad = wm._reject_cross_origin(request)
    if bad is not None:
        return bad
    b = await request.json()
    if b.get("device") not in _device_registry():
        return web.json_response({"ok": False, "error": "choose a device"}, status=400)
    return web.json_response(await _device(b["device"]).ask("create_project", name=b.get("name")))


async def hub_close_session(request):
    bad = wm._reject_cross_origin(request)
    if bad is not None:
        return bad
    b = await request.json()
    dev, name = _split_session(b.get("session"))
    if dev is None:
        return web.json_response({"ok": False, "error": "unknown device"}, status=400)
    return web.json_response(await dev.ask("close", timeout=40, session=name,
                                           force=bool(b.get("force"))))


async def hub_sync_session(request):
    bad = wm._reject_cross_origin(request)
    if bad is not None:
        return bad
    dev, name = _split_session((await request.json()).get("session"))
    if dev is None:
        return web.json_response({"ok": False, "error": "unknown device"}, status=400)
    return web.json_response(await dev.ask("sync", session=name))


PAGE_ID = hashlib.sha256(wm.HTML.encode()).hexdigest()[:10]
OLD_PAGE = ("\x1b[2J\x1b[H\r\n webmux 已更新，請重新整理這個頁面。\r\n"
            " 從主畫面開的：完全關掉再打開。\r\n\r\n webmux was updated: reload this page.\r\n")


async def hub_html(request):
    page = wm.HTML.replace("var HUB = false;", "var HUB = true;", 1)
    return web.Response(text=page.replace("var PAGE_ID = '';", "var PAGE_ID = '%s';" % PAGE_ID, 1),
                        content_type="text/html", headers={"Cache-Control": "no-store"})


async def _page_is_old(request, ws):
    """An open page only reconnects after a deploy, so it would run old code for days.
    Pages that know their build reload themselves. An iPhone page from before that
    gets a notice instead of a session. Other clients (ClaudeRemote) send no build."""
    page = request.query.get("page", "")
    iphone = "iPhone" in request.headers.get("User-Agent", "")
    print("terminal: page=%s iphone=%s" % (re.sub(r"[^0-9a-f]", "", page)[:10] or "none", iphone), flush=True)
    if page and page != PAGE_ID:
        await ws.send_str('{"type":"stale"}')
    elif not page and iphone:
        await ws.send_str(OLD_PAGE)
    else:
        return False
    async for msg in ws:
        if msg.type == web.WSMsgType.TEXT and '"ping"' in msg.data:
            await ws.send_str('{"type":"pong"}')
    return True


def _devices_html(joined=None):
    rows = "".join(
        '<div class="row"><span class="dot%s"></span><b>%s</b><span class="sub">%s</span>'
        '<form method="POST" action="/devices/remove" onsubmit="return confirm(\'Remove this device?\')">'
        '<input type="hidden" name="id" value="%s"><button class="ghost">Remove</button></form></div>'
        % (" on" if d["online"] else "", escape(d["name"]),
           "online · v" + escape(d["version"]) if d["online"] else
           ("last seen " + time.strftime("%Y-%m-%d %H:%M", time.localtime(d["last_seen"]))
            if d["last_seen"] else "not connected yet"), escape(d["id"]))
        for d in _hub_devices()) or '<p class="sub">No devices yet.</p>'
    code = "" if joined is None else (
        '<div class="card"><p>On that Mac open <b>http://localhost:3033/settings</b>, paste this '
        'under <b>Hub</b> and press Join. It is shown once.</p>'
        '<textarea readonly onclick="this.select()">%s</textarea></div>' % escape(joined))
    return DEVICES_HTML.replace("<!--ROWS-->", rows).replace("<!--CODE-->", code)


def machine_ca():
    # type: () -> str
    """The local CA as machines should trust it: same key and name as ca.crt, without
    the name constraint. Apple's own Python links LibreSSL, which rejects any chain
    with an IP constraint outright. The constraint protects a phone, which trusts the
    CA for everything; a machine trusts it for its one connection to this hub, so it
    loses nothing. Never served at /ca.crt."""
    r = wm._openssl("req", "-x509", "-sha256", "-key", str(wm.CA_DIR / "ca.key"),
                    "-days", "3650", "-subj", wm._ca_subject(),
                    "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                    "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                    "-addext", "subjectKeyIdentifier=hash")
    if r.returncode != 0:
        raise web.HTTPInternalServerError(text="could not issue the join certificate")
    return r.stdout


async def hub_devices_page(request):
    if request.method == "POST":
        bad = wm._reject_cross_origin(request)
        if bad is not None:
            return bad
        name = str((await request.post()).get("name", "")).strip()
        if name:
            _, token = add_device(name)
            # With a public certificate the machine uses its own trust store.
            ca = await wm._in_thread(machine_ca) if wm.cert_is_managed() else ""
            join = wm.encode_join("https://" + request.host, token, ca)
            return web.Response(text=_devices_html(join), content_type="text/html",
                                headers={"Cache-Control": "no-store"})
    return web.Response(text=_devices_html(), content_type="text/html")


async def hub_remove_device(request):
    bad = wm._reject_cross_origin(request)
    if bad is not None:
        return bad
    did = str((await request.post()).get("id", ""))
    reg = _device_registry()
    if reg.pop(did, None) is not None:
        wm._write_private_json(DEVICES_FILE, reg)
        dev = _devices.pop(did, None)
        if dev and dev.online:
            await dev.ws.close()
    return web.Response(status=303, headers={"Location": "/devices"})


DEVICES_HTML = """<!DOCTYPE html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>webmux — devices</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Outfit:wght@400;500;600&display=swap" rel="stylesheet">
<style>
body { font: 15px/1.5 'Outfit', sans-serif; background: #09090b; color: #e4e4ed;
  max-width: 520px; margin: 0 auto; padding: 32px 16px; }
a { color: #e8a849; text-decoration: none; } h1 { font-size: 20px; }
.card, .row { background: #0f0f13; border: 1px solid #1e1e28; border-radius: 12px;
  padding: 12px 16px; margin: 10px 0; }
.row { display: flex; align-items: center; gap: 10px; } .row form { margin-left: auto; }
.sub { color: #8a8aa0; font-size: 13px; }
.dot { width: 8px; height: 8px; border-radius: 50%; background: #55556a; } .dot.on { background: #5ec269; }
input, textarea { background: #14141a; color: #e4e4ed; border: 1px solid #2a2a38; border-radius: 8px;
  padding: 10px; font-family: inherit; font-size: 16px; box-sizing: border-box; }
textarea { width: 100%; height: 110px; font: 12px ui-monospace, monospace; }
button { background: #e8a849; color: #09090b; border: 0; border-radius: 8px; padding: 10px 16px;
  font: inherit; font-weight: 600; cursor: pointer; } button.ghost { background: none; color: #e05555; padding: 6px; }
.add { display: flex; gap: 8px; } .add input { flex: 1; min-width: 0; }
</style></head><body><a href="/">&#8592; Sessions</a><h1>Devices</h1>
<!--ROWS--><!--CODE-->
<form class="add" method="POST" action="/devices">
<input name="name" placeholder="Device name, e.g. Air 13" maxlength="40" required>
<button>Add device</button></form>
</body></html>"""


def _build_hub_app():
    app = web.Application(client_max_size=1024 * 1024, middlewares=[_hub_gate])
    app.router.add_get("/agent/ws", hub_agent_ws)
    app.router.add_get("/agent/terminal", hub_agent_terminal)
    app.router.add_get("/agent/upload", hub_agent_upload)
    app.router.add_post("/agent/send", hub_agent_send)
    app.router.add_get("/agent/sessions", hub_agent_sessions)
    app.router.add_get("/agent/projects", hub_agent_projects)
    app.router.add_post("/agent/create", hub_agent_create)
    app.router.add_get("/ws/terminal", hub_terminal_ws)
    app.router.add_get("/api/devices", hub_devices)
    app.router.add_get("/api/sessions", hub_sessions)
    app.router.add_get("/api/projects", hub_projects)
    app.router.add_get("/api/conversations", hub_conversations)
    app.router.add_get("/api/progress", hub_progress)
    app.router.add_post("/api/sessions/create", hub_create_session)
    app.router.add_post("/api/sessions/close", hub_close_session)
    app.router.add_post("/api/sessions/sync", hub_sync_session)
    app.router.add_post("/api/projects/create", hub_create_project)
    app.router.add_post("/api/upload", hub_upload)
    app.router.add_get("/api/groups", wm.api_groups)
    app.router.add_post("/api/groups", wm.api_groups)
    app.router.add_get("/devices", hub_devices_page)
    app.router.add_post("/devices", hub_devices_page)
    app.router.add_post("/devices/remove", hub_remove_device)
    app.router.add_get("/login", hub_login)
    app.router.add_post("/login", hub_login)
    app.router.add_get("/ca.crt", wm.handle_ca_cert)
    app.router.add_get("/manifest.webmanifest", wm.handle_manifest)
    for _icon in ("icon-192.png", "icon-512.png", "icon-maskable-512.png",
                  "apple-touch-icon.png"):
        app.router.add_get("/" + _icon, wm.handle_icon)
    app.router.add_get("/", hub_html)
    return app


def hub_problems():
    problems = wm.remote_problems()
    if not wm.REMOTE:
        problems.append("WEBMUX_REMOTE is off")
    if PUBLIC_HOST:
        # A page that controls every machine does not go on the internet behind a
        # password alone, or behind a certificate people learn to click through.
        if not TOTP_SECRET:
            problems.append("a public hub needs WEBMUX_TOTP_SECRET")
        if wm.cert_is_managed():
            problems.append("a public hub needs a real certificate (WEBMUX_CERT, WEBMUX_KEY)")
    return problems


async def _serve():
    """HTTPS only, on the NAS's own address. No loopback listener: loopback is
    trusted without a login, and on a NAS other containers share it."""
    problems = hub_problems()
    if problems:
        sys.exit("webmux hub — not started: " + "; ".join(problems))
    wm.REMOTE_PUBLIC = bool(PUBLIC_HOST)
    if TOTP_SECRET:
        wm.LOGIN_HTML = wm.LOGIN_HTML.replace("<button", CODE_FIELD + "<button", 1)
    runner = web.AppRunner(_build_hub_app())
    await runner.setup()
    ctx = wm._get_ssl_context()
    if ctx is None:
        sys.exit("webmux hub — not started: no usable TLS certificate")
    cert, key = os.environ.get("WEBMUX_CERT", ""), os.environ.get("WEBMUX_KEY", "")
    stamp = os.path.getmtime(cert) if cert else 0
    sites = {}  # type: Dict[str, web.TCPSite]
    while True:
        await wm._sync_remote_sites(runner, ctx, sites)
        await asyncio.sleep(30)
        try:   # a renewed certificate is picked up without a restart
            if cert and os.path.getmtime(cert) != stamp:
                ctx.load_cert_chain(cert, key)
                stamp = os.path.getmtime(cert)
        except OSError as e:
            print("webmux hub — could not reload the certificate: %s" % e, flush=True)


CODE_FIELD = """<input class="login-input" name="code" inputmode="numeric" autocomplete="one-time-code"
 maxlength="7" placeholder="6-digit code" required>
"""


if __name__ == "__main__":
    asyncio.run(_serve())
