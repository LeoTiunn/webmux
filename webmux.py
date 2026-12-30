#!/usr/bin/env python3
"""webmux — Browser-based tmux terminal client.
Full xterm.js terminal emulator connected to tmux sessions via WebSocket."""

__version__ = "2.11.0"

import asyncio
import base64
import fcntl
import hashlib
import hmac
import ipaddress
import json
import os
import pty
import re
import secrets
import shlex
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import termios
import time
import urllib.request
from collections import deque
from pathlib import Path
# Referenced only from `# type:` comments (31 uses), which Python never evaluates —
# so a linter sees the import as unused and will offer to delete it. It is needed
# for the annotations to resolve under a type checker; `ruff --fix` removed it once
# and the loss is invisible at runtime, which is exactly why this note is here.
from typing import Dict, List, Optional, Set, Tuple  # noqa: F401
from urllib.parse import unquote, urlparse

import aiohttp
from aiohttp import web

CONFIG_DIR = Path.home() / ".config" / "webmux"


def _read_config():
    env_file = CONFIG_DIR / "env"
    cfg = {}
    if env_file.exists():
        for line in env_file.read_text().splitlines():
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                cfg[k.strip()] = v.strip()
    return cfg


for _k, _v in _read_config().items():
    os.environ.setdefault(_k, _v)

PORT = int(os.environ.get("WEBMUX_PORT", 3033))
# webmux serves a TERMINAL. Anything that can talk to it can read the screen and
# type into the pty, which is a shell. The main listener is therefore loopback
# only, always. The optional remote listener is configured further down.
HOST = "127.0.0.1"
DEV_ROOT = Path(os.environ.get("WEBMUX_DEV_ROOT", str(Path.home() / "Developer")))
CLAUDE_DIR = Path.home() / ".claude" / "projects"
# Extra flags appended to every `claude` invocation, EMPTY by default.
#
# This used to hardcode `--dangerously-skip-permissions` in four places. Whether to
# bypass an assistant's permission prompts is the operator's decision about their
# own machine, not something a terminal viewer should decide for them — and a tool
# that ships it as the default reads, correctly, as suspicious to anyone reviewing
# the source. Set it deliberately if you want it:
#
#   WEBMUX_CLAUDE_FLAGS=--dangerously-skip-permissions
#
# in ~/.config/webmux/env. Nothing here is interpolated into a shell; the value is
# appended to a command string that tmux `send-keys` types into the pane, so it is
# typed exactly as a human would type it.
CLAUDE_FLAGS = os.environ.get("WEBMUX_CLAUDE_FLAGS", "").strip()
_F = (" " + CLAUDE_FLAGS) if CLAUDE_FLAGS else ""
CLAUDE_CMD = os.environ.get(
    "WEBMUX_CMD",
    "claude --continue%s || claude --resume%s || claude%s" % (_F, _F, _F))


# --- Remote access (optional, OFF by default) --------------------------------
#
# Loopback is always on. Remote adds ONE more HTTPS listener so a phone or tablet
# on the home network can open webmux in its own browser. Each rule below has a
# test in TestRemoteAccess:
#   1. Off unless WEBMUX_REMOTE is set, and it will not start without a password
#      hash and an allowed network.
#   2. It binds only to an interface whose address is inside WEBMUX_REMOTE_ALLOW,
#      and only peers inside that network (or WEBMUX_REMOTE_VPN, for clients of a
#      home VPN) get past the gate. On any other network no remote listener exists.
#   3. A login issues a random token; only its SHA-256 is stored. The password is
#      kept as a PBKDF2 hash and is never printed or logged.
#   4. Settings, Update and Restart-all are refused to a remote peer.
#   5. A remote request that carries an Origin must be same-origin.
def _env_int(key, default):
    try:
        return int(os.environ.get(key, "") or default)
    except ValueError:
        return default


REMOTE = os.environ.get("WEBMUX_REMOTE", "").strip().lower() in ("1", "true", "yes", "on")
REMOTE_PORT = _env_int("WEBMUX_REMOTE_PORT", 3034)
REMOTE_ALLOW = os.environ.get("WEBMUX_REMOTE_ALLOW", "").strip()
# Optional: the subnet a home VPN hands its clients (e.g. 10.10.10.0/24). It only
# widens WHO may connect; it never decides where to listen, so the laptop landing
# on a matching network elsewhere does not open a listener there.
REMOTE_VPN = os.environ.get("WEBMUX_REMOTE_VPN", "").strip()
# Set only by webmux_hub.py, which adds a second sign-in factor. webmux on a machine
# has no setting for it and always refuses peers outside its networks.
REMOTE_PUBLIC = False
AUTH_USER = os.environ.get("WEBMUX_USER", "").strip() or "admin"
AUTH_PASS_HASH = os.environ.get("WEBMUX_PASS_HASH", "").strip()
SESSION_DAYS = max(1, _env_int("WEBMUX_SESSION_DAYS", 7))
AUTH_COOKIE = "webmux_session"
AUTH_SESSIONS_FILE = CONFIG_DIR / "auth-sessions.json"
CA_DIR = CONFIG_DIR / "ca"
_LEAF_DAYS = 397          # Chrome rejects a leaf certificate valid for 398 days or more
_LEAF_RENEW_DAYS = 30
_LOOPBACK = ("127.0.0.1", "::1")
_PBKDF2_ITERATIONS = 310000


def hash_password(password):
    # type: (str) -> str
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, _PBKDF2_ITERATIONS)
    # ':' separators, not '$': a '$' in an env file gets expanded by any shell
    # that sources it, which silently corrupts the hash.
    return "pbkdf2_sha256:%d:%s:%s" % (_PBKDF2_ITERATIONS,
                                       base64.b64encode(salt).decode(),
                                       base64.b64encode(dk).decode())


def verify_password(password, stored):
    # type: (str, str) -> bool
    try:
        algo, iterations, salt, dk = stored.split(":")
        if algo != "pbkdf2_sha256":
            return False
        calc = hashlib.pbkdf2_hmac("sha256", password.encode(),
                                   base64.b64decode(salt), int(iterations))
        return hmac.compare_digest(calc, base64.b64decode(dk))
    except (ValueError, TypeError):
        return False


def _allowed_network(value=None):
    """The configured home network, or None if it is unset or not a private IPv4
    range of /16 or narrower. A public or very wide range is refused outright."""
    try:
        net = ipaddress.ip_network((REMOTE_ALLOW if value is None else value).strip(),
                                   strict=False)
    except ValueError:
        return None
    if net.version != 4 or not net.is_private or net.prefixlen < 16:
        return None
    return net


def _peer_allowed(peer):
    # type: (Optional[str]) -> bool
    if REMOTE_PUBLIC:
        return True
    nets = [n for n in (_allowed_network(), _allowed_network(REMOTE_VPN) if REMOTE_VPN else None)
            if n is not None]
    try:
        ip = ipaddress.ip_address(peer or "")
    except ValueError:
        return False
    return any(ip in n for n in nets)


def _local_ipv4_addresses():
    # type: () -> List[str]
    # A container has no ifconfig; the hub is told its address instead.
    fixed = os.environ.get("WEBMUX_HUB_ADDR", "").strip()
    if fixed:
        return [fixed]
    try:
        out = subprocess.run(["ifconfig"], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.TimeoutExpired):
        return []
    return re.findall(r"^\s*inet (\d+\.\d+\.\d+\.\d+)", out, re.M)


def remote_bind_addresses():
    """The interface addresses inside the allowed network. Empty when this machine
    is not on that network, which means the remote listener does not exist."""
    net = _allowed_network()
    if net is None:
        return []
    return [a for a in _local_ipv4_addresses() if ipaddress.ip_address(a) in net]


def suggested_allow_network():
    """The /24 of the first private, non-loopback address, as a Settings default."""
    for a in _local_ipv4_addresses():
        ip = ipaddress.ip_address(a)
        if ip.is_private and not ip.is_loopback and not ip.is_link_local:
            return str(ipaddress.ip_network(a + "/24", strict=False))
    return ""


def remote_problems():
    # type: () -> List[str]
    """Why the remote listener cannot run, or [] if it can."""
    problems = []
    if not AUTH_PASS_HASH:
        problems.append("no password set")
    if _allowed_network() is None:
        problems.append("allowed network is missing or not a private range")
    return problems


_auth_sessions = None  # type: Optional[Dict[str, float]]  # sha256(token) -> expiry


def _auth_session_store():
    # type: () -> Dict[str, float]
    global _auth_sessions
    if _auth_sessions is None:
        try:
            raw = json.loads(AUTH_SESSIONS_FILE.read_text())
        except (OSError, ValueError):
            raw = {}
        now = time.time()
        _auth_sessions = {k: float(v) for k, v in raw.items()
                          if isinstance(v, (int, float)) and v > now}
    return _auth_sessions


def _save_auth_sessions():
    store = _auth_session_store()
    try:
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        tmp = AUTH_SESSIONS_FILE.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(store))
        tmp.chmod(0o600)
        tmp.replace(AUTH_SESSIONS_FILE)
    except OSError:
        pass


def new_auth_session():
    # type: () -> str
    token = secrets.token_urlsafe(32)
    store = _auth_session_store()
    store[hashlib.sha256(token.encode()).hexdigest()] = time.time() + SESSION_DAYS * 86400
    _save_auth_sessions()
    return token


def valid_auth_session(token):
    # type: (str) -> bool
    if not token:
        return False
    expiry = _auth_session_store().get(hashlib.sha256(token.encode()).hexdigest())
    return bool(expiry and expiry > time.time())


def revoke_all_auth_sessions():
    _auth_session_store().clear()
    _save_auth_sessions()


def cert_is_managed():
    """True unless the operator supplied their own certificate."""
    return not os.environ.get("WEBMUX_CERT", "").strip()


def _local_dns_name():
    import socket
    return socket.gethostname().split(".")[0].lower() + ".local"


def _openssl(*args, **kw):
    return subprocess.run(["openssl", *args], capture_output=True, text=True,
                          timeout=30, **kw)


def _ca_constraint():
    net = _allowed_network()
    return "IP:%s/%s" % (net.network_address, net.netmask) if net else None


def _ca_subject():
    return "/CN=webmux local CA (%s)" % _local_dns_name().split(".")[0]


def _ensure_local_ca():
    """A CA that can sign ONLY for the home network and `*.local`.

    The phone has to trust it for Chrome to install webmux as an app. The name
    constraint is what makes that safe: even with this private key, a certificate
    for any other address or domain fails verification on the phone."""
    constraint = _ca_constraint()
    if constraint is None:
        return False
    key, crt, mark = CA_DIR / "ca.key", CA_DIR / "ca.crt", CA_DIR / "constraint"
    if key.exists() and crt.exists() and mark.exists() and mark.read_text() == constraint:
        return True
    CA_DIR.mkdir(parents=True, exist_ok=True)
    CA_DIR.chmod(0o700)
    r = _openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256",
                 "-keyout", str(key), "-out", str(crt), "-days", "3650",
                 "-subj", _ca_subject(),
                 "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                 "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                 "-addext", "nameConstraints=critical,permitted;%s,permitted;DNS:local"
                 % constraint,
                 "-addext", "subjectKeyIdentifier=hash")
    if r.returncode != 0:
        return False
    key.chmod(0o600)
    mark.write_text(constraint)
    return True


def _leaf_is_current(cert, addrs):
    if not cert.exists():
        return False
    if _openssl("verify", "-CAfile", str(CA_DIR / "ca.crt"), str(cert)).returncode != 0:
        return False      # not issued by the current CA (e.g. an old self-signed one)
    if _openssl("x509", "-in", str(cert), "-noout", "-checkend",
                str(_LEAF_RENEW_DAYS * 86400)).returncode != 0:
        return False      # expiring soon
    # `-text`, not `-ext subjectAltName`: LibreSSL (macOS's /usr/bin/openssl) has no
    # `-ext`, and the empty output made every leaf look stale, so it was reissued on
    # every 30-second sync. Match whole entries so .8 does not match .83.
    text = _openssl("x509", "-in", str(cert), "-noout", "-text").stdout
    sans = set(re.findall(r"IP Address:([0-9.]+)", text))
    return all(a in sans for a in addrs)


def ensure_managed_cert(addrs):
    """Make sure cert.pem/key.pem are a leaf for `addrs` signed by the local CA.
    Returns True if a new leaf was issued. The CA is reused, so a new address
    never makes the phone reinstall anything."""
    if not cert_is_managed() or not _ensure_local_ca():
        return False
    cert, key = CONFIG_DIR / "cert.pem", CONFIG_DIR / "key.pem"
    if _leaf_is_current(cert, addrs):
        return False
    import tempfile
    with tempfile.TemporaryDirectory(dir=str(CONFIG_DIR)) as tmp:
        t = Path(tmp)
        san = ",".join(["IP:%s" % a for a in addrs] + ["DNS:%s" % _local_dns_name()])
        (t / "ext").write_text(
            "subjectAltName=%s\n"
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n"
            "authorityKeyIdentifier=keyid\n" % san)
        if _openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-sha256",
                    "-keyout", str(t / "key"), "-out", str(t / "csr"),
                    "-subj", "/CN=%s" % _local_dns_name()).returncode != 0:
            return False
        if _openssl("x509", "-req", "-sha256", "-in", str(t / "csr"),
                    "-CA", str(CA_DIR / "ca.crt"), "-CAkey", str(CA_DIR / "ca.key"),
                    "-set_serial", "0x" + secrets.token_hex(16),
                    "-days", str(_LEAF_DAYS), "-extfile", str(t / "ext"),
                    "-out", str(t / "crt")).returncode != 0:
            return False
        (t / "key").chmod(0o600)
        (t / "key").replace(key)
        (t / "crt").replace(cert)
    return True


def _get_ssl_context():
    """TLS for the remote listener: an uploaded WEBMUX_CERT/WEBMUX_KEY if set,
    otherwise a leaf from the local CA for this machine's home-network address."""
    if cert_is_managed():
        ensure_managed_cert(remote_bind_addresses())
        cert, key = CONFIG_DIR / "cert.pem", CONFIG_DIR / "key.pem"
    else:
        cert = Path(os.environ["WEBMUX_CERT"])
        key = Path(os.environ.get("WEBMUX_KEY", "") or CONFIG_DIR / "key.pem")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        ctx.load_cert_chain(str(cert), str(key))
    except (OSError, ssl.SSLError):
        return None
    return ctx

_branch_cache = {}  # type: Dict[str, Tuple[float, str]]  # cwd -> (expires_at, branch)
_BRANCH_TTL = 30.0  # branches change rarely; cache to keep the session poll cheap


def git_branch_for(cwd, now):
    # type: (str, float) -> str
    """Current git branch for a directory, cached for _BRANCH_TTL seconds so a
    fast session-list poll doesn't shell out to git on every tick."""
    hit = _branch_cache.get(cwd)
    if hit and hit[0] > now:
        return hit[1]
    branch = ""
    try:
        out = subprocess.check_output(
            ["git", "-C", cwd, "rev-parse", "--abbrev-ref", "HEAD"],
            text=True, stderr=subprocess.DEVNULL, timeout=2
        ).strip()
        branch = "" if out == "HEAD" else out  # detached HEAD → no name
    except (subprocess.CalledProcessError, FileNotFoundError, subprocess.TimeoutExpired):
        pass
    _branch_cache[cwd] = (now + _BRANCH_TTL, branch)
    return branch


# Last known claude pid -> conversation id, for when Claude's record can't be read.
# Not a shortcut: `/clear` changes the conversation of a running process.
# Pruned each sweep to the set of still-living pids.
_CONV_ID_CACHE = {}  # type: Dict[int, Optional[str]]
_UUID_RE = re.compile(r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})")


def _snapshot_processes():
    # type: () -> Dict[int, tuple]
    """One `ps` call → {pid: (ppid, command)} for the whole process table.

    Doing this once per sweep (instead of pgrep+ps per pane) is the difference
    between a ~20s sweep and a sub-second one on a machine with dozens of panes.
    """
    procs = {}
    try:
        out = subprocess.check_output(["ps", "-axo", "pid=,ppid=,command="],
                                      text=True, stderr=subprocess.DEVNULL, timeout=5)
    except (subprocess.CalledProcessError, FileNotFoundError, subprocess.TimeoutExpired):
        return procs
    for line in out.splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) < 2:
            continue
        try:
            pid, ppid = int(parts[0]), int(parts[1])
        except ValueError:
            continue
        procs[pid] = (ppid, parts[2] if len(parts) > 2 else "")
    return procs


def _looks_like_claude(cmd):
    # type: (str) -> bool
    """Heuristic to decide if a pane child is a claude process worth probing.
    Claude renames itself to a bare version string like "2.1.204", runs via
    node, or still shows "claude"/--resume/--continue on the cmdline. A plain
    login shell (zsh/bash/-zsh) is NOT — skip it so we never lsof shells."""
    c = cmd.strip()
    if not c:
        return False
    if "claude" in c or "--resume" in c or "--continue" in c or "node" in c:
        return True
    # bare version string (e.g. "2.1.204") — Claude's renamed process
    if re.match(r"^\d+\.\d+", c):
        return True
    return False


def _resolve_conv_id(cpid, cmd):
    # type: (int, str) -> Optional[str]
    """The REAL conversation id a claude pid is on. Ground truth, every launch
    style (`--resume`, `--continue`, fresh `-n`): Claude writes its live
    conversation to ~/.claude/sessions/<pid>.json as `sessionId`, keyed by pid.
    That's authoritative and covers the cases a `--resume <id>` cmdline scan
    misses (continue/fresh). Falls back to the cmdline id if the file's absent.
    Read again every time: `/clear` moves the same process to a new conversation.
    The cache only covers a record that can't be read right now."""
    conv = None
    # Primary: Claude's own per-pid session record.
    try:
        rec = json.loads((SESSIONS_DIR / (str(cpid) + ".json")).read_text())
        sid = rec.get("sessionId")
        if sid and _UUID_RE.fullmatch(sid):
            conv = sid
    except (OSError, ValueError):
        pass
    # Fallbacks: the last id seen for this pid, then `--resume <id>` on the
    # command line (which is what it was launched with, so possibly outdated).
    if not conv:
        conv = _CONV_ID_CACHE.get(cpid)
    if not conv:
        m = re.search(r"--resume\s+(" + _UUID_RE.pattern + r")", cmd)
        if m:
            conv = m.group(1)
    # Only cache a POSITIVE result. A miss (e.g. sessions/<pid>.json not written
    # yet right after launch) must be re-tried next sweep, or the session is
    # stuck showing its tmux name instead of the Claude conversation name.
    if conv:
        _CONV_ID_CACHE[cpid] = conv
    return conv


def _claude_descendant(pane_pid, procs):
    # type: (Optional[int], Dict[int, tuple]) -> Optional[tuple]
    """Find the claude (pid, cmd) under a pane, walking the process tree — the
    claude process is often a GRANDCHILD (pane shell → login shell → claude),
    not a direct child. Returns (pid, cmd) or None."""
    if not pane_pid or not procs:
        return None
    # children index
    kids = {}  # type: Dict[int, list]
    for pid, (ppid, cmd) in procs.items():
        kids.setdefault(ppid, []).append((pid, cmd))
    stack = list(kids.get(pane_pid, []))
    seen = set()
    while stack:
        pid, cmd = stack.pop()
        if pid in seen:
            continue
        seen.add(pid)
        if _looks_like_claude(cmd):
            return (pid, cmd)
        stack.extend(kids.get(pid, []))
    return None


def _conv_id_for_pane(pane_pid, procs):
    # type: (Optional[int], Dict[int, tuple]) -> Optional[str]
    """Ground-truth conversation id for a pane, using a pre-built process map."""
    hit = _claude_descendant(pane_pid, procs)
    if not hit:
        return None
    return _resolve_conv_id(hit[0], hit[1])


def conv_size(cwd, conv_id):
    # type: (str, Optional[str]) -> int
    """Byte size of a session's transcript, or 0 if it can't be located.

    One stat() on a path derived from cwd + conversation id — no directory scan,
    so this is safe to call for every session on the 3-second poll.
    """
    if not conv_id:
        return 0
    proj = find_project_dir(cwd)
    if not proj:
        return 0
    try:
        return os.path.getsize(proj / (conv_id + ".jsonl"))
    except OSError:
        return 0


# --- Usage limit ---
#
# When the account runs out, Claude Code ends the turn with an error record in the
# transcript that carries the reset time. Only that record counts, never the wording, so
# a conversation ABOUT limits is not a limited one.

LIMIT_GRACE = 60       # seconds after the reset before anything is sent
_LIMIT_TAIL = 262144
_limit_cache = {}      # type: Dict[str, Tuple[int, str, int]]  # file -> size, record, reset
_limit_account = {}    # type: Dict[str, str]  # limit record -> who was signed in
_account_cache = (0.0, "")


def _read_limit(path, size):
    # type: (str, int) -> Tuple[str, int]
    """(record id, reset time) if the last thing Claude said was that it is at its limit."""
    try:
        with open(path, "rb") as f:
            f.seek(max(0, size - _LIMIT_TAIL))
            lines = f.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return "", 0
    for line in reversed(lines):
        if '"assistant"' not in line:
            continue
        try:
            o = json.loads(line)
        except ValueError:
            continue
        if not isinstance(o, dict) or o.get("type") != "assistant" or o.get("isSidechain"):
            continue
        if o.get("isApiErrorMessage") is True and o.get("error") == "rate_limit":
            q = o.get("quotaLimits")
            at = q.get("resetsAt") if isinstance(q, dict) and q.get("status") == "rejected" else 0
            # No reset time (a spend limit): nothing to wait for.
            return (str(o.get("uuid")), int(at)) if isinstance(at, (int, float)) and at else ("", 0)
        if (o.get("message") or {}).get("model") != "<synthetic>":
            return "", 0            # it answered since
    return "", 0


def _signed_in():
    # type: () -> str
    """Which account Claude Code on this machine uses; "" if unknown."""
    global _account_cache
    path = Path.home() / ".claude.json"
    try:
        at = os.path.getmtime(path)
        if at != _account_cache[0]:
            a = json.loads(path.read_text()).get("oauthAccount") or {}
            _account_cache = (at, "%s/%s" % (a.get("accountUuid"), a.get("organizationUuid")))
    except (OSError, ValueError, AttributeError):
        pass                        # being rewritten: the last known one
    return _account_cache[1]


def limit_until(cwd, conv_id):
    # type: (str, Optional[str]) -> int
    """When the usage limit that stopped this conversation resets. 0: it is not stopped.
    A time in the past: the limit is over, but nobody has continued yet."""
    proj = find_project_dir(cwd) if conv_id else None
    if not proj:
        return 0
    path = str(proj / (conv_id + ".jsonl"))
    try:
        size = os.path.getsize(path)
    except OSError:
        return 0
    known = _limit_cache.get(path)
    if known is None or known[0] != size:
        known = _limit_cache[path] = (size,) + _read_limit(path, size)
    _, record, at = known
    if at > time.time():
        me = _signed_in()
        if _limit_account.setdefault(record, me) != me:
            return 1                # another account since then
    return at


def is_limited(s, now):
    # type: (Dict, float) -> bool
    return (s.get("limit_until") or 0) + LIMIT_GRACE > now


def limit_label(at, now=None):
    # type: (float, Optional[float]) -> str
    """12:30 today, otherwise with the date. In the time zone of whoever reads it."""
    t, n = time.localtime(at), time.localtime(now)
    return time.strftime("%H:%M" if t[:3] == n[:3] else "%b %d %H:%M", t)


def get_tmux_sessions():
    # type: () -> List[Dict]
    import time as _time
    now = _time.monotonic()
    procs = _snapshot_processes()  # one ps call for the whole sweep
    rows = []
    try:
        out = subprocess.check_output(
            ["tmux", "list-sessions", "-F",
             "#{session_name}:#{pane_current_path}:#{pane_current_command}:#{session_activity}:#{pane_pid}"],
            text=True, stderr=subprocess.DEVNULL, timeout=5
        )
        for line in out.strip().splitlines():
            parts = line.split(":", 4)
            if len(parts) < 2:
                continue
            rows.append((parts[0], parts[1],
                         parts[2] if len(parts) > 2 else "",
                         int(parts[3]) if len(parts) > 3 and parts[3].isdigit() else 0,
                         int(parts[4]) if len(parts) > 4 and parts[4].isdigit() else None))
    except (subprocess.CalledProcessError, FileNotFoundError, subprocess.TimeoutExpired):
        pass
    # Claude Code's own session registry (~/.claude/sessions/<pid>.json), keyed by
    # sessionId. This is THE source of truth for a session's display name and its
    # busy/idle status — webmux shows the CC conversation name, not the tmux name.
    meta_by_sid = session_meta()
    # Resolve each pane's claude descendant + its conversation id (from the
    # process, cheap). Then look up the CC name/status by that conversation id.
    sessions = []
    for (name, cwd, cmd, activity, pane_pid) in rows:
        hit = _claude_descendant(pane_pid, procs)
        conv_id = _resolve_conv_id(hit[0], hit[1]) if hit else None
        status = "active" if (hit or "claude" in cmd.lower() or "node" in cmd.lower()) else "idle"
        m = meta_by_sid.get(conv_id, {}) if conv_id else {}
        sessions.append({"name": name, "cwd": cwd, "status": status, "command": cmd,
                         "activity": activity, "branch": git_branch_for(cwd, now),
                         "conv_id": conv_id, "busy": (m.get("status") == "busy"),
                         "claude_status": m.get("status", ""),
                         # restart-all waits for THIS process to exit before it
                         # relaunches, so it never opens the conversation twice.
                         "claude_pid": hit[0] if hit else None,
                         "claude_name": m.get("name", ""),
                         # Transcript size = how much work is in this session. A
                         # stat() on one known path, so it costs nothing; the
                         # sidebar previously hard-coded 0 here and the size only
                         # appeared in the resume picker, which reads the
                         # conversation list instead.
                         "size": conv_size(cwd, conv_id),
                         "limit_until": limit_until(cwd, conv_id) if hit else 0})
    # Prune conv-id cache entries whose pid is gone (using the same snapshot).
    # Sweeps also run in worker threads, so copy before iterating.
    for dead in [p for p in list(_CONV_ID_CACHE) if p not in procs]:
        _CONV_ID_CACHE.pop(dead, None)
    return sessions


# --- Session snapshot / restore across reboots -------------------------------
#
# A reboot kills the tmux server, so every session disappears — and Claude's own
# registry (~/.claude/sessions/<pid>.json) is a list of LIVE pids, so it dies
# with them. What survives is the conversation transcript
# (~/.claude/projects/<slug>/<sessionId>.jsonl), which is a plain file.
#
# So webmux periodically writes a snapshot of {tmux name, cwd, conv_id} for
# every live session, and on startup — if tmux has no sessions at all, i.e. we
# just booted — replays it by recreating each tmux session and running
# `claude --resume <conv_id>` in it. The conversation comes back intact.

SNAPSHOT_FILE = CONFIG_DIR / "sessions.json"
SNAPSHOT_VERSION = 1
# Stagger resumes: 35 `claude --resume` processes starting at once pins the CPU
# and some lose the race for the terminal. One every RESTORE_STAGGER seconds.
RESTORE_STAGGER = float(os.environ.get("WEBMUX_RESTORE_STAGGER", "1.5"))
RESTORE_ENABLED = os.environ.get("WEBMUX_RESTORE", "on").lower() not in ("0", "off", "false", "no")


def save_snapshot(sessions=None):
    # type: (Optional[List[Dict]]) -> Dict
    """Persist the current session list so a reboot can be undone.

    Only sessions with a real conversation id are worth recording — without one
    there is nothing to `--resume` into, and recreating a bare shell adds noise.
    Never raises: a failed snapshot must not break the session poll.
    """
    if sessions is None:
        sessions = get_tmux_sessions()
    entries = []
    for s in sessions:
        if not _valid_conv_id(s.get("conv_id")):
            continue
        entries.append({
            "name": s.get("name", ""),
            "cwd": s.get("cwd", ""),
            "conv_id": s.get("conv_id"),
            "claude_name": s.get("claude_name", ""),
            "activity": s.get("activity", 0),
        })
    # NEVER let an empty result overwrite a good snapshot. tmux can be empty
    # because we just booted (restore hasn't run/finished yet) or because tmux
    # is momentarily unreachable — clobbering the file in that window would
    # permanently lose the very list we need to restore from.
    if not entries and load_snapshot():
        return {"ok": True, "count": 0, "skipped": "refusing to overwrite with empty"}
    payload = {"version": SNAPSHOT_VERSION, "saved_at": int(time.time()),
               "sessions": entries}
    try:
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        # Write-then-rename so a crash mid-write can't leave a truncated file
        # that would silently restore nothing.
        tmp = SNAPSHOT_FILE.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, indent=2))
        tmp.replace(SNAPSHOT_FILE)
        return {"ok": True, "count": len(entries)}
    except OSError as e:
        return {"ok": False, "error": str(e)}


def load_snapshot():
    # type: () -> List[Dict]
    """Read the saved session list; [] if missing/corrupt/wrong version."""
    try:
        payload = json.loads(SNAPSHOT_FILE.read_text())
    except (OSError, json.JSONDecodeError):
        return []
    if not isinstance(payload, dict) or payload.get("version") != SNAPSHOT_VERSION:
        return []
    out = []
    for e in payload.get("sessions") or []:
        if not isinstance(e, dict):
            continue
        # Re-validate on the way OUT too: conv_id is interpolated into a shell
        # command, and the file on disk is user-editable.
        if not _valid_conv_id(e.get("conv_id")):
            continue
        if not e.get("name") or not e.get("cwd"):
            continue
        out.append(e)
    # Most recently active first, so the sessions you care about come back first.
    out.sort(key=lambda e: e.get("activity") or 0, reverse=True)
    return out


def _snapshot_saved_at():
    # type: () -> int
    try:
        return int(json.loads(SNAPSHOT_FILE.read_text()).get("saved_at") or 0)
    except (OSError, json.JSONDecodeError, AttributeError):
        return 0


def tmux_session_names():
    # type: () -> List[str]
    try:
        out = subprocess.check_output(["tmux", "list-sessions", "-F", "#{session_name}"],
                                      text=True, stderr=subprocess.DEVNULL, timeout=5)
    except (subprocess.CalledProcessError, FileNotFoundError, subprocess.TimeoutExpired):
        return []
    return [l.strip() for l in out.splitlines() if l.strip()]


async def restore_snapshot(force=False):
    # type: (bool) -> Dict
    """Recreate the saved sessions, resuming each conversation.

    Skips any tmux name that already exists, so this is safe to run twice and
    can't clobber a live session. Staggered so we don't fork 35 claude processes
    in the same instant.
    """
    entries = load_snapshot()
    if not entries:
        return {"ok": True, "restored": [], "skipped": [], "reason": "no snapshot"}
    existing = set(tmux_session_names())
    if existing and not force:
        # tmux already has sessions — this isn't a fresh boot. Don't surprise the
        # user by resurrecting things they deliberately closed.
        return {"ok": True, "restored": [], "skipped": [e["name"] for e in entries],
                "reason": "tmux already has sessions"}
    restored, skipped = [], []
    for e in entries:
        name = clean_name(e["name"])
        if name in existing:
            skipped.append(name)
            continue
        if not os.path.isdir(e["cwd"]):
            # The directory moved or is on an unmounted volume — resuming there
            # would drop claude into a nonexistent cwd.
            skipped.append(name)
            continue
        res = create_session(name, e["cwd"], resume_id=e["conv_id"])
        if res.get("ok"):
            restored.append(name)
            existing.add(name)
            await asyncio.sleep(RESTORE_STAGGER)
        else:
            skipped.append(name)
    return {"ok": True, "restored": restored, "skipped": skipped}


def list_projects():
    # type: () -> List[Dict]
    """Projects under DEV_ROOT, at depth 1 OR 2.

    Depth 2 is the org/repo layout (`Developer/<org>/<repo>`). Depth 1
    matters because "New Project" with a bare name creates `Developer/<name>` —
    scanning only depth 2 made such a project invisible in the sidebar, which is
    how the old hardcoded "leo-chang" org came to look necessary.

    A directory holding a `.git` is a project itself, never an org, or a repo
    checked out directly into DEV_ROOT would have its submodules listed instead
    of itself.
    """
    projects = []
    if not DEV_ROOT.is_dir():
        return projects
    for entry in sorted(DEV_ROOT.iterdir()):
        if not entry.is_dir() or entry.name.startswith("."):
            continue
        if (entry / ".git").exists():
            projects.append({"org": "", "name": entry.name, "path": str(entry)})
            continue
        children = []
        try:
            children = [c for c in sorted(entry.iterdir())
                        if c.is_dir() and not c.name.startswith(".")]
        except OSError:
            children = []
        if children:
            for proj in children:
                projects.append({"org": entry.name, "name": proj.name, "path": str(proj)})
        else:
            # An empty directory is a just-created project, not an empty org.
            projects.append({"org": "", "name": entry.name, "path": str(entry)})
    return projects


def safe_dir(raw):
    # type: (str) -> Optional[Path]
    """A request-supplied directory, confined to DEV_ROOT. None if it escapes.

    `directory` used to be passed from the request straight into
    `tmux new-session -c <dir>` and `git -C <dir> checkout`, unvalidated. That is
    not shell injection — every call here is list-form with no shell — but it did
    let a caller point those commands at ANY directory on disk. Resolve first, then
    compare, or `../..` walks out of the root it is supposed to be pinned to.
    """
    if not raw:
        return None
    try:
        p = Path(raw).expanduser().resolve()
        root = DEV_ROOT.resolve()
    except (OSError, ValueError):
        return None
    if p != root and root not in p.parents:
        return None
    return p if p.is_dir() else None


# A git ref, per the subset of `git check-ref-format` worth allowing here. The
# leading-dash rejection is the point: `git checkout <branch>` with a branch of
# `--help` or any other option-looking string is ARGUMENT injection — the value
# stops being data and becomes a flag. List-form subprocess does not protect
# against that, because the shell was never the problem.
_REF_RE = re.compile(r"\A(?!-)[A-Za-z0-9._/-]{1,255}\Z")


def safe_ref(raw):
    # type: (str) -> Optional[str]
    """A request-supplied branch name, or None if it is not a plausible ref."""
    s = (raw or "").strip()
    if not s or not _REF_RE.match(s):
        return None
    # git's own rules: no `..`, no trailing `.lock`, no `@{`, no leading/trailing
    # slash or dot.
    if ".." in s or s.endswith(".lock") or "@{" in s:
        return None
    if s[0] in "./" or s[-1] in "./":
        return None
    return s


def safe_session(raw):
    # type: (str) -> Optional[str]
    """A tmux session name from a request. Same argument-injection concern as
    `safe_ref`: `tmux send-keys -t <name>` with a name starting `-` is a flag.
    `clean_name` already restricts the charset, so this only has to reject an
    empty result and anything that would lead with a dash."""
    s = clean_name(raw, fallback="")
    return s or None


def clean_name(raw, fallback="session"):
    # type: (str, str) -> str
    """Sanitize a user/derived name into a safe tmux session name.

    tmux treats '.' as a target separator (session.window.pane), so a name with
    a dot makes send-keys / kill / rename fail — the session becomes an unusable
    ghost. Also collapse whitespace and any other unsafe char to '-'. Result
    contains only [A-Za-z0-9_-]. Used for BOTH the tmux name and the `claude -n`
    name so the two stay consistent.
    """
    s = re.sub(r"[^A-Za-z0-9_-]+", "-", (raw or "").strip())
    s = re.sub(r"-+", "-", s).strip("-_")
    return s or fallback


def _valid_conv_id(cid):
    # type: (Optional[str]) -> bool
    return bool(cid) and bool(_UUID_RE.fullmatch(cid or ""))


def clean_title(raw):
    # type: (Optional[str]) -> str
    """A session title that is safe to type into a shell: letters of any language,
    digits, spaces and a little punctuation."""
    return " ".join(re.sub(r"[^\w .\u00b7@+-]", " ", raw or "").split())[:80].lstrip("-")


def short_device(dev):
    # type: (str) -> str
    """`macbook-air-13` -> `air13`, `mac-mini` -> `mini`: short enough for a phone."""
    return re.sub(r"^mac(book)?-", "", dev or "").replace("-", "")


def session_title(directory, label, used, device):
    # type: (str, Optional[str], Set[str], str) -> str
    """`<label> @<computer> \u00b7 <repo>`. The Claude app lists the sessions of every
    computer together and cuts long names off at the end. The repo is last because the
    app shows the folder anyway; it is there at all because Claude Code adds a random
    suffix when two sessions have the same name. Without a label: `main`, then 2, 3..."""
    at = " @" + short_device(device) if device else ""

    def title(what):
        return clean_title("%s%s \u00b7 %s" % (what, at, os.path.basename(directory.rstrip("/"))))
    label = clean_title(label)[:40]
    if label:
        return title(label)
    n, t = 2, title("main")
    while t in used:
        t, n = title(str(n)), n + 1
    return t


def create_session(name, directory, resume_id=None, fresh=False, claude_name=None, branch=None):
    # type: (str, str, Optional[str], bool, Optional[str], Optional[str]) -> Dict
    # Harden the tmux session name: a stray '.' (e.g. "v1.2" or a "next.js" dir)
    # would make every later `tmux -t <name>` command fail. Never trust the caller.
    name = clean_name(name)
    try:
        # Optional: switch to (or create) a git branch in the directory BEFORE
        # launching claude. NOTE: this directory is shared by all sessions of the
        # project, so a checkout moves them all — the frontend warns first.
        if branch:
            b = branch.strip()
            if b:
                # Try to checkout an existing branch; if it doesn't exist, create it.
                co = subprocess.run(["git", "-C", directory, "checkout", b],
                                    capture_output=True, text=True, timeout=10)
                if co.returncode != 0:
                    cr = subprocess.run(["git", "-C", directory, "checkout", "-b", b],
                                        capture_output=True, text=True, timeout=10)
                    if cr.returncode != 0:
                        return {"ok": False,
                                "error": "git checkout failed: " + (cr.stderr or co.stderr or "unknown").strip()[:200]}
        # resume_id is interpolated into a shell command sent via send-keys, so
        # it MUST be a real conversation UUID — never trust arbitrary input.
        if resume_id and not _valid_conv_id(resume_id):
            return {"ok": False, "error": "invalid resume_id"}
        subprocess.run(["tmux", "new-session", "-d", "-s", name, "-c", directory],
                       check=True, capture_output=True, text=True, timeout=5)
        if resume_id:
            cmd = "claude --resume " + resume_id + _F
        elif fresh:
            # A genuinely NEW session — never --continue.
            #
            # The name Claude Code, this sidebar and the Claude app all show. Claude
            # keeps a name given at the start (checked on 2.1.356).
            cmd = "claude" + _F
            title = clean_title(claude_name)
            if title:
                cmd = "claude -n " + shlex.quote(title) + _F
        else:
            cmd = CLAUDE_CMD
        if cmd:
            subprocess.run(["tmux", "send-keys", "-t", name, cmd, "Enter"],
                           check=True, capture_output=True, text=True, timeout=5)
        return {"ok": True, "name": name}
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
        return {"ok": False, "error": str(e)}


def leave_copy_mode(session_name):
    # type: (str) -> None
    """Back to the live bottom. In copy-mode typed characters are consumed as
    copy-mode commands and wedge the pane. Ignored when not in copy-mode."""
    try:
        subprocess.run(["tmux", "send-keys", "-t", session_name, "-X", "cancel"],
                       capture_output=True, text=True, timeout=5)
    except subprocess.TimeoutExpired:
        pass


def send_to_session(session_name, message):
    # type: (str, str) -> Dict
    try:
        leave_copy_mode(session_name)
        subprocess.run(["tmux", "send-keys", "-l", "-t", session_name, message],
                       check=True, capture_output=True, text=True, timeout=5)
        subprocess.run(["tmux", "send-keys", "-t", session_name, "Enter"],
                       check=True, capture_output=True, text=True, timeout=5)
        return {"ok": True}
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
        return {"ok": False, "error": str(e)}


RESTART_EXIT_TIMEOUT = 20.0   # seconds to wait for each claude to exit


def _pid_alive(pid):
    # type: (int) -> bool
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


async def restart_all_sessions():
    # type: () -> Dict
    """Restart every Claude pane back onto ITS OWN conversation.

    This used to send CLAUDE_CMD (`claude --continue`) to every pane. `--continue`
    means "the newest conversation in this directory", so every pane sharing a
    project came back on the same one, and Claude Code renamed the extras with a
    random suffix. The id each pane is on is known before it exits, so resume by
    that id and nothing else.

    Panes without a claude process are left alone (`/exit` in a shell is just an
    error). A pane whose claude has not exited by the deadline is NOT relaunched:
    a second process on a conversation that is still open is the exact duplicate
    this exists to prevent.
    """
    targets = [s for s in get_tmux_sessions()
               if s.get("claude_pid") and _valid_conv_id(s.get("conv_id"))]
    asked = []
    for s in targets:
        try:
            subprocess.run(["tmux", "send-keys", "-t", s["name"], "/exit", "Enter"],
                           check=True, capture_output=True, text=True, timeout=5)
            asked.append(s)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            pass
    deadline = time.monotonic() + RESTART_EXIT_TIMEOUT
    while time.monotonic() < deadline and any(_pid_alive(s["claude_pid"]) for s in asked):
        await asyncio.sleep(0.5)
    restarted, skipped = [], []
    for s in asked:
        if _pid_alive(s["claude_pid"]):
            skipped.append(s["name"])
            continue
        cmd = "claude --resume " + s["conv_id"] + _F
        try:
            subprocess.run(["tmux", "send-keys", "-t", s["name"], cmd, "Enter"],
                           check=True, capture_output=True, text=True, timeout=5)
            restarted.append(s["name"])
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            skipped.append(s["name"])
    return {"ok": True, "restarted": restarted, "skipped": skipped}


def find_project_dir(cwd):
    # type: (str) -> Optional[Path]
    key = cwd.replace("/", "-").replace(".", "-")
    p = CLAUDE_DIR / key
    return p if p.is_dir() else None


def find_latest_conversation(project_dir):
    # type: (Path) -> Optional[Path]
    jsonl_files = sorted(project_dir.glob("*.jsonl"), key=os.path.getmtime, reverse=True)
    return jsonl_files[0] if jsonl_files else None


def parse_conversation(conv_file, keep=500):
    # type: (Path, int) -> Tuple[List[Dict], int]
    """Parse a transcript, retaining only the last `keep` messages.

    Returns (messages, total_message_count) — total is counted while streaming so
    the caller still knows the real length without holding every message.

    STREAMS the file, and bounds what it keeps. The previous version did
    `conv_file.read_text().splitlines()`, which materialises the whole file as one
    string and then a second full copy as a list. Measured on a 103 MB transcript:
    peak allocation 923 MB — NINE times the file size — of which 96.8% was
    immediately discarded, since the only caller wants the last 500 messages.
    Transcripts here reach 263 MB (~2.3 GB peak for one call), and CPython does
    not return freed arenas to the OS, so every call ratcheted the process
    footprint permanently upward: one webmux process was measured at 24 GB, which
    filled swap and slowed the whole machine.

    Note RSS lies about this (it showed 172 MB against a 24 GB footprint, because
    the pages are compressed/swapped); use `footprint -p <pid>`.
    """
    messages = deque(maxlen=keep) if keep > 0 else deque()
    total = 0

    def emit(msg):
        messages.append(msg)

    try:
        with open(conv_file) as fh:
            for line in fh:
                if not line.strip():
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                msg_type = obj.get("type")
                if msg_type == "user":
                    content = obj.get("message", {}).get("content", "")
                    if isinstance(content, str) and content.strip():
                        emit({"role": "user", "text": content})
                        total += 1
                    elif isinstance(content, list):
                        texts = [c.get("text", "") for c in content
                                 if c.get("type") == "text" and c.get("text", "").strip()]
                        if texts:
                            emit({"role": "user", "text": "\n".join(texts)})
                            total += 1
                elif msg_type == "assistant":
                    parts = obj.get("message", {}).get("content", [])
                    texts = [p.get("text", "") for p in parts
                             if p.get("type") == "text" and p.get("text", "").strip()]
                    tools = [p.get("name", "") for p in parts if p.get("type") == "tool_use"]
                    if texts or tools:
                        emit({"role": "assistant", "text": "\n\n".join(texts), "tools": tools})
                        total += 1
    except OSError:
        return [], 0
    return list(messages), total


# --- Child process reaping ---


def _install_sigchld_reaper():
    """Backstop reaper for pty children.

    The explicit _reap_child() in the WebSocket teardown handles the normal
    case, but it can be skipped entirely — e.g. the request task is cancelled,
    or the child dies on its own while we are blocked elsewhere. Without this,
    those become permanent zombies.

    Note we do NOT use signal.SIG_IGN (which would auto-reap everything):
    subprocess.run() elsewhere in this file needs to collect its own children's
    exit statuses, and SIG_IGN breaks that.
    """
    def _handler(signum, frame):
        # Reap every child that is ready; never block, since we are in a signal
        # handler. ECHILD just means someone else already got them.
        while True:
            try:
                pid, _status = os.waitpid(-1, os.WNOHANG)
            except (ChildProcessError, OSError):
                break
            if pid == 0:
                break

    try:
        signal.signal(signal.SIGCHLD, _handler)
    except (ValueError, OSError):
        # Not on the main thread, or unsupported — the explicit reap still runs.
        pass


def _reap_child(pid, hup_grace=2.0, kill_grace=1.0):
    """Terminate and REAP the pty child, leaving no zombie.

    MEASURED BUG (2026-08-12): the previous teardown was

        os.kill(pid, signal.SIGHUP)
        os.waitpid(pid, os.WNOHANG)

    SIGHUP is asynchronous, so WNOHANG returned (0, 0) before `tmux
    attach-session` had exited, and nothing ever waited again. Result: one
    zombie per closed terminal connection — 113 of them after 17h of uptime,
    all parented to the webmux pid. Zombies hold no memory (RSS 0) but each
    occupies a PID table slot against kern.maxprocperuid (6000), so an
    always-on server eventually cannot fork at all.

    So: signal, then actually wait — but bounded, because this runs on the
    event loop thread and must not hang the server if a child wedges.
    """
    def _poll(deadline):
        while time.monotonic() < deadline:
            try:
                got, _status = os.waitpid(pid, os.WNOHANG)
            except ChildProcessError:
                return True          # already reaped (likely by SIGCHLD) — fine
            except OSError:
                return True
            if got == pid:
                return True
            time.sleep(0.02)
        return False

    # 1. Ask nicely. tmux detaches and exits on SIGHUP.
    try:
        os.kill(pid, signal.SIGHUP)
    except (ProcessLookupError, OSError):
        pass                          # gone already; still try to reap below

    if _poll(time.monotonic() + hup_grace):
        return True

    # 2. It ignored SIGHUP (or is stuck in a syscall). Escalate.
    try:
        os.kill(pid, signal.SIGKILL)
    except (ProcessLookupError, OSError):
        pass

    # SIGKILL cannot be blocked, so this should always succeed.
    return _poll(time.monotonic() + kill_grace)


# --- WebSocket Terminal Handler ---


async def terminal_ws(request):
    # Reject BEFORE preparing the socket. Accepting the upgrade and closing after
    # is not equivalent: the handshake has already succeeded, and pty output can
    # reach the peer in the same turn. This is the cross-site WebSocket hijack
    # path — see _same_origin.
    bad = _reject_cross_origin(request)
    if bad is not None:
        return bad

    ws = web.WebSocketResponse()
    await ws.prepare(request)

    if not check_auth(request):
        await ws.close(code=4001, message=b"unauthorized")
        return ws

    # Validate before it becomes a `tmux -t <target>` argument. A name leading with
    # `-` would be parsed as a flag; `clean_name` also strips the `.` that tmux
    # treats as a session.window.pane separator.
    session_name = safe_session(request.query.get("session", ""))
    if not session_name:
        await ws.close(code=4000, message=b"session required")
        return ws


    # Size the PTY BEFORE forking tmux attach, using the dimensions the client
    # passes in the connect URL. This avoids the race where tmux attaches at the
    # default 80x24 and only gets resized by a later message — the cause of the
    # finicky "sometimes blank/wrong size until I poke it" attaches.
    try:
        init_cols = max(2, min(500, int(request.query.get("cols", "80"))))
        init_rows = max(1, min(300, int(request.query.get("rows", "24"))))
    except (ValueError, TypeError):
        init_cols, init_rows = 80, 24

    master_fd, slave_fd = pty.openpty()
    # Set winsize on the slave so the child inherits the correct size at exec.
    winsize = struct.pack("HHHH", init_rows, init_cols, 0, 0)
    try:
        fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, winsize)
    except OSError:
        pass
    pid = os.fork()
    if pid == 0:
        os.setsid()
        os.dup2(slave_fd, 0)
        os.dup2(slave_fd, 1)
        os.dup2(slave_fd, 2)
        os.close(master_fd)
        os.close(slave_fd)
        env = os.environ.copy()
        env["TERM"] = "xterm-256color"
        # -T hyperlinks: tmux only forwards OSC 8 links (Claude Code's labelled
        # file/PR links) to clients that declare the feature, and xterm-256color
        # doesn't. Without it the URL is stripped and only the label arrives.
        os.execvpe("tmux", ["tmux", "-T", "hyperlinks", "attach-session", "-t", session_name], env)
        os._exit(1)

    os.close(slave_fd)

    loop = asyncio.get_event_loop()
    queue = asyncio.Queue()  # type: asyncio.Queue

    # BACKPRESSURE. The reader below is a synchronous add_reader callback using
    # put_nowait, while the consumer has to `await ws.send_bytes()`. Whenever the
    # client drains slower than the pane produces — a phone, a remote origin, a
    # backgrounded tab, or just `cat` on a big file — an unbounded queue grows
    # without limit. That was a real 13 GB leak (see docs/known-bugs.md #3);
    # reproduced at 939,537 queued chunks in 6 seconds against a slow consumer.
    #
    # Dropping data is NOT an option: the stream carries escape sequences, so a
    # hole in the middle corrupts the screen rather than just losing a line. So
    # stop reading the PTY instead and let it apply its own backpressure — the
    # kernel buffer fills, tmux blocks on write, and nothing is lost. Reading
    # resumes once the client has caught up.
    PTY_HIGH_WATER = 256   # ~16 MB of 64 KB chunks in flight
    PTY_LOW_WATER = 64
    reading = [True]
    closed = [False]

    def resume_reading():
        # Never re-register after teardown: master_fd is closed there, and the
        # number can already have been reused by another connection's PTY.
        if closed[0]:
            return
        if not reading[0]:
            reading[0] = True
            try:
                loop.add_reader(master_fd, on_pty_read)
            except (OSError, ValueError):
                pass

    def on_pty_read():
        try:
            data = os.read(master_fd, 65536)
            if data:
                queue.put_nowait(data)
            else:
                queue.put_nowait(None)
        except OSError:
            queue.put_nowait(None)
        # Pause at the high-water mark. Checked after the put so a single read is
        # never dropped, only the NEXT one deferred.
        if reading[0] and queue.qsize() >= PTY_HIGH_WATER:
            reading[0] = False
            try:
                loop.remove_reader(master_fd)
            except (OSError, ValueError):
                pass

    loop.add_reader(master_fd, on_pty_read)

    async def send_to_ws():
        while True:
            data = await queue.get()
            if data is None:
                break
            try:
                await ws.send_bytes(data)
            except Exception:
                break
            if not reading[0] and queue.qsize() <= PTY_LOW_WATER:
                resume_reading()

    sender = asyncio.create_task(send_to_ws())

    try:
        async for msg in ws:
            if msg.type == web.WSMsgType.BINARY:
                try:
                    os.write(master_fd, msg.data)
                except OSError:
                    break
            elif msg.type == web.WSMsgType.TEXT:
                try:
                    ctrl = json.loads(msg.data)
                    if ctrl.get("type") == "resize":
                        winsize = struct.pack("HHHH", ctrl["rows"], ctrl["cols"], 0, 0)
                        fcntl.ioctl(master_fd, termios.TIOCSWINSZ, winsize)
                        os.kill(pid, signal.SIGWINCH)
                    elif ctrl.get("type") == "live":
                        # Sent before typed text by clients with a separate input box
                        # (ClaudeRemote), awaited so it lands before that text.
                        await loop.run_in_executor(None, leave_copy_mode, session_name)
                except (json.JSONDecodeError, KeyError, OSError):
                    try:
                        os.write(master_fd, msg.data.encode())
                    except OSError:
                        break
            elif msg.type in (web.WSMsgType.ERROR, web.WSMsgType.CLOSE):
                break
    finally:
        closed[0] = True
        loop.remove_reader(master_fd)
        sender.cancel()
        try:
            os.close(master_fd)
        except OSError:
            pass
        # Signal AND wait. A bare WNOHANG here leaked a zombie per connection —
        # see _reap_child() for the measurement.
        try:
            _reap_child(pid)
        except OSError:
            pass

    return ws


# --- HTTP Handlers ---

async def api_sessions(request):
    if not check_auth(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    return web.json_response(get_tmux_sessions())


REPO_DIR = Path(__file__).resolve().parent
# Where an update may come from. HARDCODED on purpose and never read from the
# request: this endpoint fetches code and then runs it, so accepting a caller's
# remote or ref would turn it into "download from any URL and execute".
UPDATE_REMOTE = "origin"
UPDATE_BRANCH = "main"
_GIT_TIMEOUT = 45


def _git(*args, **kw):
    # type: (...) -> Tuple[int, str]
    """Run git in the repo. Returns (returncode, combined output)."""
    try:
        p = subprocess.run(("git", "-C", str(REPO_DIR)) + args,
                           capture_output=True, text=True,
                           timeout=kw.get("timeout", _GIT_TIMEOUT))
        return p.returncode, ((p.stdout or "") + (p.stderr or "")).strip()
    except FileNotFoundError:
        return 127, "git not found on PATH"
    except subprocess.TimeoutExpired:
        return 124, "git timed out — is the VPN up? the remote is only reachable on it"


def _update_status(fetch):
    # type: (bool) -> Dict
    """How far behind the remote we are. `fetch` costs a network round trip."""
    if not (REPO_DIR / ".git").exists():
        # `pid` even here: a packaged install cannot update, but the Settings save
        # still restarts, and its page waits for the pid to change.
        return {"ok": False, "error": "not a git checkout — updates need one",
                "pid": os.getpid()}
    if fetch:
        rc, out = _git("fetch", "--quiet", UPDATE_REMOTE, UPDATE_BRANCH)
        if rc != 0:
            return {"ok": False, "error": "fetch failed: " + out[-300:]}
    rc, local = _git("rev-parse", "HEAD")
    if rc != 0:
        return {"ok": False, "error": local[-300:]}
    rc, remote = _git("rev-parse", "%s/%s" % (UPDATE_REMOTE, UPDATE_BRANCH))
    if rc != 0:
        return {"ok": False, "error": "no remote ref yet — fetch first"}
    rc, count = _git("rev-list", "--count", "%s..%s/%s" % (local, UPDATE_REMOTE, UPDATE_BRANCH))
    behind = int(count) if rc == 0 and count.isdigit() else 0
    rc, dirty = _git("status", "--porcelain")
    return {"ok": True, "current": local[:7], "latest": remote[:7],
            "behind": behind, "dirty": bool(dirty.strip()),
            "version": __version__,
            # Process identity, so the page can tell "the old process is still
            # answering" from "the replacement is up". Polling for a 200 cannot:
            # _schedule_restart() sleeps before exiting, so the first poll is
            # answered by the process that is about to die, and the page reloads
            # into the corpse.
            "pid": os.getpid()}


async def api_update_check(request):
    # type: (web.Request) -> web.Response
    """Is there anything to update to? Read-only; safe to poll."""
    if not check_auth(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    loop = asyncio.get_event_loop()
    res = await loop.run_in_executor(None, _update_status, True)
    return web.json_response(res)


async def api_update(request):
    # type: (web.Request) -> web.Response
    """Pull, TEST, then restart — in that order, and stop at the first failure.

    Running the test suite before restarting is the whole point of doing this here
    rather than by hand: a bad pull that leaves the module unimportable would
    otherwise be discovered by the service failing to come back, with no obvious
    cause. A `git pull` that breaks the tests is reported and NOT deployed; the
    process keeps serving the code it already has.

    `--ff-only` so a rewritten remote history fails loudly instead of being
    merged, and no argument comes from the request.
    """
    bad = _reject_cross_origin(request)
    if bad is not None:
        return bad
    if not check_auth(request):
        return web.json_response({"error": "unauthorized"}, status=401)

    loop = asyncio.get_event_loop()
    st = await loop.run_in_executor(None, _update_status, True)
    if not st.get("ok"):
        return web.json_response(st, status=400)
    if st["dirty"]:
        return web.json_response(
            {"ok": False, "error": "working tree has local changes — commit or discard them first"},
            status=409)
    if st["behind"] == 0:
        return web.json_response({"ok": True, "updated": False,
                                  "message": "already up to date", **st})

    before = st["current"]
    rc, out = await loop.run_in_executor(
        None, lambda: _git("pull", "--ff-only", UPDATE_REMOTE, UPDATE_BRANCH))
    if rc != 0:
        return web.json_response({"ok": False, "error": "pull failed: " + out[-400:]},
                                 status=400)

    def _run_tests():
        test = REPO_DIR / "webmux_restore_test.py"
        if not test.exists():
            return 0, "no test file — skipped"
        try:
            p = subprocess.run([sys.executable, str(test)], cwd=str(REPO_DIR),
                               capture_output=True, text=True, timeout=180)
            return p.returncode, ((p.stdout or "") + (p.stderr or ""))[-600:]
        except subprocess.TimeoutExpired:
            return 1, "tests timed out"

    trc, tout = await loop.run_in_executor(None, _run_tests)
    if trc != 0:
        # Put the code back. Deploying a build whose own tests fail is worse than
        # not updating, and the caller cannot see the failure once we exit.
        await loop.run_in_executor(None, lambda: _git("reset", "--hard", before))
        return web.json_response(
            {"ok": False, "rolled_back_to": before,
             "error": "tests failed after pull — not deployed", "detail": tout},
            status=500)

    rc, new = _git("rev-parse", "HEAD")
    _schedule_restart()
    return web.json_response({"ok": True, "updated": True, "from": before,
                              "to": new[:7], "restarting": True})


def _schedule_restart():
    """Exit shortly, so the service manager starts us again on the new code."""
    import threading

    def _go():
        import time
        time.sleep(1)
        os._exit(0)
    threading.Thread(target=_go, daemon=True).start()


async def api_snapshot(request):
    # type: (web.Request) -> web.Response
    """GET → what a restore would bring back. POST → snapshot now."""
    if not check_auth(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    if request.method == "POST":
        # The GET is read-only and the same-origin policy already stops another site
        # reading the response; the POST writes state, so it needs the Origin check.
        bad = _reject_cross_origin(request)
        if bad is not None:
            return bad
        return web.json_response(save_snapshot())
    entries = load_snapshot()
    live = set(tmux_session_names())
    return web.json_response({
        "sessions": entries,
        "count": len(entries),
        "missing": [e["name"] for e in entries if clean_name(e["name"]) not in live],
        "saved_at": _snapshot_saved_at(),
    })


async def api_restore(request):
    # type: (web.Request) -> web.Response
    """Replay the snapshot on demand (force=1 even if tmux has sessions)."""
    # This one spawns tmux sessions and `claude --resume` processes, so it is the
    # most consequential POST here. check_auth cannot stop a page in this machine's
    # own browser — the peer IS loopback — which is what the Origin check is for.
    bad = _reject_cross_origin(request)
    if bad is not None:
        return bad
    if not check_auth(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    force = False
    if request.body_exists:
        try:
            force = bool((await request.json()).get("force"))
        except (json.JSONDecodeError, ValueError):
            force = False
    return web.json_response(await restore_snapshot(force=force))

async def api_messages(request):
    if not check_auth(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    session_name = request.query.get("session", "")
    try:
        limit = int(request.query.get("limit", "500"))
    except ValueError:
        limit = 500
    # Cap what a client can ask us to hold in memory. Transcripts reach 263 MB
    # here, and `limit=0` (meaning "everything") on one of those is what made the
    # process footprint balloon to 24 GB.
    if limit <= 0 or limit > 5000:
        limit = 5000
    msgs, total = [], 0
    for s in get_tmux_sessions():
        if s["name"] == session_name:
            proj = find_project_dir(s["cwd"])
            if proj:
                conv = find_latest_conversation(proj)
                if conv:
                    # Bound the retention INSIDE the parser rather than slicing
                    # afterwards — slicing still requires every message in memory
                    # first, which was the whole problem.
                    msgs, total = parse_conversation(conv, keep=limit)
            break
    return web.json_response({"total": total, "messages": msgs})

async def api_dev_root(request):
    """Where "New Project" will create things. The dialog used to hardcode
    `~/Developer/leo-chang`, which was wrong on any machine but one."""
    if not check_auth(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    home = str(Path.home())
    shown = str(DEV_ROOT)
    if shown.startswith(home):
        shown = "~" + shown[len(home):]
    return web.json_response({"dev_root": str(DEV_ROOT), "label": shown})


async def api_projects(request):
    if not check_auth(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    return web.json_response(list_projects())

SESSIONS_DIR = Path.home() / ".claude" / "sessions"


def session_meta():
    # type: () -> Dict[str, Dict]
    """Map sessionId -> {name, status, pid} from ~/.claude/sessions/<pid>.json.
    This is Claude Code's own session registry; `name` is what `/rename` sets and
    what `/resume` shows. Newest file wins if a sessionId appears twice."""
    meta = {}
    if not SESSIONS_DIR.is_dir():
        return meta
    files = sorted(SESSIONS_DIR.glob("*.json"), key=os.path.getmtime)
    for f in files:
        try:
            o = json.loads(f.read_text())
        except (OSError, json.JSONDecodeError):
            continue
        sid = o.get("sessionId")
        if not sid:
            continue
        meta[sid] = {
            "name": o.get("name") or "",
            "status": o.get("status") or "",
            "pid": o.get("pid"),
            "cwd": o.get("cwd") or "",
        }
    return meta


def list_conversations(cwd, limit=50):
    # type: (str, int) -> List[Dict]
    proj = find_project_dir(cwd)
    if not proj:
        return []
    meta = session_meta()
    files = sorted(proj.glob("*.jsonl"), key=os.path.getmtime, reverse=True)[:limit]
    out = []
    for f in files:
        sid = f.stem
        summary = ""
        branch = ""
        # First line we skipped as noise. Some conversations contain NOTHING but
        # noise (e.g. only a pasted `claude --continue`), and an empty summary
        # makes the resume picker show a bare hashcode you can't identify — so a
        # noisy label still beats no label.
        fallback = ""
        try:
            with open(f) as fh:
                for line in fh:
                    if not line.strip():
                        continue
                    try:
                        o = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if not branch and o.get("gitBranch"):
                        branch = o.get("gitBranch")
                    if o.get("type") != "user":
                        continue
                    c = o.get("message", {}).get("content", "")
                    text = ""
                    if isinstance(c, str):
                        text = c.strip()
                    elif isinstance(c, list):
                        t = [p.get("text", "") for p in c
                             if p.get("type") == "text" and p.get("text", "").strip()]
                        if t:
                            text = t[0].strip()
                    if not text:
                        continue
                    # Skip command/tool/system noise + machine-fed transcript
                    # excerpts (these make many unrelated sessions look identical);
                    # keep scanning for a real human prompt.
                    low = text.lower()
                    if (text.startswith("<") or text.startswith("Caveat:")
                            or low.startswith("below is a claude code session")
                            or low.startswith("you are reading a claude code session")
                            or low.startswith("here is a claude code session")
                            # Compaction handoff — every long conversation has one,
                            # so it makes them all look alike in the resume picker.
                            or low.startswith("this session is being continued")
                            or low.startswith("the conversation is being continued")
                            # A shell command the user pasted/echoed, not a prompt.
                            or low.startswith("claude --") or low.startswith("$ ")):
                        if not fallback:
                            fallback = text
                        continue
                    if not summary:
                        summary = text
                    # Got both summary and branch — stop early.
                    if branch:
                        break
        except OSError:
            pass
        try:
            size = os.path.getsize(f)
        except OSError:
            size = 0
        m = meta.get(sid, {})
        out.append({
            "id": sid,
            "mtime": int(os.path.getmtime(f)),
            "summary": (summary or fallback)[:80],
            "branch": branch,
            "size": size,
            "claude_name": m.get("name", ""),   # Claude Code's own session name (/rename)
            "claude_status": m.get("status", ""),
        })
    return out

async def api_conversations(request):
    if not check_auth(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    cwd = request.query.get("cwd", "")
    if not cwd:
        return web.json_response([])
    return web.json_response(list_conversations(cwd))


async def api_create_project(request):
    bad = _reject_cross_origin(request)
    if bad is not None:
        return bad
    if not check_auth(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    body = await request.json()
    raw = (body.get("name") or "").strip().strip("/")
    if not raw or ".." in raw:
        return web.json_response({"ok": False, "error": "invalid name"}, status=400)
    parts = [p for p in raw.split("/") if p]
    # "org/name" → DEV_ROOT/org/name ; bare "name" → DEV_ROOT/name.
    #
    # A bare name used to be forced under a hardcoded "leo-chang" org, which is
    # wrong twice over: it buried every project one level deeper than asked for,
    # and on anyone else's machine it invents a directory named after someone
    # else. Type the org yourself when you want one.
    target = DEV_ROOT.joinpath(*parts)
    try:
        target.resolve().relative_to(DEV_ROOT.resolve())
    except ValueError:
        return web.json_response({"ok": False, "error": "path escapes Developer"}, status=400)
    try:
        target.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        return web.json_response({"ok": False, "error": str(e)}, status=500)
    return web.json_response({"ok": True, "path": str(target), "session": parts[-1],
                              "dev_root": str(DEV_ROOT)})

async def api_create_session(request):
    bad = _reject_cross_origin(request)
    if bad is not None:
        return bad
    if not check_auth(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    body = await request.json()
    name = body.get("name", "")
    directory = body.get("directory", "")
    resume_id = body.get("resume_id") or None
    fresh = bool(body.get("fresh"))
    claude_name = body.get("claude_name") or None
    branch = body.get("branch") or None
    if not name or not directory:
        return web.json_response({"ok": False, "error": "name and directory required"}, status=400)
    # Validate at the BOUNDARY, before any of it reaches a subprocess argument.
    safe = safe_dir(directory)
    if safe is None:
        return web.json_response(
            {"ok": False, "error": "directory must be an existing directory under the projects root"},
            status=400)
    directory = str(safe)
    if branch is not None:
        branch = safe_ref(branch)
        if branch is None:
            return web.json_response({"ok": False, "error": "invalid branch name"}, status=400)
    # Duplicate-session guard. Opening a conversation that ALREADY has a live
    # session would spawn a SECOND tmux session on the same transcript — two
    # rows for one conversation (and two `claude` appending the same JSONL).
    # Figure out which conversation this request would land on and, if a live
    # session is already on it, just return that session for the client to
    # attach instead of creating a duplicate.
    #   - resume_id: the explicit target.
    #   - not fresh: the directory's most-recently-modified conversation, which
    #     is then resumed BY ID below.
    #   - fresh: a genuinely new conversation → never a duplicate, skip.
    target_conv = resume_id
    if not target_conv and not fresh:
        convs = list_conversations(directory, limit=1)  # newest first
        if convs:
            target_conv = convs[0]["id"]
    if target_conv:
        for s in get_tmux_sessions():
            if s.get("conv_id") == target_conv:
                return web.json_response({"ok": True, "name": s["name"], "existing": True})
    # Pass the conversation resolved above instead of letting create_session fall
    # back to `claude --continue`, which re-derives "newest in this directory" at
    # launch time and can land on one that another pane already holds. With no
    # conversation in the directory at all, start a fresh one.
    title = None
    if not target_conv:
        used = {s.get("claude_name") or "" for s in get_tmux_sessions()}
        title = session_title(directory, claude_name, used, _agent_status["device"])
    result = create_session(name, directory, resume_id=target_conv,
                            fresh=fresh or not target_conv,
                            claude_name=title, branch=branch)
    if result.get("ok") and title:
        result["title"] = title
    return web.json_response(result, status=200 if result.get("ok") else 500)

async def api_restart_all(request):
    bad = _reject_cross_origin(request)
    if bad is not None:
        return bad
    if not check_auth(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    result = await restart_all_sessions()
    return web.json_response(result)

# Uploads land here. Default to /tmp/webmux-uploads, NOT ~/Downloads: ~/Downloads
# is a macOS TCC-protected folder, so a launchd-started webmux/Claude background
# process (no Full Disk Access) can't read files saved there — the attach flow
# would send a path the receiving Claude session then can't open. /tmp is not
# TCC-protected and any process can read it (note: macOS periodically clears /tmp,
# so treat uploads as ephemeral). Override with WEBMUX_UPLOAD_DIR.
UPLOAD_DIR = Path(os.environ.get("WEBMUX_UPLOAD_DIR", "/tmp/webmux-uploads"))

async def api_upload(request):
    bad = _reject_cross_origin(request)
    if bad is not None:
        return bad
    if not check_auth(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    data = await request.post()
    session_name = safe_session(data.get("session", "")) or ""
    saved_paths = []
    for key, val in data.items():
        if key == "files" and hasattr(val, "filename"):
            safe_name = Path(val.filename).name
            dest = UPLOAD_DIR / safe_name
            dest.write_bytes(val.file.read())
            saved_paths.append(str(dest))
    if not saved_paths:
        return web.json_response({"ok": False, "error": "no files uploaded"}, status=400)
    if session_name:
        paths_str = " ".join(saved_paths)
        # Run in executor so a wedged tmux send-keys can't block the event loop.
        loop = asyncio.get_event_loop()
        await loop.run_in_executor(None, send_to_session, session_name, paths_str)
    return web.json_response({"ok": True, "paths": saved_paths})


# Binding to 127.0.0.1 is NOT a boundary against a browser. A page on any site you
# visit can make your browser issue requests to http://127.0.0.1:3033, and for
# WebSockets the same-origin policy does not apply AT ALL (no preflight, no CORS).
# Since any binary frame is written straight to the pty, a socket that a page could
# open would be able to read the screen and type into it. Hence the Origin check
# below, on the WebSocket and on every state-changing route.
_LOCAL_HOSTS = frozenset(("localhost", "127.0.0.1", "::1", "[::1]"))


def _same_origin(origin):
    # type: (Optional[str]) -> bool
    """True if `origin` is absent or points at this machine.

    Absent is allowed on purpose: curl, native clients and plain navigations send
    no Origin. Only a PRESENT Origin has to be loopback.

    Parses rather than string-matches: `endswith("localhost")` would accept
    `http://evil-localhost`, and `"127.0.0.1" in origin` would accept
    `http://127.0.0.1.evil.com`. Both are the usual way this check is written wrong.
    """
    if not origin:
        return True
    if origin == "null":            # sandboxed iframe / file:// — never trusted
        return False
    try:
        host = urlparse(origin).hostname
    except ValueError:
        return False
    if not host:
        return False
    return host.lower() in _LOCAL_HOSTS


def _same_remote_origin(origin, host):
    """On the remote listener the page is served from https://<lan-ip>:<port>, so
    a legitimate Origin is exactly that: https plus the Host the request came to."""
    try:
        u = urlparse(origin)
    except ValueError:
        return False
    return u.scheme == "https" and bool(u.netloc) and u.netloc.lower() == (host or "").lower()


def _reject_cross_origin(request):
    """Return a 403 response if the request came from another site, else None."""
    origin = request.headers.get("Origin")
    if request.remote not in _LOOPBACK:
        if not origin or _same_remote_origin(origin, request.host):
            return None
    elif _same_origin(origin):
        return None
    return web.json_response({"error": "cross-origin request refused"}, status=403)


def check_auth(request):
    """True if the request came from this machine, or from a remote peer on the
    allowed network holding a valid login token.

    The peer address is taken from the socket, never from a header, so it cannot be
    claimed by the caller.
    """
    peer = request.remote
    if peer in _LOOPBACK:
        return True
    return (REMOTE and _peer_allowed(peer)
            and valid_auth_session(request.cookies.get(AUTH_COOKIE, "")))


# Served to allowed peers WITHOUT login: Chrome fetches the manifest and icons with
# no session cookie, so a login wall in front of them silently blocks install.
_PUBLIC_PATHS = ("/manifest.webmanifest", "/icon-192.png", "/icon-512.png",
                 "/icon-maskable-512.png", "/apple-touch-icon.png")

# Refused to a remote peer even when logged in: these change the server itself.
_LOCAL_ONLY_PATHS = ("/settings", "/api/update", "/api/update/check",
                     "/api/sessions/restart-all", "/api/send", "/api/peers", "/hub/join")


@web.middleware
async def _remote_gate(request, handler):
    """Every non-loopback request passes through here before any handler runs."""
    peer = request.remote
    if peer in _LOOPBACK:
        return await handler(request)
    if not REMOTE or not _peer_allowed(peer):
        return web.Response(status=403, text="forbidden")
    if request.path in _LOCAL_ONLY_PATHS:
        return web.Response(status=403, text="only available on the host machine")
    if request.path in _PUBLIC_PATHS or request.path == "/login" or check_auth(request):
        return await handler(request)
    if request.method != "GET" or request.path.startswith(("/api/", "/ws/")):
        return web.json_response({"error": "unauthorized"}, status=401)
    return web.Response(status=302, headers={"Location": "/login"})


_login_failures = {}  # type: Dict[str, Tuple[int, float]]  # ip -> (count, last)
_MAX_ATTEMPTS = 5
_LOCKOUT_SECS = 300


def _login_page(error="", status=200):
    body = LOGIN_HTML.replace(
        "<!--ERROR-->", ('<div class="login-error">%s</div>' % error) if error else "")
    return web.Response(text=body, content_type="text/html", status=status)


async def handle_login(request):
    if request.remote in _LOOPBACK or not REMOTE:
        return web.Response(status=302, headers={"Location": "/"})
    if request.method == "POST":
        bad = _reject_cross_origin(request)
        if bad is not None:
            return bad
        ip = request.remote
        now = time.time()
        count, last = _login_failures.get(ip, (0, 0.0))
        if count >= _MAX_ATTEMPTS and now - last < _LOCKOUT_SECS:
            return _login_page("Too many attempts. Try again in %ds"
                               % int(_LOCKOUT_SECS - (now - last)), status=429)
        data = await request.post()
        user = str(data.get("username", ""))
        pwd = str(data.get("password", ""))
        # Evaluate both, so a wrong username takes as long as a wrong password.
        user_ok = hmac.compare_digest(user.encode(), AUTH_USER.encode())
        pass_ok = verify_password(pwd, AUTH_PASS_HASH)
        if user_ok and pass_ok:
            _login_failures.pop(ip, None)
            resp = web.Response(status=302, headers={"Location": "/"})
            resp.set_cookie(AUTH_COOKIE, new_auth_session(), httponly=True, secure=True,
                            samesite="Strict", max_age=SESSION_DAYS * 86400)
            return resp
        _login_failures[ip] = (count + 1, now)
        return _login_page("Invalid username or password")
    return _login_page()

async def api_browse(request):
    """List directories, confined to DEV_ROOT.

    This backs the directory picker in the New Session dialog, so DEV_ROOT is the
    only range it ever legitimately needs. Resolve BEFORE comparing, or `../..`
    escapes.
    """
    if not check_auth(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    root = DEV_ROOT.resolve()
    raw = request.query.get("path", "") or str(root)
    try:
        p = Path(raw).resolve()
    except (OSError, ValueError):
        p = root
    try:
        p.relative_to(root)
    except ValueError:
        p = root
    try:
        dirs = sorted([d.name for d in p.iterdir()
                       if d.is_dir() and not d.name.startswith(".")])
    except (OSError, PermissionError):
        dirs = []
    # Never advertise a parent above the root.
    parent = p.parent if p != root else root
    try:
        parent.relative_to(root)
    except ValueError:
        parent = root
    return web.json_response({"path": str(p), "parent": str(parent), "dirs": dirs})

async def handle_mobile_debug(request):
    """Live device readout, for diagnosing phone behaviour on a REAL phone.

    Emulated phones (Playwright/DevTools) get the on-screen keyboard, viewport
    resize timing and dynamic browser chrome wrong, so fixes that measure clean
    in emulation can still be broken on device. Open this on the actual phone and
    the numbers that matter are on screen.
    """
    if not check_auth(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    return web.Response(text=MOBILE_DEBUG_HTML, content_type="text/html")


GROUPS_FILE = CONFIG_DIR / "groups.json"

async def api_groups(request):
    if not check_auth(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    if request.method == "POST":
        # Writes GROUPS_FILE. Cosmetic damage only, but it is still a state change
        # driven from a request, so it gets the same guard as the others.
        bad = _reject_cross_origin(request)
        if bad is not None:
            return bad
        try:
            data = await request.json()
        except json.JSONDecodeError:
            return web.json_response({"ok": False, "error": "bad json"}, status=400)
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        GROUPS_FILE.write_text(json.dumps(data, indent=2))
        return web.json_response({"ok": True})
    # GET
    if GROUPS_FILE.exists():
        try:
            return web.json_response(json.loads(GROUPS_FILE.read_text()))
        except (json.JSONDecodeError, OSError):
            pass
    return web.json_response({"categories": [], "assign": {}})


_MANIFEST = {
    "name": "webmux", "short_name": "webmux", "description": "tmux in the browser",
    "start_url": "/", "scope": "/", "display": "standalone",
    "background_color": "#09090b", "theme_color": "#09090b",
    "icons": [
        {"src": "/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any"},
        {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any"},
        {"src": "/icon-maskable-512.png", "sizes": "512x512", "type": "image/png",
         "purpose": "maskable"},
    ],
}


async def handle_manifest(request):
    return web.Response(text=json.dumps(_MANIFEST), content_type="application/manifest+json")


async def handle_icon(request):
    data = _ICONS.get(request.path.lstrip("/"))
    if data is None:
        return web.Response(status=404)
    return web.Response(body=base64.b64decode(data), content_type="image/png",
                        headers={"Cache-Control": "max-age=86400"})


async def handle_ca_cert(request):
    """The local CA's CERTIFICATE, for installing on a phone. Never the key."""
    crt = CA_DIR / "ca.crt"
    if not crt.exists():
        return web.Response(status=404, text="no local CA yet")
    return web.Response(body=crt.read_bytes(), content_type="application/x-x509-ca-cert",
                        headers={"Content-Disposition": 'attachment; filename="webmux-ca.crt"'})


def _validate_pem(raw, kind):
    """Sanity-check an uploaded cert/key BEFORE it replaces the live one. A broken
    cert makes the HTTPS listener fail to bind on restart. Returns (ok, error)."""
    text = raw.decode("utf-8", "replace")
    marker = "BEGIN CERTIFICATE" if kind == "cert" else "PRIVATE KEY"
    if marker not in text:
        return False, ("not a PEM certificate" if kind == "cert" else "not a PEM private key")
    args = ["openssl", "x509", "-noout"] if kind == "cert" else ["openssl", "pkey", "-noout"]
    try:
        r = subprocess.run(args, input=raw, capture_output=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return True, ""
    if r.returncode != 0:
        return False, ("invalid or corrupt certificate" if kind == "cert"
                       else "invalid or corrupt private key")
    return True, ""


def _cert_key_match(cert_raw, key_raw):
    """A mismatched pair passes both individual checks but fails to bind, so
    compare the public key each carries. Returns (ok, error)."""
    def pub(args, data):
        try:
            r = subprocess.run(args, input=data, capture_output=True, timeout=5)
        except (OSError, subprocess.SubprocessError):
            return None
        return r.stdout.strip() if r.returncode == 0 and r.stdout.strip() else None

    cert_pub = pub(["openssl", "x509", "-noout", "-pubkey"], cert_raw)
    key_pub = pub(["openssl", "pkey", "-pubout"], key_raw)
    if cert_pub is None or key_pub is None:
        return True, ""
    if cert_pub != key_pub:
        return False, "the private key does not match the certificate"
    return True, ""


def _remote_settings_errors(data, lines):
    """Validate the Remote section of a Settings POST. Returns a list of errors."""
    errors = []
    enabling = str(data.get("WEBMUX_REMOTE", "")).strip() in ("1", "on", "true", "yes")
    allow = str(data.get("WEBMUX_REMOTE_ALLOW", "")).strip()
    if allow and _allowed_network(allow) is None:
        errors.append("allowed network must be a private IPv4 range such as 192.168.1.0/24")
    vpn = str(data.get("WEBMUX_REMOTE_VPN", "")).strip()
    if vpn and _allowed_network(vpn) is None:
        errors.append("VPN clients must be a private IPv4 range such as 10.10.10.0/24")
    port = str(data.get("WEBMUX_REMOTE_PORT", "")).strip()
    if port:
        try:
            p = int(port)
            if not 1024 <= p <= 65535 or p == PORT:
                errors.append("remote port must be 1024-65535 and differ from the main port")
        except ValueError:
            errors.append("remote port must be a number")
    if enabling:
        has_hash = any(l.startswith("WEBMUX_PASS_HASH=") for l in lines)
        if not has_hash and not str(data.get("WEBMUX_PASS", "")):
            errors.append("set a password before enabling remote access")
        if not allow:
            errors.append("set the allowed network before enabling remote access")
    return errors


async def handle_settings(request):
    bad = _reject_cross_origin(request)
    if bad is not None:
        return bad
    # This handler rewrites the config and then exits so the service manager
    # respawns with it, so it needs both guards. The Origin check above stops
    # browsers but not curl (an absent Origin is allowed by design), which is why
    # the peer check is here as well.
    if not check_auth(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    if request.method == "POST":
        data = await request.post()
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        env_file = CONFIG_DIR / "env"
        lines = env_file.read_text().splitlines() if env_file.exists() else []
        errors = _remote_settings_errors(data, lines)
        for key in ("WEBMUX_PORT", "WEBMUX_DEV_ROOT", "WEBMUX_CMD", "WEBMUX_RESTORE",
                    "WEBMUX_AUTOSYNC", "WEBMUX_RECEIVE", "WEBMUX_REMOTE", "WEBMUX_REMOTE_PORT", "WEBMUX_REMOTE_ALLOW",
                    "WEBMUX_REMOTE_VPN",
                    "WEBMUX_USER", "WEBMUX_SESSION_DAYS"):
            val = data.get(key, "")
            val = val.strip() if hasattr(val, "strip") else ""
            if key in ("WEBMUX_PORT", "WEBMUX_REMOTE_PORT", "WEBMUX_SESSION_DAYS"):
                try:
                    int(val or "0")
                except ValueError:
                    continue
            lines = [l for l in lines if not l.startswith(f"{key}=")]
            if val:
                lines.append(f"{key}={val}")
        # The password is stored ONLY as a hash, and any WEBMUX_PASS line is removed
        # on save. A new password logs every remote device out.
        new_pass = data.get("WEBMUX_PASS", "")
        new_pass = new_pass if isinstance(new_pass, str) else ""
        lines = [l for l in lines if not l.startswith("WEBMUX_PASS=")]
        password_changed = False
        if new_pass:
            lines = [l for l in lines if not l.startswith("WEBMUX_PASS_HASH=")]
            lines.append("WEBMUX_PASS_HASH=" + hash_password(new_pass))
            password_changed = True
        # Certificate and key: validate both, write both or neither.
        pending = {}
        for file_key, env_key, kind in (("cert_file", "WEBMUX_CERT", "cert"),
                                        ("key_file", "WEBMUX_KEY", "key")):
            upload = data.get(file_key)
            if upload is None or not hasattr(upload, "file"):
                continue
            raw = upload.file.read()
            if not raw:
                continue
            ok, err = _validate_pem(raw, kind)
            if not ok:
                errors.append("%s: %s" % (upload.filename or kind, err))
                continue
            pending[kind] = (env_key, raw)
        if len(pending) == 1:
            errors.append("upload the certificate and its private key together")
        elif len(pending) == 2:
            ok, err = _cert_key_match(pending["cert"][1], pending["key"][1])
            if not ok:
                errors.append(err)
        if errors:
            def _esc(t):
                return t.replace("&", "&amp;").replace("<", "&lt;").replace('"', "&quot;")
            err_html = ('<div class="settings-msg" style="background:rgba(224,85,85,0.12);'
                        'color:#e05555">Not saved: ' + "; ".join(_esc(e) for e in errors)
                        + '</div>')
            return web.Response(text=_settings_html(err_html), content_type="text/html")
        for kind, (env_key, raw) in pending.items():
            dest = CONFIG_DIR / ("cert.pem" if kind == "cert" else "key.pem")
            dest.write_bytes(raw)
            if kind == "key":
                dest.chmod(0o600)
            lines = [l for l in lines if not l.startswith(f"{env_key}=")]
            lines.append(f"{env_key}={dest}")
        if password_changed:
            revoke_all_auth_sessions()
        env_file.write_text("\n".join(lines) + "\n")
        env_file.chmod(0o600)
        import threading
        def _delayed_restart():
            import time; time.sleep(1)
            # Relaunch the standalone .app if present (bundled install); brew/launchd
            # installs have no such app and rely on launchd to respawn after exit.
            app = "/Applications/Webmux.app"
            if os.path.isdir(app):
                subprocess.Popen(["open", app])
            os._exit(0)
        threading.Thread(target=_delayed_restart, daemon=True).start()
        # The server exits and launchd/app relaunches it, so the page that POSTed is
        # now talking to a dead process. Wait for a DIFFERENT pid, not merely for the
        # port to answer: the exit is one second away, so an immediate poll is served
        # by the process on its way out. `_delayed_restart` sleeps 1s, this waits
        # 1.5s before the first poll and then watches the pid.
        _pid = os.getpid()
        restart_msg = ('<div class="settings-msg">Saved. Restarting\u2026</div>'
                       '<script>(function(){'
                       'var was=%d,end=Date.now()+60000;'
                       'function poll(){'
                       'if(Date.now()>end){'
                       'document.querySelector(".settings-msg").innerHTML='
                       '\'Saved. Restarted \\u2014 <a href="/">reload</a>\';return;}'
                       'fetch("/api/update/check",{cache:"no-store"})'
                       '.then(function(r){return r.json();})'
                       '.then(function(d){'
                       'if(d&&d.pid&&d.pid!==was){location.href=location.origin;return;}'
                       'setTimeout(poll,500);})'
                       '.catch(function(){setTimeout(poll,500);});}'
                       'setTimeout(poll,1500);})();</script>' % _pid)
        return web.Response(text=_settings_html(restart_msg),
                            content_type="text/html")
    return web.Response(text=_settings_html(), content_type="text/html")

async def serve_html(request):
    if not check_auth(request):
        return web.HTTPFound("/login")
    return web.Response(text=HTML, content_type="text/html")


# --- HTML/CSS/JS ---

def _settings_html(msg=""):
    cfg = _read_config()
    esc = lambda s: s.replace("&", "&amp;").replace("<", "&lt;").replace('"', "&quot;")
    c_port = cfg.get("WEBMUX_PORT", str(PORT))
    c_cmd = cfg.get("WEBMUX_CMD", CLAUDE_CMD)
    c_restore = cfg.get("WEBMUX_RESTORE", "on").lower() not in ("0", "off", "false", "no")
    restore_cls = "settings-toggle on" if c_restore else "settings-toggle"
    restore_val = "on" if c_restore else "off"
    c_sync = cfg.get("WEBMUX_AUTOSYNC", "").lower() in ("1", "on", "true", "yes")
    sync_cls = "settings-toggle on" if c_sync else "settings-toggle"
    sync_val = "on" if c_sync else "off"
    c_recv = cfg.get("WEBMUX_RECEIVE", "on").lower() not in ("0", "off", "false", "no")
    recv_cls = "settings-toggle on" if c_recv else "settings-toggle"
    recv_val = "on" if c_recv else "off"
    hub_url = _read_json(HUB_FILE, {}).get("url", "")
    hub_status = "not joined"
    if hub_url:
        # ?here= tells the hub page which device this browser is sitting on.
        hub_status = '<a href="%s/?here=%s" style="color:#e8a849">%s</a>: %s' % (
            esc(hub_url), esc(_agent_status["device"]), esc(hub_url), esc(_agent_status["state"]))
    c_dev_root = cfg.get("WEBMUX_DEV_ROOT", str(DEV_ROOT))
    c_remote = cfg.get("WEBMUX_REMOTE", "").lower() in ("1", "true", "yes", "on")
    remote_cls = "settings-toggle on" if c_remote else "settings-toggle"
    remote_val = "1" if c_remote else "0"
    c_remote_port = cfg.get("WEBMUX_REMOTE_PORT", str(REMOTE_PORT))
    c_allow = cfg.get("WEBMUX_REMOTE_ALLOW", "") or suggested_allow_network()
    c_vpn = cfg.get("WEBMUX_REMOTE_VPN", "")
    c_user = cfg.get("WEBMUX_USER", AUTH_USER)
    c_days = cfg.get("WEBMUX_SESSION_DAYS", str(SESSION_DAYS))
    pass_hint = "leave empty to keep current" if cfg.get("WEBMUX_PASS_HASH") else "required"
    c_cert = os.path.basename(cfg.get("WEBMUX_CERT", "")) or "self-signed"
    c_key = os.path.basename(cfg.get("WEBMUX_KEY", "")) or "self-signed"
    if not REMOTE:
        remote_status = "off"
    elif remote_problems():
        remote_status = "on, not started: " + "; ".join(remote_problems())
    else:
        addrs = remote_bind_addresses()
        remote_status = (", ".join("https://%s:%d" % (a, REMOTE_PORT) for a in addrs)
                         if addrs else "on, but this machine is not on the allowed network")
    return """<!DOCTYPE html>
<html><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>webmux — settings</title>
<link rel="icon" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'><rect width='32' height='32' rx='7' fill='%%230f0f13'/><text x='16' y='22' text-anchor='middle' font-family='Helvetica,sans-serif' font-weight='700' font-size='18' fill='%%23e8a849'>W</text></svg>">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Outfit:wght@400;500;600&family=JetBrains+Mono:wght@400&display=swap" rel="stylesheet">
<style>
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body { font-family: 'Outfit', sans-serif; background: #09090b; color: #e4e4ed;
    min-height: 100vh; display: flex; align-items: center; justify-content: center;
    -webkit-font-smoothing: antialiased; }
  .settings-card { width: 480px; max-width: 95vw; background: #0f0f13;
    border: 1px solid #1e1e28; border-radius: 16px; padding: 32px; }
  .settings-header { display: flex; align-items: center; gap: 12px; margin-bottom: 24px; }
  .settings-header a { color: #686880; text-decoration: none; font-size: 20px; }
  .settings-header a:hover { color: #e8a849; }
  .settings-title { font-size: 18px; font-weight: 600; }
  .settings-section { font-size: 11px; text-transform: uppercase; letter-spacing: 0.08em;
    color: #686880; margin: 20px 0 8px; font-weight: 500; }
  .settings-row { display: flex; align-items: center; gap: 12px; margin-bottom: 12px; }
  .settings-label { width: 120px; font-size: 13px; color: #9999b0; flex-shrink: 0; }
  .settings-input { flex: 1; padding: 8px 12px; background: #14141a; border: 1px solid #1e1e28;
    border-radius: 8px; color: #e4e4ed; font-family: 'JetBrains Mono', monospace;
    font-size: 13px; outline: none; transition: border-color 0.15s; }
  .settings-input:focus { border-color: #e8a849; }
  .settings-input::placeholder { color: #55556a; }
  .settings-input.short { width: 80px; flex: none; }
  .settings-suffix { font-size: 13px; color: #686880; }
  .settings-toggle { width: 44px; height: 24px; border-radius: 12px;
    background: #2a2a38; border: none; cursor: pointer;
    position: relative; transition: background 0.2s; }
  .settings-toggle.on { background: #e8a849; }
  .settings-toggle::after { content: ''; position: absolute; top: 2px; left: 2px;
    width: 20px; height: 20px; border-radius: 50%%; background: #fff; transition: left 0.2s; }
  .settings-toggle.on::after { left: 22px; }
  .settings-btn { width: 100%%; padding: 12px; margin-top: 20px; background: #e8a849;
    color: #09090b; border: none; border-radius: 10px; font-family: 'Outfit', sans-serif;
    font-size: 14px; font-weight: 600; cursor: pointer; transition: opacity 0.15s; }
  .settings-btn:hover { opacity: 0.85; }
  .settings-msg { background: rgba(94,194,105,0.12); color: #5ec269;
    padding: 10px; border-radius: 8px; font-size: 13px; margin-bottom: 16px; text-align: center; }
  .settings-hint { font-size: 11px; color: #55556a; margin-top: 2px; }
  /* Secondary action. Amber ghost rather than a second filled button, so it reads
     as subordinate to the full-width Save above it and does not compete for the eye. */
  .settings-btn-sm { padding: 6px 14px; background: transparent; color: #e8a849;
    border: 1px solid rgba(232,168,73,0.45); border-radius: 8px;
    font-family: 'Outfit', sans-serif; font-size: 12px; font-weight: 500;
    cursor: pointer; flex-shrink: 0; white-space: nowrap;
    transition: background 0.15s, border-color 0.15s; }
  .settings-btn-sm:hover { background: rgba(232,168,73,0.10); border-color: #e8a849; }
  .settings-btn-sm:disabled { opacity: 0.45; cursor: default; background: transparent; }
  /* Two-line status: version on top, state below. A single wrapping string pushed the
     button out of alignment as soon as it exceeded the row. */
  .settings-status { flex: 1; min-width: 0; display: flex; flex-direction: column; gap: 2px; }
  .settings-status-main { font-family: 'JetBrains Mono', monospace; font-size: 13px;
    color: #e4e4ed; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .settings-status-sub { font-size: 11px; color: #686880; }
  .settings-status-sub.warn { color: #e8a849; }
  .settings-status-sub.err { color: #e05555; }
  .settings-status-sub.ok { color: #5ec269; }
  .settings-file-btn { padding: 4px 10px; border-radius: 6px; cursor: pointer;
    background: #14141a; border: 1px solid #1e1e28; color: #9999b0;
    font-size: 12px; flex-shrink: 0; }
  .settings-file-btn:hover { border-color: #e8a849; color: #e8a849; }
  .settings-file-name { color: #5ec269 !important; }
</style>
</head>
<body>
<div class="settings-card">
  <div class="settings-header">
    <a href="/" title="Back">&#8592;</a>
    <div class="settings-title">Settings</div>
  </div>
  %s
  <form method="POST" action="/settings" enctype="multipart/form-data">
  <div class="settings-section">Server</div>
  <div class="settings-row">
    <span class="settings-label">Port</span>
    <input class="settings-input short" name="WEBMUX_PORT" value="%s" placeholder="3033">
  </div>
  <div class="settings-row">
    <span class="settings-label">Projects Root</span>
    <input class="settings-input" id="dev-root" name="WEBMUX_DEV_ROOT" value="%s" placeholder="~/Developer">
    <button type="button" onclick="browseDir()" style="padding:4px 10px;border-radius:6px;cursor:pointer;background:#14141a;border:1px solid #1e1e28;color:#9999b0;font-size:12px;flex-shrink:0">Browse</button>
  </div>
  <div id="dir-picker" style="display:none;margin-bottom:12px;max-height:200px;overflow-y:auto;background:#14141a;border:1px solid #1e1e28;border-radius:8px;padding:8px">
  </div>
  <div class="settings-row">
    <span class="settings-label">Start Command</span>
    <input class="settings-input" name="WEBMUX_CMD" value="%s" placeholder="claude --continue ...">
  </div>
  <div class="settings-row">
    <span class="settings-label">Restore on Boot</span>
    <input type="hidden" name="WEBMUX_RESTORE" value="%s">
    <button type="button" class="%s"
      onclick="var v=this.classList.toggle('on'); this.previousElementSibling.value=v?'on':'off'"></button>
    <span class="settings-suffix">bring sessions back after a reboot</span>
  </div>
  <div class="settings-row">
    <span class="settings-label">Auto-sync</span>
    <input type="hidden" name="WEBMUX_AUTOSYNC" value="%s">
    <button type="button" class="%s"
      onclick="var v=this.classList.toggle('on'); this.previousElementSibling.value=v?'on':'off'"></button>
    <span class="settings-suffix">pull and push committed work of open projects</span>
  </div>
  <div class="settings-row">
    <span class="settings-label">Messages</span>
    <input type="hidden" name="WEBMUX_RECEIVE" value="%s">
    <button type="button" class="%s"
      onclick="var v=this.classList.toggle('on'); this.previousElementSibling.value=v?'on':'off'"></button>
    <span class="settings-suffix">let Claude on your other machines message sessions here</span>
  </div>
  <div class="settings-section">Remote Access</div>
  <div class="settings-row">
    <span class="settings-label">Enable</span>
    <input type="hidden" name="WEBMUX_REMOTE" value="%s">
    <button type="button" class="%s"
      onclick="var v=this.classList.toggle('on'); this.previousElementSibling.value=v?'1':'0'"></button>
    <span class="settings-suffix">%s</span>
  </div>
  <div class="settings-row">
    <span class="settings-label">Remote Port</span>
    <input class="settings-input short" name="WEBMUX_REMOTE_PORT" value="%s" placeholder="3034">
  </div>
  <div class="settings-row">
    <span class="settings-label">Allowed Network</span>
    <input class="settings-input" name="WEBMUX_REMOTE_ALLOW" value="%s" placeholder="192.168.1.0/24">
  </div>
  <div class="settings-row">
    <span class="settings-label">VPN Clients</span>
    <input class="settings-input" name="WEBMUX_REMOTE_VPN" value="%s" placeholder="optional, e.g. 10.10.10.0/24">
  </div>
  <div class="settings-row">
    <span class="settings-label">Username</span>
    <input class="settings-input" name="WEBMUX_USER" value="%s" placeholder="admin" autocomplete="username">
  </div>
  <div class="settings-row">
    <span class="settings-label">Password</span>
    <input class="settings-input" type="password" name="WEBMUX_PASS" placeholder="%s" autocomplete="new-password">
  </div>
  <div class="settings-row">
    <span class="settings-label">Login Expires</span>
    <input class="settings-input short" name="WEBMUX_SESSION_DAYS" value="%s" placeholder="7">
    <span class="settings-suffix">days</span>
  </div>
  <div class="settings-row">
    <span class="settings-label">Certificate</span>
    <span style="flex:1;font-size:13px;color:#9999b0" id="cert-name">%s</span>
    <label class="settings-file-btn">
      <span>Replace</span>
      <!-- The filename goes into a SIBLING span. Setting textContent on the label
           would delete this input and the upload would silently never happen. -->
      <input type="file" name="cert_file" accept=".pem,.crt,.cer,.txt" style="display:none"
        onchange="pickedFile(this, 'cert-name')">
    </label>
  </div>
  <div class="settings-row">
    <span class="settings-label">Private Key</span>
    <span style="flex:1;font-size:13px;color:#9999b0" id="key-name">%s</span>
    <label class="settings-file-btn">
      <span>Replace</span>
      <input type="file" name="key_file" accept=".pem,.key,.txt" style="display:none"
        onchange="pickedFile(this, 'key-name')">
    </label>
  </div>
  <div class="settings-hint">Only devices on the allowed network or the VPN client range
  can connect, and only after signing in. Settings and updates stay on this machine.</div>
  <button class="settings-btn" type="submit">Save</button>
  </form>

  <div class="settings-section">Hub</div>
  <form method="POST" action="/hub/join">
  <div class="settings-row">
    <input class="settings-input" name="join" placeholder="join code from the hub; empty = leave" autocomplete="off">
    <button class="settings-btn-sm" type="submit">Join</button>
  </div>
  <div class="settings-hint">%s</div>
  </form>

  <div class="settings-section">Updates</div>
  <div class="settings-row">
    <span class="settings-label">Version</span>
    <span class="settings-status">
      <span class="settings-status-main" id="upd-main">\u2026</span>
      <span class="settings-status-sub" id="upd-sub">checking for updates</span>
    </span>
    <button type="button" id="upd-btn" class="settings-btn-sm" onclick="doUpdate()"
            style="display:none">Update</button>
  </div>
  <div class="settings-hint" id="upd-hint">Pulls, runs the tests, and restarts only if
  they pass \u2014 a failing pull is rolled back, not deployed.</div>
  <script>
  function updSet(main, sub, cls, showBtn) {
    document.getElementById('upd-main').textContent = main;
    var e = document.getElementById('upd-sub');
    e.textContent = sub;
    e.className = 'settings-status-sub' + (cls ? ' ' + cls : '');
    document.getElementById('upd-btn').style.display = showBtn ? '' : 'none';
  }
  // Which process answered the last check. Captured so that after a restart the
  // page can wait for a DIFFERENT process rather than for any 200 at all.
  var updPid = null;
  function updCheck() {
    fetch('/api/update/check', {cache: 'no-store'})
      .then(function(r) { return r.json(); })
      .then(function(d) {
        if (d.pid) { updPid = d.pid; }
        if (!d.ok) { updSet('\u2014', d.error || 'check failed', 'err', false); return; }
        var at = 'v' + d.version + '  \u00b7  ' + d.current;
        if (d.dirty) { updSet(at, 'local changes \u2014 update blocked', 'warn', false); return; }
        if (d.behind > 0) {
          updSet(at, d.behind + ' commit' + (d.behind > 1 ? 's' : '') + ' behind \u2192 ' +
                 d.latest, 'warn', true);
        } else { updSet(at, 'up to date', 'ok', false); }
      })
      .catch(function() { updSet('\u2014', 'check failed \u2014 is the network up?', 'err', false); });
  }
  // Wait for the replacement process, then reload.
  //
  // The signal is the pid changing, not the port answering. `was` is whatever pid
  // last identified itself; if we never learned one, fall back to requiring two
  // consecutive successes after a gap, which at least clears the 1s exit window.
  //
  // Bounded: after ~60s, stop polling and offer a manual reload rather than
  // spinning forever with a status line that says "restarting" and never changes.
  function waitForRestart(label) {
    var was = updPid;
    var deadline = Date.now() + 60000;
    function done() { location.reload(); }
    function giveUp() {
      updSet(label || '\u2014', 'restarted \u2014 reload to see it', 'warn', false);
      var h = document.getElementById('upd-hint');
      h.innerHTML = 'Still waiting for the service to come back. ' +
                    '<a href="#" onclick="location.reload();return false">Reload</a>';
    }
    function poll() {
      if (Date.now() > deadline) { giveUp(); return; }
      fetch('/api/update/check', {cache: 'no-store'})
        .then(function(r) { return r.json(); })
        .then(function(d) {
          // A different pid means the new process is serving. Same pid means the old
          // one has not exited yet, so keep waiting instead of reloading into it.
          if (d && d.pid && was && d.pid !== was) { done(); return; }
          if (d && d.pid && !was) { was = d.pid; }
          setTimeout(poll, 500);
        })
        .catch(function() { setTimeout(poll, 500); });   // down = mid-restart
    }
    // Do not poll immediately: _schedule_restart() has not exited yet, so the first
    // answer would come from the process on its way out.
    setTimeout(poll, 1500);
  }
  function doUpdate() {
    var b = document.getElementById('upd-btn');
    b.disabled = true;
    document.getElementById('upd-sub').textContent = 'updating\u2026';
    document.getElementById('upd-sub').className = 'settings-status-sub';
    fetch('/api/update', {method: 'POST', headers: {'Content-Type': 'application/json'}})
      .then(function(r) { return r.json().then(function(d) { return {s: r.status, d: d}; }); })
      .then(function(x) {
        b.disabled = false;
        if (!x.d.ok) {
          updSet(document.getElementById('upd-main').textContent,
                 x.d.error || 'update failed', 'err', false);
          if (x.d.detail) { document.getElementById('upd-hint').textContent = x.d.detail; }
          return;
        }
        if (!x.d.updated) { updCheck(); return; }
        // The process is about to exit and be restarted on the new code, so this
        // page is talking to a corpse. Wait for the REPLACEMENT, identified by a
        // DIFFERENT pid. Polling for a 200 does not work: _schedule_restart()
        // sleeps before exiting, so the first poll is answered by the process that
        // is about to die, `r.ok` is true immediately, and the reload lands
        // mid-exit. That is why this used to need a manual refresh.
        updSet(x.d.from + ' \u2192 ' + x.d.to, 'restarting\u2026', 'ok', false);
        waitForRestart(x.d.from + ' \u2192 ' + x.d.to);
      })
      .catch(function() { b.disabled = false; updSet('\u2014', 'update failed', 'err', false); });
  }
  updCheck();
  </script>
</div>
<script>
function pickedFile(input, labelId) {
  var el = document.getElementById(labelId);
  if (el && input.files && input.files.length) {
    el.textContent = input.files[0].name;
    el.classList.add('settings-file-name');
  }
}
function browseDir() {
  var current = document.getElementById('dev-root').value || '/';
  loadDir(current);
}
function loadDir(path) {
  fetch('/api/browse?path=' + encodeURIComponent(path))
    .then(function(r) { return r.json(); })
    .then(function(data) {
      var picker = document.getElementById('dir-picker');
      picker.style.display = 'block';
      picker.innerHTML = '';
      var up = document.createElement('div');
      up.textContent = '.. (up)';
      up.style.cssText = 'padding:4px 8px;cursor:pointer;color:#e8a849;font-size:13px';
      up.onclick = function() { loadDir(data.parent); };
      picker.appendChild(up);
      var cur = document.createElement('div');
      cur.textContent = '[ Select: ' + data.path + ' ]';
      cur.style.cssText = 'padding:4px 8px;cursor:pointer;color:#5ec269;font-size:13px;font-weight:600';
      cur.onclick = function() {
        document.getElementById('dev-root').value = data.path;
        picker.style.display = 'none';
      };
      picker.appendChild(cur);
      data.dirs.forEach(function(d) {
        var el = document.createElement('div');
        el.textContent = d;
        el.style.cssText = 'padding:4px 8px;cursor:pointer;color:#9999b0;font-size:13px';
        el.onmouseover = function() { el.style.color = '#e4e4ed'; };
        el.onmouseout = function() { el.style.color = '#9999b0'; };
        el.onclick = function() { loadDir(data.path + '/' + d); };
        picker.appendChild(el);
      });
    });
}
</script>
</body></html>""" % (
        msg, c_port, esc(c_dev_root), esc(c_cmd), restore_val, restore_cls,
        sync_val, sync_cls,
        recv_val, recv_cls,
        remote_val, remote_cls, esc(remote_status), esc(c_remote_port), esc(c_allow),
        esc(c_vpn),
        esc(c_user), pass_hint, esc(c_days), esc(c_cert), esc(c_key), hub_status,
    )

# App icons: an amber W on dark, drawn programmatically. base64 PNG.
_ICONS = {
    "icon-192.png": """
iVBORw0KGgoAAAANSUhEUgAAAMAAAADACAYAAABS3GwHAAAHfklEQVR42u2dMa5jRRBF3w4mIEKyBAkiIJqICCFBRIwsNkCO
HLAFRPRTUkLkFbAM9vATdmHcko0MfOzn11XVXXWPpRPMaKSxu+tW3a6uZy/LJK937z7YnzmcOV54PXOCErze7Gvb4/2i/roE
PIGOMI4ygrgJejYf3qKeGM4faHfmhUwPT1aGFjO7CoHPhkIPuYRA4IOsEC4eH6sDntZoP2vW53ALkYflHVkfqAaDg//ARsBg
DqOCH8sD01gigh8QAcEPiIDgB0RA8AMioNsDdIeM+vwsKGRkb3HDyyUXZL4s2+H7gfMA1gewQlgfwAqtEgDz/FDueYJnsj8L
BhXZkf2BKkD2B6oA2R+oAv8RAJ0fKN8Rou8P3Atw6wvcDv9TACwMyID9AWwQ9gewQXR/QL0bxGKA7DkA/w/S5wCe9wXp54Y5
AIP0QRgBgLoA6ACBbieIRQDpThCLAAgAAAEAIAAABACAAAAQAAACAEAAAAgAAAGM48v3H51+/v796dcfP/+b9uf292wme1FW
AJ9+/OHp95++OP352zf/S9uA9u8ITv+9aGt9by/aXmXZiyXDgv/xy9d3F/xK+3eIgL0oI4BnFvx24QlWH7bsxewimFoAzVM+
s+BXfvj2MwLWmLamW/ai7SEC2MiWBacKzJH9b0EAG7sMWxe8QWeIvUgtgO+++qRr0WcvvZnYakWvtL1EAMECwAbNYX8QwCAB
NGiJ2nTievcBAQQfgukGje/+cAg24NGN4yPajSRB3MejG/hHtD1EANgg7A8CwAZhfxAANgj7gwDIQjlQqL4LPhSUz18LpRiU
refCYQyUmw9pngjDBmF/pJ8JxgZhf6QF0DuRyHBc3PBbpkncNALonUnnGQHWOf3XoihlJiotAsAGkWQQQLXy3P7/tw6Z7e9m
eG9qNnMhQ83VXRnZrVKssAstuvne9ygRKLaa0wkg4yXNlswaXalULxtTfjt0pmv6nsCKFKrquElKAWSyQT2+OrIKqN60pxRA
FhtkYSuyvM+ss1ZpfyAjgw3q7apEVQHladu0Api9ZFtk1agqoPzYaVoBzJ61LLJ/VBVQ/uKBtAKY2bdaZn/vKqD+1TOpfyRv
Vhtkmf29q4D6t26kFsCMNsgj+3tmWvXvXUotgBltkEf296oCfPNegd8J7h2Os7RBntnfI+B67U+F8fL0AphpgtEz+3tUAR4w
KiCAWWbYI7K/ZRXgEdMiApglk0Vk/5neb5Wn60oIYPRmRmZ/qyqA/SkkgNHlPDL7WwQg9qeYACz62VsDakT2760CFoKtEjdl
BDDqRnNE9u8VLd+yV1AAIy51Rmb/ke+50veslhHAiGv9kdl/axXgm7YLCyDSBs2Q/bdUAexPYQFE2iCL7N9akb3tyGeqAPan
uAAsbNCaDbbK/s2OWFiStcK1SBDV4qWcACJKvFX2t7qUWlsF+MVNAQF4H/Iss7/le15TBfjNZQEBePtc6+wfVQWY/RcRgKcN
8sj+UVUA+yMkAC8b5JX9I6oA9kdIAB42yDP7e1cB7I+YADzGfb2zv2cVYPZfUACWmx6R/T2rALP/ggKwnHmPyv4eVYDZf1EB
WGW+yOzvUQWwP8ICsNj86OxvXQWwP8ICsOh+RGd/6yrA8JuwACz63yOyv2UVYPhNXAC9N6AjL5BGV4Fqs/+SAhhpgywOkCOr
QHX7IyGAkTbIYnxgZBVQiA0JAYywQZbtwxFVQMH+yAhghA2yHB4bUQUU7I+MAKIfYPe4PIquAlWH3yQFYPGMwOjR4cgqUHX2
X1oAUQHkOToQVQWqzv5LCyDKBnkGT5SIVeyPlAAibFDE4Jh3FVCyP3IC8M6gEdahwmdAAImfEZhhbNizClSe/ZcXgGfwRGZO
rypQffYfATh9o/OIwPEQcvXZfwTgZING+GaPKqBmfyQFYJ09R9qGKp8DASS2QSO7JpZVQNH+yArAajhuhqxpVQVUht8QgOEz
AjP0zK2qgGocyAqg9xmBmTxzbxVQmf1HAIY2aKYb094qoGp/pAXQY4Nm7Jj0VAHlGJAWwNZu0IzzMlurgGr3BwFcRqSfzZwz
T0s+O+3aPrvS6DMC6BTB7AFT6bMggODAeZQ9W6ckQ8C09/iow9U+K8GPAN6cE2qeuAXQlfbnjDMylT4LAgBAAAAIAAABACAA
AAQAgAAAEAAAAgBAAAAIAGC1AF5ZCBDltQngyEKAKEcEAPICOLAQIMqhCWDPQoAo+6W9WAiQ7ABdX3SCQLIDdCMADsKgdwC+
EQDnAND0/zciYFFAz/9jg0Da/mCDQN7+0A0Cye7PGwJ4YYGgOC/3BLBjgaA4u+XeiyoAktmfKgDy2Z8qANLZ/19VgI4QlOn8
rM7+3AuATN9/hQi4HYZ6t75YIcD6YIUA67NaBDw3DPme97V8cR4ACd+PCIDgRwRA8CMCIPgRARD8dIdAptuz8Z6AyzIYccm1
X2Z4XW6MsUQQZnm6b3ipBkDW96sGPE8A5vP8U2Z9hAAE/johYI3gGauTO/DvnBE4LMO9w+1+UXjdiIHKoJ3pdYJ+hSAOlwVB
GDUD/XjZ42kC/i9MXaVSehwnugAAAABJRU5ErkJggg==
""",
    "icon-512.png": """
iVBORw0KGgoAAAANSUhEUgAAAgAAAAIACAYAAAD0eNT6AAAVJ0lEQVR42u3dMY4jxxUGYN5gAkcGCNiJ4ECRIoGBYECOFAuE
LuBcYKArCI6YOlVozAl0Asa6AxPfYjW15mjp1YicHXazq97/NfAFlldrg012/++9qu7VytHN8fDwp+2Zx48cnrwD6NzhhevX
b9c2V3pH8k1+c/oh7E8/jKMLBhDoeLoG7k/XxI07hKPSzX59Vs2r4AFe30Fo1861O4ljpBv+7vTl9UMGmMbj6doqEDi6m9tr
5QPcd3RgPYFj0Zu+HyPA8t0BYcDhpg8gDDgc06zY3/tRAQxnb2eB4y03/p1V+wBldhXs3Nkc11bwq/YBancF7CRw/F+b32wf
IGutgPFA+I1fmx8gezwgCLjxAyAIOKrO+LX6Abg0GrBGwOI+ACwWdIy8nc8jegH4VEfbB8ed87vxAzBFELA+QLsfAGMBR283
/62qH4CZuwHeNWB1PwB2CzjM+gGwNsBxl5u/WT8Ai68NcEe+b8vfk/wA6OlJgkYCFvoBYIGgY+qH+viSAdAzDw+a+OZvlT8A
w+wScOeeZt6v5Q/AiCMB6wLc/AEQAhyvXeznywNABRYHuvkDIAQ43PwBEALc/N38ARACbPMDANsE3fwBQAjQ9gcA4wA3fwAQ
Atz8AUAIcPMHACFg+cf7OtEA8Hvryjd/z/YHgJfVfHeAmz8AXA8B9voDgGcEDH3z3zmZAPBJdlb8A4CdARb9AYBFgX0HgIOT
BwA3OYx28987aQAwif0oN/+NkwUAk9qY+wOA9QD2+wOA5wPY8gcAtgZq/QOAUYBV/wBgV4BV/wBgV4C3/AHAMKMAL/oBgEw7
C/8AwIJAC/8AwILA+ap/HzwALG99zwDgiX8A0IdH2/4AwLbA2QLAwQcNAF05qP4BQBdA9Q8AugCqfwDQBbDyHwDsCLDvHwA8
F8BT/wBgQPspA4APFAAG4Y1/AJBpZ+sfANgSaOsfANgSaPEfAFgMaPEfAIQvBnz6F7c+PAAY2taT/wAgz6P2PwAYA2j/A4Ax
gPY/ABgD+LAAIGwMoP0PAIFjAO1/AAgcAzz9oaMPCgBKOV67+a99SABQ0tqrfwEgz878HwCsA7D9DwBitwOa/wNA4DoA+/8B
IPB5AOb/ABC4DuDpHx58MABQ2sECQABIXwj49A82PhQAiLCxABAAkhcCPv2HvQ8EACLs7QAAgOSdAA/eAAgAKY52AABA8k4A
HwYAhAUAOwAAIHAngAAAAAIAABASAGwBBIC0rYACAAAIAACAAAAAVA0ABx8EAEQ5eAgQAAQSAABAAAAABAAAQAAAAAQAAEAA
AAAEAABAAAAABAAAQAAAAAQAAEAAAAAEAABAAAAABAAAQAAAAAQAAEAAAAABAAAQAAAAAQAAEAAAAAEAABAAAAABAAAQAFjG
d19/9p7PAnB9QAAo6O9f/OXd999+/u6nH75899//fPOHfvn3P97/mfZn//bXP/vsIED7rT9fH9o14NI14vn60K4pPjsBgI61
H+q1H/QlP//4lQoAClf47Tf+1utDu7a0a4zPUgCg0I3/pR+6xA91OoJTXx8EAQGADlp5tyT6a1r7z2gAxr0+XBsD3qJde1wf
BAAWaufN9cPWDQBV/2sZGwoAFLz5+5GD64PrgwBA8I/bjxxcH1wfBABCf9zP4wAzP+h35n+vtr8QIAAQ9uN+DgHOB/Snl+uD
IkEAYGJzrvb/VP/65xfOCXSk/SZ7uT60a5VzIgBQpPX/Eikf+ukO9nZ9MAoQACjU2pPyQXfQqFAAILz61wUA1b8ugABAYLq3
FgDM/nUJBQBm1uuPW5sPjAevcY4EAAq2/595TDAso/32er8+GAMIALzRnC/yMAYA7f+5tWuYcyUAUDQAmPOB9UECgABA0Pzf
bgCw+t86AAGA8ADw/befO19wR+03JwAgAAgAxgCg/S8AIAAIAMYAoP0vACAACAC2+4DtwQIAAoA2n9W+YHeQ8SACgB+6pA86
gwoDAQArfY0BQPvfDiEBgMWN8KhPaR90BT0qXABgBr2/7MMYALT/vSxMAGAGIzzv2xgAtP+9J0QAIHwM4EcPigHtfwEAbT/A
OBABAAt/AAuCEQAw+wOsBUIAwBgA0P5HAMAYAND+RwDAE8AgkyeCIgAw1EXAS0BgGiO9FEz7XwDAheC99t5y5w3erv2GBH8E
AIZrBRoDgN88AgCqAUDXDwEAFwRA4EcAwIpgwM4fBADqVAX2BEPGsz90+wQAPBXMtiAI2/br6Z8CAHfiueCg/e/9HwgAgTwa
FLT/PfobAcAYwBgAtP+1/xEAjAGMAUD7X/sfAcAYwEUChHvtfwQAbUJtQjDeM95DALBQSKUAOnsW+AoAmBUaA4D2v7U9AgDG
AMYAoP2v/S8AYAzgcaEwH4/5RgCg9BjAC0PgZV70hQBA6arBK0PhZV71jQCACwcI8oI8AgD1WofGAOA3jACA6gF08XTxEABI
uYA4ZzDmdl4BXgBAC9EKYrCTBwGApXmEKHiWh0d6IwB4ipgxAGj/e5onAkAKzxEH7X/v80AAMAYwBgDtf+1/BABjAGMA0P7X
/kcAMAZQUUQ9J6K1mlu1eSkgtv+u/Zn2Z+3z1rHT/hcAMFN0URn4u3DL8yHav2udhrBuzY4AgLaituJAN/4pR0Ht73LxN65z
zgQALCwyBui41T/nuW9/t9GABbsIABgDGAN0dkO5R0XZ/jcENu1/BACMAYwBQgOfG4L2PwIAxgDeLhba7REC3j6q0f5HAMAY
wAtGhr6RCG6fzou7EABQZXjF6E3nt4c2cvv/IAR8mtFe3e38CgC40LjQWERmEadgjgCAVqMxgC1ktnL6TSIAoNpQbUR3dpw7
XTkEAFxwbDcKfYCMLkCt7blCnQCAlqMVxwKdG4adOQgAqBjtOXYudQESns3hXAoAeOqYMYDqXxfA0zkRALBlzBhA9a9yrN7+
t7VTAMDNwxhA9a8LoP2PAIAxgPajAOcG4veHAIAKxA1E9a8LoAOHAIAZpBmkm4cQZw0OAgBWIWtDhlb/ugB24SAAYAygggyt
/p1D7X8EAIwBjAECq39dAO1/BACMAdw8Qqt/XQDv4kAAwBjA28gCq//0IDfa2zi1/wUAivM+ctW/LoDfmt8aAoCqRPWo+nce
ncfobpsAgAuTC5PqXxdA0EYAQGtSa1I4c5PxG0MAQHVicZLqXxfAYlsEAFSatic5J7oAttsiAOABJR5QovrXBfDALQQA3HCM
AVT/yRWnR24jANA9LykRxtx0stv/XrolAPggjAGMAVT/ugDa/wgAGAMYAzgHugDa/wgAGANoV6r+dQH8nhAAULGoWFT/zqeO
GgIAZpZmlqp/XQBrahAAsGpZ21L1n9kFsKsGAQBjADcM1X9YF0D7HwEAYwBjANV/YKjT/kcAwBhAxaj6d061/xEAMAbw9jLV
f/UugLdrIgAwNO8vVynqAvjtIAAQaLQqZsSbheq/ZhdgtFA3avcMAQAXsmEvZKr/esFOcEYAwBjASmbVf2AXYLQdNNr/CABY
zKT6V6VaPIsA4EPA08xU/7oAnqKJAEA0DzRR/esCeIAWAgCBPNJU9a8L4BHaCAAYAxgDqP51AbT/EQAwBjAGUP2rWrX/EQAw
BnBxU/2HdgFGC8na/wgAaG8KUboAxmQgAGCBk+pfF8BCWQQAMONU/Qt41sggAIAxgOpfF0D7HwEAYwBVourf+dX+RwDAGMCL
TlT/eV0AL8xCAMAYwA1C9R/YBRgt4LmGIQAQc8Fb8m1nqv/aIW+0t2WO9FZFBAA6NFrLc6kxgOq/fhfAbwEBgCiqHtW/c6wb
hgCAMYALn+o/sgsgCCMAYAxg5bPqP/AGZ0cMAgDGAPY+l6n+2xPtRnuq3VJdgNGeiaH9jwCAp5+p/i/eJEYLd0t1ATwVEwGA
WJ5/Xq/6H/Xc3rsL4L0YCABE8wjUetX/qCOee3cBPBIbAQBjAGOActW/LoD2PwIAGAMEVv+6ANr/CABQruqd62JYrfrXBagT
erX/EQDQDp2xHVqt+tcFMPZCAAALokKrf10AC18RAMBMNLD61wWw5gUBAIwBQqt/XQDtfwQA8FjUwOpfF8DjrxEAoNQYYIoX
o6RU/7oA/+MFWAgAUKA6mqIqTKn+dQHGPN9e/oMAwN0kXSDTqv/0LkBiwEUAgLIt0lvGAGnVf3oXIOm7jQDgg0CVpPrXBdD+
RwCAmhdK1b8uQLVtrtr/CAAYA8ywUjq9+k/sAiTucEEAAI9KVf3HdwHSH3WNAADxT0tT/Wd2AbzsCgEAwp+XrvrP6wKkv+cC
AQDixwCq/8wugPY/AgCEjwFU/5ldAO1/BAAoXhleqpxU/5ldgNHOu/Y/AgBdqDQ7Vf1ndgGqrmUBAYDZVWifqv5zuwBVd7OA
AMDsKiygUv1ndgGqP88CBACMAS5UzKr/3C6A9j8CAASPAVT/uV0A7X8EAAgbAzzfOFX/uV2A0YKM9j8CAMYAE75IRfWf2wWo
/kIrEABwQ/iDm4DqP7sLMFr4WzLwIQBAqafoqf6zuwCV32wIAgB3NVpLVfWf3QUYcWQFAgDGAMF6agU759r/CAAw/KI61b8u
gPY/AgAYA6gEdQG0/xEA4LVGXlmv+tcFGO1NhiAA0JXRnq6m+tcFGO3lVSAAoBpU/TvvzjsIABgDqP51AbT/QQDAGEAVqAug
/Q8CAPc02suBVP+6AF7+gwAAExjt5UCqf10AL/9BAICJuIhnPgFOF2AariEIABgDqP51AbT/QQDAGED1rwug/Q8CAMYAqn9d
AO1/EAAwBlD96wJo/4MAwOK8HCj76W+6AF7+gwBAKFVg9rvfnf/s848AQLj2PnMX9txnv+sCvF77rbhmIABgDKD60wXQ/gcB
ADcA1b8ugAAIAgDGAC7+QqD2PwgAqABV/74DvgMgANCd9l5zF/ns1q8uwGXtN+JagQBASe395i702ZWfLsDL2m/DNQIBABd/
1b8ugBAIAgDGAC78gqD2PwgAGAOo/nUBtP9BAGA0Xg6k7asL4OU/CAAEau85d9H30BddgA/ab8K1AQGACC76Fn3pAnzgmoAA
gDGA6l8XQPsfBACMAVT/ugDa/yAAYAyg+tcF0P4HAQBjANW/LoD2PwgADKe991z1T3IXoP0GnH8EAFz0Vf+6AMIgCABkaO8/
d8EnMRC2777zjgCAMYDqn7AugPY/AgCqPtU/vg8gAJAn4eVAqn9dAC//QQCAwAu+ak8XQCBEAICPtPegu9iTFArbd955RgCA
4mMA1b8ugPY/AgCEVXyqf98J3wkEAAgcA6j+dQG0/xEA4AqVHgldAOcVAQA+Uu3lQKp/XQAv/0EAgFdo70VX/VO5C9C+484p
AgAUHgOo/nUBtP8RACBsDKD61wXQ/kcAgMAxgOpfF0D7HwEAwsYAqn9dAO1/BAB4o/aedNU/lboA7TvtHCIAwBXtPemqfyp1
Adp32vlDAICilZ7q33fDdwMBAMLGAKp/XQDtfwQACBwDqPB0AbT/EQAg7CKv+tcFEA4RAGBC7b3pLvCMHBDbd9j5QgCAglWe
6t/3w/cDAQAm1t6brvpn5C5A+w47VwgAUGwMoLrTBdD+RwCAwN0Aqn9dAKv/EQAg7AKv+tcFEBARACCsC9Bauy7ufYXE3kZF
qn8EACi4FsDFXUg0+0cAgLAdAT/98KXz0al2bqz8BwEAVZ7Wv1GA7hAIAKjy3PyFAN0hEAAQAtz8hQA3fwQAHwLGAW7+QoC2
PwIADLQwcM6LvL3+nhFwLRxa8IcAAIUu8j//+JULe7Gg2M6pcAgCAEVbvq0Ve0tHoM1x3fhrB4Fb1o+071b7jhkJIQBAxxf6
VqFdu9i3C3r7M999/ZmLelhYbOe8nftrgbH9mfZdEgwRAGDwi74LOZeCozCIAAAACAAAgAAAAAgAAIAAAAAIAACAAAAACAAA
gAAAAAgAAIAAAAAIAACAAAAACAAAgAAAAAgAACAA+CAAQAAAAAQAAEAAAAAEAABAAAAABAAAQAAAAAQAAEAAAADuGQAOPggA
iHJoAeDRBwEAUR4FAAAQAAAAAQAAKBsAtj4IAIiyFQAAQAAAACICQDt8EACQY/V8+DAAIDMAHH0gABDheB4AbAUEgJQtgGcB
YO8DAYAI+/MAYCcAACTtADgFgI0PBAAibFbnhw8EAIJ2AJwFgIMPBgBKO7wUAOwEAICUHQAWAgJA4ALAswCw9sEAQGnr1UuH
DwYAghYAWgcAAIHz/7MAsPMBAUBJu0sBwDoAAEia/3szIACUdVxdO6wDAICg+b/nAQBA0P5/2wEBIHT7nzEAAAS3/40BACC0
/W8MAACB7X9jAAAIbP8bAwBAaPvfGAAAAtv/ZwFg7wMEgCHtbwkAGx8gAAxps7rlePoLDj5EABjKYXXr8eAVwQAwmt1qisMH
CQABi/8sBgSAwMV/LwSAtQ8UAIawXk15PHgyIAD07nE19WFLIAAU3/pnSyAABG790wUAANW/LgAApFb/ugAAEFr92xEAAAEr
/z0XAADC9v17OiAAdG+/uvdx6gIcffgAsIjj3at/bwoEgMXtVkseugAAcP/qf7X0YVsgABTd9mdBIAAEL/yzIBAAQhf+XQgB
WycGAGa1XfV4PHhCIADM5XHV62EUAAAhrX+7AgAgZNW/XQEAELjq/5Uh4OCkAcBNDqvRDusBAKD43N/WQAAI2fLnhUEAMJvd
qsLh+QAAUGC/v7cGAsA8c/9VtcOiQAAouujvlSHASQaA36t587czAACKrvgXAgDAzV8IAAA3fyEAAOJv/p4RAIC9/uGHEACA
m39uCDAOAEDbXwgAADd/IQAA3PyFAABw86/72GDvDgBgVHWf7S8EAICbv22CAGCb3+QhYOdLBUDndu7Y8y0ONBIAoMeWv8V+
d1gXcPBlA6ATB/P++waBvS8dAAvbuyMvEwI2RgIALNTy37gTLz8SsEsAgLut8tfyt0AQAAv9HJ10A6wNAGDyWb+q39oAAMz6
HQM8PEgQAOAtN34P9TEWAEC732G3AABW9zuGXB/gSYIAnD/Jz5xfEADAjd+REgSMBgCyWv1u/A6LBQEs7nM4PmwfNB4AqNHm
t53P8abxgK4AwJjVvja/Y5IwsLVWAKD72b5n9TuEAQA3fYdj/jDgkcMA8zu66Tt63Umw0x0AmLzK31nB7xgtEDx3COwqAHjd
qv3H07XTDd9RbmfB9rRC1egASG/l70/XRCv2HfHrCbZnXYNzOgjASBX8ud+uba70/Ry/AjV2vDN1ATx3AAAAAElFTkSuQmCC
""",
    "icon-maskable-512.png": """
iVBORw0KGgoAAAANSUhEUgAAAgAAAAIACAYAAAD0eNT6AAAPDklEQVR42u3dPY5c1RaAUc/AARERJBYBUUeOEJKJiAk8AedE
ngLyDEgdMgSGwTCYRaPdkqVWU2V3uercs39WsCI/Pb13u6rud/a5Py9evvzmHgCY5YWDAAACAAAQAACAAAAABAAAIAAAAAEA
AAgAAEAAAAACAAAQAACAAAAABAAAIAAAAAEAAAgAAEAAAAACAAAEAAAgAAAAAQAACAAAQAAAAAIAABAAAIAAAAAEAAAgAAAA
AQAACAAAQAAAAAIAABAAAIAAAAAEAAAIAABAAAAAAgAAEAAAgAAAAAQAACAAAAABAAAIAABAAAAAAgAAEAAAgAAAAAQAACAA
AAABAAAIAAAQAACAAAAABAAAIAAAAAEAAAgAAEAAAAACAAAQAACAAAAABAAAIAAAAAEAAAgAAEAAAAACAAAQAAAgABwIABAA
AIAAAAAEAAAgAAAAAQAACAAAQAAAAAIAABAAAIAAAAAEAAAgAAAAAQAACAAAQAAAAAIAAASAgwAAAgAAEAAAgAAAAAQAACAA
AAABAAAIAABAAAAAAgAAEAAAgAAAAAQAACAAAAABAAAIAABAAAAAAgAABAAAIAAAAAEAAAgAAEAAAAACAAAQAACAAAAABAAA
IAAAAAEAAAgAAEAAAAACAAAQAACAAAAABAAACAAAQAAAAAIAABAAAIAAAAAEAAAgAAAAAQAACAAAQAAAAAIAABAAAIAAAAAE
AAAgAAAAAQAACAAAEAAAgAAAAAQAACAAAAABAAAIAABAAAAAAgAAEAAAgAAAAAQAACAAAAABAAAIAABAAAAAAgAAEAAAIAAc
CAAQAACAAAAABAAAIAAAAAEAAAgAAEAAAAACAAAQAACAAAAABAAAIAAo6Ifvv73//bcf7z++f33/71+//s8/f/7y8G9v37xy
vGglPtPx2Y7P+KnPfvxbfDfiO+J4IQBo4+e77+7//uOnkz9858QP5Yd3d44fpcVn+NxJ/5z4rsR3xvFDAFD+B/CSH79TIWAi
QMUV/6Un/qcEMAKAsuP+a38A/RgyMXqfBrBtAQQAY0/+j/dJHV8yO3d9iwhAAODkf6W4UMpxJqP4bK763IsABAAjV0BPuUCK
jBe6rv7cm4AhAEh94dPqH8FPqyHHm0xWTr0ec0EsAoDRP4K2Apgy+he/CACMQE/cK+24k8Glz7iwBYYAwN7/lVwURYaLXo/+
3LsWAAHA2PG/bQAmjv9tAyAASOnoH0HbAEwc/3/i2CMAGHX1v20Apo//3Q2AAEAA2AZg4PhfACAAEAC2ARg6/hcACAAEgP1Q
hl33IgAQAPgx9GOI6AUBwMzbAN0XzaTnXrgNEAGAH0QrIgZPvAQvAgAjUdsA+KyDAMCqyN8A0y4QAPhhBKELAoAJo1FvSWO1
o996afyPAMDq6Bk+vLvzN2Cp+IyZciEA4ISdT0dzexSdb3f11EsEAKntfD66bQA6j/+99wIBQGo735BmG4DO439vvkQAYBvA
NgDG/yAAsA1gpUT3yZbxPwIAP5Z+LBG1IAAwLjUuxbYWCABcMGXFhAtbQQDglil/B9zaCgKAUdsAnpnOrex8x4XxPwIA2wAe
m8omxv8IACi2DeDFKVzLC64QAFBw9WQbgMrjf1MsBAB+QP2AImBBAGCEahsAn10QAFhFWUVhegUCAD+kbqPCbawgADBKdSU1
7mABAYB7qcEzLEAAcCAvU8H438usEAAM5HnqGP97jwUCgIG8UQ3jf2+yRABgG8BYdfNFmac4Nj6nCABouQ0weWUVx/45J7b4
z0weQe+eVBn/IwDw4+rHdXt0OV4iFQEArq4uGFu3ONbx3zHppORuFQQAuMCq9B7/LUMr/rsmXCPgQlUEALjFyvEdeCulW1UR
ANB4G6DzM9ZvNfafuh3gnRUIAGi+DeAEJqBOMf5HAMABe9RetFJ3a6XjqNpnEgEAA1ZbHVexR1693vFuip3jfy//QQAwih/c
2hdWdpsCCFIEABi5Wv0PmwL4LCIAwKrL6n/gFMA0CgEAbruy+h84BXBbKgIAho1eq69gdz9UyTE0/kcAwFc/uMa91zVX/12m
AB5NjQCAgSexytsAGVb/HaYAXk6FAIBNPH+97uq/+onMeykQAA4Cg7cBKv4IZ1r9Vw6p3fFp/I8AwDaAK9nLrv4dR+N/BABY
iQ1d/VecApg8gQDASa3Uj3HG1X/FVa1rT0AA4GrsMieuzKv/aic2d5+AAMD92GW2ATKv/ivFlOdPgADA6rbME9kqrP6rTAE8
gRIEALYByjyTvcLqv8oUwDsoQABgG6DEW9kqrf4rrHKN/0EAYDRbYhug0uo/+xTAZwwEAFZnJbYBKq7+M08Bdo7/M0+ZEADg
B9rqv/UUQGCCAMA2QPoRbeXVf8YpgM8WCABsA5S4SKvy6j/jFMBFpiAAsA2Q/jatDqv/bFMAt5mCAMA2QPoTVofVf6YpgAdN
gQCggOmPau20+s8SVR41DQKAIia/rKXT6j/LFMDLpkAAUMTU17V2XP1PP6aVXjeNAIDx2wC7frQ7rv53r4R3x6TxPwIACp0M
d5ysOq/+d04Bpn2OQABQ3rQLtzqv/nedEKdfUAoCgJIm7d1OWP3vmAJMvZYEBADlTbl6e8Lqf9pxzfJQKRAA2AZIug0wafV/
5MrY+B8EALYBUj/BbdLq/8gpgCdKggDANkDaZ7hPXP0fdYL0TgkQABS384d89VvcJq7+j5oC7Pz/5uU/CABoMMpdtQ0wefW/
egrQ9TMDAoBxOq7mJq/+V08BOk+NQABgG6DwD7rV/9opgPE/CABsA6Q8SWVY/ceFajsvsFw1BZhw5wgIAGwDFLynO8vqP56S
t/tJeSsCa/ezI3xXEQDgtq7Uq/8Mt1mumAJ0vm0UBAAjdXiue6bVf5bj2un47nqNNAgAWuvwaNdsq/9uU4Bpb5AEAcAYlV/u
knH1320KMOXlUSAAsA1QaIWXdfXfZQqwe0Jk/I8AgMbbAF/7I5959d9lClA5DkEAQPKV9NeuULOv/jtMASp+LkAAQOMLvSqs
/qtPATpcIAoCAJrd6lVl9V95CtDhFlEQANDoau9Kq//KU4DKd4eAAIBC2wBdV/9VpwDG/yAAsA2Q5oUvFVf/FacA3V4UBQIA
Eq9Sn/PM96qr/2pTgC7viAABAM+084f/S9sAlVf/1aYAO/+3efkPAgA22D36/dw2QPXVf5UpQObPAAgAWCjj6q/D6r/KFCDz
FAgEAAzbBuiy+q8wBTD+BwGAbYAUK9NOq//sU4AKd4KAAICm2wBP7wHvtvrPPAWo8iwIEACwSJanwHVc/WeeAlR5GiQIAFgk
y3Pgu67+M04Bqr0PAgQALJDhTXCdV/8ZpwDV3ggJAgCabgN0X/1nmwIY/4MAgFSr0+5jacfZ+B8BALYBEjnymfQZpgDG/yAA
wInp4FXp5CmAl/8gACCh3ReGTTopTY2tp899AAEACWS5En/CnvTUKcCX3kwIAgBsA7QfSTvWIADANsDAK9KnTQGM/xEAYBvA
inTgFMD4HwEAyVn9mwJ4+Q8IAAaK97Rb/ZsC3FJ8pny3EACQXLyn3erfFOCW4jPlu4UAANsAVv/DpgC+UwgAsA1g9T9sCmD8
jwAA2wBW/wOnAMb/CACwDWD1P3AK4LuEAIBi4r3tVv+mANeIz5DvEgIAium2Iq3wHnrHHAQAbBfvbbf6NwW4RnyGfJcQAGAb
wEp00BTA+B8BALYBrP4HTgGM/xEAYBvAiWhgeBn/IwCguMqr0crvoHfcQQDAVvEed6t/U4BLxGfGdwcBAMXFe9ytQk0BLhGf
Gd8dBADYBrD6HzQFMP5HAIBtACehgfFl/I8AgEaqvRyo0y1o1aYAXv6DAIBmrP5NAbz8BwQAA8V73a3+TQE+Jz4jvisIALAN
YPU/bApg/I8AANsAVv8DpwC+IwgAsA1g9T9sCmD8jwAA2wBW/wOnAMb/CABoLOvLgSY9fCbrFMDLfxAA0Fy8593q3xTgsfhM
+G4gAMAJyOp/2BRgUoCBAMA2gJOPCDP+RwCAbQCr/5lTAON/BABYgVr9+xuAAIDO4n3vVv+mACE+C74TCABw8rHyHDQFEGEI
ABgo3vvuxDM7xOIz4G+AAADbAFb/w6YAxv8IALD6tPr3dwABALYBrP67TwGM/xEADgK2Aaw6B04BjP8RAA4CHgpk9T9sCuDh
PyAA4LApgNV/nimA1T8IAHjw8f1rJ50hMRZ/a8caBAA8iJfBrFx9uuAsx4WZ8Tf24h8QAHBIBFhx5pjIOPmDAIDDIsDKP8ck
wMkfBAAccvKJE87bN68cyyvFMbw2yEQYCAC4+IK0S28RjJOVE86aILs0BOJv58JLEABw1bZA3KN+bl86Tkzxb1b8x0wE4lif
i4H4t/hbGfeDAAAABAAAIAAAQAAAAAIAABAAAIAAAAAEAAAgAAAAAQAACAAAQAAAAAIAABAAAIAAAAAEAAAgAAAAAQAACAAA
QAAAgAAAAAQAACAAAAABAAAIAABAAAAAAgAAEAAAgAAAAAQAACAAAAABAAAIAABAAAAAAgAAEAAAgAAAAAEAAAgAAEAAAAAC
AAAQAACAAAAABAAAIAAAAAEAAAgAAEAAAAACAAAQAACAAAAABAAAIAAAAAEAAALAQQAAAQAACAAAQAAAAAIAABAAAIAAAAAE
AAAgAAAAAQAACAAAQAAAAAIAABAAAIAAAAAEAAAgAAAAAQAAAgAAEAAAgAAAAAQAACAAAAABAAAIAABAAAAAAgAAEAAAgAAA
AAQAACAAAAABAAAIAABAAAAAAgAABAAAIAAAAAEAAAgAAEAAAAACAAAQAACAAAAABAAAIAAAAAEAAAgAAEAAAAACAAAQAACA
AAAABAAACAAAQAAAAAIAABAAAIAAAAAEAAAgAAAAAQAACAAAQAAAAAIAABAAAIAAAAAEAAAgAAAAAQAACAAAEAAAgAAAAAQA
ACAAAAABAAAIAABAAAAAAgAAEAAAgAAAAAQAACAAAAABAAAIAABAAAAAAgAAEAAAIAAcBAAQAACAAAAABAAAIAAAAAEAAAgA
AEAAAAACAAAQAACAAAAABAAAIAAAAAEAAAgAAEAAAAACAAAQAAAgAAAAAQAACAAAQAAAAAIAABAAAIAAAAAEAAAgAAAAAQAA
rPUfBvR2D7ebNL8AAAAASUVORK5CYII=
""",
    "apple-touch-icon.png": """
iVBORw0KGgoAAAANSUhEUgAAALQAAAC0CAYAAAA9zQYyAAAEfUlEQVR42u3dP24TQRiGcd8gBRUVNBEFVSoqhAQVNQUXoKfi
Cogb0FJyBI7BMbiFYSJZsiLszJ9v1sl8v+IRIkKyvfPsu69nvw27q6sne2AVdg4CCA0QGiA0QGgQGiA0QGiA0AChQWiA0ACh
AUIDhAahAUIDhAYIDRAahAYIDRAaIDRAaBAaIDRAaIDQAKFBaIDQAKEBQgOEBqEBQgOEBggNQjsQIDRAaIDQAKFBaIDQAKEB
QgOEBqEBQgOEBggNEBqEBggNEBogNJBH6BfPn+6/fbrZ//7+bv/n5/vbP8vfy8+zLXC2Y7FbcQEPi3eX8vOPb6/TyFw+67lj
saLUywl9agFXX8iWE/v4WBD6AfP5w8uzC3ig/LvVhc56LJYS+seXV1WL+Ovr6+WFLp+x5liUY0boRy50YeXaUT5b7XEg9CJC
r1w7ausGoR/Bt/rahVy5dtTWjcJquz7L7XLULuSqtaOlbhTscixUO1bck265Sq1WN5YUOnN/9D1i0TuFmS+52SvXzpeia1+K
Ca12qBuEVjvUDUKrHeoGof9RZn5rF7j825nv5c3Ns1uyfF5CT5KodoFnjFEeBuv/J9OMy/19o6LHzD65CH2h2ehZi3zfLHL0
TPalT15CL147al5369fLUDeWF/oSydWywxKV0upGoqe+W7ayIhZ767RsOWlXvDOaTugtbza07n9HpHT22ZV0Qm+5P9uSzlEp
nXn2Oe0vmtkiMXvSeevX9Itm1I6p6Tya0upGUqFn146RdB5JaXUjqdCza8dIOvemtLqRXOhZaRaRzj0nkmGk5ELP6psR6dyT
0mafkws94xIdmc6tKW32ObnQM2pHZDq3pLS6Qejw2jEjnWsTVd0gdHjtmJHOtSmtbhC6azLtVO1oPTHKZb+l7pwTsaVurD77
TOigabjWdD48ghWR0mafCR06I92Tzj1fSk+ltNlnQodK0ZPOvbPLdxPWo1aEDr1sj6RzREqrG4QOrR0j6RyR0uoGocO2viLS
eSSlDSMROvTmREQ6j6S02WdCh94+jkrn3pQ2+0zo0NoR/fR4a0qrG4QOrR0zhoFaU1rdIHRY7ZixuzAjpTPXjfRCR9eOnlHN
6JTOvp7phY4UqmfvNzKls80+E3pwRnqWTFEnVbbZZ0JPHNQfuTMXldLZZp8JPSkhIy71D+E9EFrtCJubGE1pdYPQITJFJuNI
SmcdRiJ0wIz0LJF6T6yss8+EDn7odUZv7UnprLPPhA5OxxmX+YfyPgidrHbM3FVoSWl1g9AhtWNmKraktLpB6GGRttjzrU1p
dYPQwyJtIVHNyeVmCqGrboWf69JbjmeeG2+N/t9oCZ3g7uFxWpfB+Utc3strHj+IUN6Tu4KEBqEBQgOEBggNEBqEBggNEBog
NEBoEBogNEBogNAAoUFogNAAoQFCg9AOAggNEBogNEBoEBogNEBogNAAoUFogNAAoQFCA4QGoQFCA4QGCA0QGoQGCA0QGiA0
QGgQGiA0QGiA0AChQWiA0AChAUIDhAahAUIDhAYIjdT8BboM9G0P/qrlAAAAAElFTkSuQmCC
""",
}


LOGIN_HTML = r"""<!DOCTYPE html>
<html><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>webmux — sign in</title>
<style>
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body { font-family: -apple-system, 'Outfit', sans-serif; background: #09090b;
    color: #e4e4ed; min-height: 100vh; display: flex; align-items: center;
    justify-content: center; -webkit-font-smoothing: antialiased; }
  .login-card { width: 340px; max-width: 92vw; background: #0f0f13;
    border: 1px solid #1e1e28; border-radius: 16px; padding: 36px 28px; text-align: center; }
  .login-logo { width: 48px; height: 48px; margin: 0 auto 16px; border-radius: 12px;
    background: #e8a849; color: #09090b; font-weight: 700; font-size: 24px;
    display: flex; align-items: center; justify-content: center; }
  .login-title { font-size: 20px; font-weight: 600; margin-bottom: 6px; }
  .login-sub { font-size: 13px; color: #686880; margin-bottom: 24px; }
  .login-input { width: 100%; padding: 12px 14px; margin-bottom: 12px;
    background: #14141a; border: 1px solid #1e1e28; border-radius: 10px;
    color: #e4e4ed; font-size: 16px; outline: none; }
  .login-input:focus { border-color: #e8a849; }
  .login-input::placeholder { color: #55556a; }
  .login-btn { width: 100%; padding: 12px; background: #e8a849; color: #09090b;
    border: none; border-radius: 10px; font-size: 15px; font-weight: 600; cursor: pointer; }
  .login-btn:hover { opacity: 0.85; }
  .login-error { color: #e05555; font-size: 13px; margin-bottom: 12px; }
</style>
</head>
<body>
<div class="login-card">
  <div class="login-logo">W</div>
  <div class="login-title">webmux</div>
  <div class="login-sub">Sign in to continue</div>
  <!--ERROR-->
  <form method="POST" action="/login">
    <input class="login-input" type="text" name="username" placeholder="Username" autofocus autocomplete="username" autocapitalize="none">
    <input class="login-input" type="password" name="password" placeholder="Password" autocomplete="current-password">
    <button class="login-btn" type="submit">Sign in</button>
  </form>
</div>
</body></html>"""

MOBILE_DEBUG_HTML = r"""<!DOCTYPE html>
<html><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, interactive-widget=resizes-content">
<title>webmux — device check</title>
<style>
  body { margin:0; padding:12px; background:#09090b; color:#e4e4ed;
         font-family:-apple-system,system-ui,sans-serif; font-size:14px; }
  h2 { font-size:15px; margin:16px 0 6px; color:#e8a849; }
  table { width:100%; border-collapse:collapse; font-family:ui-monospace,Menlo,monospace; font-size:12px; }
  td { padding:3px 4px; border-bottom:1px solid #1e1e28; vertical-align:top; }
  td:first-child { color:#9999b0; width:48%; }
  td:last-child { color:#e4e4ed; }
  .bad { color:#e05555 !important; }
  .good { color:#5ec269 !important; }
  #probe { width:100%; padding:10px; margin-top:6px; font-size:16px;
           background:#14141a; border:1px solid #2a2a38; border-radius:8px; color:#e4e4ed; }
  #log { font-family:ui-monospace,monospace; font-size:11px; color:#9999b0;
         background:#0f0f13; border:1px solid #1e1e28; border-radius:8px;
         padding:8px; margin-top:6px; height:130px; overflow:auto; white-space:pre-wrap; }
  button { padding:8px 12px; margin:4px 4px 0 0; border-radius:6px; font-size:13px;
           background:#14141a; border:1px solid #2a2a38; color:#e4e4ed; }
  .hint { color:#686880; font-size:11px; margin-top:4px; }
</style>
</head><body>
<h2>Viewport</h2><table id="vp"></table>
<h2>Keyboard</h2>
<div class="hint">Tap the box: does the reported keyboard height change?</div>
<input id="probe" placeholder="tap here, then dictate a sentence">
<table id="kb"></table>
<h2>Dictation</h2>
<div class="hint">Dictate into the box above — every input event is logged, which shows whether interim results repeat.</div>
<div id="log"></div>
<button onclick="document.getElementById('log').textContent=''">clear</button>
<button onclick="document.getElementById('probe').blur()">blur</button>
<h2>Fonts / CJK</h2><table id="cjk"></table>
<h2>Device</h2><table id="dev"></table>
<script>
function row(t, k, v, cls) {
  var tr = document.createElement('tr');
  var a = document.createElement('td'); a.textContent = k;
  var b = document.createElement('td'); b.textContent = v; if (cls) b.className = cls;
  tr.appendChild(a); tr.appendChild(b); t.appendChild(tr);
}
var maxVH = window.visualViewport ? window.visualViewport.height : window.innerHeight;
function paint() {
  var vv = window.visualViewport;
  if (vv && vv.height > maxVH) maxVH = vv.height;
  var t = document.getElementById('vp'); t.innerHTML = '';
  row(t, 'innerWidth x innerHeight', window.innerWidth + ' x ' + window.innerHeight);
  row(t, 'screen', screen.width + ' x ' + screen.height);
  row(t, 'devicePixelRatio', window.devicePixelRatio);
  row(t, 'orientation', window.innerWidth > window.innerHeight ? 'landscape' : 'portrait');
  if (vv) {
    row(t, 'visualViewport', Math.round(vv.width) + ' x ' + Math.round(vv.height));
    row(t, 'vv.offsetTop / scale', Math.round(vv.offsetTop) + ' / ' + vv.scale.toFixed(2));
  } else { row(t, 'visualViewport', 'UNSUPPORTED', 'bad'); }
  row(t, '100dvh resolves to', measureUnit('100dvh') + 'px');
  row(t, '100svh / 100lvh', measureUnit('100svh') + ' / ' + measureUnit('100lvh'));
  row(t, 'safe-area top/bottom', safeArea('top') + ' / ' + safeArea('bottom'));

  var k = document.getElementById('kb'); k.innerHTML = '';
  var kbH = vv ? Math.round(maxVH - vv.height) : 0;
  row(k, 'max viewport height seen', Math.round(maxVH));
  row(k, 'keyboard height (derived)', kbH, kbH > 100 ? 'good' : '');
  row(k, 'keyboard considered up?', kbH > 150 ? 'YES' : 'no', kbH > 150 ? 'good' : '');
  row(k, 'document.activeElement', document.activeElement ?
      (document.activeElement.tagName.toLowerCase() +
       (document.activeElement.id ? '#' + document.activeElement.id : '')) : 'none');
  row(k, 'VirtualKeyboard API', ('virtualKeyboard' in navigator) ? 'available' : 'not available',
      ('virtualKeyboard' in navigator) ? 'good' : '');

  var c = document.getElementById('cjk'); c.innerHTML = '';
  var cv = document.createElement('canvas').getContext('2d');
  [13, 14, 18].forEach(function(size) {
    cv.font = size + "px 'JetBrains Mono', Menlo, monospace";
    var ascii = cv.measureText('M').width;
    cv.font = size + "px 'JetBrains Mono', Menlo, 'PingFang TC', monospace";
    var cjk = cv.measureText('中').width;
    var gap = (ascii * 2 - cjk);
    row(c, size + 'px  ascii / cjk', ascii.toFixed(2) + ' / ' + cjk.toFixed(2));
    row(c, size + 'px  gap per CJK char', gap.toFixed(2) + 'px',
        Math.abs(gap) < 0.5 ? 'good' : 'bad');
  });

  var d = document.getElementById('dev'); d.innerHTML = '';
  row(d, 'pointer: coarse', matchMedia('(pointer: coarse)').matches);
  row(d, 'max-width 768 matches', matchMedia('(max-width: 768px)').matches);
  row(d, 'max-height 500 matches', matchMedia('(max-height: 500px)').matches);
  row(d, 'userAgent', navigator.userAgent);
}
function measureUnit(u) {
  var e = document.createElement('div');
  e.style.cssText = 'position:absolute;visibility:hidden;height:' + u;
  document.body.appendChild(e);
  var h = Math.round(e.getBoundingClientRect().height);
  e.remove(); return h;
}
function safeArea(side) {
  var e = document.createElement('div');
  e.style.cssText = 'position:absolute;visibility:hidden;height:env(safe-area-inset-' + side + ')';
  document.body.appendChild(e);
  var h = Math.round(e.getBoundingClientRect().height);
  e.remove(); return h + 'px';
}
var n = 0;
function log(m) {
  var el = document.getElementById('log');
  el.textContent += (++n) + '. ' + m + '\n';
  el.scrollTop = el.scrollHeight;
}
var probe = document.getElementById('probe');
['input', 'beforeinput', 'compositionstart', 'compositionupdate', 'compositionend'].forEach(function(ev) {
  probe.addEventListener(ev, function(e) {
    // Log inputType and the target range: these are what identify how an IME or
    // autocorrect is actually delivering text, which is the only way to tell a
    // real input-path problem from a rendering one.
    var range = '';
    try {
      var r = e.getTargetRanges && e.getTargetRanges()[0];
      if (r) range = ' | range=' + r.startOffset + '..' + r.endOffset;
    } catch (err) {}
    log(ev + ' | type=' + (e.inputType || '-') +
        ' | data=' + JSON.stringify(e.data === undefined ? null : e.data) +
        range + ' | value=' + JSON.stringify(probe.value.slice(-30)));
    paint();
  });
});
['keydown', 'keyup'].forEach(function(ev) {
  probe.addEventListener(ev, function(e) { log(ev + ' | key=' + e.key + ' | code=' + e.keyCode); });
});
probe.addEventListener('focus', function() { log('focus'); setTimeout(paint, 350); });
probe.addEventListener('blur', function() { log('blur'); setTimeout(paint, 350); });
if (window.visualViewport) {
  window.visualViewport.addEventListener('resize', function() {
    log('vv resize -> h=' + Math.round(window.visualViewport.height)); paint();
  });
  window.visualViewport.addEventListener('scroll', paint);
}
window.addEventListener('orientationchange', function() { setTimeout(paint, 400); });
window.addEventListener('resize', paint);
paint();
</script>
</body></html>"""


HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<!-- interactive-widget=resizes-content makes the on-screen keyboard shrink the
     LAYOUT viewport, not just the visual one. Chrome 108+ on Android only (it's
     a Blink feature, so Chrome on iOS is excluded too) — harmless elsewhere, and
     iOS Safari is handled by the visualViewport listener at the end of this file.
     Deliberately NO user-scalable=no / maximum-scale: MDN and WCAG 1.4.4 both
     call blocking zoom an accessibility failure, and iOS 10+ ignores it anyway. -->
<meta name="viewport" content="width=device-width, initial-scale=1, interactive-widget=resizes-content">
<title>webmux</title>
<link rel="manifest" href="/manifest.webmanifest">
<meta name="theme-color" content="#09090b">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black">
<link rel="icon" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'><rect width='32' height='32' rx='7' fill='%230f0f13'/><text x='16' y='22' text-anchor='middle' font-family='Helvetica,sans-serif' font-weight='700' font-size='18' fill='%23e8a849'>W</text></svg>">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Outfit:wght@300;400;500;600&family=JetBrains+Mono:wght@300;400;500&display=swap" rel="stylesheet">
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/@xterm/xterm@5.5.0/css/xterm.css">
<script src="https://cdn.jsdelivr.net/npm/@xterm/xterm@5.5.0/lib/xterm.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/@xterm/addon-fit@0.10.0/lib/addon-fit.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/@xterm/addon-web-links@0.11.0/lib/addon-web-links.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/@xterm/addon-canvas@0.7.0/lib/addon-canvas.min.js"></script>
<script>if(localStorage.getItem('webmux-theme')==='light')document.documentElement.classList.add('light');</script>
<style>
  :root {
    --bg-base: #09090b;
    --bg-sidebar: #0f0f13;
    --bg-sidebar-hover: #18181f;
    --bg-sidebar-active: #1c1c25;
    --bg-input: #14141a;
    --border: #1e1e28;
    --border-light: #2a2a38;
    --text: #e4e4ed;
    --text-dim: #9999b0;
    --text-muted: #686880;
    --accent: #e8a849;
    --accent-dim: rgba(232,168,73,0.12);
    --accent-glow: rgba(232,168,73,0.25);
    --green: #5ec269;
    --green-dim: rgba(94,194,105,0.15);
    --red: #e05555;
    --red-dim: rgba(224,85,85,0.12);
    --font: 'Outfit', sans-serif;
    --mono: 'JetBrains Mono', monospace;
    --sidebar-w: 260px;
    --radius: 10px;
    /* Sidebar tree — VS Code-style even indent staircase. Row left edge is
       fixed; each level's TEXT is pushed one --tree-step deeper via padding.
       Carets are absolutely positioned in the 16px slot just left of the text,
       so caret width never shifts text alignment. One vertical guide line runs
       down each expanded category, aligned to the project caret column. */
    --tree-step: 16px;
    --tree-cat: 14px;    /* category label text x */
    --tree-proj: 30px;   /* project name text x   (cat + step) */
    --tree-sess: 46px;   /* session name text x   (proj + step) */
    --tree-caret: 16px;  /* caret slot width */
    --tree-font-base: 14px;           /* one font size for the whole tree… */
    --tree-font-scale: 1;             /* …scaled by the sidebar A-/A+ control */
    --tree-font: calc(var(--tree-font-base) * var(--tree-font-scale));
  }

  body.light, html.light {
    --bg-base: #f5f4f1;
    --bg-sidebar: #eae8e4;
    --bg-sidebar-hover: #dedad4;
    --bg-sidebar-active: #d5d1ca;
    --bg-input: #e5e3df;
    --border: #d0cdc6;
    --border-light: #c5c2bb;
    --text: #2a2826;
    --text-dim: #5a5752;
    --text-muted: #8a8680;
    --accent: #c48a2a;
    --accent-dim: rgba(196,138,42,0.12);
    --accent-glow: rgba(196,138,42,0.25);
    --green: #3a8a45;
    --green-dim: rgba(58,138,69,0.15);
    --red: #c93c3c;
    --red-dim: rgba(201,60,60,0.12);
  }
  body.light .session-item.active { background: rgba(196,138,42,0.08); }
  body.light #sidebar { box-shadow: 1px 0 12px rgba(0,0,0,0.08); }
  body.light .modal-card { box-shadow: 0 24px 80px rgba(0,0,0,0.15); }

  * { margin: 0; padding: 0; box-sizing: border-box; }

  body {
    font-family: var(--font);
    background: var(--bg-base);
    color: var(--text);
    height: 100vh;
    display: flex;
    overflow: hidden;
    -webkit-font-smoothing: antialiased;
  }

  /* --- Sidebar --- */
  #sidebar {
    width: var(--sidebar-w);
    min-width: var(--sidebar-w);
    background: var(--bg-sidebar);
    border-right: none;
    box-shadow: 1px 0 12px rgba(0,0,0,0.3);
    display: flex;
    flex-direction: column;
    transition: margin-left 0.25s cubic-bezier(0.4, 0, 0.2, 1);
    will-change: margin-left;
    z-index: 10;
    position: relative;
  }
  #sidebar.collapsed { margin-left: calc(-1 * var(--sidebar-w)); }

  .sidebar-header {
    padding: 20px 20px 16px 20px;
    display: flex;
    align-items: center;
    gap: 12px;
    border-bottom: 1px solid var(--border);
  }
  .sidebar-logo {
    width: 36px; height: 36px; border-radius: 9px;
    background: #0f0f13;
    color: var(--accent);
    font-family: 'Helvetica Neue', Helvetica, sans-serif;
    font-weight: 700; font-size: 20px;
    border: 1px solid var(--border);
    display: grid; place-items: center;
  }
  body.light .sidebar-logo { background: #2a2826; border-color: #3a3835; }
  .sidebar-title { font-size: 18px; font-weight: 600; letter-spacing: -0.02em; }
  .sidebar-subtitle { font-size: 12px; color: var(--text-muted); margin-top: 1px; }

  /* --- Device rack (hub only) --- one line per machine, like status LEDs on a
     rack: lit = connected, amber pulse = Claude working, unlit = not connected. */
  #device-rack { display: none; padding: 8px 8px 10px; border-bottom: 1px solid var(--border); }
  #device-rack.on { display: block; }
  .device-row {
    display: flex; align-items: center; gap: 10px; width: 100%;
    min-height: 34px; padding: 6px 10px; border: 0; border-radius: 8px;
    background: none; color: var(--text); font: 500 14px var(--font);
    text-align: left; cursor: pointer; transition: background 0.12s;
  }
  .device-row:hover { background: var(--bg-sidebar-hover); }
  .device-row:focus-visible { outline: 2px solid var(--accent); outline-offset: -2px; }
  .device-row.sel { background: var(--bg-sidebar-active); box-shadow: inset 2px 0 0 var(--accent); }
  .device-lamp { width: 8px; height: 8px; border-radius: 50%; flex-shrink: 0; background: var(--green);
    box-shadow: 0 0 6px var(--green-dim); }
  .device-row.working .device-lamp { background: var(--accent); animation: lamp 1.8s ease-in-out infinite; }
  .device-row.all .device-lamp { visibility: hidden; }
  .device-row.off { color: var(--text-muted); font-weight: 400; }
  .device-row.off .device-lamp { background: none; box-shadow: inset 0 0 0 1.5px var(--text-muted); }
  .device-name { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .device-local { font: 500 10px var(--mono); letter-spacing: 0.04em; color: var(--accent);
    background: var(--accent-dim); border-radius: 4px; padding: 2px 6px; flex-shrink: 0; }
  .device-note { margin-left: auto; font: 400 11px var(--mono); color: var(--text-muted); flex-shrink: 0; }
  @keyframes lamp { 50% { opacity: 0.35; } }
  @media (prefers-reduced-motion: reduce) { .device-row.working .device-lamp { animation: none; } }
  @media (pointer: coarse) { .device-row { min-height: 44px; } }

  .sidebar-section {
    padding: 8px 12px 4px 12px;
    font-size: 13px;
    font-weight: 500;
    color: var(--text-muted);
    text-transform: uppercase;
    letter-spacing: 0.08em;
    display: flex; align-items: center; justify-content: space-between;
  }
  /* Font controls stay hidden until you hover the Projects header — font size
     is a rare tweak, so it shouldn't sit there as permanent visual noise. */
  .sb-font-controls { display: flex; gap: 2px; margin-left: auto; opacity: 0; transition: opacity 0.12s; }
  .sidebar-section:hover .sb-font-controls { opacity: 1; }
  /* Expand/collapse all: always visible (no hover gate) so they work on touch. */
  .sb-tree-controls { display: flex; gap: 2px; margin-left: 6px; }

  /* Touch key row — the soft keyboard has no Esc/Ctrl/Tab/arrows. Hidden by
     default and shown only under `pointer: coarse`, so a desktop never pays for
     it. Keys share the width evenly (ClaudeRemote uses weight(1f) for the same
     reason): eleven fixed-width keys would overflow a 393px screen. */
  /* Phone message box: a normal field, so voice, autocorrect and the Chinese keyboard
     are the system's own. Nothing reaches the terminal until Send. Opened from the
     key row and gone after sending, so it takes no room from the terminal. */
  .compose { display: none; }
  .key-row { display: none; }
  @media (pointer: coarse) {
    .compose.open {
      display: flex; gap: 6px; align-items: flex-end;
      padding: 6px 6px 3px;
      background: var(--bg-sidebar);
      border-top: 1px solid var(--border);
      flex-shrink: 0;
    }
    #compose-box {
      flex: 1; min-width: 0; resize: none; overflow-y: auto;
      height: 40px; max-height: 140px; padding: 8px 12px; box-sizing: border-box;
      border: 1px solid var(--border); border-radius: 12px; outline: none;
      background: var(--bg-sidebar-hover); color: var(--text);
      font-family: inherit; font-size: 16px; line-height: 22px;
    }
    #compose-box:focus { border-color: var(--accent); }
    #compose-open { color: var(--accent); font-size: 16px; line-height: 14px; }
    #compose-send {
      width: 44px; height: 40px; border: 0; border-radius: 12px; flex-shrink: 0;
      background: var(--accent); color: var(--bg-sidebar); font-size: 20px;
    }
    .key-row {
      display: flex; gap: 3px;
      padding: 3px 4px;
      background: var(--bg-sidebar);
      border-top: 1px solid var(--border);
      flex-shrink: 0;
    }
    .key-btn {
      flex: 1 1 0; min-width: 0;
      padding: 7px 2px;
      border-radius: 6px;
      background: var(--bg-sidebar-hover);
      color: var(--text-dim);
      font-family: var(--mono); font-size: 11px;
      text-align: center; white-space: nowrap; overflow: hidden;
      user-select: none; -webkit-user-select: none;
      -webkit-tap-highlight-color: transparent;
    }
    .key-btn:active { background: var(--accent-dim); color: var(--accent); }
  }
  .sb-font-btn {
    width: 20px; height: 18px; border-radius: 4px;
    display: flex; align-items: center; justify-content: center;
    font-size: 11px; letter-spacing: 0; color: var(--text-muted);
    cursor: pointer; transition: background 0.12s, color 0.12s;
  }
  .sb-font-btn:hover { background: var(--bg-sidebar-hover); color: var(--accent); }

  #session-list {
    flex: 1;
    overflow-y: auto;
    padding: 4px 8px;
  }
  #session-list::-webkit-scrollbar { width: 5px; }
  #session-list::-webkit-scrollbar-thumb { background: var(--border-light); border-radius: 2px; }

  .session-item {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 6px 14px;
    border-radius: var(--radius);
    cursor: pointer;
    transition: background 0.12s ease;
    margin-bottom: 1px;
    position: relative;
  }
  .session-item.dragging { opacity: 0.4; }
  .session-item.drag-over { border-top: 2px solid var(--accent); margin-top: -2px; }
  .session-item:hover { background: var(--bg-sidebar-hover); }
  .session-item.active { background: rgba(232,168,73,0.06); }
  .session-item.active::after {
    content: '';
    position: absolute;
    left: 0; top: 50%;
    transform: translateY(-50%);
    width: 3px; height: 18px;
    background: var(--accent);
    border-radius: 0 3px 3px 0;
  }

  /* Status dot — retired from the sidebar (a wall of identical green dots
     carried no signal). Kept for the Cmd+K palette + history list only. */
  .session-dot { width: 8px; height: 8px; border-radius: 50%; flex-shrink: 0; }
  .session-dot.active { background: var(--green); box-shadow: 0 0 6px var(--green-dim); }
  .session-dot.hist-dot {
    width: 6px; height: 6px;
    border: 1px solid var(--text-muted); background: transparent; opacity: 0.6;
  }

  .session-info { flex: 1; overflow: hidden; }
  .session-name {
    font-size: var(--tree-font); font-weight: 400; white-space: nowrap;
    overflow: hidden; text-overflow: ellipsis; color: var(--text-dim);
  }
  .session-item.active .session-name { color: var(--text); }
  .session-item:hover .session-name { color: var(--text); }
  /* Ended (not-live) sessions read dimmed. */
  .session-item.dead .session-name { color: var(--text-muted); }
  /* Active = used within the last hour. Shown by COLOURING THE NAME, not with a
     dot: a dot costs horizontal width on every row (and the phone has none to
     spare), while colour is free. This replaced an "unread" model that kept a
     per-session last-seen baseline in memory — it reset on every reload and
     suppressed itself while the agent was busy, so in practice it never fired.
     Recency needs no state at all: compare tmux's session_activity to now.
     The colour CYCLES white↔yellow rather than sitting flat: in a list of 50
     rows a static accent name reads like any other highlight and gets missed.
     Slow (3s) and between two legible colours — never fading toward the
     background — so it's a breath, not a strobe. No dot: a dot costs horizontal
     width on every row and the phone has none to spare; colour is free. */
  .session-item.recent .session-name,
  .repo-group.recent .repo-name {
    font-weight: 500;
    animation: recent-breathe 3s ease-in-out infinite;
  }
  @keyframes recent-breathe {
    0%, 100% { color: var(--text); }
    50%      { color: var(--accent); }
  }
  /* WCAG 2.3.3: honour a reduced-motion preference. The name still shows accent
     colour, it just stops cycling. */
  @media (prefers-reduced-motion: reduce) {
    .session-item.recent .session-name,
    .repo-group.recent .repo-name { animation: none; color: var(--accent); }
  }
  .session-path {
    font-size: 11px; color: var(--text-muted); white-space: nowrap;
    overflow: hidden; text-overflow: ellipsis; margin-top: 1px;
    font-family: var(--mono);
  }

  /* Row actions overlay the right edge ONLY on hover → zero layout width, so the
     name always gets the full row. Gradient backdrop keeps text under it
     readable. Only PROJECT rows have actions now (the "+" resume picker); session
     rows have none, since webmux no longer kills sessions or deletes
     transcripts. */
  .row-actions {
    position: absolute; top: 0; right: 3px; bottom: 0;
    display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 1px;
    padding-left: 18px; opacity: 0; pointer-events: none;
    background: linear-gradient(to right, transparent, var(--bg-sidebar-hover) 55%);
    transition: opacity 0.12s;
  }
  .repo-group:hover .row-actions { opacity: 1; pointer-events: auto; }

  /* ===== Sidebar tree (VS Code-style): CATEGORY > PROJECT > SESSION =====
     Even indent staircase, carets absolutely positioned, one font size, one
     guide line per expanded category. Level = indentation + colour, not size. */

  /* PROJECT (level 2) */
  .repo-group {
    display: flex; align-items: center; position: relative;
    padding: 6px 12px 6px var(--tree-proj); cursor: pointer; user-select: none;
    color: var(--text); font-size: var(--tree-font); font-weight: 500;
    border-radius: var(--radius); margin-bottom: 1px;
    transition: background 0.12s, color 0.12s;
  }
  .repo-group:hover { background: var(--bg-sidebar-hover); }
  /* Project containing the session you're attached to — accent bar + faint tint
     is enough to show which project is on the terminal (even when collapsed).
     No name recolouring: the bar+tint IS the signal, and recolouring the name
     would just collide with the accent `recent` name. */
  .repo-group.has-active { background: var(--bg-sidebar-active); }
  .repo-group.has-active::after {
    content: ''; position: absolute;
    left: 0; top: 50%; transform: translateY(-50%);
    width: 3px; height: 18px;
    background: var(--accent); border-radius: 0 3px 3px 0;
  }
  .repo-caret {
    position: absolute; left: calc(var(--tree-proj) - var(--tree-caret));
    top: 50%; transform: translateY(-50%);
    font-size: 10px; width: var(--tree-caret); height: 18px;
    display: flex; align-items: center; justify-content: center;
    color: var(--text-muted); transition: color 0.12s;
  }
  .repo-caret:hover { color: var(--accent); }
  .repo-name { flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .repo-actions { padding-left: 14px; }
  .repo-new {
    width: 22px; height: 22px;
    display: flex; align-items: center; justify-content: center;
    border-radius: 4px; font-size: 16px; color: var(--text-muted);
    transition: background 0.12s, color 0.12s;
  }
  .repo-new:hover { background: var(--accent-dim); color: var(--accent); }

  /* SESSION (level 3) — same font size, dimmer, one step deeper, no caret. */
  .session-item.nested { padding-left: var(--tree-sess); }

  /* One guide line down each expanded category, aligned to the PROJECT caret
     column (a single, consistent vertical rule — not per-row lines). */
  .category-body { position: relative; }
  .category-body::before {
    content: ''; position: absolute;
    left: calc(var(--tree-proj) - var(--tree-caret) / 2 - 1px);
    top: 0; bottom: 4px; width: 1px; background: var(--border);
  }

  /* CATEGORY (level 1) — section header: smallest indent, uppercase label. */
  .category-header {
    display: flex; align-items: center; position: relative;
    padding: 12px 12px 5px var(--tree-cat); cursor: pointer; user-select: none;
    color: var(--text-muted); font-size: 11px; font-weight: 600;
    text-transform: uppercase; letter-spacing: 0.06em;
    transition: color 0.12s; border-radius: 4px;
  }
  .category-header:hover { color: var(--text-dim); }
  .category-header .repo-caret {
    left: calc(var(--tree-cat) - var(--tree-caret));
    font-size: 9px;
  }
  .category-header.drag-over { background: var(--accent-dim); outline: 1px dashed var(--accent); }
  .category-header.uncat { color: var(--text-muted); }
  .cat-name { flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .cat-del { opacity: 0; color: var(--text-muted); font-size: 14px; transition: all 0.15s; }
  .category-header:hover .cat-del { opacity: 0.5; }
  .cat-del:hover { opacity: 1 !important; color: var(--red); }
  .cat-rename { opacity: 0; color: var(--text-muted); font-size: 11px; transition: all 0.15s; margin-left: 4px; }
  .category-header:hover .cat-rename { opacity: 0.5; }
  .cat-rename:hover { opacity: 1 !important; color: var(--accent); }
  .repo-group.dragging { opacity: 0.4; }
  .repo-group.drag-over { background: var(--accent-dim); outline: 1px dashed var(--accent); outline-offset: -1px; }

  /* Layer 2: session-history rows (a conversation; live or resumable) */
  .session-item.hist { padding-top: 6px; padding-bottom: 6px; }
  .session-item.hist .session-name { font-weight: 400; font-size: var(--tree-font); }
  .session-item.hist:not(.live) .session-name { color: var(--text-muted); }
  .session-item.hist:not(.live):hover .session-name { color: var(--text-dim); }
  .session-item.hist .session-path { font-size: 11px; opacity: 0.75; }
  .session-dot.hist-dot {
    width: 6px; height: 6px;
    border: 1px solid var(--text-muted); background: transparent; opacity: 0.6;
    box-shadow: none;
  }
  .conv-loading.nested { padding: 7px 12px 7px var(--tree-sess); font-size: 11px; color: var(--text-muted); font-style: italic; }


  /* Single row of equal-weight icon buttons */
  .sidebar-bottom {
    padding: 10px;
    border-top: 1px solid var(--border);
    display: flex; align-items: stretch; gap: 6px;
  }
  .sb-icon {
    flex: 1; height: 38px;
    background: transparent;
    border: none;
    border-radius: 8px;
    color: var(--text-muted);
    font-size: 17px; line-height: 1;
    cursor: pointer;
    transition: all 0.15s;
    display: flex; align-items: center; justify-content: center;
  }
  .sb-icon:hover {
    color: var(--accent);
    background: var(--bg-sidebar-hover);
  }
  .sb-icon.busy { color: var(--accent); }

  /* Unified icon system: every toolbar/status glyph is an inline Lucide-style
     line SVG (currentColor, one stroke weight + cap), replacing the old mix of
     emoji + dingbats + ad-hoc SVGs. */
  svg { display: inline-block; vertical-align: middle; }
  .sb-icon svg { width: 18px; height: 18px; }
  .upload-btn svg, #sidebar-toggle svg { width: 15px; height: 15px; }
  .sb-icon svg, .upload-btn svg, #sidebar-toggle svg {
    fill: none; stroke: currentColor; stroke-width: 2;
    stroke-linecap: round; stroke-linejoin: round;
  }
  .upload-btn { display: inline-flex; align-items: center; gap: 6px; }
  .upload-btn.icon-only { gap: 0; }

  /* --- Toggle --- */
  #sidebar-toggle {
    position: fixed;
    bottom: 14px; left: 14px;
    width: 38px; height: 38px;
    background: rgba(15,15,19,0.55);
    backdrop-filter: blur(8px);
    -webkit-backdrop-filter: blur(8px);
    border: 1px solid rgba(255,255,255,0.06);
    border-radius: 8px;
    cursor: pointer;
    display: none;
    align-items: center; justify-content: center;
    color: var(--text-muted);
    font-size: 17px;
    opacity: 0.5;
    z-index: 20;
    transition: all 0.15s;
  }
  #sidebar-toggle:hover {
    color: var(--accent);
    background: rgba(15,15,19,0.85);
    opacity: 1;
  }
  #sidebar.collapsed ~ #main-area #sidebar-toggle { display: flex; }

  /* --- Main Terminal Area --- */
  #main-area {
    flex: 1;
    display: flex;
    flex-direction: column;
    position: relative;
    overflow: hidden;
    background: var(--bg-base);
  }
  #terminal-container {
    flex: 1;
    padding: 4px;
    overflow: hidden;
  }
  #terminal-container .xterm { height: 100%; }

  /* ONE row, scrollable horizontally — same rule on every device, no media
     query. The eight controls need ~412px, so on a 393px phone the settings gear
     ended up past the right edge and unreachable. Scrolling gives reach at zero
     extra height (wrapping to a second row cost ~11% of a phone screen for
     controls used once a session).
     On a desktop this is inert: 412px of content in a 1180px bar never scrolls,
     so the appearance is unchanged — which is the point. A phone-only variant of
     this rule is what made the two platforms drift apart. */
  .terminal-status {
    padding: 6px 16px;
    background: var(--bg-sidebar);
    border-top: 1px solid var(--border);
    font-size: 12px;
    color: var(--text-muted);
    font-family: var(--mono);
    display: flex;
    align-items: center;
    gap: 12px;
    flex-wrap: nowrap;
    overflow-x: auto;
    -webkit-overflow-scrolling: touch;   /* iOS momentum */
    scrollbar-width: none;               /* Firefox */
  }
  .terminal-status::-webkit-scrollbar { display: none; }
  /* Nothing may shrink, or the row collapses instead of scrolling and the
     controls go out of reach again — the original bug. */
  .terminal-status > * { flex-shrink: 0; }
  /* ...except the spacer, whose whole job is to absorb slack when there is any
     and vanish when there isn't. */
  .terminal-status > .status-spacer { flex: 1 1 0; min-width: 0; }
  .terminal-status .connected { color: var(--green); }
  .terminal-status .disconnected { color: var(--red); }
  .font-controls {
    display: flex; align-items: center; gap: 6px; margin-right: 12px;
  }
  .font-btn {
    padding: 2px 7px; border-radius: 4px; cursor: pointer;
    background: var(--bg-sidebar-hover); color: var(--text-dim);
    transition: all 0.1s; user-select: none; font-size: 12px;
  }
  .font-btn:hover { background: var(--border-light); color: var(--text); }
  #font-size-display { font-size: 12px; min-width: 18px; text-align: center; }

  /* No session selected */
  #no-session {
    flex: 1;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 16px;
    color: var(--text-muted);
  }
  #no-session .icon { font-size: 48px; opacity: 0.3; }
  #no-session .hint { font-size: 14px; }

  /* --- Modal --- */
  .modal-overlay {
    position: fixed; inset: 0;
    background: radial-gradient(ellipse at center, rgba(0,0,0,0.55) 0%, rgba(0,0,0,0.75) 100%);
    backdrop-filter: blur(6px);
    display: flex; align-items: center; justify-content: center;
    z-index: 100;
    opacity: 0; pointer-events: none;
    transition: opacity 0.2s ease;
  }
  .modal-overlay.open { opacity: 1; pointer-events: auto; }

  .modal-card {
    background: var(--bg-sidebar);
    border: 1px solid var(--border-light);
    border-radius: 14px;
    width: 480px; max-width: 92vw;
    max-height: 65vh;
    display: flex; flex-direction: column;
    box-shadow: 0 24px 80px rgba(0,0,0,0.6);
    transform: translateY(10px) scale(0.98);
    transition: transform 0.25s cubic-bezier(0.4, 0, 0.2, 1);
  }
  .modal-overlay.open .modal-card { transform: translateY(0) scale(1); }

  .modal-header {
    padding: 18px 20px 14px 20px;
    display: flex; justify-content: space-between; align-items: center;
    border-bottom: 1px solid var(--border);
  }
  .modal-title { font-size: 15px; font-weight: 600; }
  .modal-close {
    width: 28px; height: 28px; border-radius: 6px;
    display: flex; align-items: center; justify-content: center;
    cursor: pointer; color: var(--text-muted); font-size: 18px;
    transition: all 0.1s;
  }
  .modal-close:hover { background: var(--bg-sidebar-hover); color: var(--text); }

  .modal-search {
    margin: 12px 16px 4px 16px;
    padding: 10px 14px;
    background: var(--bg-input);
    border: 1px solid var(--border);
    border-radius: 8px;
    color: var(--text);
    font-family: var(--font);
    font-size: 13px;
    outline: none;
    width: calc(100% - 32px);
    transition: border-color 0.15s;
  }
  .modal-search:focus { border-color: var(--accent); }
  .modal-search::placeholder { color: var(--text-muted); }

  .modal-list {
    flex: 1; overflow-y: auto;
    padding: 8px;
  }
  .modal-list::-webkit-scrollbar { width: 4px; }
  .modal-list::-webkit-scrollbar-thumb { background: var(--border-light); border-radius: 2px; }

  /* New Project modal */
  .np-card { width: 420px; }
  .np-body { padding: 20px 20px 8px 20px; }
  .np-label {
    display: block; font-size: 11px; font-weight: 600;
    text-transform: uppercase; letter-spacing: 0.05em;
    color: var(--text-muted); margin-bottom: 8px;
  }
  .np-input {
    width: 100%; box-sizing: border-box;
    padding: 11px 14px;
    background: var(--bg-input);
    border: 1px solid var(--border-light);
    border-radius: 8px;
    color: var(--text);
    font-family: var(--font);
    font-size: 14px;
    outline: none;
    transition: border-color 0.15s, box-shadow 0.15s;
  }
  .np-input:focus { border-color: var(--accent); box-shadow: 0 0 0 3px var(--accent-dim); }
  .np-input::placeholder { color: var(--text-muted); }
  .np-hint {
    margin-top: 10px; font-size: 12px; color: var(--text-muted);
    line-height: 1.5;
  }
  .np-path {
    font-family: var(--font-mono, ui-monospace, monospace);
    color: var(--text-dim);
  }
  .np-name { color: var(--accent); }
  .np-actions {
    display: flex; justify-content: flex-end; gap: 8px;
    padding: 14px 20px 18px 20px;
  }
  .np-btn {
    padding: 8px 16px; border-radius: 8px;
    font-family: var(--font); font-size: 13px; font-weight: 500;
    cursor: pointer; transition: all 0.15s; border: 1px solid transparent;
  }
  .np-cancel {
    background: transparent; border-color: var(--border-light); color: var(--text-dim);
  }
  .np-cancel:hover { border-color: var(--text-muted); color: var(--text); }
  .np-create {
    background: var(--accent); color: #1a1206; border-color: var(--accent);
  }
  .np-create:hover { filter: brightness(1.08); }

  .project-item {
    padding: 10px 14px;
    border-radius: 8px;
    cursor: pointer;
    transition: all 0.1s;
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .project-item:hover { background: var(--bg-sidebar-hover); }
  .project-name { font-size: 13px; font-weight: 500; }
  .project-org { font-size: 10px; color: var(--text-muted); font-family: var(--mono); }

  /* Cmd+K palette rows */
  .palette-item {
    display: flex; align-items: center; gap: 10px;
    padding: 9px 14px; border-radius: 8px; cursor: pointer;
    transition: background 0.1s;
  }
  .palette-item:hover { background: var(--bg-sidebar-hover); }
  .palette-item.sel { background: var(--accent-dim); outline: 1px solid rgba(232,168,73,0.3); outline-offset: -1px; }
  .palette-tag {
    font-size: 10px; font-weight: 500; color: var(--accent);
    background: var(--accent-dim); border-radius: 4px; padding: 1px 6px; margin-left: 6px;
  }
  /* The resume picker is the only modal with BOTH a flex:1 scrolling list and a
     footer. Without this the footer gets squeezed by the list and overlaps the
     last row (buttons sitting on top of a half-clipped conversation). */
  #rp-modal .np-actions { flex-shrink: 0; }

  /* --- Confirm Popup --- */

  /* Floating hover tooltip — escapes the fixed-width sidebar so long session
     names + full meta are readable without widening the sidebar. */
  #wm-tip {
    position: fixed;
    z-index: 200;
    max-width: 460px;
    padding: 9px 12px;
    background: var(--bg-sidebar);
    border: 1px solid var(--border-light);
    border-radius: 8px;
    box-shadow: 0 8px 32px rgba(0,0,0,0.5);
    pointer-events: none;
    opacity: 0;
    transition: opacity 0.12s;
    font-size: 13px; line-height: 1.45;
  }
  #wm-tip.show { opacity: 1; }
  #wm-tip .wm-tip-name { color: var(--text); font-weight: 500; word-break: break-word; }
  #wm-tip .wm-tip-meta { color: var(--text-muted); font-size: 11px; margin-top: 3px; font-family: var(--mono); }
  body.light #wm-tip { box-shadow: 0 8px 32px rgba(0,0,0,0.12); }

  /* Drag-drop overlay */
  #drop-overlay {
    position: absolute; inset: 0; z-index: 40;
    background: rgba(232,168,73,0.08);
    border: 2px dashed var(--accent);
    display: none;
    align-items: center; justify-content: center;
    pointer-events: none;
  }
  #drop-overlay.visible { display: flex; }
  #drop-overlay .drop-text {
    font-size: 18px; font-weight: 600; color: var(--accent);
    background: var(--bg-sidebar); padding: 16px 32px; border-radius: 12px;
  }
  .upload-btn {
    padding: 2px 8px; border-radius: 4px; cursor: pointer;
    background: var(--bg-sidebar-hover); color: var(--text-dim);
    transition: all 0.1s; user-select: none; font-size: 12px;
    margin-right: 6px;
  }
  .upload-btn:hover { background: var(--border-light); color: var(--text); }

  .icon-btn {
    cursor: pointer; opacity: 0.7; padding: 4px;
    color: var(--text-dim); transition: all 0.15s;
  }
  .icon-btn:hover { opacity: 1; color: var(--accent); }
  #file-input { display: none; }



  @media (max-width: 768px) {
    #sidebar { position: fixed; height: 100%; z-index: 30; }
    #sidebar.collapsed { margin-left: calc(-1 * var(--sidebar-w)); }
    /* The button sits on the status bar here, so give it its own space: opaque, the
       bar's text starts after it, and it follows the bar above the keyboard. */
    #sidebar-toggle { display: flex !important; position: absolute; bottom: 6px; left: 6px;
      width: 44px; background: var(--bg-sidebar-hover); color: var(--text-dim); opacity: 1;
      box-shadow: -6px 0 0 var(--bg-sidebar), 6px 0 0 var(--bg-sidebar); }
    .terminal-status { padding-left: 62px; }
  }
  @media (pointer: coarse) {
    .font-btn, .sb-icon, .upload-btn { min-width: 40px; min-height: 36px;
            display: inline-flex; align-items: center; justify-content: center; }
    .session-item, .repo-group, .category-header { min-height: 40px; }
    .key-btn { padding: 10px 0; }
    /* iOS zooms the whole page in when a focused field is under 16px. */
    .modal-search, .np-input, .xterm .xterm-helper-textarea { font-size: 16px; }
  }
</style>
</head>
<body>

<div id="sidebar">
  <div class="sidebar-header">
    <div class="sidebar-logo">W</div>
    <div style="flex:1">
      <div class="sidebar-title">webmux</div>
      <div class="sidebar-subtitle" id="sidebar-subtitle">tmux in your browser</div>
    </div>
  </div>
  <div id="device-rack" role="group" aria-label="Devices"></div>
  <div class="sidebar-section">
    <span>Projects</span>
    <!-- Always visible, unlike the hover-only font controls beside them: a phone
         has no hover, so a hover-gated control is unreachable there. -->
    <span class="sb-font-controls">
      <span class="sb-font-btn" onclick="changeSidebarFont(-1)" title="Smaller sidebar text">A-</span>
      <span class="sb-font-btn" onclick="changeSidebarFont(1)" title="Larger sidebar text">A+</span>
    </span>
    <span class="sb-tree-controls">
      <span class="sb-font-btn" onclick="expandAllProjects()" title="Expand all projects">&#9662;</span>
      <span class="sb-font-btn" onclick="collapseAllProjects()" title="Collapse all projects">&#9656;</span>
    </span>
  </div>
  <div id="session-list"></div>
  <div class="sidebar-bottom">
    <button class="sb-icon" onclick="openModal()" title="Open project"><svg viewBox="0 0 24 24"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/></svg></button>
    <button class="sb-icon" onclick="newProject()" title="New project"><svg viewBox="0 0 24 24"><path d="M12 5v14M5 12h14"/></svg></button>
    <button class="sb-icon" onclick="addCategory()" title="New category"><svg viewBox="0 0 24 24"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/><path d="M12 11v4M10 13h4"/></svg></button>
    <button class="sb-icon" id="restart-all-btn" onclick="restartAll()" title="Restart all Claude sessions"><svg viewBox="0 0 24 24"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><path d="M21 3v6h-6"/></svg></button>
    <button class="sb-icon" id="restore-btn" onclick="restoreSessions()" style="display:none" title="Restore saved sessions"><svg viewBox="0 0 24 24"><path d="M3 12a9 9 0 1 0 2.64-6.36"/><path d="M3 3v6h6"/><path d="M12 8v4l3 2"/></svg></button>
    <button class="sb-icon" onclick="toggleSidebar()" title="Hide sidebar"><svg viewBox="0 0 24 24"><path d="M15 6l-6 6 6 6"/></svg></button>
  </div>
</div>

<div id="main-area">
  <div id="sidebar-toggle" onclick="toggleSidebar()" title="Show sidebar"><svg viewBox="0 0 24 24"><path d="M9 6l6 6-6 6"/></svg></div>
  <div id="terminal-container"></div>
  <div id="drop-overlay"><span class="drop-text">Drop files to attach</span></div>
  <input type="file" id="file-input" multiple />
  <div id="no-session">
    <div class="icon">&#9002;</div>
    <div class="hint">Select a session to connect</div>
  </div>
  <!-- Touch-only key row. Keys and labels match ClaudeRemote's TerminalKeysBar so
       muscle memory carries between the two clients. Phone-only by deliberate
       exception: a soft keyboard has no Esc/Ctrl/Tab/arrows, so without this the
       phone simply cannot send them — unlike the other phone-vs-desktop
       divergences that were removed, this is a missing capability, not a
       restyling. Hidden on desktop, where a real keyboard already has the keys.
       Two are combos for Claude Code, in place of plain C-b and Tab: C-bb is C-b
       twice (tmux keeps the first), C-xs is C-x C-s. -->
  <!-- Sequences are HTML character references (&#27; = ESC, &#3; = ^C, ...), NOT
       JS escapes: an HTML attribute is literal text, so data-seq="\x1b" would
       send the four characters backslash-x-1-b instead of one ESC byte. -->
  <div class="compose" id="compose">
    <textarea id="compose-box" rows="1" enterkeyhint="send" placeholder="Message" aria-label="Message"></textarea>
    <button id="compose-send" aria-label="Send">&#8593;</button>
  </div>
  <div class="key-row" id="key-row">
    <span class="key-btn" id="compose-open" role="button" aria-label="Write or speak a message">&#9998;</span>
    <span class="key-btn" data-seq="&#27;">Esc</span>
    <span class="key-btn" data-seq="&#3;">C-c</span>
    <span class="key-btn" data-seq="&#2;&#2;">C-bb</span>
    <span class="key-btn" data-seq="&#24;&#19;">C-xs</span>
    <span class="key-btn" data-seq="&#27;[Z">&#8679;Tab</span>
    <span class="key-btn" data-seq="&#13;">Ent</span>
    <span class="key-btn" data-seq="&#127;">&#9003;</span>
    <span class="key-btn" data-seq="&#27;[D">&#8592;</span>
    <span class="key-btn" data-seq="&#27;[A">&#8593;</span>
    <span class="key-btn" data-seq="&#27;[B">&#8595;</span>
    <span class="key-btn" data-seq="&#27;[C">&#8594;</span>
  </div>
  <div class="terminal-status">
    <span id="conn-status" class="connected">online</span>
    <span id="conn-session">—</span>
    <!-- Pushes the controls right when there's room. `flex: 1 1 0` (not the bare
         `flex:1`, which is 1 1 0% but is exempted from the shrink rule below)
         lets it collapse to nothing on a narrow screen instead of eating the
         scroll width and pushing the controls out of reach. -->
    <span class="status-spacer"></span>
    <span id="session-actions" style="display:none">
      <span class="upload-btn" onclick="openProgress()" title="Project progress (progress/NOW.md)">progress</span>
      <span class="upload-btn" id="sync-btn" onclick="syncActive()" title="Run /sync in this session">sync</span>
      <span class="upload-btn" onclick="closeActive()" title="Exit Claude and close this session">close</span>
    </span>
    <span class="upload-btn" onclick="document.getElementById('file-input').click()" title="Attach files"><svg viewBox="0 0 24 24"><path d="M21.44 11.05l-9.19 9.19a6 6 0 0 1-8.49-8.49l9.19-9.19a4 4 0 0 1 5.66 5.66l-9.2 9.19a2 2 0 0 1-2.83-2.83l8.49-8.48"/></svg><span class="btn-label">attach</span></span>
    <span class="font-controls">
      <span class="font-btn" onclick="changeFontSize(-1)" title="Smaller (Ctrl+-)">A-</span>
      <span id="font-size-display">18</span>
      <span class="font-btn" onclick="changeFontSize(1)" title="Larger (Ctrl+=)">A+</span>
    </span>
    <span id="term-size">—</span>
    <span id="theme-toggle" class="upload-btn icon-only" onclick="toggleTheme()" title="Toggle theme"><svg viewBox="0 0 24 24"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"></path></svg></span>
    <a href="/settings" class="upload-btn icon-only" title="Settings" style="text-decoration:none"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg></a>
  </div>
</div>

<div class="modal-overlay" id="modal">
  <div class="modal-card">
    <div class="modal-header">
      <span class="modal-title">Open Project</span>
      <span class="modal-close" onclick="closeModal()">&times;</span>
    </div>
    <input class="modal-search" id="modal-search" placeholder="Search projects..." oninput="filterProjects()" />
    <div class="modal-list" id="modal-list"></div>
  </div>
</div>

<div class="modal-overlay" id="np-modal">
  <div class="modal-card np-card">
    <div class="modal-header">
      <span class="modal-title">New Project</span>
      <span class="modal-close" onclick="closeNewProject()">&times;</span>
    </div>
    <div class="np-body">
      <div class="np-device" style="display:none;margin-bottom:16px">
        <label class="np-label" for="np-device">Device</label>
        <select class="np-input" id="np-device"></select>
      </div>
      <label class="np-label" for="np-input">Project name</label>
      <input class="np-input" id="np-input" placeholder="org/name  or  name" autocomplete="off" spellcheck="false"
             onkeydown="if(event.key==='Enter')submitNewProject();if(event.key==='Escape')closeNewProject()"
             oninput="updateNewProjectHint()" />
      <div class="np-hint" id="np-hint">Creates <span class="np-path">~/Developer/<span class="np-name">name</span></span></div>
    </div>
    <div class="np-actions">
      <button class="np-btn np-cancel" onclick="closeNewProject()">Cancel</button>
      <button class="np-btn np-create" onclick="submitNewProject()">Create</button>
    </div>
  </div>
</div>

<div class="modal-overlay" id="ns-modal">
  <div class="modal-card np-card">
    <div class="modal-header">
      <span class="modal-title">New Session</span>
      <span class="modal-close" onclick="closeNewSession()">&times;</span>
    </div>
    <div class="np-body">
      <div class="np-device" style="display:none;margin-bottom:16px">
        <label class="np-label" for="ns-device">Device</label>
        <select class="np-input" id="ns-device" onchange="warnSharedDir()"></select>
      </div>
      <label class="np-label" for="ns-name">Name <span style="opacity:.6;text-transform:none;font-weight:400">(optional — repo and computer are added)</span></label>
      <input class="np-input" id="ns-name" placeholder="blank = main, 2, 3..." maxlength="40" autocomplete="off" spellcheck="false"
             style="margin-bottom:16px" onkeydown="nsKey(event)" />
      <label class="np-label" for="ns-branch">Git branch <span style="opacity:.6;text-transform:none;font-weight:400">(optional — checkout / create)</span></label>
      <input class="np-input" id="ns-branch" placeholder="blank = current branch" autocomplete="off" spellcheck="false"
             onkeydown="nsKey(event)" />
      <div class="np-hint" id="ns-warn" style="display:none;color:var(--red)"></div>
    </div>
    <div class="np-actions">
      <button class="np-btn np-cancel" onclick="closeNewSession()">Cancel</button>
      <button class="np-btn np-create" onclick="submitNewSession()">Create</button>
    </div>
  </div>
</div>

<div class="modal-overlay" id="rp-modal">
  <div class="modal-card">
    <div class="modal-header">
      <span class="modal-title" id="rp-title">Sessions</span>
      <span class="modal-close" onclick="closeResumePicker()">&times;</span>
    </div>
    <div class="modal-list" id="rp-list"></div>
    <div class="np-actions">
      <button class="np-btn np-cancel" onclick="closeResumePicker()">Cancel</button>
      <button class="np-btn np-cancel" id="rp-progress" style="display:none" onclick="openProgress(rpCwd)">Progress</button>
      <button class="np-btn np-create" onclick="rpNewSession()">New session</button>
    </div>
  </div>
</div>

<div class="modal-overlay" id="pg-modal" style="z-index:300" onclick="if(event.target===this)closeProgress()">
  <div class="modal-card">
    <div class="modal-header">
      <span class="modal-title" id="pg-title">Progress</span>
      <span class="modal-close" onclick="closeProgress()">&times;</span>
    </div>
    <div class="np-hint" id="pg-when" style="padding:0 20px 8px"></div>
    <div class="modal-list" id="pg-text" style="white-space:pre-wrap;overflow-wrap:anywhere;padding:0 20px 20px;font-size:13px;line-height:1.5"></div>
  </div>
</div>

<div class="modal-overlay" id="palette-modal">
  <div class="modal-card">
    <div class="modal-header">
      <span class="modal-title">Switch session</span>
      <span class="modal-close" onclick="closePalette()">&times;</span>
    </div>
    <input class="modal-search" id="palette-search" placeholder="Type to filter sessions…" autocomplete="off" spellcheck="false" />
    <div class="modal-list" id="palette-list"></div>
  </div>
</div>

<script>
// Rewritten to true when a hub serves this page. A hub answers the same API for
// every joined device: session names become "<device>/<name>" and a project's cwd
// becomes its key, so nearly everything below is unaware of the difference.
var HUB = false;
var PAGE_ID = '';     // set by the hub: which build of this page is running
var activeSession = null;
var sessions = [];
var devices = [];

// --- Font Size ---
// ONE source of truth: same key, same default, same behaviour on every device.
// There is deliberately no phone-specific sizing. A per-device-class key and a
// smaller phone default existed here and were removed — see the note in
// CLAUDE.md. Divergence is what made the phone unpredictable: the two platforms
// drifted apart and every new symptom got its own device check.
var FONT_KEY = 'webmux-font-size';
var termFontSize = parseInt(localStorage.getItem(FONT_KEY) || '18', 10);

var IS_TOUCH = window.matchMedia && window.matchMedia('(pointer: coarse)').matches;
// Where New Project creates directories. Fetched from the server, because it
// is configurable (WEBMUX_DEV_ROOT) — the dialog used to hardcode a path.
var DEV_ROOT_LABEL = '~/Developer';

// --- CJK alignment: solved with a font, not with tracking ---
//
// The problem is arithmetic and has no tracking solution. Ordinary monospace
// fonts render ASCII at ~0.6em (measured from the file: Menlo 1233/2048 =
// 0.602em) while a CJK glyph is a 1.0em square. xterm gives a wide glyph TWO
// cells, so cell width has to satisfy both:
//     cell = 0.602em  → two cells = 1.204em for a 1.0em glyph → 3.6px gap @18px
//     cell = 0.500em  → CJK fits exactly, but ASCII is squeezed by 1.63px
// Since 0.602 x 2 != 1.0, negative tracking only slides along that trade-off. The
// shipped -4 device px hit gap = 0.00px by compressing ASCII 17% — which is why
// text read as "too tight" and CJK glyphs touched each other.
//
// Sarasa Mono is exactly 0.5em / 1.0em (verified against the downloaded woff2:
// A/M/i/l/0/9 all advance 500/1000, 中 advances 1000/1000). Two cells then equal
// one CJK glyph with ASCII at its natural width — no gap AND no squeeze — so
// letterSpacing stays 0 and there is nothing to tune.
//
// TOUCH ONLY, and the font is injected rather than <link>ed so a DESKTOP NEVER
// FETCHES IT: no stylesheet request, no font bytes, renderer byte-identical.
// Cost on a phone: the CSS is split into 97 unicode-range shards, so only the
// ones covering characters actually on screen are fetched (ASCII + common CJK
// live in shard 96, 21 KB; a realistic page of mixed Chinese measured ~753 KB
// total, against 2.3 MB for the whole family), cached thereafter.
var TERM_FONT = "'JetBrains Mono', Menlo, 'PingFang TC', 'PingFang SC', 'Hiragino Sans GB', 'Microsoft YaHei', monospace";
if (IS_TOUCH) {
  TERM_FONT = "'SarasaMonoCL-Regular', " + TERM_FONT;
  var fl = document.createElement('link');
  fl.rel = 'stylesheet';
  fl.href = 'https://cdn.jsdelivr.net/npm/sarasa-mono-web@0.1.0/fonts/SarasaMonoCL-Regular/SarasaMonoCL-Regular.css';
  document.head.appendChild(fl);
  // The face must be FORCED to load, and the terminal must not be built until it
  // has. Two separate traps here, both hit in production:
  //
  // 1. `document.fonts.ready` resolves without loading anything: a @font-face is
  //    only fetched when the browser lays out a DOM node needing that glyph, and
  //    xterm draws to a CANVAS. Measured: every face stayed `unloaded`, zero woff2
  //    requests, ASCII still 0.600em. `document.fonts.load()` is what actually
  //    requests it.
  // 2. Loading it and re-fitting AFTERWARDS is not enough — that was v1.25.1 and
  //    it looked worse than doing nothing. xterm freezes cell width when it's
  //    constructed, so the first paint uses fallback metrics (0.6em) and later
  //    shards change the width underneath text that's already on screen. The
  //    result is a page where some lines are spaced for 0.6em and some for 0.5em:
  //    "中英夾插就變得很亂 … 然後又太空字距 … 有時又太窄".
  //
  // So: gate terminal construction on the font. `fontReady` is a promise every
  // caller of initTerminal() awaits, and it NEVER rejects — a CDN failure must
  // degrade to the fallback font, not to a terminal that won't open.
  // THIRD trap: document.fonts.load() must not run until the STYLESHEET has
  // loaded. Called straight after appendChild, the @font-face rules don't exist
  // yet, so load() finds no matching face and resolves instantly having fetched
  // nothing — measured: zero sarasa responses and ASCII at 0.889em (the browser's
  // last-resort font), with fonts.check() still returning true, which is why this
  // looked fine. Chain on the link's own load event.
  window.fontReady = (document.fonts && document.fonts.load)
    ? new Promise(function(res) {
        fl.addEventListener('load', res);
        fl.addEventListener('error', res);       // CDN down → fall back, don't hang
      }).then(function() {
        // Load at the CURRENT size only; changeFontSize() re-fits, and asking for
        // sizes you never use just fetches the same shards again.
        return Promise.all(['ABC abc 012', '中文字型測試'].map(function(probe) {
          return document.fonts.load(termFontSize + "px 'SarasaMonoCL-Regular'", probe)
                               .catch(function() {});
        }));
      }).then(function() {}).catch(function() {})
    : Promise.resolve();
  // Don't let a stalled CDN hold the terminal hostage. 3s then proceed with
  // whatever is available; the font still applies once it lands, and by then the
  // re-fit below corrects the metrics.
  window.fontReady = Promise.race([
    window.fontReady,
    new Promise(function(res) { setTimeout(res, 3000); })
  ]);
}
if (!window.fontReady) window.fontReady = Promise.resolve();


// "Active" = tmux recorded activity in this session within the last hour.
// Deliberately stateless: it's a pure function of tmux's own session_activity,
// so it survives reloads, needs no bookkeeping, and can't drift out of sync.
var ACTIVE_WINDOW_SECS = 3600;
function isActiveRecently(activity) {
  if (!activity) return false;
  return (Date.now() / 1000 - activity) < ACTIVE_WINDOW_SECS;
}
var allProjects = [];
var ws = null;
var groupCfg = {categories: [], assign: {}, names: {}};  // categories:[names], assign:{cwd:category}, names:{convId:customName}
var convCache = {};  // cwd -> [past conversations] (lazy-loaded on project expand)
var term = null;
var fitAddon = null;
var wsConnected = false;

// --- Terminal ---

var darkTermTheme = {
  background: '#09090b', foreground: '#d4d4e0', cursor: '#e8a849', cursorAccent: '#09090b',
  selectionBackground: 'rgba(232,168,73,0.2)', selectionForeground: '#ffffff',
  black: '#1a1a2e', red: '#e05555', green: '#5ec269', yellow: '#e8a849',
  blue: '#6e8efb', magenta: '#c578dd', cyan: '#56b6c2', white: '#d4d4e0',
  brightBlack: '#555570', brightRed: '#ef7070', brightGreen: '#7dd88a', brightYellow: '#e8b96a',
  brightBlue: '#8ba4fc', brightMagenta: '#d494ea', brightCyan: '#6fcad4', brightWhite: '#eeeefc'
};
var lightTermTheme = {
  // Warm off-white bg with a strong-contrast dark foreground. "white"/"brightWhite"
  // map to DARK so programs that print white text expecting a dark terminal stay
  // readable on the light bg (they'd otherwise vanish).
  background: '#faf9f6', foreground: '#1f1d1b', cursor: '#b07d20', cursorAccent: '#faf9f6',
  selectionBackground: 'rgba(196,138,42,0.28)', selectionForeground: '#1f1d1b',
  black: '#3a3835', red: '#c0392b', green: '#2f8a3e', yellow: '#a9760f',
  blue: '#2d57c4', magenta: '#8a32a8', cyan: '#0f7d80', white: '#3a3835',
  brightBlack: '#6e6a64', brightRed: '#c5392b', brightGreen: '#2f8a3e', brightYellow: '#a9760f',
  brightBlue: '#2d57c4', brightMagenta: '#8a32a8', brightCyan: '#0f7d80', brightWhite: '#1f1d1b'
};

function osc52Text(data) {
  var b64 = data.slice(data.indexOf(';') + 1);
  if (data.indexOf(';') < 0 || b64 === '?') return '';
  try {
    return new TextDecoder().decode(Uint8Array.from(atob(b64), function(c) { return c.charCodeAt(0); }));
  } catch (e) { return ''; }
}

// Safari only allows a clipboard write during a click or key press, and the text comes
// back from the far machine just after one. If refused, write it on the next one.
var pendingCopy = '';
function copyToDevice(text) {
  if (!navigator.clipboard) return;   // plain http from another machine
  pendingCopy = text;
  navigator.clipboard.writeText(text).then(function() {
    if (pendingCopy === text) pendingCopy = '';
  }, function() {});
}
['pointerup', 'keydown'].forEach(function(type) {
  document.addEventListener(type, function() { if (pendingCopy) copyToDevice(pendingCopy); }, true);
});

function initTerminal() {
  if (term) return;
  document.getElementById('font-size-display').textContent = termFontSize;
  term = new Terminal({
    fontSize: termFontSize,
    // Sarasa Mono first on touch (exactly 0.5em/1.0em, so CJK aligns with no
    // tracking); unchanged stack on desktop. See TERM_FONT.
    fontFamily: TERM_FONT,
    fontWeight: 400,
    fontWeightBold: 600,
    // 0 everywhere: Sarasa's exact 0.5em/1.0em metrics make two cells equal
    // one CJK glyph on their own, so there is nothing to compensate for.
    letterSpacing: 0,
    lineHeight: 1.2,
    cursorBlink: true,
    cursorStyle: 'bar',
    scrollback: 50000,
    rightClickSelectsWord: true,
    // OSC 8 links: open http(s) straight in a new tab instead of xterm's
    // default confirm() prompt; any other scheme is ignored.
    linkHandler: {
      activate: function(e, uri) {
        if (/^https?:\/\//i.test(uri)) window.open(uri, '_blank', 'noopener');
      }
    },
    theme: darkTermTheme
  });
  fitAddon = new FitAddon.FitAddon();
  term.loadAddon(fitAddon);
  try { term.loadAddon(new WebLinksAddon.WebLinksAddon()); } catch(e) {}

  // Remote only. On the machine itself Claude Code writes the clipboard directly, so
  // that path stays untouched. Elsewhere the copied text arrives as OSC 52. Not xterm's
  // own clipboard addon: it accepts only the target "c", and tmux sends an empty one
  // (`52;;<base64>`), so it dropped every copy without a word. It also let programs in
  // the terminal READ this device's clipboard ("?"), which is never answered here.
  var _h = location.hostname;
  var _isLocal = (_h === 'localhost' || _h === '127.0.0.1' || _h === '[::1]');
  if (!_isLocal) {
    term.parser.registerOscHandler(52, function(data) {
      var text = osc52Text(data);
      if (text) copyToDevice(text);
      return true;
    });
  }

  if (document.body.classList.contains('light')) updateTerminalTheme(true);

  var container = document.getElementById('terminal-container');
  term.open(container);
  // Canvas renderer: grid-positions every cell so wide CJK glyphs don't drift /
  // crop at larger font sizes (the DOM renderer's inline layout does). Load it
  // AFTER the webfont is ready — otherwise it bakes a glyph atlas from the bold
  // fallback font and everything looks heavy. fontWeight 300 also offsets the
  // canvas renderer's tendency to render heavier (no -webkit-font-smoothing).
  function attachRenderer() {
    try { term.loadAddon(new CanvasAddon.CanvasAddon()); } catch(e) {}
    fitAddon.fit();
  }
  if (document.fonts && document.fonts.ready) {
    document.fonts.ready.then(attachRenderer);
  } else {
    attachRenderer();
  }
  fitAddon.fit();



  term.attachCustomKeyEventHandler(function(e) {
    // Cmd/Ctrl+K opens the session switcher — don't send it to the shell.
    if ((e.metaKey || e.ctrlKey) && (e.key === 'k' || e.key === 'K')) {
      return false;
    }
    return true;
  });


  term.onData(function(data) {
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(new TextEncoder().encode(data));
    }
    // Submitting a line means "I'm done typing", so put the keyboard away —
    // otherwise the reply arrives behind it. Defined only on touch devices.
    if (data === '\r' && window.onSubmitLine) window.onSubmitLine();
  });

  // Touch only, so the desktop input path stays byte-identical. See the comment
  // on installMissingInputFix for why an interception layer is justified here
  // when the earlier installInputFix was not.
  if (IS_TOUCH) installMissingInputFix(term);

  term.onResize(function(size) {
    document.getElementById('term-size').textContent = size.cols + 'x' + size.rows;
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify({type: 'resize', cols: size.cols, rows: size.rows}));
    }
  });

  window.addEventListener('resize', function() { fitAddon.fit(); });
  new ResizeObserver(function() { fitAddon.fit(); }).observe(container);
}

var convLoading = {};  // cwd -> true while a fetch is in flight

// Lazily fetch the session history for a project (cwd), then re-render.
function loadConversations(cwd) {
  if (convCache[cwd] !== undefined || convLoading[cwd]) return;
  convLoading[cwd] = true;
  fetch('/api/conversations?cwd=' + encodeURIComponent(cwd))
    .then(function(r) { return r.json(); })
    .then(function(convs) {
      convCache[cwd] = convs || [];
      delete convLoading[cwd];
      renderSessions();
    })
    .catch(function() { delete convLoading[cwd]; convCache[cwd] = []; renderSessions(); });
}

// Resume a past Claude session: spawn a tmux session for it under the same repo,
// then attach. It then becomes a running session within that project.
function resumeConversation(cwd, convId) {
  var base = cwd.replace(/\/+$/, '').split('/').pop() || 'session';
  // Strip '.' too — a dotted tmux name (e.g. dir "next.js") breaks every later
  // `tmux -t <name>` command. Backend re-sanitizes, but keep the client honest.
  var name = (base + '-' + convId.slice(0, 6)).replace(/[^A-Za-z0-9_-]+/g, '-').replace(/-+/g, '-');
  fetch('/api/sessions/create', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({name: name, directory: cwd, resume_id: convId})
  }).then(function(r) { return r.json(); }).then(function(d) {
    if (d.ok) {
      setTimeout(function() { loadSessions(); connectSession(d.name); }, 400);
    } else {
      alert('Resume failed: ' + (d.error || 'unknown'));
    }
  });
}

// --- Auto-reconnect ---------------------------------------------------------
// A dropped socket used to just print "disconnected" and sit there dead, so the
// only way back was a page reload. On a phone that happens constantly (lock the
// screen, switch apps, and the browser suspends the tab), but it hits desktop
// too — sleep, or a flaky network. tmux keeps the session alive either way, so
// reconnecting restores everything.
var reconnectTimer = null;
var reconnectDelay = 0;          // grows on repeated failure
var reconnectTarget = null;      // session to reconnect to (null = don't)
var RECONNECT_MAX = 30000;

function cancelReconnect() {
  if (reconnectTimer) { clearTimeout(reconnectTimer); reconnectTimer = null; }
  reconnectDelay = 0;
  reconnectTarget = null;
}

function scheduleReconnect(name) {
  if (reconnectTimer || !name) return;
  // Back off so a server that's actually down doesn't get hammered: 1s, 2s,
  // 4s … capped. Reset to 1s on every successful open.
  reconnectDelay = reconnectDelay ? Math.min(reconnectDelay * 2, RECONNECT_MAX) : 1000;
  reconnectTarget = name;
  var secs = Math.round(reconnectDelay / 1000);
  setConnStatus('reconnecting in ' + secs + 's', false);
  reconnectTimer = setTimeout(function() {
    reconnectTimer = null;
    if (reconnectTarget) connectSession(reconnectTarget, true);
  }, reconnectDelay);
}

// --- Input fix: dictation, autocorrect and CJK IME (BOTH platforms) ---
//
// THE BUG (in xterm 5.5.0, which we pin — verified by reading its source):
//
//   a) Terminal.ts:1176 forwards an `input` event only when
//      `ev.inputType === 'insertText'`. Dictation, autocorrect and Safari/
//      WKWebView IME emit `insertReplacementText`, which is therefore DROPPED.
//      (Upstream PR #5704 documents this for Korean IME.)
//
//   b) CompositionHelper._handleAnyTextareaChanges computes its delta as
//          newValue.replace(oldValue, '')
//      That is a STRING replace, so it only yields a correct delta while
//      oldValue remains a contiguous substring of newValue. Dictation REWRITES
//      the sentence as it refines it ("可" → "可是" → "可是這個…"), so the match
//      fails and control reaches the final branch, which sends `newValue` —
//      the WHOLE accumulated textarea — as if it were new input.
//      Worse, the textarea is only cleared on Enter/Ctrl+C, and capitals and
//      spaces escape preventDefault(), so it accumulates. That is what turns
//      one sentence into "可可是可是這個可是這個會…". (Upstream #6078, open.)
//
// THE FIX: own the textarea before xterm's logic can misread it. On every
// `beforeinput` we know the exact replacement range, so we can compute a REAL
// diff (common prefix/suffix) and emit only what changed — then blank the
// textarea so xterm's accumulate-and-resend path has nothing left to resend.
//
// --- installMissingInputFix(): send what xterm demonstrably dropped ---
//
// TOUCH ONLY. Desktop never runs this, so it is byte-identical there.
//
// The bug (known-bugs.md #4): on an iPhone with a Chinese IME, a space after a
// composition never reaches the shell. Measured on device across 360 events — 23
// `onData`, ZERO carrying a space, while every Chinese word went through.
//
// Why xterm drops it. With an IME active iOS reports `keyCode: 229` for EVERY
// key, so space takes CompositionHelper.keydown's 229 branch (5.5.0 line 109) into
// `_handleAnyTextareaChanges()`. That snapshots `textarea.value` synchronously,
// re-reads it after `setTimeout(..., 0)`, and emits only if the two differ. But
// xterm's textarea accumulates and is never cleared, and iOS writes at its own
// moment, so the two reads come back equal (measured `lens: "0>0"`) and all three
// of its emit branches are skipped. `triggerDataEvent` is never called.
//
// Why THIS hook is not the installInputFix() that was deleted. That one computed
// its own diff and BLANKED the textarea in `beforeinput`, which defeated
// `_finalizeComposition`'s deferred `substring()` read and swallowed input; and
// merely dropping the blanking made xterm's independent `compositionend` path fire
// too, sending "測試" 3x. Three variants failed for the same reason: none of them
// could tell whether xterm had ALREADY sent the text.
//
// This one can, and that is the whole design. Event order makes it deterministic:
// `keydown` fires before `beforeinput`, so xterm's `setTimeout(0)` is registered
// FIRST and therefore runs first. A `setTimeout(0)` registered from our
// `beforeinput` handler is guaranteed to run after xterm has had its chance. So we
// watch `onData`, and only if nothing carrying that text came out do we send it
// ourselves. We never preventDefault, never touch `textarea.value`, and never
// race the composition machinery.
function installMissingInputFix(term) {
  var ta = term.textarea;
  if (!ta) return;

  var lastSent = '';
  var lastSentAt = 0;
  term.onData(function(d) { lastSent = d; lastSentAt = Date.now(); });

  ta.addEventListener('beforeinput', function(e) {
    // Only plain text insertions. Composition is xterm's job and it does it
    // correctly — `isComposing` keeps us out of it entirely.
    if (e.inputType !== 'insertText' || e.isComposing) return;
    var data = e.data;
    if (!data) return;

    // iOS inserts U+00A0 NO-BREAK SPACE while a CJK IME is active. A shell wants
    // a real space: nbsp is a different character and would reach the command
    // line as one. (xterm itself passes nbsp through untouched when it does emit,
    // verified — so normalising here is the only place it happens.)
    var text = data.replace(/ /g, ' ');

    setTimeout(function() {
      // Did xterm emit this within the window? If so, leave it alone.
      var fresh = (Date.now() - lastSentAt) < 250;
      if (fresh && (lastSent === text || lastSent === data)) return;
      if (fresh && lastSent.length && text.indexOf(lastSent) >= 0) return;
      if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(new TextEncoder().encode(text));
      }
    }, 0);
  }, true);
}

function setConnStatus(text, ok) {
  var el = document.getElementById('conn-status');
  if (!el) return;
  el.textContent = text;
  el.className = ok ? 'connected' : 'disconnected';
}

// keepDrawer: chosen by picking a machine, not a session, so on a phone the list stays up.
function connectSession(name, isRetry, keepDrawer) {
  // Wait for the terminal font before EVER constructing the terminal. xterm
  // freezes cell width at construction, so opening first and re-fitting later
  // means the first paint uses fallback metrics and every font shard that lands
  // afterwards re-flows text already on screen — some lines spaced for 0.6em,
  // some for 0.5em. That was v1.25.1 and it looked worse than no font at all.
  // Re-entrant by design: fontReady resolves immediately once settled, and after
  // the terminal exists this whole branch is skipped.
  if (!term && window.fontReady) {
    var pending = window.fontReady;
    window.fontReady = null;                    // only ever wait once
    pending.then(function() { connectSession(name, isRetry, keepDrawer); });
    return;
  }
  // Already attached to this session with a live socket — nothing to do.
  if (name === activeSession && ws && ws.readyState === WebSocket.OPEN) {
    if (term) term.focus();
    closeSidebarIfOverlay();
    return;
  }
  if (!isRetry) cancelReconnect();   // a manual switch abandons any retry
  if (ws) {
    // Closing on purpose — make sure onclose doesn't read it as a drop and
    // start reconnecting to the session we just navigated away from.
    ws.onclose = null;
    ws.close();
    ws = null;
    wsConnected = false;
  }

  composeSwitch(name);
  activeSession = name;
  localStorage.setItem('webmux-last-session', name);
  if (HUB) rememberForDevice(name);
  historyLimit = 500;
  historyTotal = 0;
  location.hash = encodeURIComponent(name);
  renderSessions();
  updateSessionButtons();

  document.getElementById('no-session').style.display = 'none';
  document.getElementById('terminal-container').style.display = 'block';
  document.getElementById('conn-session').textContent = name;
  setConnStatus(isRetry ? 'reconnecting...' : 'connecting...', false);
  if (!isRetry && !keepDrawer) closeSidebarIfOverlay();

  initTerminal();
  term.clear();
  if (!(keepDrawer && isSidebarOverlay())) term.focus();   // focus raises a phone's keyboard
  // Fit FIRST so we know the real cols/rows, then pass them in the connect URL.
  // The backend sizes the PTY before forking tmux attach, so tmux paints at the
  // correct size on the first frame — no resize race, no blank/stale pane.
  fitAddon.fit();
  var cols = term.cols || 80, rows = term.rows || 24;

  var proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  ws = new WebSocket(proto + '//' + location.host + '/ws/terminal?session=' +
    encodeURIComponent(name) + '&cols=' + cols + '&rows=' + rows +
    (PAGE_ID ? '&page=' + PAGE_ID : ''));
  ws.binaryType = 'arraybuffer';
  lastHeard = 0;

  ws.onopen = function() {
    wsConnected = true;
    reconnectDelay = 0;            // healthy again — next drop retries fast
    reconnectTarget = null;
    renderSessions();
    setConnStatus('connected', true);
    // Re-fit in case layout settled between connect and open, then send the
    // authoritative size once. tmux already attached at the URL size, so this
    // is a correction, not the primary sizing — and a SIGWINCH forces a redraw.
    fitAddon.fit();
    ws.send(JSON.stringify({type: 'resize', cols: term.cols, rows: term.rows}));
  };

  ws.onmessage = function(e) {
    lastHeard = Date.now();
    if (e.data instanceof ArrayBuffer) {
      term.write(new Uint8Array(e.data));
    } else if (HUB && e.data === '{"type":"pong"}') {
      return;
    } else if (HUB && e.data === '{"type":"stale"}') {
      location.reload();             // the hub has a newer page than this one
    } else {
      term.write(e.data);
    }
  };

  ws.onclose = function() {
    wsConnected = false;
    renderSessions();
    setConnStatus('disconnected', false);
    // Only chase a session we're still supposed to be on.
    if (activeSession === name) scheduleReconnect(name);
  };

  ws.onerror = function() {
    setConnStatus('error', false);
  };
}

// Coming back to a suspended tab: the socket is usually already dead but the
// browser hasn't fired onclose yet, so check the real readyState and reconnect
// immediately instead of waiting out the backoff. This is the difference
// between "unlock the phone and it's just there" and "reload the page".
document.addEventListener('visibilitychange', function() {
  if (document.visibilityState !== 'visible' || !activeSession) return;
  if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) return;
  cancelReconnect();
  connectSession(activeSession, true);
});

// Hub only: a phone moving from Wi-Fi to mobile data leaves a socket that still says
// OPEN but is dead, so the screen freezes. Ask the hub; no answer means reconnect.
var lastHeard = 0, probeTimer = null;
function probeConnection() {
  // lastHeard 0: the machine has not answered yet, which the hub times out itself.
  if (!HUB || probeTimer || !lastHeard || !ws || ws.readyState !== WebSocket.OPEN) return;
  var sock = ws, asked = Date.now();
  sock.send('{"type":"ping"}');
  probeTimer = setTimeout(function() {
    probeTimer = null;
    if (sock !== ws || lastHeard >= asked || document.visibilityState !== 'visible') return;
    cancelReconnect();
    sock.onclose = null;
    sock.close();
    ws = null;
    wsConnected = false;
    connectSession(activeSession, true);
  }, 4000);
}
if (HUB) {
  window.addEventListener('online', probeConnection);
  document.addEventListener('visibilitychange', function() {
    if (document.visibilityState === 'visible') probeConnection();
  });
  setInterval(function() {
    if (document.visibilityState === 'visible') probeConnection();
  }, 15000);
}

// --- Sessions ---

function loadSessions() {
  fetch('/api/sessions')
    .then(function(r) { return r.json(); })
    .then(function(data) {
      sessions = data;
      renderSessions();
      renderDevices();
      updateSessionButtons();
      // Keep an open resume picker in step with the poll, so a session that
      // starts/dies while you're looking at it doesn't show a stale row.
      if (rpCwd) renderResumePicker();
      if (!activeSession && sessions.length > 0) {
        var hash = decodeURIComponent(location.hash.slice(1));
        var last = localStorage.getItem('webmux-last-session') || '';
        var target = hash || last;
        var found = sessions.some(function(s) { return s.name === target && s.online !== false; });
        if (found) connectSession(target);
      }
    });
}

// --- Project order (by cwd) persistence ---
function getProjectOrder() {
  try { return JSON.parse(localStorage.getItem('webmux-project-order') || '[]'); }
  catch(e) { return []; }
}
function saveProjectOrder(order) {
  localStorage.setItem('webmux-project-order', JSON.stringify(order));
}

// Label a project by the last path segment (e.g. /Users/x/Developer/leo-chang/webmux → webmux).
function projName(cwd) { return cwd.replace(/\/+$/, '').split('/').pop() || cwd; }

// Group live tmux sessions into projects keyed by cwd, ordered by saved order.
function buildProjects() {
  var byCwd = {};
  var list = [];
  visibleSessions().forEach(function(s) {
    if (!byCwd[s.cwd]) { byCwd[s.cwd] = {cwd: s.cwd, name: projName(s.cwd), live: []}; list.push(byCwd[s.cwd]); }
    byCwd[s.cwd].live.push(s);
  });
  var order = getProjectOrder();
  list.sort(function(a, b) {
    var ai = order.indexOf(a.cwd), bi = order.indexOf(b.cwd);
    if (ai === -1 && bi === -1) return a.name.localeCompare(b.name);
    if (ai === -1) return 1;
    if (bi === -1) return -1;
    return ai - bi;
  });
  return list;
}

// Relative time + human size for session-history rows.
function timeAgo(sec) {
  var d = Math.floor(Date.now() / 1000) - sec;
  if (d < 60) return 'just now';
  if (d < 3600) return Math.floor(d / 60) + 'm ago';
  if (d < 86400) return Math.floor(d / 3600) + 'h ago';
  if (d < 604800) return Math.floor(d / 86400) + 'd ago';
  return Math.floor(d / 604800) + 'w ago';
}
function humanSize(b) {
  if (!b) return '';
  if (b < 1024) return b + 'B';
  if (b < 1048576) return (b / 1024).toFixed(0) + 'KB';
  return (b / 1048576).toFixed(1) + 'MB';
}
// Absolute local date+time for tooltips (vs timeAgo's relative form).
function fmtDate(sec) {
  if (!sec) return '';
  var d = new Date(sec * 1000);
  return d.toLocaleString([], {month: 'short', day: 'numeric',
    hour: '2-digit', minute: '2-digit'});
}

// --- Floating hover tooltip (escapes the fixed-width sidebar) ---
var wmTipEl = null, wmTipTimer = null;
function wmTip() {
  if (!wmTipEl) {
    wmTipEl = document.createElement('div');
    wmTipEl.id = 'wm-tip';
    document.body.appendChild(wmTipEl);
  }
  return wmTipEl;
}
// Attach hover-tooltip behavior to a row. nameHtml/metaHtml are pre-escaped.
function attachTip(el, nameHtml, metaHtml) {
  el.addEventListener('mouseenter', function() {
    var t = wmTip();
    t.innerHTML = '<div class="wm-tip-name">' + nameHtml + '</div>' +
      (metaHtml ? '<div class="wm-tip-meta">' + metaHtml + '</div>' : '');
    var r = el.getBoundingClientRect();
    // Anchor to the SIDEBAR's right edge (not the row's), so the tip always
    // clears in-row hover controls like the "+" new-session button.
    var sb = document.getElementById('sidebar');
    var sbRight = sb ? sb.getBoundingClientRect().right : r.right;
    var x = sbRight + 10, y = r.top;
    t.style.left = '0px'; t.style.top = '0px'; t.classList.add('show');
    var tw = t.offsetWidth, th = t.offsetHeight;
    if (x + tw > window.innerWidth - 8) x = Math.max(8, (sb ? sb.getBoundingClientRect().left : r.left) - tw - 10);
    if (y + th > window.innerHeight - 8) y = Math.max(8, window.innerHeight - th - 8);
    t.style.left = x + 'px'; t.style.top = y + 'px';
  });
  el.addEventListener('mouseleave', function() {
    if (wmTipEl) wmTipEl.classList.remove('show');
  });
}

// Map live tmux sessions in a project to conversation ids. TWO passes only —
// both EXACT. No mtime guessing: an unmatched session is shown as itself (its
// tmux name, via leftover), never fused onto some other conversation.
//   Pass 0: session.conv_id — the REAL conversation the pane's claude process
//     is on (backend reads it from `claude --resume <id>` on the cmdline). Ground
//     truth; immune to renames and mtime churn.
//   Pass 1: session named "<name>-<6hex>" → conversation whose id starts with
//     that hex (how webmux names sessions it resumes).
// Anything still unmatched — a fresh `claude -n` / `--continue` session that
// has no id on its cmdline and no matching conversation yet — goes to leftover
// and renders under its own tmux name. Previously a mtime "newest unclaimed"
// Pass 2 fused these onto an unrelated old conversation (showing the wrong name
// + size), which is the mismatch bug this removes.
function mapLiveToConv(live, convs) {
  var map = {}, claimed = {}, leftover = [], mapped = {};
  // Pass 0 — authoritative conv_id from the backend.
  live.forEach(function(s) {
    if (!s.conv_id) return;
    var hit = convs.find(function(c) { return c.id === s.conv_id && !claimed[c.id]; });
    if (hit) { map[hit.id] = s.name; claimed[hit.id] = true; mapped[s.name] = true; }
  });
  // Pass 1 — exact "-<6hex>" suffix match (only for sessions still unmapped).
  live.forEach(function(s) {
    if (mapped[s.name]) return;
    var m = s.name.match(/-([0-9a-f]{6})$/i);
    if (!m) return;
    var hit = convs.find(function(c) { return c.id.slice(0, 6) === m[1].toLowerCase() && !claimed[c.id]; });
    if (hit) { map[hit.id] = s.name; claimed[hit.id] = true; mapped[s.name] = true; }
  });
  // Unmatched → leftover (rendered as its own tmux name). No mtime guessing.
  live.forEach(function(s) {
    if (!mapped[s.name]) leftover.push(s);
  });
  return {byConv: map, leftover: leftover};
}

var dragSrcCwd = null;

// --- Devices, git state, and actions on the attached session ---

function deviceLabel(s) {
  if (!s.device_name || (deviceFilter && s.online !== false)) return '';
  return esc(s.device_name) + (s.online === false
    ? ' (offline' + (s.last_seen ? ', ' + timeAgo(s.last_seen) : '') + ')' : '');
}
function isOffline(name) {
  var s = sessions.find(function(x) { return x.name === name; });
  return !!s && s.online === false;
}
function sessionState(s) {
  if (s.online !== false && s.limit_until * 1000 > Date.now() && s.claude_status !== 'busy') {
    var at = new Date(s.limit_until * 1000), hm = {hour: '2-digit', minute: '2-digit', hourCycle: 'h23'};
    return 'limit ' + (at.toDateString() === new Date().toDateString() ? ''
      : at.toLocaleDateString('en-US', {month: 'short', day: 'numeric'}) + ' ') +
      at.toLocaleTimeString('en-US', hm);
  }
  if (!HUB || s.online === false || !s.claude_status) return '';
  return s.claude_status === 'busy' ? 'working' : esc(s.claude_status);
}
function gitLabel(g) {
  if (!g) return '';
  return [g.dirty ? g.dirty + ' uncommitted' : '', g.ahead ? g.ahead + ' unpushed' : '',
          g.behind ? g.behind + ' behind' : '', g.stash ? g.stash + ' stashed' : '']
    .filter(Boolean).join(' · ');
}

function activeInfo() {
  return sessions.find(function(s) { return s.name === activeSession; }) || null;
}
// Close and sync sit in the bar of the session you are looking at, never in the
// list: a one-click action on a 50-row list is a mis-tap waiting to happen.
function updateSessionButtons() {
  if (!HUB) return;
  var s = activeInfo();
  document.getElementById('session-actions').style.display = HUB && s && s.online !== false ? '' : 'none';
  document.getElementById('sync-btn').style.display =
    s && s.claude_status === 'idle' ? '' : 'none';
}
function postJSON(url, body) {
  return fetch(url, {method: 'POST', headers: {'Content-Type': 'application/json'},
                     body: JSON.stringify(body)})
    .then(function(r) { return r.json(); })
    .catch(function() { return {ok: false, error: 'no answer from the server'}; });
}
function closeActive(force) {
  var name = activeSession;
  if (!name) return;
  if (!force && !confirm('Close "' + name + '"?\n\nClaude exits normally and the conversation is kept.')) return;
  setConnStatus('closing...', false);
  cancelReconnect();
  postJSON('/api/sessions/close', {session: name, force: !!force}).then(function(d) {
    if (d.busy) {
      setConnStatus('connected', true);
      if (confirm('Claude is still working in "' + name + '". Close it anyway?')) closeActive(true);
      return;
    }
    if (!d.ok) {
      setConnStatus(wsConnected ? 'connected' : 'disconnected', wsConnected);
      alert('Not closed: ' + (d.error || 'unknown'));
      return;
    }
    if (activeSession === name) {
      cancelReconnect();
      activeSession = null;
      if (ws) { ws.onclose = null; ws.close(); ws = null; wsConnected = false; }
      localStorage.removeItem('webmux-last-session');
      history.replaceState(null, '', location.pathname);
      document.getElementById('terminal-container').style.display = 'none';
      document.getElementById('no-session').style.display = '';
      document.getElementById('conn-session').textContent = '—';
      setConnStatus('closed', false);
      updateSessionButtons();
    }
    loadSessions();
  });
}
function syncActive() {
  if (!activeSession) return;
  postJSON('/api/sessions/sync', {session: activeSession}).then(function(d) {
    if (!d.ok) alert('Not synced: ' + (d.error || 'unknown'));
  });
}
function openProgress(cwd) {
  if (!cwd) { var s = activeInfo(); cwd = s && s.cwd; }
  if (!cwd) return;
  var body = document.getElementById('pg-text'), when = document.getElementById('pg-when');
  document.getElementById('pg-title').textContent = projName(cwd) + ' progress';
  body.textContent = 'Loading…';
  when.textContent = '';
  document.getElementById('pg-modal').classList.add('open');
  fetch('/api/progress?cwd=' + encodeURIComponent(cwd))
    .then(function(r) { return r.json(); })
    .then(function(d) {
      body.textContent = d.text || 'This project has no progress/NOW.md.';
      when.textContent = d.text ? ['updated ' + timeAgo(d.updated),
        d.device_name ? 'from ' + d.device_name : ''].filter(Boolean).join(' · ') : '';
    })
    .catch(function() { body.textContent = 'Could not load.'; });
}
function closeProgress() { document.getElementById('pg-modal').classList.remove('open'); }

// Fill a device <select>, online devices only. Hidden without a hub. `only` limits
// it to devices that have the project.
function fillDevices(id, only) {
  var sel = document.getElementById(id);
  sel.parentNode.style.display = HUB ? '' : 'none';
  if (!HUB) return;
  var last = localStorage.getItem('webmux-device');
  sel.innerHTML = '';
  devices.forEach(function(d) {
    if (!d.online || (only && only.indexOf(d.id) === -1)) return;
    var o = document.createElement('option');
    o.value = d.id;
    o.textContent = d.name;
    o.selected = d.id === last;
    sel.appendChild(o);
  });
}
function chosenDevice(id) {
  if (!HUB) return undefined;
  var v = document.getElementById(id).value;
  if (v) localStorage.setItem('webmux-device', v);
  return v;
}
function loadDevices() {
  return fetch('/api/devices').then(function(r) { return r.json(); })
    .then(function(d) { devices = d; renderDevices(); }).catch(function() {});
}

// Which device's sessions the list shows; '' = all of them.
var deviceFilter = localStorage.getItem('webmux-device-filter') || '';
function visibleSessions() {
  return deviceFilter ? sessions.filter(function(s) { return s.device === deviceFilter; }) : sessions;
}
// The session last opened on each machine, so choosing a machine goes back to it.
function lastByDevice() {
  try { return JSON.parse(localStorage.getItem('webmux-last-by-device') || '{}') || {}; }
  catch (e) { return {}; }
}
function rememberForDevice(name) {
  var last = lastByDevice();
  last[name.slice(0, name.indexOf('/'))] = name;
  localStorage.setItem('webmux-last-by-device', JSON.stringify(last));
}
function openLastOn(device) {
  var name = device && lastByDevice()[device];
  if (!name || name === activeSession) return;
  // Closed meanwhile, or the machine is off: leave the terminal as it is.
  if (!sessions.some(function(s) { return s.name === name && s.online !== false; })) return;
  connectSession(name, false, true);
}

function renderDevices() {
  if (!HUB) return;
  if (deviceFilter && !devices.some(function(d) { return d.id === deviceFilter; })) deviceFilter = '';
  // A machine that recognised this browser's connection is certain. Otherwise go by
  // the link in that Mac's own Settings (?here=), then by the hub's guess.
  var sure = devices.some(function(d) { return d.local_sure; });
  var here = localStorage.getItem('webmux-here') || '';
  var known = devices.some(function(d) { return d.id === here; });
  var list = devices.map(function(d) {
    var mine = sessions.filter(function(s) { return s.device === d.id; });
    return {id: d.id, name: d.name, online: d.online, count: mine.length,
            local: sure ? d.local_sure : known ? d.id === here : d.local,
            working: d.online && mine.some(function(s) { return s.busy; }),
            seen: d.last_seen};
  });
  list.sort(function(a, b) {
    return (b.local ? 1 : 0) - (a.local ? 1 : 0) || (b.online ? 1 : 0) - (a.online ? 1 : 0)
      || a.name.localeCompare(b.name);
  });
  var up = list.filter(function(d) { return d.online; }).length;
  document.getElementById('sidebar-subtitle').textContent =
    up + ' of ' + list.length + ' connected';
  var rack = document.getElementById('device-rack');
  rack.classList.add('on');
  rack.innerHTML = '';
  [{id: '', name: 'All devices', online: true, count: sessions.length, all: true}].concat(list)
    .forEach(function(d) {
      var b = document.createElement('button');
      b.className = 'device-row' + (d.all ? ' all' : '') + (d.online ? '' : ' off') +
        (d.working ? ' working' : '') + (d.id === deviceFilter ? ' sel' : '');
      b.setAttribute('aria-pressed', d.id === deviceFilter);
      b.innerHTML = '<span class="device-lamp"></span><span class="device-name">' + esc(d.name) + '</span>' +
        (d.local ? '<span class="device-local">Local</span>' : '') +
        '<span class="device-note">' + (d.online ? d.count : d.seen ? timeAgo(d.seen) : 'never') + '</span>';
      b.title = d.all ? '' : d.online ? (d.working ? 'Connected, Claude is working' : 'Connected')
                                      : 'Not connected';
      b.onclick = function() {
        deviceFilter = d.id;
        localStorage.setItem('webmux-device-filter', d.id);
        renderDevices();
        renderSessions();
        openLastOn(d.id);
      };
      rack.appendChild(b);
    });
}

// A session-history row (Layer 2). `liveName` is the tmux session name if this
// conversation is currently running (else null → resume on click).
function makeHistoryRow(cwd, c, liveName) {
  var el = document.createElement('div');
  var isAttached = liveName && liveName === activeSession;
  var isLive = !!liveName;
  var isRecent = isLive && (function() {
    var s = sessions.find(function(x) { return x.name === liveName; });
    return !!(s && isActiveRecently(s.activity));
  })();
  el.className = 'session-item nested hist' + (isAttached ? ' active' : '') + (isLive ? ' live' : '') + (isRecent ? ' recent' : '') + (isLive && !isOffline(liveName) ? '' : ' dead');
  // Title priority: Claude Code's own session name (set via /rename) → webmux
  // display name (for ended sessions Claude can't rename) → summary → the live
  // tmux session name (the name the user typed when creating it, before Claude
  // has a summary/rename) → hashcode. The tmux-name fallback is why a freshly
  // created session shows the name you typed instead of a random id.
  var customName = groupCfg.names && groupCfg.names[c.id];
  var title = c.claude_name || customName || c.summary || (isLive ? liveName : '') || c.id.slice(0, 8);
  // For a live session, the tmux pane's CURRENT branch beats the conversation's
  // historical branch (you may have checked out a different branch since).
  var branch = c.branch;
  if (isLive) {
    var ls = sessions.find(function(x) { return x.name === liveName; });
    if (ls && ls.branch) branch = ls.branch;
  }
  // Always show the conversation's short hash. Names collide constantly — a
  // dozen `main`s, and cron-driven sessions that all start from the same prompt
  // are identical for their whole first line ("EMERGENCY: Today's meeting prep
  // is MISSING…" ×15 in one project) — so without the hash the rows are
  // genuinely indistinguishable. It's the only guaranteed-unique thing we have,
  // and in the meta line rather than the title so row height doesn't change.
  var hash = (c.id && c.id.length >= 8 && c.id !== title) ? c.id.slice(0, 8) : '';
  var live = isLive ? sessions.find(function(x) { return x.name === liveName; }) : null;
  var where = live ? deviceLabel(live) : '';
  var state = live ? sessionState(live) : '';
  var meta = [where, state, timeAgo(c.mtime), branch ? esc(branch) : '',
              live ? gitLabel(live.git) : '', c.size ? humanSize(c.size) : '', hash]
    .filter(Boolean).join(' · ');
  // Full-text tooltip meta: absolute date + branch + size (size = how much work).
  var tipMeta = [where, fmtDate(c.mtime), branch ? esc(branch) : '', c.size ? humanSize(c.size) : '', hash]
    .filter(Boolean).join(' · ');
  // No row actions. The × used to kill a live session (`tmux kill-session`) or
  // delete a conversation's transcript, and BOTH were removed deliberately:
  //   - Killing a live session SIGHUPs Claude Code instead of letting it exit.
  //     CC never finishes writing its transcript and leaves a stale
  //     ~/.claude/sessions/<pid>.json, so webmux, tmux and CC drift out of sync —
  //     which was the recurring cause of the pairing/duplicate bugs.
  //     End a session the way it was started: `/exit` in Claude, then `exit` in
  //     the shell. tmux disposes of the session itself, and nothing goes stale.
  //   - Deleting a transcript is irreversible file deletion behind a one-click ×
  //     in a list of 50 rows. `rm` in ~/.claude/projects/ if you really mean it.
  el.innerHTML =
    '<div class="session-info">' +
      '<div class="session-name">' + esc(title) + '</div>' +
      '<div class="session-path">' + meta + '</div>' +
    '</div>';
  var info = el.querySelector('.session-info');
  info.onclick = function() {
    if (liveName && isOffline(liveName)) return;   // asleep: last known state only
    if (liveName) connectSession(liveName);
    else resumeConversation(cwd, c.id);
  };
  attachTip(info, esc(title), tipMeta);
  // No webmux rename either: names are Claude Code's. Rename with `/rename` in
  // the terminal; webmux reflects the new name on the next refresh.
  return el;
}

function getCollapsed() {
  try { return JSON.parse(localStorage.getItem('webmux-collapsed') || '{}'); }
  catch(e) { return {}; }
}
function setCollapsed(map) { localStorage.setItem('webmux-collapsed', JSON.stringify(map)); }

// Expand / collapse every project at once. With ~40 projects, opening or closing
// them one caret at a time is the slowest thing in the sidebar.
// Every project is written explicitly rather than clearing the map, because an
// ABSENT entry means "default", and the default is "expanded if it holds the
// attached session" — so an empty map would leave one project open on collapse.
function setAllCollapsed(collapsed) {
  var map = {};
  buildProjects().forEach(function(p) {
    map[p.cwd] = collapsed;
    // Same as a single caret expand: pull the project's history, or the rows
    // render without their past conversations until something else triggers it.
    if (!collapsed) loadConversations(p.cwd);
  });
  setCollapsed(map);
  if (collapsed) {
    // Expanding is free, but collapsing everything would also hide the session
    // you're attached to. Keep its project open so the sidebar still shows where
    // you are.
    var cur = sessions.find(function(s) { return s.name === activeSession; });
    if (cur) map[cur.cwd] = false;
    setCollapsed(map);
  }
  renderSessions();
}
function expandAllProjects() { setAllCollapsed(false); }
function collapseAllProjects() { setAllCollapsed(true); }

function saveGroups() {
  fetch('/api/groups', {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(groupCfg)
  });
}

function addCategory() {
  var name = prompt('New category name:');
  if (!name) return;
  name = name.trim();
  if (!name || groupCfg.categories.indexOf(name) !== -1) return;
  groupCfg.categories.push(name);
  saveGroups();
  renderSessions();
}

// Rename a category in place: update the categories list, re-point every project
// assigned to it, and migrate its collapsed-state key. Keeps all members.
function renameCategory(oldName) {
  var newName = prompt('Rename category:', oldName);
  if (newName === null) return;
  newName = newName.trim();
  if (!newName || newName === oldName) return;
  if (groupCfg.categories.indexOf(newName) !== -1) {
    alert('A category named "' + newName + '" already exists.');
    return;
  }
  groupCfg.categories = groupCfg.categories.map(function(c) { return c === oldName ? newName : c; });
  Object.keys(groupCfg.assign).forEach(function(cwd) {
    if (groupCfg.assign[cwd] === oldName) groupCfg.assign[cwd] = newName;
  });
  // Migrate collapsed state so the renamed category keeps its expand/collapse.
  var collapsed = getCollapsed();
  if ('cat:' + oldName in collapsed) {
    collapsed['cat:' + newName] = collapsed['cat:' + oldName];
    delete collapsed['cat:' + oldName];
    setCollapsed(collapsed);
  }
  saveGroups();
  renderSessions();
}

// Assign a PROJECT (keyed by cwd) to a category (or null to un-assign).
function assignToCategory(cwd, category) {
  if (category) groupCfg.assign[cwd] = category;
  else delete groupCfg.assign[cwd];
  saveGroups();
  renderSessions();
}

// Render a list of projects (Layer 1) into container. Each project is a
// draggable, collapsible header; expanded body = its session history (Layer 2).
// `category` (or null for Uncategorized) is where dropped projects get assigned.
function renderProjectList(projects, container, category) {
  var collapsed = getCollapsed();
  projects.forEach(function(p) {
    var hasActive = p.live.some(function(s) { return s.name === activeSession; });
    // A collapsed project still says whether anything inside it is active, so
    // you don't have to expand every project to find the ones in play.
    var anyRecent = p.live.some(function(s) { return isActiveRecently(s.activity); });
    var isCollapsed = (p.cwd in collapsed) ? collapsed[p.cwd] : !hasActive;

    var header = document.createElement('div');
    header.className = 'repo-group' + (isCollapsed ? ' collapsed' : '') + (hasActive ? ' has-active' : '') + (anyRecent ? ' recent' : '');
    header.draggable = true;
    header.dataset.cwd = p.cwd;
    header.innerHTML =
      '<span class="repo-caret" title="Expand session history">' + (isCollapsed ? '&#9656;' : '&#9662;') + '</span>' +
      '<span class="repo-name" title="' + esc(p.cwd) + '">' + esc(p.name) + '</span>' +
      '<span class="row-actions repo-actions"><span class="repo-new" title="Sessions in this project — resume or start new">&#43;</span></span>';
    // Caret toggles the session-history list; the rest of the row auto-attaches.
    header.querySelector('.repo-caret').onclick = function(e) {
      e.stopPropagation();
      var c = getCollapsed();
      var nowCollapsed = !isCollapsed;
      c[p.cwd] = nowCollapsed;
      setCollapsed(c);
      // Re-render IMMEDIATELY so the caret flips and the row expands/collapses
      // on click — don't wait for the /api/conversations fetch. Expanding also
      // kicks off loadConversations(), which re-renders again once the history
      // arrives. (Previously expand only re-rendered inside the fetch callback,
      // so a cold expand felt laggy and a cached one didn't visibly respond.)
      if (!nowCollapsed) loadConversations(p.cwd);
      renderSessions();
    };
    // + → show this project's conversations to resume (live ones attach, past
    // ones resume), with "New session" as the explicit escape hatch. Jumping
    // straight to a fresh session made it too easy to fork a second session on
    // a project that already had the conversation you wanted.
    header.querySelector('.repo-new').onclick = function(e) {
      e.stopPropagation();
      openResumePicker(p.cwd);
    };
    header.onclick = function() { openLatestSession(p); };
    attachTip(header.querySelector('.repo-name'), esc(p.name),
      esc(p.cwd) + (p.live.length ? ' · ' + p.live.length + ' live' : ''));
    // Drag project → reorder within / move between categories.
    header.addEventListener('dragstart', function(e) {
      dragSrcCwd = p.cwd;
      e.dataTransfer.setData('text/plain', p.cwd);
      e.dataTransfer.effectAllowed = 'move';
      header.classList.add('dragging');
    });
    header.addEventListener('dragend', function() { header.classList.remove('dragging'); dragSrcCwd = null; });
    header.addEventListener('dragover', function(e) { e.preventDefault(); header.classList.add('drag-over'); });
    header.addEventListener('dragleave', function() { header.classList.remove('drag-over'); });
    header.addEventListener('drop', function(e) {
      e.preventDefault(); e.stopPropagation();
      header.classList.remove('drag-over');
      var src = e.dataTransfer.getData('text/plain');
      if (src && src !== p.cwd) reorderProject(src, p.cwd, category);
    });
    container.appendChild(header);
    if (isCollapsed) return;

    // Layer 2: ONE row per live tmux session — 1:1, no conversation matching.
    // webmux tracks SESSIONS; switching between a session's conversations is
    // Claude Code's own job (press ← in the terminal). This is why the whole
    // conv_id-guessing / mtime / leftover / past-conversation machinery is gone:
    // a session is a session, shown by its Claude name (falls back to tmux name).
    var seenSess = {};
    p.live.forEach(function(s) {
      if (seenSess[s.name]) return;          // defensive: one row per tmux session
      seenSess[s.name] = true;
      var row = {// The CONVERSATION id, not the tmux name — makeHistoryRow shows
                 // id.slice(0,8) as the disambiguating hash, and the tmux name
                 // would make that hash meaningless (and wrong).
                 id: s.conv_id || '',
                 claude_name: s.claude_name || '',
                 summary: s.name,
                 branch: s.branch || '',
                 mtime: s.activity || 0,
                 // Real transcript size, from /api/sessions. This was hard-coded
                 // to 0, so the sidebar showed no size while the resume picker
                 // did — the same session read differently in two places.
                 size: s.size || 0};
      container.appendChild(makeHistoryRow(p.cwd, row, s.name));
    });
  });
}

// Click a project → attach to its latest session. If it has live tmux sessions,
// attach to the most-recently-active one. Otherwise resume the newest conversation.
function openLatestSession(p) {
  if (p.live && p.live.length) {
    var awake = p.live.filter(function(s) { return s.online !== false; });
    if (!awake.length) return;
    var latest = awake.sort(function(a, b) {
      return (b.activity || 0) - (a.activity || 0);
    })[0];
    connectSession(latest.name);
    return;
  }
  // No live session: resume the newest conversation (needs history loaded).
  var convs = convCache[p.cwd];
  if (convs === undefined) {
    fetch('/api/conversations?cwd=' + encodeURIComponent(p.cwd))
      .then(function(r) { return r.json(); })
      .then(function(cs) {
        convCache[p.cwd] = cs || [];
        if (cs && cs.length) resumeConversation(p.cwd, cs[0].id);
      });
    return;
  }
  if (convs.length) resumeConversation(p.cwd, convs[0].id);
}

// Move a project before `targetCwd` (or to end if null) and assign it to `category`.
function reorderProject(srcCwd, targetCwd, category) {
  // Update category assignment (keyed by cwd).
  if (category) groupCfg.assign[srcCwd] = category;
  else delete groupCfg.assign[srcCwd];
  saveGroups();
  // Update order: place src right before target.
  var order = getProjectOrder();
  // Seed order from current full project list if empty.
  if (order.length === 0) order = buildProjects().map(function(p) { return p.cwd; });
  order = order.filter(function(c) { return c !== srcCwd; });
  if (targetCwd) {
    var ti = order.indexOf(targetCwd);
    if (ti === -1) order.push(srcCwd); else order.splice(ti, 0, srcCwd);
  } else {
    order.push(srcCwd);
  }
  saveProjectOrder(order);
  renderSessions();
}

function makeCategoryHeader(name) {
  var collapsed = getCollapsed();
  var key = 'cat:' + name;
  var isCollapsed = collapsed[key];
  var h = document.createElement('div');
  h.className = 'category-header' + (isCollapsed ? ' collapsed' : '');
  h.innerHTML =
    '<span class="repo-caret">' + (isCollapsed ? '&#9656;' : '&#9662;') + '</span>' +
    '<span class="cat-name" title="Double-click to rename">' + esc(name) + '</span>' +
    '<span class="cat-rename" title="Rename category">&#9998;</span>' +
    '<span class="cat-del" title="Delete category">&times;</span>';
  h.onclick = function(e) {
    if (e.target.classList.contains('cat-del') || e.target.classList.contains('cat-rename')) return;
    var c = getCollapsed();
    if (c[key]) delete c[key]; else c[key] = true;
    setCollapsed(c);
    renderSessions();
  };
  h.querySelector('.cat-name').ondblclick = function(e) { e.stopPropagation(); renameCategory(name); };
  h.querySelector('.cat-rename').onclick = function(e) { e.stopPropagation(); renameCategory(name); };
  h.querySelector('.cat-del').onclick = function(e) {
    e.stopPropagation();
    // Remove category; its sessions fall back to Uncategorized.
    groupCfg.categories = groupCfg.categories.filter(function(c) { return c !== name; });
    Object.keys(groupCfg.assign).forEach(function(sn) {
      if (groupCfg.assign[sn] === name) delete groupCfg.assign[sn];
    });
    saveGroups();
    renderSessions();
  };
  // Drag-to-assign
  h.addEventListener('dragover', function(e) { e.preventDefault(); h.classList.add('drag-over'); });
  h.addEventListener('dragleave', function() { h.classList.remove('drag-over'); });
  h.addEventListener('drop', function(e) {
    e.preventDefault();
    h.classList.remove('drag-over');
    var sn = e.dataTransfer.getData('text/plain');
    if (sn) assignToCategory(sn, name);
  });
  return h;
}

function renderSessions() {
  var list = document.getElementById('session-list');
  list.innerHTML = '';
  if (wmTipEl) wmTipEl.classList.remove('show');  // drop stale tip on re-render
  var collapsed = getCollapsed();
  var projects = buildProjects();
  var hasCategories = groupCfg.categories.length > 0;

  if (!hasCategories) {
    renderProjectList(projects, list, null);
    return;
  }

  // Bucket projects by assigned category (keyed by cwd); rest → Uncategorized.
  var buckets = {};
  groupCfg.categories.forEach(function(c) { buckets[c] = []; });
  var uncategorized = [];
  projects.forEach(function(p) {
    var cat = groupCfg.assign[p.cwd];
    if (cat && buckets[cat]) buckets[cat].push(p);
    else uncategorized.push(p);
  });

  groupCfg.categories.forEach(function(cat) {
    list.appendChild(makeCategoryHeader(cat));
    if (!collapsed['cat:' + cat]) {
      var wrap = document.createElement('div');
      wrap.className = 'category-body';
      renderProjectList(buckets[cat], wrap, cat);
      list.appendChild(wrap);
    }
  });

  // Uncategorized bucket (drop target to un-assign) — always a drop target,
  // header shown only when it has projects.
  if (uncategorized.length > 0) {
    var uh = document.createElement('div');
    uh.className = 'category-header uncat';
    uh.innerHTML = '<span class="repo-caret">&#9662;</span><span class="cat-name">Uncategorized</span>';
    uh.addEventListener('dragover', function(e) { e.preventDefault(); uh.classList.add('drag-over'); });
    uh.addEventListener('dragleave', function() { uh.classList.remove('drag-over'); });
    uh.addEventListener('drop', function(e) {
      e.preventDefault();
      uh.classList.remove('drag-over');
      var cwd = e.dataTransfer.getData('text/plain');
      if (cwd) assignToCategory(cwd, null);
    });
    list.appendChild(uh);
    renderProjectList(uncategorized, list, null);
  }
}

function esc(s) { return s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'); }
function shortPath(p) { return p.replace(/^\/Users\/[^/]+\/Developer\//, ''); }

function restartAll() {
  if (!confirm('Restart ALL Claude sessions (/exit + relaunch)?')) return;
  var btn = document.getElementById('restart-all-btn');
  btn.classList.add('busy');
  btn.innerHTML = '&#8987;';
  fetch('/api/sessions/restart-all', {method: 'POST'})
    .then(function(r) { return r.json(); })
    .finally(function() {
      btn.classList.remove('busy');
      btn.innerHTML = '&#x21bb;';
    });
}

// --- Session restore (after a reboot) ---
// The server snapshots the live session list every minute and replays it on
// startup, so a reboot normally needs no interaction. This button is the manual
// escape hatch: it appears only when the snapshot has sessions that aren't
// currently running (e.g. auto-restore was off, or you killed tmux by hand).
var snapshotMissing = 0;

function refreshRestoreBtn() {
  fetch('/api/snapshot')
    .then(function(r) { return r.json(); })
    .then(function(d) {
      snapshotMissing = (d.missing || []).length;
      var btn = document.getElementById('restore-btn');
      if (!btn) return;
      btn.style.display = snapshotMissing ? '' : 'none';
      btn.title = snapshotMissing
        ? 'Restore ' + snapshotMissing + ' saved session' + (snapshotMissing > 1 ? 's' : '')
        : 'Restore saved sessions';
    })
    .catch(function() {});
}

function restoreSessions() {
  if (!confirm('Restore ' + snapshotMissing + ' saved session'
               + (snapshotMissing > 1 ? 's' : '') + '?\n\n'
               + 'Each is recreated in tmux and resumed with its Claude conversation.')) return;
  var btn = document.getElementById('restore-btn');
  btn.classList.add('busy');
  fetch('/api/restore', {method: 'POST',
                         headers: {'Content-Type': 'application/json'},
                         body: JSON.stringify({force: true})})
    .then(function(r) { return r.json(); })
    .then(function(d) {
      var n = (d.restored || []).length;
      alert(n ? ('Restored ' + n + ' session' + (n > 1 ? 's' : '') + '.')
              : 'Nothing restored.' + (d.reason ? ' (' + d.reason + ')' : ''));
    })
    .finally(function() {
      btn.classList.remove('busy');
      loadSessions();
      refreshRestoreBtn();
    });
}

// --- New Session Modal ---

function openModal() {
  document.getElementById('modal').classList.add('open');
  var search = document.getElementById('modal-search');
  search.value = '';
  search.focus();
  fetch('/api/projects').then(function(r) { return r.json(); }).then(function(data) {
    allProjects = data;
    filterProjects();
  });
}

function closeModal() {
  document.getElementById('modal').classList.remove('open');
}

function filterProjects() {
  var q = document.getElementById('modal-search').value.toLowerCase();
  var list = document.getElementById('modal-list');
  list.innerHTML = '';
  allProjects.forEach(function(p) {
    if (q && (p.org + '/' + p.name + ' ' + (p.device_name || '')).toLowerCase().indexOf(q) === -1) return;
    var el = document.createElement('div');
    el.className = 'project-item';
    el.innerHTML = '<div><div class="project-name">' + esc(p.name) + '</div>' +
      '<div class="project-org">' + esc([p.org, p.device_name].filter(Boolean).join(' · ')) + '</div></div>';
    el.onclick = function() { doCreate(p.name, p.path, p.device); };
    list.appendChild(el);
  });
}

function doCreate(name, path, device) {
  closeModal();
  fetch('/api/sessions/create', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({name: name, directory: path, device: device})
  })
  .then(function(r) { return r.json(); })
  .then(function(data) {
    if (data.ok) {
      setTimeout(function() {
        loadSessions();
        setTimeout(function() { connectSession(data.name); }, 500);
      }, 1000);
    } else {
      alert('Open failed: ' + (data.error || 'unknown'));
    }
  });
}

// Spawn a fresh claude session in an existing project's cwd. Prompts for an
// optional session name (blank = auto). The name is given to `claude -n` so it
// also shows in Claude's own /resume picker.
var nsCwd = null;  // cwd of the project the New Session modal is for

// --- Resume picker (the project's "+" button) ---
// Lists every conversation in this project: the ones running right now (click =
// attach) and the ones on disk (click = `claude --resume`). "New session" is
// still one click away, but it's no longer the default action.
var rpCwd = null;
var rpItems = [];

function openResumePicker(cwd) {
  rpCwd = cwd;
  document.getElementById('rp-title').textContent = projName(cwd);
  document.getElementById('rp-modal').classList.add('open');
  // Paint whatever we already have (cached history, and the live rows straight
  // from the session poll) so the modal never opens blank…
  renderResumePicker();
  // …then ALWAYS refetch. convCache is populated once per cwd, but a live
  // session's transcript grows while it works, so a cached size would be stale
  // — and size is one of the things you're reading the list to compare.
  fetch('/api/conversations?cwd=' + encodeURIComponent(cwd))
    .then(function(r) { return r.json(); })
    .then(function(cs) {
      convCache[cwd] = cs || [];
      if (rpCwd === cwd) renderResumePicker();
    })
    .catch(function() {
      if (convCache[cwd] === undefined) convCache[cwd] = [];
      if (rpCwd === cwd) renderResumePicker();
    });
}

function closeResumePicker() {
  document.getElementById('rp-modal').classList.remove('open');
  rpCwd = null;
  rpItems = [];
}

function rpNewSession() {
  var cwd = rpCwd;
  closeResumePicker();
  if (cwd) newSessionInProject(cwd);
}

// Build the row list for the picker: live sessions first, then past
// conversations that aren't already live.
function resumePickerSource(cwd) {
  var out = [];
  var liveConvs = {};
  var convs = convCache[cwd];
  // Transcript size by conversation id — it's the best proxy for "how much work
  // is in here", which is the main thing you're judging when picking a session.
  // /api/sessions has no size, so a live row borrows it from the conversation
  // list via its conv_id (may be absent until that fetch lands).
  var sizeByConv = {};
  if (convs) convs.forEach(function(c) { sizeByConv[c.id] = c.size || 0; });
  // Join the row's metadata line: branch · when · size (each part optional).
  var meta = function(branch, when, size, device) {
    return [device, branch, when, humanSize(size)].filter(Boolean).join('  ·  ');
  };
  sessions.forEach(function(s) {
    if (s.cwd !== cwd || s.online === false) return;
    if (s.conv_id) liveConvs[s.conv_id] = true;
    out.push({kind: 'live', name: s.name,
              label: s.claude_name || s.name,
              sub: meta(s.branch, timeAgo(s.activity || 0),
                        s.conv_id ? sizeByConv[s.conv_id] : 0, s.device_name),
              busy: !!s.busy, attached: s.name === activeSession});
  });
  if (convs === undefined) return {items: out, loading: true};
  convs.forEach(function(c) {
    if (liveConvs[c.id]) return;   // already shown as a live row
    out.push({kind: 'past', cwd: cwd, id: c.id,
              label: c.claude_name || c.summary || c.id.slice(0, 8),
              sub: meta(c.branch, timeAgo(c.mtime), c.size, c.device_name)});
  });
  return {items: out, loading: false};
}

function renderResumePicker() {
  var list = document.getElementById('rp-list');
  if (!list || !rpCwd) return;
  var src = resumePickerSource(rpCwd);
  rpItems = src.items;
  list.innerHTML = '';
  if (!rpItems.length) {
    list.innerHTML = '<div class="conv-empty" style="padding:12px">'
      + (src.loading ? 'Loading conversations…' : 'No conversations yet — start a new session.')
      + '</div>';
    return;
  }
  rpItems.forEach(function(it, i) {
    var row = document.createElement('div');
    row.className = 'palette-item';
    var dot = it.kind === 'live' ? 'session-dot active' : 'session-dot hist-dot';
    var tag = it.attached ? '<span class="palette-tag">attached</span>'
            : it.busy ? '<span class="palette-tag">working</span>'
            : (it.kind === 'live' ? '<span class="palette-tag">live</span>' : '');
    row.innerHTML =
      '<span class="' + dot + '"></span>' +
      '<div class="session-info">' +
        '<div class="session-name">' + esc(it.label) + (tag ? ' ' + tag : '') + '</div>' +
        '<div class="session-path">' + esc(it.sub) + '</div>' +
      '</div>';
    row.onclick = function() {
      closeResumePicker();
      if (it.kind === 'live') connectSession(it.name);
      else resumeConversation(it.cwd, it.id);
    };
    list.appendChild(row);
  });
  if (src.loading) {
    var more = document.createElement('div');
    more.className = 'conv-empty';
    more.style.padding = '8px 12px';
    more.textContent = 'Loading past conversations…';
    list.appendChild(more);
  }
}

// Warn if other sessions are already live here — a branch checkout in the shared
// working dir would switch THEM too (plain git, one branch per dir). Another
// device has its own working dir, so only the chosen one counts.
function warnSharedDir() {
  var dev = document.getElementById('ns-device').value;
  var liveHere = sessions.filter(function(s) {
    return s.cwd === nsCwd && (!HUB || s.device === dev);
  });
  var warn = document.getElementById('ns-warn');
  if (liveHere.length > 0) {
    warn.style.display = '';
    warn.textContent = '⚠ ' + liveHere.length + ' session' + (liveHere.length > 1 ? 's' : '') +
      ' already live here. Setting a branch will switch ALL of them (shared working dir).';
  } else {
    warn.style.display = 'none';
  }
}

function newSessionInProject(cwd) {
  nsCwd = cwd;
  document.getElementById('ns-branch').value = '';
  document.getElementById('ns-name').value = '';
  warnSharedDir();
  if (HUB) {
    // Only devices that hold this project: a hub never clones one for you.
    fetch('/api/projects').then(function(r) { return r.json(); }).then(function(ps) {
      var ids = ps.filter(function(p) { return p.path === cwd; }).map(function(p) { return p.device; });
      sessions.forEach(function(s) { if (s.cwd === cwd) ids.push(s.device); });
      fillDevices('ns-device', ids);
      warnSharedDir();
    });
  } else { fillDevices('ns-device'); }
  document.getElementById('ns-modal').classList.add('open');
  setTimeout(function() { document.getElementById('ns-name').focus(); }, 40);
}

function closeNewSession() {
  document.getElementById('ns-modal').classList.remove('open');
  nsCwd = null;
}

function nsKey(e) {
  // Return also picks a word in the Chinese keyboard: that one is not "Create".
  if (e.isComposing || e.keyCode === 229) return;
  if (e.key === 'Enter') submitNewSession();
  if (e.key === 'Escape') closeNewSession();
}

function submitNewSession() {
  if (!nsCwd) return;
  var cwd = nsCwd;
  var branch = document.getElementById('ns-branch').value.trim();
  var label = document.getElementById('ns-name').value.trim();
  var device = chosenDevice('ns-device');
  closeNewSession();
  // The tmux name is derived from the project directory — it only has to be
  // unique and shell-safe. The name you actually READ in the sidebar is Claude
  // Code's, which the server sets from the repo and the computer.
  var base = projName(cwd).replace(/[^A-Za-z0-9_.-]/g, '-') || 'session';
  var taken = {};
  sessions.forEach(function(s) { taken[s.name] = true; });
  var name = base, n = 2;
  while (taken[name]) { name = base + '-' + n; n++; }
  fetch('/api/sessions/create', {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({name: name, directory: cwd, fresh: true,
      branch: branch || null, claude_name: label || null, device: device})
  }).then(function(r) { return r.json(); }).then(function(data) {
    if (data.ok) {
      setTimeout(function() {
        loadSessions();
        setTimeout(function() { connectSession(data.name); }, 500);
      }, 1000);
    } else {
      alert('New session failed: ' + (data.error || 'unknown'));
    }
  });
}

// Create a brand-new project directory under Developer, then open a session in it.
function newProject() {
  if (!HUB) fetch('/api/dev-root').then(function(r) { return r.json(); }).then(function(d) {
    if (d && d.label) { DEV_ROOT_LABEL = d.label; updateNewProjectHint(); }
  }).catch(function() {});
  var input = document.getElementById('np-input');
  input.value = '';
  fillDevices('np-device');
  updateNewProjectHint();
  document.getElementById('np-modal').classList.add('open');
  setTimeout(function() { input.focus(); }, 50);
}

function closeNewProject() {
  document.getElementById('np-modal').classList.remove('open');
}

// Live preview of the path the name will resolve to. A bare name lands directly
// in the projects root — it is NOT forced under an org (it used to be forced
// under a hardcoded "leo-chang", which buried it a level deeper than asked and
// made no sense on anyone else's machine).
function updateNewProjectHint() {
  var raw = document.getElementById('np-input').value.trim().replace(/^\/+|\/+$/g, '');
  var parts = raw.split('/').filter(Boolean);
  var rel = parts.length ? parts.join('/') : 'name';
  document.getElementById('np-hint').innerHTML =
    'Creates <span class="np-path">' + esc(DEV_ROOT_LABEL) + '/<span class="np-name">'
    + esc(rel) + '</span></span>';
}

function submitNewProject() {
  var name = document.getElementById('np-input').value.trim();
  if (!name) return;
  var device = chosenDevice('np-device');
  closeNewProject();
  fetch('/api/projects/create', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({name: name, device: device})
  })
  .then(function(r) { return r.json(); })
  .then(function(data) {
    if (data.ok) {
      doCreate(data.session, data.path, device);
    } else {
      alert('Create project failed: ' + (data.error || 'unknown'));
    }
  });
}

// --- Sidebar Toggle ---

if (window.matchMedia('(pointer: coarse)').matches) {
  var _touchY = null;
  var _inTerm = false;
  // Leftover sub-line drag distance, so slow drags still eventually scroll
  // instead of each small move being truncated to zero and discarded.
  var _scrollAccum = 0;
  document.addEventListener('touchstart', function(e) {
    var el = e.target;
    _inTerm = !!(el.closest('#terminal-container') || el.closest('.xterm'));
    if (_inTerm) { _touchY = e.touches[0].clientY; _scrollAccum = 0; }
  }, {passive: true});
  document.addEventListener('touchmove', function(e) {
    if (!term || !_inTerm || _touchY === null) return;
    var dy = _touchY - e.touches[0].clientY;
    if (Math.abs(dy) <= 3) return;
    _touchY = e.touches[0].clientY;

    // Which scrollback are we in? Claude Code's fullscreen renderer takes the
    // ALTERNATE screen, where xterm's own scrollback is empty (verified:
    // buffer.type 'alternate', baseY 0) — so term.scrollLines() does nothing,
    // which is why dragging appeared to do nothing on a phone while the desktop
    // wheel worked fine. The desktop works because the wheel reaches the app and
    // Claude scrolls its OWN history. So forward the drag as wheel events and
    // let the app scroll, exactly like desktop.
    //
    // Gate on hasScrollback, NOT buffer.type === 'alternate'. This matches
    // xterm's own upstream fix (MouseService._handleTouchChange, added in PR
    // #5685 for issue #5377 and shipped in the 6.1 betas — none of which is in
    // the 5.5.0 we pin, hence this hand-rolled version). hasScrollback is the
    // property that actually decides whether scrollLines() can do anything;
    // 'alternate' is merely the usual reason it's empty, so it misses e.g. a
    // normal buffer that hasn't accumulated history yet.
    var noScrollback = true;
    try {
      var buf = term.buffer.active;
      noScrollback = (buf.type === 'alternate') || buf.length <= term.rows;
    } catch (err) {}
    if (noScrollback) {
      var el = document.querySelector('.xterm-screen') || document.getElementById('terminal-container');
      if (el) {
        // Accumulate against the real cell height rather than a hardcoded 24px,
        // so a drag moves the same number of LINES at every font size (upstream
        // divides by dimensions.css.cell.height for the same reason).
        var cellH = 24;
        try {
          var vp = document.querySelector('.xterm-screen');
          if (vp && term.rows) cellH = vp.getBoundingClientRect().height / term.rows;
        } catch (err2) {}
        if (!cellH || cellH < 4) cellH = 24;
        _scrollAccum += Math.abs(dy);
        var lines = Math.trunc(_scrollAccum / cellH);
        if (lines < 1) return;
        _scrollAccum -= lines * cellH;
        // 3 notches per line: xterm sends ONE cursor key per wheel notch where
        // every other terminal sends three (xterm.js issue #5194), so a 1:1
        // mapping feels a third as fast as the desktop wheel.
        var notches = lines * 3;
        for (var i = 0; i < notches; i++) {
          el.dispatchEvent(new WheelEvent('wheel', {
            deltaY: dy > 0 ? 120 : -120, deltaMode: 0,
            bubbles: true, cancelable: true
          }));
        }
      }
      return;
    }
    // Normal buffer (plain shell): xterm owns the scrollback. Scale with the
    // drag instead of a fixed 2 lines, or long swipes barely move.
    term.scrollLines(Math.trunc(dy / 12) || (dy > 0 ? 1 : -1));
  }, {passive: true});
  document.addEventListener('touchend', function() { _touchY = null; _inTerm = false; _scrollAccum = 0; }, {passive: true});

  // --- On-screen keyboard: we do NOT manage it ---
  // Deliberately empty apart from Return, below. The browser and xterm own the
  // keyboard; webmux does not try to.
  //
  // Four attempts to control it all failed the same way, and the reason is
  // structural rather than a bug to be fixed: xterm keeps focus in a hidden
  // textarea and refocuses it on `mousedown`, which the browser synthesises AFTER
  // touchend. So any blur we do gets undone, and suppressing the mousedown to
  // stop that also suppresses the focus you need in order to type. We were
  // fighting the terminal's own input element for focus — an unwinnable fight
  // that felt finicky no matter which gesture triggered it (tap-to-hide,
  // tap-outside-to-hide, double-tap-to-show, single-tap-to-toggle).
  //
  // What replaced it: nothing. Tap the terminal to type, use the browser's own
  // "hide keyboard" affordance to put it away. Fewer behaviours than any version
  // that tried to be clever, and none of them surprising.
  //
  // Do NOT re-add: a visualViewport height delta to infer keyboard visibility,
  // per-region tap exemptions, a visibilitychange hide, or a mousedown
  // preventDefault. TestMobileScoping asserts their absence.

  // Submitting a line is the one safe case: nothing is competing for focus at
  // that moment, so a blur sticks. Keeps the reply from arriving behind the
  // keyboard.
  window.onSubmitLine = function() {
    var a = document.activeElement;
    if (a && typeof a.blur === 'function') a.blur();
    if (term && term.blur) { try { term.blur(); } catch (e) {} }
  };

  // Tapping outside an open sidebar should close it — on a phone it's an overlay
  // covering the terminal, so the intent of tapping past it is unambiguous.
  document.addEventListener('touchend', function(e) {
    if (!isSidebarOverlay()) return;
    var sb = document.getElementById('sidebar');
    if (sb.classList.contains('collapsed')) return;
    if (e.target.closest('#sidebar')) return;            // interacting with it
    if (e.target.closest('#sidebar-toggle')) return;     // the toggle handles itself
    if (e.target.closest('.modal-overlay')) return;      // a dialog is on top
    closeSidebarIfOverlay();
  }, {passive: true});
}

function sendKey(seq) {
  if (ws && ws.readyState === WebSocket.OPEN) {
    ws.send(new TextEncoder().encode(seq));
  }
  // Already typing in the message box: stay there.
  if (term && document.activeElement !== composeBox) term.focus();
}

// --- Message box (phone) ---
// The terminal takes keys one at a time, but voice input keeps rewriting the whole
// sentence, so talking to the terminal repeats it. Here the browser owns the text
// until it is sent. Tapping the terminal still types into it directly.
var composeBox = document.getElementById('compose-box');
var composeDrafts = {};   // session -> unsent text, so a draft never goes to another session

function composeShow(open) {
  document.getElementById('compose').classList.toggle('open', open);
  if (open) composeFit();
}

function composeFit() {
  composeBox.style.height = '40px';
  composeBox.style.height = Math.min(composeBox.scrollHeight + 2, 140) + 'px';
}

function composeSwitch(name) {
  if (name === activeSession) return;
  if (activeSession) composeDrafts[activeSession] = composeBox.value;
  composeBox.value = composeDrafts[name] || '';
  composeShow(!!composeBox.value);
}

// Text first, then the key on its own: in one piece Claude would take Return as part of
// a paste. Not connected: keep the text.
function composeSend(key) {
  var sock = ws, text = composeBox.value.replace(/\u00a0/g, ' ').replace(/\s+$/, '');
  if (!sock || sock.readyState !== WebSocket.OPEN) return;
  composeBox.value = '';
  composeBox.blur();      // ends voice input too, or iOS puts the sentence back
  composeShow(false);
  function out(t) { if (sock.readyState === WebSocket.OPEN) sock.send(new TextEncoder().encode(t)); }
  if (!text) { out(key); return; }
  out(text.indexOf('\n') < 0 ? text : '\x1b[200~' + text.replace(/\n/g, '\r') + '\x1b[201~');
  setTimeout(function() { out(key); }, 200);
}

composeBox.addEventListener('input', composeFit);
composeBox.addEventListener('blur', function() { if (!composeBox.value.trim()) composeShow(false); });
// click, not pointerdown: iOS raises the keyboard only for a finished tap.
document.getElementById('compose-open').addEventListener('click', function() {
  if (!activeSession) return;
  composeShow(true);
  composeBox.focus();
});
composeBox.addEventListener('keydown', function(e) {
  // Return while choosing a Chinese word only confirms the word.
  if (e.key !== 'Enter' || e.shiftKey || e.isComposing || e.keyCode === 229) return;
  e.preventDefault();
  composeSend('\r');
});
document.getElementById('compose-send').addEventListener('click', function() { composeSend('\r'); });

// Wire the touch key row. `pointerdown` + preventDefault, NOT click: a tap's
// default action moves focus, which blurs xterm's textarea and closes the
// on-screen keyboard — so you'd lose the keyboard every time you pressed Esc.
// That's the browser's own behaviour, so this is still needed even though webmux
// no longer manages the keyboard itself. (ClaudeRemote solves the same problem
// with focusable(false) on its key Surfaces.)
(function() {
  var row = document.getElementById('key-row');
  if (!row) return;
  row.addEventListener('pointerdown', function(e) {
    var btn = e.target.closest('.key-btn');
    if (!btn) return;
    e.preventDefault();
    e.stopPropagation();
    var seq = btn.dataset.seq;
    if (!seq) return;                 // the message box button has its own handler
    // Return and C-x C-s submit, so they take the message box's text with them.
    if (composeBox.value.trim() && (seq === '\r' || seq === '\n' || seq === '\x18\x13')) {
      composeSend(seq === '\n' ? '\r' : seq);
    } else {
      sendKey(seq);
    }
  });
})();

function toggleSidebar() {
  document.getElementById('sidebar').classList.toggle('collapsed');
  setTimeout(function() { if (fitAddon) fitAddon.fit(); }, 300);
}

// On a phone the sidebar is a 260px overlay — on a 393px screen that's two
// thirds of the display, so starting expanded meant the terminal opened as an
// unusable sliver. Start collapsed there and let the toggle slide it in.
// Width-gated (not pointer-gated) so a tablet keeps its side-by-side layout,
// and desktop is untouched.
var SIDEBAR_OVERLAY_MAX = 768;
function isSidebarOverlay() { return window.innerWidth <= SIDEBAR_OVERLAY_MAX; }
if (isSidebarOverlay()) {
  document.getElementById('sidebar').classList.add('collapsed');
}
// Picking a session on a phone should reveal it, not leave the drawer on top.
function closeSidebarIfOverlay() {
  if (!isSidebarOverlay()) return;
  var sb = document.getElementById('sidebar');
  if (!sb.classList.contains('collapsed')) {
    sb.classList.add('collapsed');
    setTimeout(function() { if (fitAddon) fitAddon.fit(); }, 300);
  }
}


function changeFontSize(delta) {
  termFontSize = Math.max(10, Math.min(36, termFontSize + delta));
  localStorage.setItem(FONT_KEY, termFontSize);
  document.getElementById('font-size-display').textContent = termFontSize;
  if (term) {
    term.options.fontSize = termFontSize;
    if (fitAddon) fitAddon.fit();
  }
}

// Sidebar text size — independent of the terminal font. Scales every tree
// level together via the --tree-font-scale CSS var (0.8×–1.4×), persisted.
var sidebarFontScale = parseFloat(localStorage.getItem('webmux-sidebar-scale') || '1');
function applySidebarFont() {
  document.documentElement.style.setProperty('--tree-font-scale', sidebarFontScale);
}
function changeSidebarFont(dir) {
  sidebarFontScale = Math.max(0.8, Math.min(1.4, Math.round((sidebarFontScale + dir * 0.1) * 10) / 10));
  localStorage.setItem('webmux-sidebar-scale', sidebarFontScale);
  applySidebarFont();
}
applySidebarFont();


function updateTerminalTheme(isLight) {
  if (!term) return;
  term.options.theme = isLight ? lightTermTheme : darkTermTheme;
  // In light mode, force a minimum contrast ratio so ANY foreground a program
  // emits (incl. 256-color/truecolor light greys that bypass the palette) is
  // auto-darkened enough to stay readable on the off-white bg. Dark mode keeps 1
  // (no adjustment) so the themed colors render exactly as designed.
  term.options.minimumContrastRatio = isLight ? 4.5 : 1;
}

function updateThemeIcon() {
  var btn = document.getElementById('theme-toggle');
  if (!btn) return;
  var isLight = document.body.classList.contains('light');
  btn.innerHTML = isLight
    ? '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="5"></circle><line x1="12" y1="1" x2="12" y2="3"></line><line x1="12" y1="21" x2="12" y2="23"></line><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"></line><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"></line><line x1="1" y1="12" x2="3" y2="12"></line><line x1="21" y1="12" x2="23" y2="12"></line><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"></line><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"></line></svg>'
    : '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"></path></svg>';
  btn.title = isLight ? 'Switch to dark theme' : 'Switch to light theme';
}

function toggleTheme() {
  var isLight = document.body.classList.toggle('light');
  localStorage.setItem('webmux-theme', isLight ? 'light' : 'dark');
  updateThemeIcon();
  updateTerminalTheme(isLight);
}

if (document.documentElement.classList.contains('light')) document.body.classList.add('light');
updateThemeIcon();

document.addEventListener('keydown', function(e) {
  // Cmd/Ctrl+K → quick session switcher (works even while focused in the terminal).
  if ((e.metaKey || e.ctrlKey) && (e.key === 'k' || e.key === 'K')) {
    e.preventDefault();
    togglePalette();
    return;
  }
  if (e.key === 'Escape') { closeModal(); closeNewProject(); closeNewSession(); closePalette(); closeResumePicker(); }
});

// Click outside modal
document.getElementById('modal').addEventListener('click', function(e) {
  if (e.target === this) closeModal();
});

// --- Cmd+K session switcher ---
var paletteIdx = 0;     // highlighted row
var paletteItems = [];  // flat list of {name, label, sub, live, attached}

// Build the searchable flat list: every Claude session (live + history) across
// all projects, live ones first, labeled by their display name.
function paletteSource() {
  var out = [];
  var seenConv = {};
  buildProjects().forEach(function(p) {
    var convs = convCache[p.cwd];
    var liveMap = convs ? mapLiveToConv(p.live, convs) : {byConv: {}, leftover: p.live.map(function(s){return s;})};
    // Live sessions (mapped to a conv or leftover) — these are attach-able now.
    p.live.forEach(function(s) {
      if (s.online === false) return;
      // Prefer the Claude session name (from the matched conversation) over the
      // raw tmux name when we have history loaded.
      var cn = null;
      if (convs) {
        var cid = Object.keys(liveMap.byConv).find(function(k){ return liveMap.byConv[k] === s.name; });
        if (cid) { var cc = convs.find(function(x){ return x.id === cid; }); if (cc) cn = cc.claude_name || cc.summary; }
      }
      out.push({ name: s.name, kind: 'live',
        label: (cn || s.name),
        sub: p.name + (s.device_name ? '  ·  ' + s.device_name : '') + (s.branch ? '  ·  ' + s.branch : ''),
        attached: s.name === activeSession });
    });
    // Past conversations — resume-able.
    if (convs) {
      convs.forEach(function(c) {
        if (liveMap.byConv[c.id]) return; // already shown as live
        out.push({ name: null, kind: 'past', cwd: p.cwd, id: c.id,
          label: (c.claude_name || (groupCfg.names && groupCfg.names[c.id]) || c.summary || c.id.slice(0,8)),
          sub: p.name + (c.device_name ? '  ·  ' + c.device_name : '') + '  ·  ' + timeAgo(c.mtime) });
      });
    }
  });
  return out;
}

function togglePalette() {
  var m = document.getElementById('palette-modal');
  if (m.classList.contains('open')) { closePalette(); return; }
  // Make sure every project's history is loaded so past sessions are searchable.
  buildProjects().forEach(function(p) { if (convCache[p.cwd] === undefined) loadConversations(p.cwd); });
  m.classList.add('open');
  var inp = document.getElementById('palette-search');
  inp.value = '';
  paletteIdx = 0;
  renderPalette('');
  setTimeout(function() { inp.focus(); }, 30);
}

function closePalette() {
  document.getElementById('palette-modal').classList.remove('open');
  if (term) term.focus();
}

function fuzzy(hay, needle) {
  // Simple subsequence match; returns true if all needle chars appear in order.
  if (!needle) return true;
  hay = hay.toLowerCase(); needle = needle.toLowerCase();
  var i = 0;
  for (var j = 0; j < hay.length && i < needle.length; j++) {
    if (hay[j] === needle[i]) i++;
  }
  return i === needle.length;
}

function renderPalette(q) {
  var list = document.getElementById('palette-list');
  var all = paletteSource();
  paletteItems = all.filter(function(it) { return fuzzy(it.label + ' ' + it.sub, q); });
  // Live/attached first, then past — preserve source order within groups.
  paletteItems.sort(function(a, b) {
    var ar = (a.attached ? 0 : a.kind === 'live' ? 1 : 2);
    var br = (b.attached ? 0 : b.kind === 'live' ? 1 : 2);
    return ar - br;
  });
  if (paletteIdx >= paletteItems.length) paletteIdx = Math.max(0, paletteItems.length - 1);
  list.innerHTML = '';
  if (!paletteItems.length) {
    list.innerHTML = '<div class="conv-empty" style="padding:12px">No matching sessions</div>';
    return;
  }
  paletteItems.forEach(function(it, i) {
    var row = document.createElement('div');
    row.className = 'palette-item' + (i === paletteIdx ? ' sel' : '');
    var dot = it.attached ? 'session-dot active' : (it.kind === 'live' ? 'session-dot active' : 'session-dot hist-dot');
    row.innerHTML =
      '<span class="' + dot + '"></span>' +
      '<div class="session-info">' +
        '<div class="session-name">' + esc(it.label) + (it.attached ? ' <span class="palette-tag">attached</span>' : '') + '</div>' +
        '<div class="session-path">' + esc(it.sub) + '</div>' +
      '</div>';
    row.onclick = function() { paletteIdx = i; activatePalette(); };
    list.appendChild(row);
  });
}

function activatePalette() {
  var it = paletteItems[paletteIdx];
  if (!it) return;
  closePalette();
  if (it.kind === 'live') connectSession(it.name);
  else resumeConversation(it.cwd, it.id);
}

document.getElementById('palette-search').addEventListener('input', function(e) {
  paletteIdx = 0;
  renderPalette(e.target.value.trim());
});
document.getElementById('palette-search').addEventListener('keydown', function(e) {
  if (e.key === 'ArrowDown') { e.preventDefault(); paletteIdx = Math.min(paletteItems.length - 1, paletteIdx + 1); renderPalette(this.value.trim()); scrollPaletteSel(); }
  else if (e.key === 'ArrowUp') { e.preventDefault(); paletteIdx = Math.max(0, paletteIdx - 1); renderPalette(this.value.trim()); scrollPaletteSel(); }
  else if (e.key === 'Enter') { e.preventDefault(); activatePalette(); }
});
function scrollPaletteSel() {
  var sel = document.querySelector('#palette-list .palette-item.sel');
  if (sel) sel.scrollIntoView({block: 'nearest'});
}
document.getElementById('palette-modal').addEventListener('click', function(e) {
  if (e.target === this) closePalette();
});
document.getElementById('ns-modal').addEventListener('click', function(e) {
  if (e.target === this) closeNewSession();
});
document.getElementById('rp-modal').addEventListener('click', function(e) {
  if (e.target === this) closeResumePicker();
});

// --- File Upload ---

function uploadFiles(files) {
  if (!files.length || !activeSession) return;
  var form = new FormData();
  // On a hub the file goes to the device the session is on.
  var cut = HUB ? activeSession.indexOf('/') : -1;
  form.append('session', activeSession.slice(cut + 1));
  for (var i = 0; i < files.length; i++) {
    form.append('files', files[i]);
  }
  fetch('/api/upload' + (cut > 0 ? '?device=' + encodeURIComponent(activeSession.slice(0, cut)) : ''), { method: 'POST', body: form })
    .then(function(r) {
      if (!r.ok) { return r.text().then(function(t) { throw new Error('HTTP ' + r.status + ' ' + t.slice(0,120)); }); }
      return r.json();
    })
    .then(function(data) {
      if (term) {
        if (data.ok) {
          term.write('\r\n\x1b[33m[webmux] Attached: ' + data.paths.join(', ') + '\x1b[0m\r\n');
        } else {
          term.write('\r\n\x1b[31m[webmux] Upload failed: ' + (data.error || 'unknown') + '\x1b[0m\r\n');
        }
      }
    })
    .catch(function(e) {
      if (term) term.write('\r\n\x1b[31m[webmux] Upload failed: ' + (e.message || e) + '\x1b[0m\r\n');
    });
}

document.getElementById('file-input').addEventListener('change', function(e) {
  uploadFiles(e.target.files);
  e.target.value = '';
});

// Drag and drop on main area
(function() {
  var mainArea = document.getElementById('main-area');
  var overlay = document.getElementById('drop-overlay');
  var dragCount = 0;
  mainArea.addEventListener('dragenter', function(e) {
    e.preventDefault();
    dragCount++;
    overlay.classList.add('visible');
  });
  mainArea.addEventListener('dragleave', function(e) {
    dragCount--;
    if (dragCount <= 0) { overlay.classList.remove('visible'); dragCount = 0; }
  });
  mainArea.addEventListener('dragover', function(e) { e.preventDefault(); });
  mainArea.addEventListener('drop', function(e) {
    e.preventDefault();
    overlay.classList.remove('visible');
    dragCount = 0;
    if (e.dataTransfer.files.length) uploadFiles(e.dataTransfer.files);
  });
})();

// --- Init ---

fetch('/api/groups').then(function(r) { return r.json(); }).then(function(g) {
  if (g && g.categories) groupCfg = g;
  if (!groupCfg.names) groupCfg.names = {};
  loadSessions();
}).catch(function() { loadSessions(); });
setInterval(loadSessions, 3000);
// Snapshot state changes slowly (server re-snapshots every 60s) — no need to
// poll it as often as the session list.
if (HUB) {
  // Restart and restore belong to each machine; a hub has devices, not settings.
  document.getElementById('restart-all-btn').style.display = 'none';
  var gear = document.querySelector('a[href="/settings"]');
  gear.href = '/devices';
  gear.title = 'Devices';
  document.getElementById('rp-progress').style.display = '';
  // On a phone the drawer starts closed. Here it is the device picker, so open it
  // until something is attached.
  if (isSidebarOverlay()) document.getElementById('sidebar').classList.remove('collapsed');
  var hereParam = new URLSearchParams(location.search).get('here');
  if (hereParam) {
    localStorage.setItem('webmux-here', hereParam);
    history.replaceState(null, '', location.pathname + location.hash);
  }
  loadDevices().then(function() { if (!devices.length) location.href = '/devices'; });
  setInterval(loadDevices, 5000);
} else {
  refreshRestoreBtn();
  setInterval(refreshRestoreBtn, 30000);
}

// Keep the app inside the area the keyboard ISN'T covering.
//
// visualViewport is the only mechanism that works on both platforms. Note what
// does NOT work, so nobody "simplifies" this into a CSS one-liner:
//   - 100dvh does NOT shrink for the keyboard. CSS Values 4 says UAs may have
//     "dynamically-shown interfaces that intentionally overlay content and do not
//     cause any shifts in layout ... (Typically on-screen keyboards will fit into
//     this category.)" So dvh is about browser chrome, not keyboards.
//   - interactive-widget=resizes-content (above) covers Chrome/Android only.
// offsetTop matters because iOS scrolls the visual viewport within the layout
// viewport when the keyboard opens: without it the app is the right HEIGHT but
// shifted off the top of the screen.
if (window.visualViewport && window.matchMedia('(pointer: coarse)').matches) {
  var applyViewport = function() {
    var vv = window.visualViewport;
    var main = document.getElementById('main-area');
    if (!main) return;
    main.style.height = vv.height + 'px';
    main.style.transform = vv.offsetTop ? 'translateY(' + vv.offsetTop + 'px)' : '';
    if (fitAddon) fitAddon.fit();
  };
  window.visualViewport.addEventListener('resize', applyViewport);
  window.visualViewport.addEventListener('scroll', applyViewport);
}
</script>
</body>
</html>"""


# --- Git status, project identity, progress ------------------------------------

_GIT_ENV = {"GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0"}
_GIT_STATUS_TTL = 15.0
_PROJECT_KEY_TTL = 300.0
_git_status_cache = {}   # type: Dict[str, Tuple[float, Optional[Dict]]]
_project_key_cache = {}  # type: Dict[str, Tuple[float, str]]


def _git_in(cwd, *args, **kw):
    """Run git in a project directory; (returncode, stdout). Never prompts."""
    try:
        r = subprocess.run(["git", "-C", cwd, *args], capture_output=True, text=True,
                           timeout=kw.get("timeout", 5), env=dict(os.environ, **_GIT_ENV))
        return r.returncode, r.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return 1, ""


def parse_git_status(out):
    # type: (str) -> Dict
    """`git status --porcelain=v2 --branch --show-stash` → counts."""
    st = {"dirty": 0, "ahead": 0, "behind": 0, "stash": 0, "upstream": False, "branch": ""}
    for line in out.splitlines():
        if line.startswith("# branch.ab "):
            m = re.match(r"# branch\.ab \+(\d+) -(\d+)", line)
            if m:
                st["upstream"] = True
                st["ahead"], st["behind"] = int(m.group(1)), int(m.group(2))
        elif line.startswith("# branch.head "):
            head = line.split(" ", 2)[2]
            st["branch"] = "" if head == "(detached)" else head
        elif line.startswith("# stash "):
            st["stash"] = int(line.split()[2])
        elif line and not line.startswith("#"):
            st["dirty"] += 1
    return st


def git_status_for(cwd, now, fresh=False):
    # type: (str, float, bool) -> Optional[Dict]
    """Uncommitted / unpushed counts for a directory, cached; None outside a repo."""
    hit = _git_status_cache.get(cwd)
    if hit and hit[0] > now and not fresh:
        return hit[1]
    rc, out = _git_in(cwd, "status", "--porcelain=v2", "--branch", "--show-stash")
    st = parse_git_status(out) if rc == 0 else None
    _git_status_cache[cwd] = (now + _GIT_STATUS_TTL, st)
    return st


def sessions_with_git():
    # type: () -> List[Dict]
    now = time.monotonic()
    sessions = get_tmux_sessions()
    for s in sessions:
        s["git"] = git_status_for(s["cwd"], now)
    return sessions


def normalize_remote(url):
    # type: (str) -> str
    """`git@github.com:Org/repo.git` and `https://user@github.com/Org/repo` are the
    same project: host/Org/repo, with no scheme, credentials or `.git`."""
    s = (url or "").strip()
    if "://" in s:
        s = s.split("://", 1)[1]
    elif re.match(r"^[^/]+:", s):
        s = s.replace(":", "/", 1)
    s = s.split("@", 1)[1] if "@" in s.split("/", 1)[0] else s
    s = re.sub(r"\.git/*$", "", s.rstrip("/"))
    host, _, rest = s.partition("/")
    return (host.split(":")[0].lower() + "/" + rest) if rest else ""


def project_key(cwd, now):
    # type: (str, float) -> str
    """What makes a directory the SAME project on another machine: its git origin.
    Usernames and paths differ between machines, so the path cannot be it."""
    hit = _project_key_cache.get(cwd)
    if hit and hit[0] > now:
        return hit[1]
    key = ""
    rc, top = _git_in(cwd, "rev-parse", "--show-toplevel")
    if rc == 0 and top:
        rc, url = _git_in(cwd, "remote", "get-url", "origin")
        base = normalize_remote(url) if rc == 0 else ""
        rel = os.path.relpath(os.path.realpath(cwd), os.path.realpath(top))
        if base:
            key = base if rel == "." else base + "/" + rel
    if not key:
        try:
            key = "local/" + str(Path(cwd).resolve().relative_to(DEV_ROOT.resolve()))
        except ValueError:
            key = "local" + cwd
    _project_key_cache[cwd] = (now + _PROJECT_KEY_TTL, key)
    return key


def read_progress(cwd):
    # type: (str) -> Dict
    """The project's progress/NOW.md, and when it was last committed."""
    rc, top = _git_in(cwd, "rev-parse", "--show-toplevel")
    f = Path(top if rc == 0 and top else cwd) / "progress" / "NOW.md"
    try:
        text = f.read_text(errors="replace")[:100000]
        updated = int(f.stat().st_mtime)
    except OSError:
        return {"ok": True, "text": "", "updated": 0}
    rc, out = _git_in(str(f.parent), "log", "-1", "--format=%ct", "--", "NOW.md")
    if rc == 0 and out.isdigit():
        updated = int(out)
    return {"ok": True, "text": text, "updated": updated}


async def _in_thread(fn, *args):
    return await asyncio.get_event_loop().run_in_executor(None, fn, *args)


async def api_progress(request):
    if not check_auth(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    d = safe_dir(request.query.get("cwd", ""))
    if d is None:
        return web.json_response({"ok": True, "text": "", "updated": 0})
    return web.json_response(await _in_thread(read_progress, str(d)))


# --- Closing a session -----------------------------------------------------------

_SHELLS = ("zsh", "bash", "sh", "fish", "-zsh", "-bash")


def _send_keys(name, *keys):
    subprocess.run(["tmux", "send-keys", "-t", name, *keys],
                   check=True, capture_output=True, text=True, timeout=5)


async def close_session(name, force=False):
    # type: (str, bool) -> Dict
    """End a session the way a person does: `/exit` in Claude, then `exit` in the
    shell. Never signals or kills anything, so Claude finishes its transcript. If
    something does not exit, that is reported and the session is left alone."""
    def find():
        return next((s for s in get_tmux_sessions() if s["name"] == name), None)
    s = await _in_thread(find)
    if s is None:
        return {"ok": False, "error": "no such session"}
    try:
        if s.get("claude_pid"):
            if not force and s.get("claude_status") not in ("", "idle"):
                return {"ok": False, "busy": True, "error": "Claude is still working"}
            # C-u first: a half-typed prompt would otherwise be submitted with /exit.
            _send_keys(name, "C-u")
            _send_keys(name, "/exit", "Enter")
            deadline = time.monotonic() + RESTART_EXIT_TIMEOUT
            while time.monotonic() < deadline and _pid_alive(s["claude_pid"]):
                await asyncio.sleep(0.3)
            if _pid_alive(s["claude_pid"]):
                return {"ok": False, "error": "Claude did not exit; the session is still open"}
            await asyncio.sleep(0.3)
            s = await _in_thread(find)
            if s is None:
                return {"ok": True}
        if s["command"] not in _SHELLS:
            return {"ok": False, "error": "%s is running in this session" % s["command"]}
        _send_keys(name, "C-u")
        _send_keys(name, "exit", "Enter")
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return {"ok": False, "error": "tmux did not accept the command"}
    for _ in range(10):
        await asyncio.sleep(0.3)
        if name not in await _in_thread(tmux_session_names):
            return {"ok": True}
    return {"ok": False, "error": "the shell did not exit; the session is still open"}


# --- Archived in the Claude app: close it here too --------------------------------
#
# A session closed here leaves the Claude app by itself. The other way round, archiving in
# the app only cuts the connection and Claude keeps running. Claude Code writes down why it
# was cut, and only that one reason counts: sleep and a lost network look different.

ARCHIVE_CLOSES = os.environ.get("WEBMUX_ARCHIVE_CLOSES", "on").lower() not in (
    "0", "off", "false", "no")
_ARCHIVE_WAIT = 20     # seconds: time to see whether many go at once
_ARCHIVE_MANY = 3      # this many together is not a person tapping Archive
_SGR_RE = re.compile(r"\x1b\[([0-9;]*)m")


def _archived_notice(cwd, conv_id):
    # type: (str, str) -> str
    """Id of the newest Remote Control line in the transcript, if it says archived."""
    proj = find_project_dir(cwd)
    try:
        with open(proj / (conv_id + ".jsonl"), "rb") as f:
            f.seek(max(0, os.path.getsize(f.name) - 65536))
            lines = f.read().decode("utf-8", "replace").splitlines()
    except (OSError, TypeError):
        return ""
    for line in reversed(lines):
        if '"informational"' not in line or "Remote Control" not in line:
            continue
        try:
            o = json.loads(line)
        except ValueError:
            continue
        said = str(o.get("content"))
        if o.get("subtype") == "informational" and said.startswith("Remote Control"):
            return str(o.get("uuid")) if "ended or archived from another" in said else ""
    return ""


def _typed_text(screen):
    # type: (str) -> Optional[str]
    """What is written at Claude's prompt on a screen captured with colours. Dim text is
    Claude's own suggestion and does not count. None: no prompt on the screen."""
    line = next((x for x in reversed(screen.splitlines())
                 if _SGR_RE.sub("", x).startswith("\u276f")), None)
    if line is None:
        return None
    out, dim, cursor = "", False, False
    for i, part in enumerate(_SGR_RE.split(line)):
        if i % 2 == 0:
            out += "" if dim or cursor else part
            continue
        codes = [c or "0" for c in part.split(";")]
        while codes:
            c = codes.pop(0)
            if c in ("38", "48") and codes:      # a colour: its numbers are not styles
                del codes[:2 if codes[0] == "5" else 4]
            elif c == "0":
                dim = cursor = False
            elif c in ("2", "22"):
                dim = c == "2"
            elif c in ("7", "27"):
                cursor = c == "7"
    return out.lstrip("\u276f").replace("\u00a0", " ").strip()


def _prompt_is_empty(name):
    # type: (str) -> bool
    try:
        r = subprocess.run(["tmux", "capture-pane", "-e", "-p", "-t", name],
                           capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode == 0 and _typed_text(r.stdout) == ""


def _archive_step(seen, now):
    # type: (Dict[int, Dict], float) -> List[str]
    """Names of sessions to close now. `seen` remembers each Claude between calls."""
    rows = {s["claude_pid"]: s for s in get_tmux_sessions()
            if s.get("claude_pid") and s.get("conv_id")}
    for pid in [p for p in seen if p not in rows]:
        del seen[pid]
    for pid, s in rows.items():
        reg = _read_json(SESSIONS_DIR / ("%d.json" % pid), {})
        bridge = reg.get("bridgeSessionId")
        if bridge:
            notice, w = _archived_notice(s["cwd"], s["conv_id"]), seen.get(pid)
            if w is None or "at" in w or w["bridge"] != bridge:
                seen[pid] = {"notice": notice, "bridge": bridge}
            elif notice != w["notice"]:
                # Claude writes the notice about 10 seconds before it drops the connection,
                # so a new one is only an old one when the connection outlives it.
                if w.get("fresh", ("", 0))[0] != notice:
                    w["fresh"] = (notice, now)
                elif now - w["fresh"][1] > 120:
                    w["notice"] = notice
        elif pid in seen and "at" not in seen[pid]:
            notice = _archived_notice(s["cwd"], s["conv_id"])
            # A notice that was there while it was connected is an old one.
            if notice and notice != seen[pid]["notice"]:
                seen[pid]["at"] = now
    marked = {p: w["at"] for p, w in seen.items() if w.get("at")}
    for pid, at in marked.items():
        if sum(abs(at - other) <= _ARCHIVE_WAIT for other in marked.values()) >= _ARCHIVE_MANY:
            seen[pid]["at"] = 0        # leave it open, for good
            print("webmux: %s was archived together with others; left open" % rows[pid]["name"],
                  file=sys.stderr, flush=True)
    return [rows[p]["name"] for p, w in seen.items()
            if w.get("at") and now - w["at"] > _ARCHIVE_WAIT
            and rows[p].get("claude_status") == "idle" and _prompt_is_empty(rows[p]["name"])]


async def _archive_loop():
    seen = {}  # type: Dict[int, Dict]
    while True:
        try:
            for name in await _in_thread(_archive_step, seen, time.monotonic()):
                res = await close_session(name)
                print("webmux: %s was archived in the Claude app: %s" % (
                    name, "closed" if res.get("ok") else res.get("error")),
                    file=sys.stderr, flush=True)
        except Exception as e:                                  # noqa: BLE001
            print("webmux: archive check failed: %s: %s" % (type(e).__name__, e),
                  file=sys.stderr, flush=True)
        await asyncio.sleep(5)


async def api_close_session(request):
    bad = _reject_cross_origin(request)
    if bad is not None:
        return bad
    if not check_auth(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    body = await request.json()
    name = safe_session(body.get("session", ""))
    if not name:
        return web.json_response({"ok": False, "error": "session required"}, status=400)
    return web.json_response(await close_session(name, bool(body.get("force"))))


async def api_sync_session(request):
    """Type the user's own /sync skill into an idle Claude session."""
    bad = _reject_cross_origin(request)
    if bad is not None:
        return bad
    if not check_auth(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    body = await request.json()
    name = safe_session(body.get("session", ""))
    s = next((x for x in await _in_thread(get_tmux_sessions) if x["name"] == name), None)
    if s is None or not s.get("claude_pid"):
        return web.json_response({"ok": False, "error": "no Claude in this session"})
    if s.get("claude_status") not in ("", "idle"):
        return web.json_response({"ok": False, "error": "Claude is still working"})
    try:
        _send_keys(name, "C-u")
        _send_keys(name, "/sync", "Enter")
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return web.json_response({"ok": False, "error": "tmux did not accept the command"})
    return web.json_response({"ok": True})


# --- Sending a message to a session, here or on another machine ------------------
#
# Claude Code gives every session an inbox socket, which is how sessions on one machine
# message each other (docs: cross-session-messaging). `webmux send <link>` reaches the
# inbox of a session on ANY joined machine: webmux here -> hub -> webmux there -> inbox.
#   1. Nothing is typed. The terminal and a half-written prompt stay as they are, and
#      Claude decides when to read it, also in the middle of its work.
#   2. Claude Code's own rules apply: it says the text is not from the user, and may ask
#      the user first (`crossSessionInbound`). webmux claims no permissions for the sender.
#   3. The first line says who sent it. The hub fills in the machine, from its token, so
#      a machine cannot pose as another.

RECEIVE = os.environ.get("WEBMUX_RECEIVE", "on").lower() not in ("0", "off", "false", "no")
SEND_MAX = 100000
_PROMPT_STATES = ("idle", "shell")   # shell: at the prompt, a background command runs
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def parse_session_link(raw):
    # type: (str) -> Tuple[str, str, str]
    """A session's address in the browser, `<device>/<session>`, or a session here
    -> (site or "", device or "", session). An empty session means not understood."""
    raw, site = (raw or "").strip(), ""
    if "://" in raw:
        try:
            u = urlparse(raw)
            host, port = u.hostname or "", u.port
        except ValueError:
            return "", "", ""
        raw = unquote(u.fragment)
        if host not in _LOCAL_HOSTS:
            site = "%s://%s:%d" % (u.scheme, host, port or 443)
    dev, slash, name = raw.rpartition("/")
    if safe_session(name) != name or (slash and safe_session(dev) != dev) or (site and not dev):
        return "", "", ""
    return site, dev, name


def _address(dev, name):
    # type: (str, str) -> str
    """`<device>/<session>`, or just the session while this machine has no hub."""
    dev = dev or _agent_status["device"]
    return dev + "/" + name if dev else name


# Requested notices, and messages held for a session at its usage limit. On disk, so a
# restart does not lose them.
MAIL_FILE = CONFIG_DIR / "mail.json"
MAIL_KEEP = 3600           # seconds a notice is waited for, or waits for its Mac
_mail_lock = None          # type: Optional[asyncio.Lock]


def _mail():
    # type: () -> Dict
    m = _read_json(MAIL_FILE, {})
    return {k: m.get(k) or [] for k in ("watch", "out", "held")}


def _mail_locked():
    # type: () -> asyncio.Lock
    global _mail_lock
    if _mail_lock is None:      # made inside the running loop: Python 3.9 binds it there
        _mail_lock = asyncio.Lock()
    return _mail_lock


def _find_session(name):
    return next((s for s in get_tmux_sessions() if s["name"] == name), None)


def _post_to_inbox(path, text):
    # type: (str, str) -> None
    """One line of JSON, the form Claude Code documents for scripts."""
    line = json.dumps({"type": "user", "message": {"role": "user", "content": text}}) + "\n"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
        c.settimeout(5)
        c.connect(path)
        c.sendall(line.encode())
        c.shutdown(socket.SHUT_WR)
        try:                    # let it read before the connection goes away
            c.settimeout(1)
            c.recv(4096)
        except OSError:
            pass


async def deliver_message(name, text, sender, notify=False, notice=False):
    # type: (str, str, str, bool, bool) -> Dict
    """Put a message in the inbox of the Claude in session `name`."""
    text = _CONTROL_RE.sub("", (text or "").replace("\r\n", "\n").replace("\r", "\n")).strip()
    if not text:
        return {"ok": False, "error": "nothing to send"}
    if len(text) > SEND_MAX:
        return {"ok": False, "error": "too long (%d characters at most)" % SEND_MAX}
    sender = re.sub(r"[^A-Za-z0-9_/-]", "", sender or "")[:120]
    if sender and sender == _address("", name or ""):
        return {"ok": False, "error": "that is this session itself"}
    s = await _in_thread(_find_session, name)
    if s is None:
        return {"ok": False, "error": "no such session"}
    if not s.get("claude_pid"):
        return {"ok": False, "error": "no Claude is running in that session"}
    inbox = _read_json(SESSIONS_DIR / ("%d.json" % s["claude_pid"]), {}).get("messagingSocketPath")
    if not inbox:
        return {"ok": False, "error": "that Claude has no inbox: it has not started up yet, "
                "is too old, or has messages turned off"}
    if is_limited(s, time.time()):
        # Kept here, not in its inbox: a Claude at its limit would use up the message.
        async with _mail_locked():
            mail = _mail()
            mail["held"].append({"session": name, "conv": s.get("conv_id"), "text": text,
                                 "sender": sender, "notify": notify, "notice": notice,
                                 "until": s["limit_until"], "next": 0, "sending": False})
            _write_private_json(MAIL_FILE, mail)
        return {"ok": True, "state": "limit", "started": False,
                "until": s["limit_until"] + LIMIT_GRACE}
    if notice:
        head = "[webmux] Automatic notice about the session %s. No reply needed." % sender
    elif sender:
        head = ("[webmux] From the Claude session %s. To answer: webmux send %s <file>"
                % (sender, sender))
    else:
        head = "[webmux] From a script on this Mac."
    working = s.get("claude_status") not in _PROMPT_STATES
    try:
        await _in_thread(_post_to_inbox, inbox, head + "\n\n" + text)
    except OSError as e:
        return {"ok": False, "error": "its inbox did not take the message (%s)" % e}
    state = "working" if working else "unread"
    for _ in range(0 if working else 20):
        await asyncio.sleep(0.3)
        s = await _in_thread(_find_session, name) or {}
        if s.get("claude_status") == "busy":
            state = "started"
            break
        if s.get("claude_status") == "waiting":
            state = "approval"
            break
    if notify and sender and not notice:
        async with _mail_locked():
            mail = _mail()
            mail["watch"] = [w for w in mail["watch"]
                             if (w["session"], w["to"]) != (name, sender)]
            mail["watch"].append({"session": name, "to": sender, "at": time.time(),
                                  "busy": state in ("started", "working"), "idle": 0,
                                  "asked": state == "approval"})
            _write_private_json(MAIL_FILE, mail)
    return {"ok": True, "state": state, "started": state == "started"}


def _due_after_limit(mail, rows, now, tell):
    # type: (Dict, Dict, float, object) -> List[Dict]
    """Held messages to hand over now. Each is marked before it goes out, so a crash in
    between cannot deliver it twice."""
    due = []
    for h in list(mail["held"]):
        s, said = rows.get(h["session"]) or {}, ""
        back = {"to": h["sender"], "session": h["session"]}
        if h["sending"]:
            said = ("webmux restarted while it handed over your message. Check whether it "
                    "arrived before you send it again.")
        elif not s.get("claude_pid"):
            # Perhaps only until its sessions are restored after a reboot.
            if now > h["until"] + MAIL_KEEP:
                said = "Claude is no longer running there. Your message was not delivered."
        elif is_limited(s, now):
            h["until"] = s["limit_until"]
        elif h["next"] <= now and (s.get("conv_id") == h["conv"]
                                   or now >= h["until"] + LIMIT_GRACE):
            h["sending"] = True
            due.append(dict(h))
        if said:
            mail["held"].remove(h)
            if h["sender"] and not h["notice"]:
                tell(back, said)
    return due


async def _hand_over(h):
    # type: (Dict) -> None
    res = await deliver_message(h["session"], h["text"], h["sender"], h["notify"], h["notice"])
    now = time.time()
    async with _mail_locked():
        mail = _mail()
        mail["held"].remove(h)
        if not res.get("ok"):
            if now < h["until"] + MAIL_KEEP:
                mail["held"].append(dict(h, sending=False, next=now + 60))
            elif h["sender"] and not h["notice"]:
                mail["out"].append({"to": h["sender"], "session": h["session"], "at": now, "next": 0,
                                    "text": "Your message was not delivered: %s." % res.get("error")})
        _write_private_json(MAIL_FILE, mail)


async def _mail_step():
    """Send the notices that are due."""
    async with _mail_locked():
        mail = _mail()
        if not any(mail.values()):
            return

        def tell(w, said):
            mail["out"].append({"to": w["to"], "session": w["session"], "text": said,
                                "at": time.time(), "next": 0})
        before, now = json.dumps(mail), time.time()
        rows = {s["name"]: s for s in await _in_thread(get_tmux_sessions)}
        hand_over, remind = _due_after_limit(mail, rows, now, tell), []
        for w in list(mail["watch"]):
            s = rows.get(w["session"]) or {}
            status, said = s.get("claude_status", ""), ""
            if w.get("limit") and not w["over"] and not is_limited(s, now):
                w.update(over=True, at=now)     # MAIL_KEEP counts from here
            if not s.get("claude_pid"):
                said = "Claude is no longer running there."
            elif status == "busy":
                w.update(busy=True, asked=False, idle=0)
            elif status not in _PROMPT_STATES:
                if not w["asked"]:
                    tell(w, "It stopped to ask the user something, and waits for the answer "
                            "in its own window.")
                w["busy"] = w["asked"] = True
            elif is_limited(s, now):
                if w.get("limit") != s["limit_until"]:
                    w.update(limit=s["limit_until"], reminded=False, over=False)
                    tell(w, "It hit its usage limit before it answered. The limit resets at %s; "
                            "webmux reminds it of your message then. Don't send it again."
                         % limit_label(s["limit_until"], now))
                w.update(at=now, idle=0)
                continue
            elif w.get("limit") and not w["reminded"] and s.get("limit_until"):
                # The limit is over and nobody has continued.
                w.update(reminded=True, busy=False, at=now, idle=0)
                remind.append(w)
                continue
            elif w["busy"]:
                # Twice in a row: between two prompts Claude is idle for a moment.
                w["idle"] = w.get("idle", 0) + 1
                if w["idle"] < 2:
                    continue
                said = "It finished its turn and sent no reply. Its answer is in its own window."
            elif now - w["at"] > 60:
                said = "It has not read your message."
            if said:
                tell(w, said)
            if said or now - w["at"] > MAIL_KEEP:
                mail["watch"].remove(w)
        if json.dumps(mail) != before:
            _write_private_json(MAIL_FILE, mail)
        due = [n for n in mail["out"] if n["next"] <= now]
    for h in hand_over:                 # outside the lock: deliver_message takes it
        await _hand_over(h)
    for w in remind:
        res = await deliver_message(
            w["session"], "Automatic reminder from webmux: your usage limit has reset. If you "
            "have not dealt with this session's last message yet, do it now.", w["to"])
        if res.get("state") in ("started", "working"):
            async with _mail_locked():
                mail = _mail()
                for x in mail["watch"]:
                    if (x["session"], x["to"]) == (w["session"], w["to"]):
                        x["busy"] = True
                _write_private_json(MAIL_FILE, mail)
    for n in due:                       # outside the lock: these may be delivered here
        res = await _post_message(n["to"], _address("", n["session"]), n["text"], notice=True)
        # That machine may be asleep: try again each minute, up to MAIL_KEEP.
        retry = (not res.get("ok") and now - n["at"] < MAIL_KEEP
                 and re.search("offline|hub|answer", str(res.get("error"))))
        async with _mail_locked():
            mail = _mail()
            mail["out"] = [o for o in mail["out"] if o != n]
            if retry:
                mail["out"].append(dict(n, next=now + 60))
            _write_private_json(MAIL_FILE, mail)
        if not res.get("ok") and not retry:
            print("webmux: notice to %s failed: %s" % (n["to"], res.get("error")),
                  file=sys.stderr, flush=True)


async def _mail_loop():
    while True:
        try:
            await _mail_step()
        except Exception as e:                                  # noqa: BLE001
            print("webmux: messages failed: %s: %s" % (type(e).__name__, e),
                  file=sys.stderr, flush=True)
        await asyncio.sleep(2)


async def _ask_hub(method, path, **kw):
    # type: (str, str, object) -> Dict
    hub, out = _read_json(HUB_FILE, {}).get("url", ""), _agent_status.get("out")
    if out is None or out.closed:
        return {"ok": False, "error": "this machine is not connected to a hub"}
    try:
        async with out.request(method, hub + path, timeout=aiohttp.ClientTimeout(total=40),
                               **kw) as r:
            if r.status == 404:
                return {"ok": False, "error": "the hub needs an update"}
            return await r.json()
    except (aiohttp.ClientError, asyncio.TimeoutError, ValueError) as e:
        return {"ok": False, "error": "no answer from the hub (%s)" % type(e).__name__}


async def _post_message(to, sender, text, notify=False, notice=False):
    # type: (str, str, str, bool, bool) -> Dict
    """To a session here, or through the hub to another machine."""
    site, dev, name = parse_session_link(to)
    if not name:
        return {"ok": False, "error": "not a session link"}
    hub = _read_json(HUB_FILE, {}).get("url", "")
    if site and parse_session_link(hub + "/#x/x")[0] != site:
        return {"ok": False, "error": "that link is not on the hub this machine joined"}
    if not dev or dev == _agent_status["device"]:
        return await deliver_message(name, text, sender, notify, notice)
    return await _ask_hub("POST", "/agent/send", json={
        "to": dev + "/" + name, "from": sender.rpartition("/")[2], "text": text,
        "notify": notify, "notice": notice})


async def api_send(request):
    """`webmux send`. This machine only: a remote page has the terminal itself."""
    bad = _reject_cross_origin(request)
    if bad is not None:
        return bad
    if not check_auth(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    b = await request.json()
    to, me = str(b.get("to", "")), safe_session(str(b.get("from", ""))) or ""
    res = await _post_message(to, _address("", me) if me else "", str(b.get("text", "")),
                              notify=bool(b.get("notify")))
    if res.get("ok") and me:
        # An answer makes the "it is done" notice to that session pointless.
        _, dev, name = parse_session_link(to)
        async with _mail_locked():
            mail = _mail()
            keep = [w for w in mail["watch"]
                    if (w["session"], w["to"]) != (me, _address(dev, name))]
            if len(keep) != len(mail["watch"]):
                _write_private_json(MAIL_FILE, dict(mail, watch=keep))
    return web.json_response(res)


async def api_peers(request):
    """`webmux sessions`: every session a message can go to."""
    if not check_auth(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    res = await _ask_hub("GET", "/agent/sessions")
    if not res.get("ok"):
        now = time.monotonic()
        res = {"ok": True, "only_here": res.get("error"), "sessions": await _in_thread(lambda: [
            {"name": _address("", s["name"]), "title": s["claude_name"], "online": True,
             "claude": bool(s["claude_pid"]), "status": s["claude_status"],
             "limit_until": s["limit_until"],
             "project": project_key(s["cwd"], now), "branch": s["branch"]}
            for s in get_tmux_sessions()])}
    return web.json_response(dict(res, device=_agent_status["device"]))


# --- Opening a session from another session: `webmux new` -------------------------
#
# The Claude app can only talk to sessions that exist. This lets any of them open one
# more, in tmux like all others, on this or another joined machine.

async def _places():
    # type: () -> Dict
    """Every machine and the projects on it."""
    res = await _ask_hub("GET", "/agent/projects")
    if not res.get("ok"):
        state = await _in_thread(_agent_state)
        res = {"ok": True, "only_here": res.get("error"), "devices": [
            {"id": _agent_status["device"], "online": True, "projects": state["projects"]}]}
    return dict(res, device=_agent_status["device"])


def pick_place(places, repo, on):
    # type: (Dict, str, str) -> Tuple[str, str, str]
    """(device, project key, error). This machine first, unless another is named."""
    devices, here = places["devices"], places["device"]
    if on:
        want = on.lower().lstrip("@")
        devices = [d for d in devices
                   if want in (d["id"], (d.get("name") or "").lower(), short_device(d["id"]))]
        if not devices:
            return "", "", "no computer called %s; there are: %s" % (
                on, ", ".join(d["id"] for d in places["devices"]))
    want = repo.lower().strip("/")
    found = [(d, p) for d in devices for p in d["projects"] if want in (
        p["name"].lower(), ("%s/%s" % (p["org"], p["name"])).lower(), p["key"].lower())]
    if not found:
        return "", "", "no repo called %s %s" % (
            repo, "on " + devices[0]["id"] if on else "on any computer")
    if not on:
        found = [f for f in found if f[0]["id"] == here] or found
    if len({p["key"] for _, p in found}) > 1:
        return "", "", "more than one repo fits: " + ", ".join(
            sorted({"%s/%s" % (p["org"], p["name"]) for _, p in found}))
    if len({d["id"] for d, _ in found}) > 1:
        return "", "", "it is on more than one computer, choose one with --on: " + ", ".join(
            sorted({d["id"] for d, _ in found}))
    dev, project = found[0]
    if not dev["online"]:
        return "", "", "%s is offline" % dev["id"]
    return dev["id"], project["key"], ""


async def api_places(request):
    """`webmux new` without a repo: what there is to choose from."""
    if not check_auth(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    return web.json_response(await _places())


async def api_new(request):
    """`webmux new <repo>`: open a new session there."""
    bad = _reject_cross_origin(request)
    if bad is not None:
        return bad
    if not check_auth(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    b = await request.json()
    dev, key, error = pick_place(await _places(), str(b.get("repo") or ""), str(b.get("on") or ""))
    if error:
        return web.json_response({"ok": False, "error": error})
    m = {"project": key, "fresh": True, "label": str(b.get("label") or ""),
         "branch": b.get("branch") or None}
    if dev == _agent_status["device"]:
        async with aiohttp.ClientSession() as local:
            res = await _op_create(local, None, "", m)
        if res.get("ok"):
            res["name"] = _address("", res["name"])
    else:
        res = await _ask_hub("POST", "/agent/create", json=dict(m, device=dev))
    return web.json_response(res)


def new_command(args):
    # type: (List[str]) -> int
    """`webmux new [repo] [--on computer] [--name name] [--branch branch]`."""
    opts, rest, args = {}, [], list(args)
    while args:
        a = args.pop(0)
        if a in ("--on", "--name", "--branch") and args:
            opts[a] = args.pop(0)
        else:
            rest.append(a)
    if len(rest) > 1 or any(a.startswith("-") for a in rest) or (opts and not rest):
        print("usage: webmux new <repo> [--on computer] [--name name] [--branch branch]\n"
              "  Without anything: list the computers and their repos.", file=sys.stderr)
        return 2
    if not rest:
        res = _ask_webmux("/api/places")
        if not res.get("ok"):
            print("webmux new: %s" % res.get("error", "unknown error"), file=sys.stderr)
            return 1
        for d in res["devices"]:
            print("%s%s%s" % (d["id"] or "this computer",
                              " (this one)" if d["id"] and d["id"] == res["device"] else "",
                              "" if d["online"] else " (offline)"))
            for p in sorted(d["projects"], key=lambda p: p["name"].lower()):
                print("  " + p["name"] + ("  (%s)" % p["org"] if p["org"] else ""))
        return 0
    res = _ask_webmux("/api/new", {"repo": rest[0], "on": opts.get("--on"),
                                   "label": opts.get("--name"), "branch": opts.get("--branch")})
    if not res.get("ok"):
        print("not opened: %s" % res.get("error", "unknown error"), file=sys.stderr)
        return 1
    print("opened %s as: %s" % (res["name"], res.get("title") or "(no name)"), flush=True)
    for _ in range(25):
        time.sleep(1)
        rows = _ask_webmux("/api/peers").get("sessions") or []
        if any(s["name"] == res["name"] and s["status"] for s in rows):
            print("Claude is running there")
            return 0
    print("Claude has not finished starting. Open it in webmux: it may ask whether to trust "
          "the folder.")
    return 0


def _this_session():
    # type: () -> str
    """The tmux session this command runs in."""
    if not os.environ.get("TMUX_PANE"):
        return ""
    try:
        return subprocess.run(
            ["tmux", "display-message", "-p", "-t", os.environ["TMUX_PANE"], "#S"],
            capture_output=True, text=True, timeout=5).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""


def _ask_webmux(path, body=None):
    # type: (str, Optional[Dict]) -> Dict
    """Ask the webmux running on this machine."""
    req = urllib.request.Request(  # noqa: S310  (a literal http://127.0.0.1)
        "http://127.0.0.1:%d%s" % (PORT, path),
        data=None if body is None else json.dumps(body).encode(),
        headers={"Content-Type": "application/json"})
    # No proxy: this is loopback, whatever http_proxy says.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=60) as r:
            return json.loads(r.read())
    except (OSError, ValueError) as e:
        return {"ok": False, "error": "no usable answer from webmux on this machine: %s" % e}


def send_command(args):
    # type: (List[str]) -> int
    """`webmux send [--notify] <link> [file]`: the text is the file, or stdin."""
    notify = "--notify" in args
    args = [a for a in args if a != "--notify"]
    if not 1 <= len(args) <= 2 or args[0].startswith("-"):
        print("usage: webmux send [--notify] <session link | device/session | session> [file]\n"
              "  Without a file, the text is read from stdin.\n"
              "  --notify: tell this session when that one is done, or needs the user.",
              file=sys.stderr)
        return 2
    try:
        text = Path(args[1]).read_text(encoding="utf-8") if len(args) == 2 \
            else sys.stdin.buffer.read().decode("utf-8")
    except (OSError, UnicodeDecodeError) as e:
        print("webmux send: %s" % e, file=sys.stderr)
        return 2
    me = _this_session()
    if notify and not me:
        print("webmux send: --notify needs to run inside a tmux session", file=sys.stderr)
        return 2
    res = _ask_webmux("/api/send", {"to": args[0], "from": me, "text": text, "notify": notify})
    if not res.get("ok"):
        print("not sent: %s" % res.get("error", "unknown error"), file=sys.stderr)
        return 1
    if res.get("state") == "limit":
        print("waiting for the limit, will be delivered at %s" % limit_label(res["until"]))
        return 0
    print({"started": "sent, and Claude started on it",
           "working": "sent; Claude is busy there and reads it as it goes",
           "approval": "sent, but Claude asks the user there before reading it",
           }.get(res.get("state") or ("started" if res.get("started") else ""),
                 "in its inbox, but Claude has not started on it; check it there"))
    return 0


def sessions_command(args):
    # type: (List[str]) -> int
    """`webmux sessions`: the Claude sessions on every machine, and their addresses."""
    res = _ask_webmux("/api/peers")
    if not res.get("ok"):
        print("webmux sessions: %s" % res.get("error", "unknown error"), file=sys.stderr)
        return 1
    if "--json" in args:
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0
    if res.get("only_here"):
        print("Only this machine: %s\n" % res["only_here"])
    me = _this_session()
    me = "%s/%s" % (res["device"], me) if res.get("device") else me
    table = [("SESSION", "STATE", "PROJECT", "BRANCH", "NAME")]
    for s in sorted(res["sessions"], key=lambda s: s["name"]):
        state = "offline" if not s["online"] else (s["status"] or "running") if s["claude"] \
            else "no Claude"
        if state in _PROMPT_STATES and (s.get("limit_until") or 0) > time.time():
            state = "limit " + limit_label(s["limit_until"])
        table.append((s["name"] + (" (this one)" if s["name"] == me else ""), state,
                      s["project"] or "", s["branch"] or "", s["title"] or ""))
    widths = [max(len(r[i]) for r in table) for i in range(4)]
    for r in table:
        print("  ".join(c.ljust(w) for c, w in zip(r, widths + [0])).rstrip())
    return 0


# --- Auto-sync ---------------------------------------------------------------------
#
# Moves COMMITTED work between machines through each repo's own upstream. It only
# ever fast-forwards and pushes. It never commits, merges, stashes, rebases or
# forces, and it leaves a repo alone while a Claude session in it is not idle.
# Off by default, and independent of the hub.

AUTOSYNC = os.environ.get("WEBMUX_AUTOSYNC", "").lower() in ("1", "on", "true", "yes")
AUTOSYNC_INTERVAL = 300


def busy_directories():
    # type: () -> List[str]
    """Where any live Claude (in webmux or not) is not idle."""
    return [os.path.realpath(m["cwd"]) for m in session_meta().values()
            if m.get("cwd") and m.get("status") not in ("", "idle")
            and m.get("pid") and _pid_alive(m["pid"])]


def autosync_repo(top, busy=()):
    # type: (str, object) -> str
    """Fetch, then fast-forward or push. Returns what happened."""
    real = os.path.realpath(top)
    if any(b == real or b.startswith(real + os.sep) for b in busy):
        return "busy"
    rc, branch = _git_in(top, "symbolic-ref", "--short", "-q", "HEAD")
    if rc != 0:
        return "detached"
    _, remote = _git_in(top, "config", "branch.%s.remote" % branch)
    _, merge = _git_in(top, "config", "branch.%s.merge" % branch)
    if not remote or remote == "." or not merge.startswith("refs/heads/"):
        return "no upstream"
    if _git_in(top, "fetch", "--quiet", "--", remote, timeout=60)[0] != 0:
        return "fetch failed"
    st = git_status_for(top, time.monotonic(), fresh=True)
    if not st or not st["upstream"]:
        return "no upstream"
    if st["ahead"] and st["behind"]:
        return "diverged"
    if st["behind"]:
        if st["dirty"]:
            return "dirty"
        rc = _git_in(top, "merge", "--ff-only", "--quiet", "@{upstream}", timeout=60)[0]
        git_status_for(top, time.monotonic(), fresh=True)
        return "updated" if rc == 0 else "update failed"
    if st["ahead"]:
        rc = _git_in(top, "push", "--quiet", "--", remote, "HEAD:" + merge, timeout=60)[0]
        git_status_for(top, time.monotonic(), fresh=True)
        return "pushed" if rc == 0 else "push failed"
    return "current"


def autosync_all():
    # type: () -> Dict[str, str]
    tops = set()
    for s in get_tmux_sessions():
        rc, top = _git_in(s["cwd"], "rev-parse", "--show-toplevel")
        if rc == 0 and top:
            tops.add(top)
    # Re-read busy state per repo: a fetch can take a while, and work may start.
    return {t: autosync_repo(t, busy_directories()) for t in sorted(tops)}


async def _autosync_loop():
    while True:
        await asyncio.sleep(AUTOSYNC_INTERVAL)
        try:
            for top, res in (await _in_thread(autosync_all)).items():
                if res in ("updated", "pushed", "fetch failed", "update failed", "push failed"):
                    print("webmux — auto-sync %s: %s" % (top, res), flush=True)
        except Exception as e:                                  # noqa: BLE001
            print("webmux: auto-sync failed: %s: %s" % (type(e).__name__, e),
                  file=sys.stderr, flush=True)


# --- Hub connection (optional) --------------------------------------------------
#
# webmux_hub.py is one page that lists every machine. This is the machine's side of
# it: once joined, webmux dials the hub and answers for the sessions here.
#
#   1. Off until this machine joins one. With no hub, or with the hub down, webmux
#      works exactly as it does alone.
#   2. Nothing connects IN. This side dials out, verifies the hub's certificate and
#      presents its own token, which the hub can revoke.
#   3. The hub can only ask for the operations in _AGENT_OPS, and names a project by
#      its key. The directory is looked up here, never taken from the hub.

HUB_FILE = CONFIG_DIR / "hub.json"   # which hub, and our token
_JOIN_PREFIX = "webmux-join:"
_AGENT_PUSH_SECS = 3
_AGENT_MAX_MSG = 32 * 1024 * 1024


def _read_json(path, default):
    try:
        data = json.loads(path.read_text())
        return data if isinstance(data, type(default)) else default
    except (OSError, ValueError):
        return default


def _write_private_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(data, fh, indent=2)
    tmp.chmod(0o600)
    tmp.replace(path)


def encode_join(url, token, ca):
    # type: (str, str, str) -> str
    raw = json.dumps({"url": url, "token": token, "ca": ca}).encode()
    return _JOIN_PREFIX + base64.urlsafe_b64encode(raw).decode()


def decode_join(text):
    # type: (str) -> Optional[Dict]
    s = "".join((text or "").split())
    if not s.startswith(_JOIN_PREFIX):
        return None
    try:
        d = json.loads(base64.urlsafe_b64decode(s[len(_JOIN_PREFIX):]))
        u = urlparse(d["url"])
        ok = (u.scheme == "https" and u.hostname and not u.path.strip("/")
              and isinstance(d["token"], str) and d["token"]
              and isinstance(d["ca"], str))
        ssl.create_default_context(cadata=d["ca"] or None)
    except (ValueError, KeyError, TypeError, ssl.SSLError):
        return None
    return {"url": d["url"].rstrip("/"), "token": d["token"], "ca": d["ca"]} if ok else None


# out: the open connection's HTTP session, with our token and the verified certificate.
_agent_status = {"state": "off", "device": "", "out": None}  # type: Dict
_key_dirs = {}    # type: Dict[str, List[str]]  # project key -> directories here
_conv_dirs = {}   # type: Dict[str, str]        # conversation id -> its directory


def _agent_state():
    # type: () -> Dict
    """Everything the hub shows for this machine. Runs in a worker thread."""
    now = time.monotonic()
    dirs = {}  # type: Dict[str, List[str]]

    def add(path):
        key = project_key(path, now)
        known = dirs.setdefault(key, [])
        if path not in known:
            # A main checkout first: it is where a new session should open, not in
            # one of the repo's worktrees (whose .git is a file).
            known.insert(0 if os.path.isdir(os.path.join(path, ".git")) else len(known), path)
        return key
    projects = [{"key": add(p["path"]), "org": p["org"], "name": p["name"]}
                for p in list_projects()]
    sessions = []
    for s in sessions_with_git():
        row = {k: s.get(k) for k in ("name", "status", "command", "activity", "branch",
                                     "conv_id", "busy", "claude_status", "claude_name",
                                     "size", "git", "limit_until")}
        row["project"] = add(s["cwd"])
        sessions.append(row)
    _key_dirs.clear()
    _key_dirs.update(dirs)
    return {"t": "state", "version": __version__, "sessions": sessions, "projects": projects}


async def _local_post(local, path, body):
    async with local.post("http://127.0.0.1:%d%s" % (PORT, path), json=body) as r:
        return await r.json()


async def _op_conversations(local, out, url, m):
    def collect():
        rows = []
        for d in _key_dirs.get(m["project"], []):
            for c in list_conversations(d):
                _conv_dirs[c["id"]] = d
                rows.append(c)
        rows.sort(key=lambda c: c.get("mtime") or 0, reverse=True)
        return rows[:50]
    return {"ok": True, "items": await _in_thread(collect)}


async def _op_progress(local, out, url, m):
    dirs = _key_dirs.get(m["project"], [])
    return await _in_thread(read_progress, dirs[0]) if dirs else {"ok": False}


async def _op_create(local, out, url, m):
    if m.get("by") and not RECEIVE:     # asked for by another machine, not in the hub's page
        return {"ok": False, "error": "that machine does not accept requests (its Settings)"}
    rid = m.get("resume_id") or None
    dirs = _key_dirs.get(m["project"], [])
    directory = _conv_dirs.get(rid) if rid else (dirs[0] if dirs else None)
    if not directory:
        return {"ok": False, "error": "this project is not on that device"}
    base = clean_name(os.path.basename(directory.rstrip("/")))
    if rid:
        base += "-" + clean_name(rid[:6])
    taken, name, n = set(await _in_thread(tmux_session_names)), base, 2
    while name in taken:
        name, n = "%s-%d" % (base, n), n + 1
    return await _local_post(local, "/api/sessions/create", {
        "name": name, "directory": directory, "resume_id": rid,
        "fresh": bool(m.get("fresh")), "branch": m.get("branch") or None,
        "claude_name": m.get("label") or None})


async def _op_create_project(local, out, url, m):
    d = await _local_post(local, "/api/projects/create", {"name": m.get("name") or ""})
    if d.get("ok"):
        key = await _in_thread(project_key, d["path"], time.monotonic())
        _key_dirs.setdefault(key, []).append(d["path"])
        d["path"] = key
    return d


async def _op_close(local, out, url, m):
    return await _local_post(local, "/api/sessions/close",
                             {"session": m.get("session"), "force": bool(m.get("force"))})


async def _op_sync(local, out, url, m):
    return await _local_post(local, "/api/sessions/sync", {"session": m.get("session")})


async def _op_send(local, out, url, m):
    if not RECEIVE:
        return {"ok": False, "error": "that machine does not accept messages (its Settings)"}
    return await deliver_message(safe_session(m.get("session") or ""), str(m.get("text") or ""),
                                 str(m.get("sender") or ""), bool(m.get("notify")),
                                 bool(m.get("notice")))


def _ports_to_hub(port):
    # type: (int) -> Dict[int, int]
    """Local port -> pid, for this user's open connections to the hub's port."""
    exe = shutil.which("lsof") or "/usr/sbin/lsof"   # a service's PATH lacks /usr/sbin
    r = subprocess.run([exe, "-nP", "-a", "-iTCP:%d" % port, "-sTCP:ESTABLISHED", "-Fpn"],
                       capture_output=True, text=True, timeout=3)
    pid, found = 0, {}
    for line in r.stdout.splitlines():
        if line.startswith("p"):
            pid = int(line[1:])
        elif line.startswith("n") and line.endswith(":%d" % port) and "->" in line:
            found[int(line[1:].split("->")[0].rsplit(":", 1)[1])] = pid
    return found


async def _op_browser_here(local, out, url, m):
    """Is the browser that reached the hub from source port `port` on this machine?
    `known` is whether we can tell: only if the hub sees our own connection's real
    source port (`own`) too, i.e. nothing on the way rewrites ports."""
    try:
        ports = await _in_thread(_ports_to_hub, urlparse(url).port or 443)
    except subprocess.SubprocessError:
        return {"ok": False, "error": "could not list connections"}
    return {"ok": True, "known": ports.get(m.get("own")) == os.getpid(),
            "here": ports.get(m.get("port"), os.getpid()) != os.getpid()}


async def _op_upload(local, out, url, m):
    """Fetch the file body from the hub and stream it to our own upload handler."""
    async with out.get(url + "/agent/upload", params={"id": m["rid"]}) as r:
        if r.status != 200:
            return {"ok": False, "error": "upload expired"}
        async with local.post("http://127.0.0.1:%d/api/upload" % PORT,
                              data=r.content.iter_chunked(65536),
                              headers={"Content-Type": r.headers["Content-Type"]}) as r2:
            return await r2.json()


async def _op_terminal(local, out, url, m):
    """Open one more connection to the hub and join it to our own terminal."""
    q = {"session": m["session"], "cols": str(m["cols"]), "rows": str(m["rows"])}
    async with out.ws_connect(url + "/agent/terminal", params={"id": m["rid"]},
                              heartbeat=20, max_msg_size=0) as up:
        async with local.ws_connect("http://127.0.0.1:%d/ws/terminal" % PORT, params=q,
                                    max_msg_size=0) as term:
            await _pump(up, term)
    return {"ok": True}


# The complete list of what a hub may ask a machine to do.
_AGENT_OPS = {"conversations": _op_conversations, "progress": _op_progress,
              "create": _op_create, "create_project": _op_create_project,
              "close": _op_close, "sync": _op_sync, "send": _op_send, "upload": _op_upload,
              "terminal": _op_terminal, "browser_here": _op_browser_here}


async def _pump(a, b):
    """Join two WebSockets until either closes. Each direction awaits its send, so a
    slow reader slows the writer instead of filling memory."""
    async def copy(src, dst):
        async for msg in src:
            if msg.type == web.WSMsgType.BINARY:
                await dst.send_bytes(msg.data)
            elif msg.type == web.WSMsgType.TEXT:
                if src is a and msg.data == '{"type":"ping"}':
                    await a.send_str('{"type":"pong"}')   # answered here, never typed in tmux
                    continue
                await dst.send_str(msg.data)
            else:
                break
    tasks = [asyncio.ensure_future(copy(a, b)), asyncio.ensure_future(copy(b, a))]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await asyncio.gather(a.close(), b.close(), return_exceptions=True)


async def _agent_answer(ws, local, out, url, m):
    op = _AGENT_OPS.get(m.get("op"))
    try:
        res = await op(local, out, url, m) if op else {"ok": False, "error": "unknown operation"}
    except (aiohttp.ClientError, OSError, asyncio.TimeoutError, KeyError, ValueError) as e:
        res = {"ok": False, "error": "%s: %s" % (type(e).__name__, e)}
    if not ws.closed:
        await ws.send_json({"t": "reply", "id": m.get("id"), "data": res})


async def _agent_push(ws):
    last = None
    while not ws.closed:
        try:
            state = json.dumps(await _in_thread(_agent_state))
            if state != last:
                await ws.send_str(state)
                last = state
        except ConnectionError:
            return
        except Exception as e:                                  # noqa: BLE001
            print("webmux: hub state failed: %s: %s" % (type(e).__name__, e),
                  file=sys.stderr, flush=True)
        await asyncio.sleep(_AGENT_PUSH_SECS)


async def _agent_connect(cfg):
    # The hub's own CA, or the system's when it has a public certificate.
    ctx = ssl.create_default_context(cadata=cfg["ca"] or None)
    tasks = set()
    timeout = aiohttp.ClientTimeout(total=None, sock_connect=10)
    async with aiohttp.ClientSession(
            connector=aiohttp.TCPConnector(ssl=ctx), timeout=timeout,
            headers={"Authorization": "Bearer " + cfg["token"]}) as out, \
            aiohttp.ClientSession(timeout=timeout) as local:
        async with out.ws_connect(cfg["url"] + "/agent/ws", heartbeat=20,
                                  max_msg_size=_AGENT_MAX_MSG) as ws:
            _agent_status.update(state="connected", out=out)
            tasks.add(asyncio.ensure_future(_agent_push(ws)))
            try:
                async for msg in ws:
                    if msg.type != web.WSMsgType.TEXT:
                        break
                    m = json.loads(msg.data)
                    if m.get("t") == "hello":
                        _agent_status["device"] = str(m.get("device", ""))
                        continue
                    t = asyncio.ensure_future(_agent_answer(ws, local, out, cfg["url"], m))
                    tasks.add(t)
                    t.add_done_callback(tasks.discard)
            finally:
                _agent_status["out"] = None
                for t in list(tasks):
                    t.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)


async def _agent_loop():
    """Stay connected to the hub, if this machine has joined one."""
    delay = 1
    while True:
        cfg = _read_json(HUB_FILE, {})
        if not cfg.get("url"):
            _agent_status["state"] = "off"
            return
        began = time.monotonic()
        try:
            await _agent_connect(cfg)
            why = "disconnected"
        except aiohttp.WSServerHandshakeError as e:
            why = "refused: this device was removed from the hub" if e.status == 401 \
                else "refused (%d)" % e.status
        except (aiohttp.ClientError, OSError, asyncio.TimeoutError, ValueError) as e:
            why = "not reachable: %s" % (str(e) or type(e).__name__)
        _agent_status["state"] = why
        delay = 1 if time.monotonic() - began > 60 else min(delay * 2, 30)
        await asyncio.sleep(delay)


def _restart_agent(app):
    old = app["tasks"].pop("agent", None)
    if old:
        old.cancel()
    app["tasks"]["agent"] = asyncio.ensure_future(_agent_loop())


async def handle_hub_join(request):
    """Settings → Hub. An empty box leaves the hub. Local only, like all settings."""
    bad = _reject_cross_origin(request)
    if bad is not None:
        return bad
    if not check_auth(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    text = str((await request.post()).get("join", ""))
    if text.strip():
        cfg = decode_join(text)
        if cfg is None:
            return web.Response(content_type="text/html", text=_settings_html(
                '<div class="settings-msg" style="background:rgba(224,85,85,0.12);'
                'color:#e05555">That is not a webmux join code.</div>'))
        _write_private_json(HUB_FILE, cfg)
    elif HUB_FILE.exists():
        HUB_FILE.unlink()
    _restart_agent(request.app)
    return web.Response(status=303, headers={"Location": "/settings"})


# --- App Setup ---

def _build_app():
    # client_max_size defaults to 2MB in aiohttp — anything bigger (e.g. a
    # screenshot) is rejected with 413 BEFORE the upload handler runs, which the
    # frontend saw as "Upload failed". Raise it to 200MB for file attachments.
    app = web.Application(client_max_size=200 * 1024 * 1024,
                          middlewares=[_remote_gate])
    app.router.add_get("/ws/terminal", terminal_ws)
    app.router.add_get("/api/sessions", api_sessions)
    app.router.add_get("/api/projects", api_projects)
    app.router.add_get("/api/dev-root", api_dev_root)
    app.router.add_get("/api/conversations", api_conversations)
    app.router.add_get("/api/messages", api_messages)
    app.router.add_post("/api/sessions/create", api_create_session)
    app.router.add_post("/api/projects/create", api_create_project)
    app.router.add_post("/api/sessions/close", api_close_session)
    app.router.add_post("/api/sessions/sync", api_sync_session)
    app.router.add_post("/api/send", api_send)
    app.router.add_get("/api/peers", api_peers)
    app.router.add_get("/api/places", api_places)
    app.router.add_post("/api/new", api_new)
    app.router.add_get("/api/progress", api_progress)
    app.router.add_post("/hub/join", handle_hub_join)
    app.router.add_post("/api/upload", api_upload)
    app.router.add_post("/api/sessions/restart-all", api_restart_all)
    app.router.add_get("/api/update/check", api_update_check)
    app.router.add_post("/api/update", api_update)
    app.router.add_get("/api/snapshot", api_snapshot)
    app.router.add_post("/api/snapshot", api_snapshot)
    app.router.add_post("/api/restore", api_restore)
    app.router.add_get("/api/browse", api_browse)
    app.router.add_get("/api/groups", api_groups)
    app.router.add_post("/api/groups", api_groups)
    app.router.add_get("/manifest.webmanifest", handle_manifest)
    for _icon in ("icon-192.png", "icon-512.png", "icon-maskable-512.png",
                  "apple-touch-icon.png"):
        app.router.add_get("/" + _icon, handle_icon)
    app.router.add_get("/ca.crt", handle_ca_cert)
    app.router.add_get("/login", handle_login)
    app.router.add_post("/login", handle_login)
    app.router.add_get("/settings", handle_settings)
    app.router.add_post("/settings", handle_settings)
    app.router.add_get("/mobile-debug", handle_mobile_debug)
    app.router.add_get("/{path:.*}", serve_html)
    app["tasks"] = {}
    app.on_startup.append(_on_startup)
    return app


# How often to re-snapshot the session list. The snapshot must not depend on a
# browser being open, so this runs server-side regardless of clients.
SNAPSHOT_INTERVAL = float(os.environ.get("WEBMUX_SNAPSHOT_INTERVAL", "60"))


async def _snapshot_loop():
    while True:
        try:
            # Never let a snapshot failure kill the loop — the next tick retries.
            await asyncio.get_event_loop().run_in_executor(None, save_snapshot, None)
        except Exception as e:                                  # noqa: BLE001
            # Swallowing this is deliberate (a dead loop loses reboot recovery,
            # which is worse than a missed tick) but swallowing it SILENTLY is not:
            # the whole restore feature could be failing every 60s with nothing to
            # show for it. Report and carry on.
            print("webmux: snapshot failed: %s: %s" % (type(e).__name__, e),
                  file=sys.stderr, flush=True)
        await asyncio.sleep(SNAPSHOT_INTERVAL)


async def _on_startup(app):
    """Restore after a reboot, then keep snapshotting.

    An empty tmux server is the signal that we just booted: webmux is started by
    launchd at login, and if no session exists there is nothing to preserve, so
    replaying the snapshot can only help. If sessions DO exist, restore_snapshot
    no-ops (we didn't reboot — webmux was just restarted).
    """
    if RESTORE_ENABLED:
        try:
            res = await restore_snapshot()
            if res.get("restored"):
                print("webmux — restored %d session(s) after reboot: %s"
                      % (len(res["restored"]), ", ".join(res["restored"])))
        except Exception as e:  # never block startup on a restore problem
            print("webmux — session restore failed: %s" % e)
    app["tasks"]["snapshot"] = asyncio.ensure_future(_snapshot_loop())
    app["tasks"]["mail"] = asyncio.ensure_future(_mail_loop())
    if ARCHIVE_CLOSES:
        app["tasks"]["archive"] = asyncio.ensure_future(_archive_loop())
    if AUTOSYNC:
        app["tasks"]["autosync"] = asyncio.ensure_future(_autosync_loop())
    _restart_agent(app)


def main():
    if sys.argv[1:2] == ["send"]:
        sys.exit(send_command(sys.argv[2:]))
    if sys.argv[1:2] == ["sessions"]:
        sys.exit(sessions_command(sys.argv[2:]))
    if sys.argv[1:2] == ["new"]:
        sys.exit(new_command(sys.argv[2:]))
    # Reap pty children even when the WebSocket teardown never runs (cancelled
    # task, child exiting on its own). Installed before serving so no connection
    # can pre-date it.
    _install_sigchld_reaper()

    # Multiple webmux tabs/devices can attach the same session — let the
    # most recent client drive the window size instead of shrinking to the
    # smallest. Makes attach behave consistently across clients.
    try:
        subprocess.run(["tmux", "set-option", "-g", "window-size", "latest"],
                       capture_output=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        pass
    app = _build_app()
    print(f"webmux — http://localhost:{PORT}")
    if not REMOTE:
        web.run_app(app, host=HOST, port=PORT, print=None)
        return
    asyncio.run(_serve_with_remote(app))


async def _sync_remote_sites(runner, ctx, sites):
    """Bind the remote listener to every allowed-network address that exists now,
    and drop it from any that has gone. Run at start and then every 30 seconds, so
    leaving the home network removes the listener and coming back restores it."""
    wanted = set(remote_bind_addresses())
    if wanted and ensure_managed_cert(sorted(wanted)):
        try:   # new handshakes use the new leaf; open connections are unaffected
            ctx.load_cert_chain(str(CONFIG_DIR / "cert.pem"), str(CONFIG_DIR / "key.pem"))
            print("webmux — remote certificate reissued for " + ", ".join(sorted(wanted)))
        except (OSError, ssl.SSLError) as e:
            print("webmux — could not load the reissued certificate: %s" % e)
    for addr in sorted(wanted - set(sites)):
        site = web.TCPSite(runner, addr, REMOTE_PORT, ssl_context=ctx)
        try:
            await site.start()
        except OSError as e:
            print("webmux — remote listener on %s failed: %s" % (addr, e))
            continue
        sites[addr] = site
        print("webmux — remote https://%s:%d" % (addr, REMOTE_PORT))
    for addr in sorted(set(sites) - wanted):
        await sites.pop(addr).stop()
        print("webmux — remote listener on %s removed (left the allowed network)" % addr)


async def _serve_with_remote(app):
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, HOST, PORT).start()
    problems = remote_problems()
    ctx = None if problems else _get_ssl_context()
    if problems:
        print("webmux — remote is on but not started: " + "; ".join(problems))
    elif ctx is None:
        print("webmux — remote is on but not started: no usable TLS certificate")
    else:
        sites = {}  # type: Dict[str, web.TCPSite]
        while True:
            await _sync_remote_sites(runner, ctx, sites)
            await asyncio.sleep(30)
    await asyncio.Event().wait()



if __name__ == "__main__":
    main()
