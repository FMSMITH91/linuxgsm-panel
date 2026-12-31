"""Part 336 of the unit suite: the SFTP service's fixes from review 6 (services/sftp_*), and two B3 ones.

1. Sign-in counts: a successful password-and-code sign-in gives its address slot back and is never noted against
   the address's day limit (101 good sign-ins leave the address free, for SFTP and the web sign-in); a failed one
   is still noted.
2. The service's process: it starts with an environment cut to what it needs (a variable planted in the panel's
   environment does not reach it; PATH, the panel's own switches and its socket do), and it is not dumpable from its
   start (its /proc files are root's), before the host key reaches it.
3. A Settings save while a start is being prepared stops the service started on the old settings at once.
4. One session uploading and downloading at once over sftp-server's pipes finishes (the send lock used to stall it).
5. Opens: O_EXCL on a name that exists fails, of two exclusive creates of one new name only one succeeds, a write
   without O_CREAT to a missing name is "no such file", and a 255-byte multibyte name uploads; a website's document
   root does not take the game home's protected names, and the name rules still hold there.
6. Folder names: a server named like another's bracketed folder no longer hides that server; a website's folder
   never takes a name a game server's folder has.
7. A started process that never answers the SFTP version is given up after HANDSHAKE_TIMEOUT, and an idle session
   past that time still works.
8. A burst of sign-ins waiting for the sign-in pool no longer holds the reader: a file request is answered meanwhile.
9. A signed-in connection that ends with an error drops its address's unsigned-in count once, not twice.
10. B3: a warning whose reason is only spaces is told it needs a reason; one server's failed alert does not stop the
    sweep of the others.

HOW IT RUNS. The broker's answers through sftp_broker.handle and serve on part12's app; the service process through
sftp_broker.run_once (a stand-in child, or the real `python -m panel.services.sftp_server` on 127.0.0.1); the file
layer against this machine's own sftp-server in a plain child Python (tests/unit/sftp_child336.py: under eventlet a
stalled pipe write would hang the suite instead of failing a check). Run as root, the /proc ownership check is
skipped by name (root's own process files are root's anyway).
"""
import base64 as _b64_336
import io as _io336
import json as _json336
import os
import socket as _socket336
import subprocess as _sp336  # nosec B404 - a child Python running this repository's own helper file
import sys as _sys336
import tempfile as _tf336
import threading as _th336
import time as _time336
import types as _types336

import paramiko as _pm336
from cryptography.hazmat.primitives import serialization as _ser336
from cryptography.hazmat.primitives.asymmetric import ed25519 as _ed336

from unit import REPO_ROOT as _ROOT336
from unit.part01 import check, eq, skip
from unit.part12 import P9_ADMIN, P9_HOST, _p9, _p9_client, _p9_delete_server, _p9_new_server, _p9_patch
from unit.part12 import _p9_patch_sm, _p9_restore_all
import app as _app336
from panel.db.models import User as _User336, db as _db336
from panel.routes import _shared as _sh336, addons as _ra336, addons_b3_actions as _act336
from panel.security import account_guard as _ag336, auth as _auth336
from panel.services import b3_events as _ev336, notifications as _nt336, sftp_backend as _bk336
from panel.services import sftp_broker as _br336, sftp_common as _sc336, sftp_server as _ss336
from panel.services import websites_access as _wa336

_TMP336 = _tf336.mkdtemp(prefix="p336-")
_NS336 = _types336.SimpleNamespace
_IP336 = "198.51.100.36"
_PWSWITCH336 = "password"          # the service settings' password sign-in switch (a yes/no, not a secret)
_HAVE_SERVER336 = _bk336.local_sftp_server() is not None


def _wait336(cond, seconds):
    """Wait up to `seconds` for `cond()`; whether it held. Not join(timeout): eventlet's raises its Timeout instead."""
    deadline = _time336.monotonic() + seconds
    while not cond():
        if _time336.monotonic() > deadline:
            return False
        _time336.sleep(0.05)
    return True


def _ended336(thread, seconds):
    """Wait up to `seconds` for `thread` to end; whether it did."""
    return _wait336(lambda: not thread.is_alive(), seconds)


def _child336(case, seconds):
    """Run tests/unit/sftp_child336.py `case` in a plain child Python -> its JSON result, or {"error": why}."""
    scratch = _tf336.mkdtemp(prefix="p336-%s-" % case, dir=_TMP336)
    helper = os.path.join(str(_ROOT336), "tests", "unit", "sftp_child336.py")
    try:
        argv = [_sys336.executable, "-I", "-W", "ignore", helper, case, scratch]
        p = _sp336.run(argv, capture_output=True, text=True, timeout=seconds, cwd=str(_ROOT336))  # nosec B603
    except _sp336.TimeoutExpired:
        return {"error": "the child did not end in %d s" % seconds}
    lines = [ln for ln in p.stdout.splitlines() if ln.startswith("{")]
    if not lines:
        return {"error": "rc %s: %s" % (p.returncode, p.stderr[-400:])}
    return _json336.loads(lines[-1])


# ════════════════════════════════════════════════════════════════════════════════════════════════
# 1. Sign-in counts
# ════════════════════════════════════════════════════════════════════════════════════════════════
def _day_count336(ip):
    with _ag336._LOCK:
        return len(_ag336._FAILS.get("ip:%s" % _auth336.throttle_key(ip), ()))


def _forget_ip336(ip):
    with _app336._LOGIN_FAILS_LOCK:
        _app336._LOGIN_FAILS.pop(_auth336.throttle_key(ip), None)
    _ag336.reset_throttle()


def _sign_ins336():
    with _p9.app_context():
        user = _User336(username="p336_kbd", password_hash=_auth336.hash_password("p336-Pass" + "word-long-1"),
                        is_active=True)
        _db336.session.add(user)
        _db336.session.commit()
        uid = user.id
    spawn = {_PWSWITCH336: True}
    req = {"op": "auth_kbd", "ip": _IP336, "username": "p336_kbd", "code": "000000"}
    _forget_ip336(_IP336)
    try:
        # The password and code are right: _kbd_refusal answers None, as it does for a real sign-in. What is
        # counted around it is what this checks.
        _p9_patch(_br336, "_kbd_refusal", lambda user, r: None)
        oks = [_br336.handle(_p9, dict(req), spawn).get("ok") for _ in range(101)]
        conn = _br336.handle(_p9, {"op": "conn", "ip": _IP336}, spawn).get("ok")
        eq("sftp sign-in: 101 successful password-and-code sign-ins from one address in a day all sign in, the "
           "address may still connect, and none is noted against its day limit (each used to be, and never given "
           "back, so the 101st, and every SFTP and web sign-in from that address, was refused)",
           (oks.count(True), conn, _day_count336(_IP336), _ag336.ip_day_blocked(_auth336.throttle_key(_IP336),
                                                                                _time336.time())),
           (101, True, 0, False))
        _p9_restore_all()
        _forget_ip336(_IP336)      # the control starts from a clean address, whatever the check above left
        wrong = dict(req)
        wrong[_PWSWITCH336] = "wrong-p336"     # a wrong test password, never a real one
        bad = _br336.handle(_p9, wrong, spawn).get("ok")
        with _app336._LOGIN_FAILS_LOCK:
            five = len(_app336._LOGIN_FAILS.get(_auth336.throttle_key(_IP336), ()))
        eq("sftp sign-in: ...a wrong password is still refused and noted once against the day limit, and keeps its "
           "5-minute slot (control)", (bad, _day_count336(_IP336), five), (False, 1, 1))
    finally:
        _p9_restore_all()
        _forget_ip336(_IP336)
        with _p9.app_context():
            u = _db336.session.get(_User336, uid)
            if u is not None:
                _db336.session.delete(u)
                _db336.session.commit()


# ════════════════════════════════════════════════════════════════════════════════════════════════
# 2. The service's process
# ════════════════════════════════════════════════════════════════════════════════════════════════
def _run_once336(spawn, argv=None):
    """run_once in a thread of its own -> (the thread, its results list)."""
    out = []
    t = _th336.Thread(target=lambda: out.append(_br336.run_once(_p9, dict(spawn), argv)), name="p336-run-once",
                      daemon=True)
    t.start()
    return t, out


def _end_run336(t):
    if t.is_alive():
        _br336._stop_child()
        _wait336(lambda: not t.is_alive(), 15)
    _br336._WAKE.clear()
    _br336._set_status("off")


def _env336():
    out = os.path.join(_TMP336, "env.json")
    code = "import json, os, sys; json.dump(sorted(os.environ), open(sys.argv[1], 'w'))"
    saved = {k: os.environ.get(k) for k in ("P336_PLANTED_VALUE", "LGSM_PANEL_P336_SWITCH")}
    os.environ["P336_PLANTED_VALUE"] = "p336-planted"
    os.environ["LGSM_PANEL_P336_SWITCH"] = "1"
    try:
        t, _ = _run_once336({"ok": True, "binds": ["127.0.0.1"], "choice": "loopback"},
                            [_sys336.executable, "-c", code, out])
        _wait336(lambda: not t.is_alive(), 30)
        _end_run336(t)
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    try:
        with open(out, encoding="utf-8") as fh:
            names = set(_json336.load(fh))
    except (OSError, ValueError):
        names = set()
    eq("sftp service: started with the environment cut to what it needs: a variable planted in the panel's "
       "environment does not reach it; PATH, the panel's own LGSM_PANEL_ switches and its socket's number do",
       ("P336_PLANTED_VALUE" in names, "PATH" in names, "LGSM_PANEL_P336_SWITCH" in names, _sc336.IPC_FD_ENV in names),
       (False, True, True, True))


def _free_port336():
    s = _socket336.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _not_dumpable336():
    if os.geteuid() == 0:
        skip("sftp service: not dumpable from its start (its /proc files are root's)",
             "run as root: root's own process files are root's whatever the flag")
        return
    _p9_patch(_br336, "f2b_follow", lambda app: None)
    spawn = {"ok": True, "binds": ["127.0.0.1"], "port": _free_port336(), "cap_mb": 1, "idle_min": 15,
             "absolute_h": 8, "absolute_grace_min": 60, "host_key": _sc336.new_host_key_text(), "choice": "loopback"}
    t, _ = _run_once336(spawn)
    try:
        up = _wait336(lambda: _br336.status()["state"] == "running", 30)
        proc = _br336._STATE.get("proc")
        owner = os.stat("/proc/%d/environ" % proc.pid).st_uid if up and proc is not None else None
    finally:
        _end_run336(t)
        _p9_restore_all()
    eq("sftp service: running, its /proc files are root's: it marked itself not dumpable at its start, before the "
       "panel's first answer brought the host key (no core file holds that key; no process of the account can "
       "ptrace it or read its memory)", (up, owner), (True, 0))


# ════════════════════════════════════════════════════════════════════════════════════════════════
# 3. A Settings save while a start is prepared
# ════════════════════════════════════════════════════════════════════════════════════════════════
def _loop336(save_while_preparing):
    """sftp_broker.loop_once with a stand-in service -> (the thread, whether it was still running after 1 s)."""
    reader = [_sys336.executable, "-c", "import sys; sys.stdin.read()"]
    spawn = {"ok": True, "binds": ["127.0.0.1"], "choice": "loopback"}
    run_once = _br336.run_once

    def config(_app):
        if save_while_preparing:
            _br336.restart()        # a Settings save after the loop read the settings, before the process exists
        return dict(spawn), None
    _p9_patch(_br336, "spawn_config", config)
    _p9_patch(_br336, "run_once", lambda app, sp, argv=None, since=None: run_once(app, sp, reader, since))
    t = _th336.Thread(target=_br336.loop_once, args=(_p9,), name="p336-loop-once", daemon=True)
    t.start()
    _time336.sleep(1.0)
    return t, t.is_alive() and _br336._STATE.get("proc") is not None


def _restart_race336():
    try:
        t, kept = _loop336(False)
        _br336.restart()            # ends the control's run: its process stopped, the loop not waiting
        ended = _wait336(lambda: not t.is_alive(), 15)
        t, still = _loop336(True)
        stopped = _wait336(lambda: not t.is_alive(), 5)
        _br336.restart()
        _wait336(lambda: not t.is_alive(), 15)
    finally:
        _p9_restore_all()
        _br336._WAKE.clear()
        _br336._set_status("off")
    check("sftp service: a start with no Settings change keeps its process running, and a later save stops it "
          "(control)", kept and ended)
    check("sftp service: a Settings save while a start was being prepared stops the process started on the old "
          "settings at once, so the loop starts again with the saved ones (it used to run on the old port, or with "
          "password sign-in or the whole service turned off, until it crashed)", stopped, repr(still))


# ════════════════════════════════════════════════════════════════════════════════════════════════
# 4, 5, 7. The file layer against this machine's sftp-server, in a plain child Python
# ════════════════════════════════════════════════════════════════════════════════════════════════
def _pipes336():
    got = _child336("pipes", 90)
    eq("sftp backend: one session uploading a file while it downloads another (a window of writes and read-ahead "
       "in flight at once) finishes; the send lock was held across a blocking pipe write and stalled it for good",
       (got.get("done"), got.get("errors"), got.get("size")), (True, [], 32 * 1024 * 1024))


def _handshake336():
    got = _child336("handshake", 90)
    check("sftp backend: a started process that never answers the SFTP version is given up after HANDSHAKE_TIMEOUT "
          "(it held the request's thread and the process until the child ended on its own)",
          got.get("error") == "TimeoutError" and isinstance(got.get("seconds"), (int, float)) and got["seconds"] < 15,
          repr(got))
    eq("sftp backend: ...and a real sftp-server left idle past that timeout still answers (control)",
       got.get("idle_ok"), True)


_FILES336 = {}


def _files_result336():
    """The child's "files" case, run once for the checks that read it."""
    if not _FILES336:
        _FILES336.update(_child336("files", 90))
    return _FILES336


def _excl336():
    got = _files_result336()
    exists = "refused: A file of that name already exists."
    eq("sftp opens: O_EXCL on a name that exists fails and leaves the file (it was replaced), with O_TRUNC too",
       (got.get("excl on an existing name"), got.get("excl and trunc on an existing name")),
       ([exists, "old"], [exists, "old"]))
    eq("sftp opens: a write without O_CREAT to a name that does not exist is 'no such file', nothing made",
       got.get("no creat on a missing name"), ["refused: No such file", False])
    eq("sftp opens: of two exclusive creates of one new name only the first in place succeeds; the other is told "
       "the name exists and replaces nothing (both used to succeed, the last close winning)",
       got.get("two exclusive creates"), ["ok", "close: A file of that name already exists.", "first"])
    eq("sftp opens: O_TRUNC still replaces an existing file and O_CREAT still makes a new one (controls)",
       (got.get("control: trunc replaces an existing file"), got.get("control: creat makes a new file")),
       (["ok", "new"], ["ok", "fresh"]))


def _long_name336():
    got = _files_result336()
    eq("sftp opens: a 255-byte name of multibyte characters uploads (its staged name was cut at 200 characters, "
       "up to 800 bytes, and the upload failed as too long)", got.get("a 255-byte multibyte name"), ["ok", "long"])


def _site336():
    got = _files_result336()
    ok_all = {"mkdir lgsm": "ok", "write log": "ok", "write .bashrc": "ok", "rename old to serverfiles": "ok",
              "a control character": "refused"}
    eq("sftp website: a document root's own log, lgsm, serverfiles and dot-files can be made, written and renamed "
       "(the game home's protected names were applied there); the name rules still hold", got.get("site"), ok_all)
    eq("sftp website: ...and in a game home the same names are still refused (control)", got.get("game"),
       {k: "refused" for k in ok_all})


# ════════════════════════════════════════════════════════════════════════════════════════════════
# 6. Folder names
# ════════════════════════════════════════════════════════════════════════════════════════════════
def _folders336():
    ids = []
    try:
        ids.append(_p9_new_server(P9_HOST, "p336a", "p336", 29361, name="p336 dup"))
        ids.append(_p9_new_server(P9_HOST, "p336b", "p336", 29362, name="p336 dup"))
        ids.append(_p9_new_server(P9_HOST, "p336c", "p336", 29363, name="p336 dup [%d]" % ids[0]))
        ids.append(_p9_new_server(P9_HOST, "p336d", "p336", 29364, name="p336 solo"))
        with _p9.app_context():
            folders = _br336.editable(_db336.session.get(_User336, P9_ADMIN))
            mine = {name: gs.id for name, gs in folders.items() if gs.id in ids}
    finally:
        for sid in ids:
            _p9_delete_server(sid)
    eq("sftp folders: servers 1 and 2 named alike and server 3 named like server 1's bracketed folder each get a "
       "folder of their own (server 1's was overwritten by server 3's, and server 1 vanished from SFTP)",
       sorted(mine.values()), sorted(ids))
    eq("sftp folders: ...a server whose name is its own keeps it as its folder (control)",
       (mine.get("p336 solo"), mine.get("p336 dup [%d]" % ids[0])), (ids[3], ids[2]))
    _p9_patch(_wa336, "visible_sites", lambda user, perm: _NS336(all=lambda: [_NS336(name="p336site", id=7)]))
    try:
        sites = _br336.site_folders(None, {"p336site": 1, "p336site (website 7)": 2})
    finally:
        _p9_restore_all()
    eq("sftp folders: a website's folder never takes a name a game server's folder has, its ' (website 7)' form "
       "included", sorted(sites), ["p336site (website 7) (website 7)"])


# ════════════════════════════════════════════════════════════════════════════════════════════════
# 8. The sign-in pool and the reader
# ════════════════════════════════════════════════════════════════════════════════════════════════
def _pool336():
    ours, theirs = _socket336.socketpair()
    theirs.settimeout(5)
    release = _th336.Event()

    def slow(_app, _req, _spawn):
        release.wait(10)
        return {"ok": True}
    _p9_patch(_br336, "SIGN_IN_SLOTS", 1)
    _p9_patch(_br336, "_HANDLERS", dict(_br336._HANDLERS, conn=slow, quick336=lambda _a, _r, _s: {"ok": True}))
    runner = _th336.Thread(target=_br336.serve, args=(_p9, ours, {}), daemon=True)
    runner.start()
    rf = theirs.makefile("rb")
    got = []
    try:
        for rid, op in ((1, "conn"), (2, "conn"), (3, "quick336")):
            theirs.sendall(('{"op": "%s", "id": %d}\n' % (op, rid)).encode())
        got.append(_json336.loads(rf.readline() or b"{}").get("id"))
        release.set()
        got.append(sorted(_json336.loads(rf.readline() or b"{}").get("id") for _ in range(2)))
    except OSError as exc:
        got.append(type(exc).__name__)
    finally:
        release.set()
        rf.close()
        theirs.close()
        _ended336(runner, 5)
        ours.close()
        _p9_restore_all()
    eq("sftp panel: with every sign-in slot taken and another sign-in waiting, a file request is answered at once, "
       "then both sign-ins (the reader used to wait for the sign-in slot, holding every signed-in user's request)",
       got, [3, [1, 2]])


# ════════════════════════════════════════════════════════════════════════════════════════════════
# 9. The unsigned-in count
# ════════════════════════════════════════════════════════════════════════════════════════════════
def _key336():
    pem = _ed336.Ed25519PrivateKey.generate().private_bytes(
        _ser336.Encoding.PEM, _ser336.PrivateFormat.OpenSSH, _ser336.NoEncryption()).decode()
    return _pm336.Ed25519Key.from_private_key(_io336.StringIO(pem))


class _Panel336:
    """The panel as the service sees it: every key is accepted, every other question answered yes."""

    def ask(self, req, timeout=60):
        """One request, answered."""
        if req["op"] == "auth_key":
            return {"ok": True, "uid": 1, "epoch": 0, "name": "u336", "fp": "SHA256:k336"}
        return {"ok": True}


def _service336():
    svc = object.__new__(_ss336.Service)
    svc.panel, svc.cfg, svc.host_key = _Panel336(), {_PWSWITCH336: False}, _key336()
    svc._lock, svc._conns, svc._unauth, svc._db_app = _th336.Lock(), 1, {"192.0.2.36": 1}, None
    return svc


def _one_connection336(sign_in):
    """One connection from an address with another unsigned-in one open -> (unsigned-in count, connections) after."""
    svc = _service336()

    def boom(_conn):
        raise RuntimeError("p336: an error in the signed-in loop")
    _p9_patch(_ss336, "IDLE_POLL", 0.05)
    _p9_patch(svc, "_close_reason", boom)
    ours, theirs = _socket336.socketpair()
    runner = _th336.Thread(target=svc._serve, args=(ours, "192.0.2.36"), daemon=True)
    runner.start()
    t = _pm336.Transport(theirs)
    try:
        t.connect()
        if sign_in:
            t.auth_publickey("u336", _key336())
            _time336.sleep(0.5)      # connected while the service's signed-in loop runs (and fails)
    except (_pm336.SSHException, OSError):
        # A sign-in the stand-in panel turned down, or a connection the service closed: the counts after
        # it are what is checked, not how the client saw its end.
        pass
    finally:
        t.close()
        _ended336(runner, 15)
        theirs.close()
        _p9_restore_all()
    return svc._unauth.get("192.0.2.36", 0), svc._conns


def _unauth336():
    eq("sftp service: a connection that never signs in gives its address's unsigned-in count back once (control)",
       _one_connection336(False), (1, 1))
    eq("sftp service: a signed-in connection that ends with an error drops its address's unsigned-in count once; it "
       "was dropped again at the end, undercounting the address's other connections", _one_connection336(True), (1, 1))


# ════════════════════════════════════════════════════════════════════════════════════════════════
# 10. B3
# ════════════════════════════════════════════════════════════════════════════════════════════════
def _warn_reason336():
    sid = _p9_new_server(P9_HOST, "cod2p336", "cod2", 29365, name="p336-cod2")
    _p9_patch(_ra336, "game_account_write_refusal", lambda *a, **k: None)
    _p9_patch(_act336, "step_up_needed", lambda: False)
    got = []
    try:
        for body in ({"reason": "   "}, {}, {"reason": "x" * 101}):
            r = _p9_client(P9_ADMIN).post("/api/server/%d/addons/b3/players/12/warn" % sid, json=body,
                                          headers={"Accept": "application/json"})
            got.append((r.status_code, (r.get_json(silent=True) or {}).get("error")))
    finally:
        _p9_restore_all()
        _p9_delete_server(sid)
    eq("b3 warn: a reason of only spaces is told a warning needs a reason (it was told the reason is too long); no "
       "reason too, and a reason too long is still told so (control)", got,
       [(400, _act336.S_NEED_REASON), (400, _act336.S_NEED_REASON), (400, _act336.S_BAD_REASON)])


def _sweep336():
    line = _json336.dumps({"schema": 1, "event": "kick", "target": {"name": "p336", "id": 3}})
    out = "st=336 100\nnew.b64=%s\n" % _b64_336.b64encode((line + "\n").encode()).decode()
    servers = [_NS336(id=-3361, name="p336 one", remote=None, short_name="p336a"),
               _NS336(id=-3362, name="p336 two", remote=None, short_name="p336b")]
    told = []

    def notify(event, title, body, server=None):
        told.append(server.id)
        if server.id == -3361:
            raise RuntimeError("p336: this server's alert channel failed")
    _p9_patch(_sh336, "game_account_write_refusal", lambda *a, **k: None)
    _p9_patch_sm("shell_as_game_user", lambda *a, **k: (out, "", 0))
    _p9_patch(_nt336, "notify", notify)
    _p9_patch(_nt336, "alerts_muted", lambda gs: False)
    for gs in servers:
        with _ev336._LOCK:
            _ev336._STATE[gs.id] = ("336", 0)
    try:
        _ev336.sweep(servers)
        raised = None
    except Exception as exc:  # noqa: BLE001 - the raise is the result
        raised = type(exc).__name__
    finally:
        _p9_restore_all()
        for gs in servers:
            _ev336.forget(gs.id)
    eq("b3 alerts: one server's alert failing does not end the sweep: the next server is still read and alerted",
       (raised, told), (None, [-3361, -3362]))



def _with_server336(fn):
    """Run `fn` when this machine has sftp-server; otherwise say, by name, that it did not run."""
    if _HAVE_SERVER336:
        fn()
    else:
        skip("sftp: %s against this machine's sftp-server" % fn.__name__, "no sftp-server (OpenSSH) here")


_sign_ins336()
_env336()
_not_dumpable336()
_restart_race336()
_with_server336(_handshake336)
_with_server336(_pipes336)
_with_server336(_excl336)
_folders336()
_pool336()
_with_server336(_site336)
_with_server336(_long_name336)
_unauth336()
_warn_reason336()
_sweep336()
