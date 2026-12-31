"""Part 359 of the unit suite: panel backups and restores, a start on a lost config, sign-ins, alerts, downloads.

1. A panel restore ends every login, keeps revoked what this panel revoked since the backup, and on a per-user
   install puts all of the backup's files in place or none (the real script runs, over a scratch folder).
2. An archive being packed is no backup yet, one cut off is cleared away, and an uploaded one is read off the hub.
3. A start on a config.json that does not read requires 2FA of staff and does not listen on every address.
4. Ownership and a Telegram link code do not outlive the session that asked.
5. Outside reads end at a deadline that a slow sender cannot stretch, and an answer that is not HTTP is a failure.
6. Alerts: "server is empty" only from a server that answered; a host that dies right after its reboot; no channel
   cuts a folded message.
7. The debug report hides a URL's host whatever its ending; a website customer reads no tag of a server they cannot open.

HOW IT RUNS. On part12's Flask app and database with its transport tripwire armed; every send, lookup and download is a
stand-in, and the restore script finds stand-ins for systemctl and sleep first on its PATH.
"""
import http.client as _hc359
import io as _io359
import os
import pathlib as _pl359
import shutil as _sh359
import socket as _sock359
import sqlite3 as _sq359
import tarfile as _tar359
import tempfile as _tf359
import time as _time359
import urllib.error
import urllib.parse
import urllib.request as _ur359
from types import SimpleNamespace as _NS359

import flask as _flask359
import flask_login as _fl359

from unit.part01 import check, eq
from unit.part12 import (P9_HOST, _P9_CFG_PATH, _P9_TRIPPED, _p9, _p9_app, _p9_arm, _p9_cfg_put, _p9_client,
                         _p9_delete_server, _p9_json, _p9_new_server, _p9_patch, _p9_real_threading, _p9_restore_all)
from panel.core import breached_passwords as _bp359, config as _cfg359, http_read as _hr359, outside_services as _out359
from panel.core.panel_state import _monitor_state as _ms359, _reboot_awaiting as _ra359
from panel.db.models import (GameServer as _GS359, Group as _G359, ServerTag as _T359, User as _U359, db as _db359)
from panel.ops import backup as _bk359, system_ops as _so359, tailscale_integration as _ts359
from panel.ops.debug_report import _base as _base359, privacy as _pv359
from panel.routes import account_security as _as359, owner_transfer as _ot359
from panel.security import account_guard as _ag359, auth as _auth359
from panel.services import (addons_bluemap as _bm359, game_icons as _gi359, host_reboot as _reb359, lgsm_data as _ld359,
                            lgsm_releases as _lr359, monitoring as _mon359, notifications as _nt359, push_alerts as _pa359,
                            steam_workshop as _sw359, telegram_link as _tl359, websites_allow_url as _au359)

_trips359 = len(_P9_TRIPPED)
_ROWS359 = []                   # (model, id) of every row made here
_BOT359 = "123456:" + "TESTONLY" * 3        # a bot token of Telegram's shape (no real bot)
_PASS359 = "Harbour-Lantern-3391-moss"      # the fixtures' password (no real credential)


def _add359(row):
    _db359.session.add(row)
    _db359.session.commit()
    _ROWS359.append((type(row), row.id))
    return row.id


def _user359(name, groups=(), **kw):
    kw.setdefault("password_hash", "x")
    with _p9.app_context():
        kw["groups"] = [_db359.session.get(_G359, g) for g in groups]
        return _add359(_U359(username=name, display_name=name, is_active=True, **kw))


# ── 1. restoring a panel backup ──────────────────────────────────────────────────────────────────
class _Install359:
    """A per-user panel's own files in a scratch folder, with ops/backup pointed at them."""

    def __init__(self):
        self.root = _pl359.Path(_tf359.mkdtemp(prefix="p359-"))
        self.live = self.root / "d"
        self.bin = self.root / "bin"
        (self.live / "backups").mkdir(parents=True)
        self.bin.mkdir()
        for name in ("systemctl", "sleep"):
            self.shim(name, "exit 0")
        self.db = self.live / "panel.db"
        for name in ("config.json", "secret_key", "cred_key"):
            (self.live / name).write_text("old " + name)
        self.sql("CREATE TABLE user (id INTEGER PRIMARY KEY, api_token TEXT, auth_epoch INTEGER)",
                 "CREATE TABLE user_session (id INTEGER PRIMARY KEY, user_id INTEGER, sid TEXT)",
                 "CREATE TABLE sftp_key (id INTEGER PRIMARY KEY, user_id INTEGER, fingerprint TEXT)",
                 "INSERT INTO user VALUES (1, 'tok-one', 2), (2, 'tok-two', 0)",
                 "INSERT INTO user_session VALUES (1, 1, 'sid-one')",
                 "INSERT INTO sftp_key VALUES (1, 1, 'fp-one'), (2, 2, 'fp-two')")
        for name, value in (("DATA_DIR", self.live), ("BACKUP_DIR", self.live / "backups"), ("DB_PATH", self.db),
                            ("CONFIG_FILE", self.live / "config.json"), ("SECRET_FILE", self.live / "secret_key"),
                            ("CRED_KEY_FILE", self.live / "cred_key"), ("_helper_present", lambda: False),
                            ("get_passphrase", lambda: ""),
                            ("_service_restart_launcher", lambda script: ["/bin/bash", script])):
            _p9_patch(_bk359, name, value)
        _p9_patch(_so359, "_update_in_progress", lambda: False)
        _p9_patch(_so359, "_r30a_repair_starting", lambda: False)
        _p9_patch(_bk359, "os", _Env359(str(self.bin) + os.pathsep + os.environ.get("PATH", "")))

    def shim(self, name, body):
        """A stand-in command, first on the restore script's PATH."""
        path = self.bin / name
        path.write_text("#!/bin/bash\n%s\n" % body)
        path.chmod(0o700)

    def sql(self, *statements):
        con = _sq359.connect(str(self.db))
        try:
            for one in statements:
                con.execute(one)
            con.commit()
        finally:
            con.close()

    def rows(self):
        """(tokens, epochs, logins, SFTP keys) in the live database."""
        con = _sq359.connect(str(self.db))
        try:
            return ([r[0] for r in con.execute("SELECT api_token FROM user ORDER BY id")],
                    [r[0] for r in con.execute("SELECT auth_epoch FROM user ORDER BY id")],
                    con.execute("SELECT COUNT(*) FROM user_session").fetchone()[0],
                    [r[0] for r in con.execute("SELECT fingerprint FROM sftp_key ORDER BY id")])
        finally:
            con.close()

    def files(self):
        return {p.name: p.read_bytes() for p in self.live.iterdir()
                if p.is_file() and p.name not in ("restore.sh", "panel.db-shm")}


class _Env359:
    """The os module with the stand-ins' PATH in its environ, for ops/backup alone."""

    def __init__(self, path):
        self.environ = dict(os.environ, PATH=path)

    def __getattr__(self, name):
        return getattr(os, name)


def _restore_signins359():
    box = _Install359()
    try:
        _ok, name = _bk359.create_backup("manual")
        # The account is taken back after the backup: its logins, token and key are gone, the epoch is past them.
        box.sql("UPDATE user SET api_token = NULL, auth_epoch = 7 WHERE id = 1", "DELETE FROM user_session",
                "DELETE FROM sftp_key WHERE user_id = 1")
        ok, said = _bk359.restore_backup(name)
        tokens, epochs, logins, keys = box.rows()
        eq("panel restore: a login ended since the backup stays ended (no login's row, every epoch past both databases')",
           (ok, logins, min(epochs) > 7), (True, 0, True))
        eq("panel restore: an API token and an SFTP key revoked since the backup stay revoked; the others still work",
           (tokens, keys), ([None, "tok-two"], ["fp-two"]))
        check("panel restore: the message says everyone signs in again and that passwords are the backup's",
              "sign in again" in str(said) and "passwords" in str(said) and str(name) in str(said), str(said))
        (box.live / "secret_key").write_text("another panel's")
        box.sql("UPDATE user SET api_token = NULL", "DELETE FROM sftp_key")
        ok = _bk359.restore_backup(name)[0]
        tokens, _epochs, logins, keys = box.rows()
        eq("panel restore: on another panel the backup's API tokens and SFTP keys come with it, its logins do not",
           (ok, tokens, logins, keys), (True, ["tok-one", "tok-two"], 0, ["fp-one", "fp-two"]))
    finally:
        _sh359.rmtree(box.root, ignore_errors=True)


def _restore_whole359():
    box = _Install359()
    try:
        _ok, name = _bk359.create_backup("manual")
        for n in ("config.json", "cred_key"):
            (box.live / n).write_text("newer " + n)
        box.sql("UPDATE user SET auth_epoch = 5")
        (box.live / "panel.db-wal").write_bytes(b"the live database's latest commits")
        before = box.files()
        for tool in ("mv", "cp"):       # the last file's copy or rename fails; each other runs
            box.shim(tool, 'case "$*" in *.restore-stage/cred_key*) %sexit 1;; esac\n'
                           'exec %s "$@"' % ('echo cut > "${@: -1}"; ' if tool == "cp" else "", _sh359.which(tool)))
        ok = _bk359.restore_backup(name, skip_safety_backup=True)[0]
        after = box.files()
        after["cred_key"] = before["cred_key"] if after.get("cred_key") == before["cred_key"] else "changed"
        eq("panel restore, per-user install: when one file cannot be put in place, every live file is as it was, the "
           "database's -wal included", (ok, sorted(k for k in {*before, *after} if before.get(k) != after.get(k))), (True, []))
        for tool in ("mv", "cp"):
            (box.bin / tool).unlink()
        _bk359.restore_backup(name, skip_safety_backup=True)
        after = box.files()
        eq("panel restore, per-user install: otherwise all of them are the backup's, the old -wal is gone and nothing is "
           "left over", (after.get("config.json"), after.get("cred_key"), sorted(after), (box.live / ".restore-stage").exists()),
           (b"old config.json", b"old cred_key", ["config.json", "cred_key", "panel.db", "secret_key"], False))
    finally:
        _sh359.rmtree(box.root, ignore_errors=True)


# ── 2. making and uploading an archive ───────────────────────────────────────────────────────────
def _packing359():
    box = _Install359()
    seen = []
    real = _bk359._pack_archive

    def _pack(tmp, dest, passphrase):
        _pl359.Path(dest).write_bytes(b"half an archive")
        seen.append((_bk359.list_backups(), [p.stat().st_size for p in box.live.glob("backups/panel-backup-*")]))
        real(tmp, dest, passphrase)
    try:
        _p9_patch(_bk359, "_pack_archive", _pack)
        ok, name = _bk359.create_backup("daily")
        eq("panel backup: an archive still being packed is not listed, and its name holds nothing until it is whole",
           (ok, seen, [b["name"] for b in _bk359.list_backups()]), (True, [([], [0])], [name]))
        eq("panel backup: with today's backup there, no other is taken (control)", _bk359.daily_backup_tick(), False)
        folder = box.live / "backups"
        (folder / name).write_bytes(b"")                # as a kill while packing leaves it
        (folder / (".packing-%s.part" % name)).write_bytes(b"half")
        old = _time359.time() - 7 * 3600
        for p in folder.iterdir():
            os.utime(p, (old, old))
        fresh = folder / ".packing-now.part"
        fresh.write_bytes(b"half")
        took = _bk359.daily_backup_tick()
        left = sorted(p.name for p in folder.iterdir())
        eq("panel backup: one cut off while packing does not count as today's: another is taken, what it left is "
           "cleared away, and one being packed now is not touched", (took, len(left), left[0], [b["size"] > 0 for b in _bk359.list_backups()]),
           (True, 2, fresh.name, [True]))
    finally:
        _sh359.rmtree(box.root, ignore_errors=True)


def _upload359():
    box = _Install359()
    hops = []

    def _off(fn, *args):
        hops.append(fn.__name__)
        return fn(*args)

    def _send(body):
        uid = os.urandom(16).hex()
        _bk359.upload_begin(uid, len(body))
        _bk359.upload_append(uid, 0, body)
        return _bk359.upload_finish(uid, len(body))
    try:
        _ok, name = _bk359.create_backup("manual")
        _p9_patch(_auth359, "run_off_hub", _off)
        ok, listed = _send((box.live / "backups" / name).read_bytes())
        reads = ["_upload_bomb_refusal", "_archive_members_refusal", "_copy_archive_db"]
        eq("panel backup upload: every read that unpacks the archive is handed to a worker thread, and a good one is kept",
           (ok, [h for h in hops if h in reads]), (True, reads))
        del hops[:]
        restored = _bk359.restore_backup(listed, skip_safety_backup=True)[0]
        eq("panel restore: ...and so are a restore's, its unpacking included",
           (restored, [h for h in hops if h in [*reads, "_stage_archive"]]), (True, [*reads, "_stage_archive"]))
        _p9_patch(_bk359, "_UPLOAD_SLACK", 0)
        out = _io359.BytesIO()
        with _tar359.open(fileobj=out, mode="w:gz") as tar:
            info = _tar359.TarInfo("panel.db")
            info.size = 4_100_000
            tar.addfile(info, _io359.BytesIO(os.urandom(100_000) + bytes(4_000_000)))
        ok, why = _send(out.getvalue())
        check("panel backup upload: an archive that says it unpacks to 40 times its size is refused by its header",
              not ok and "unpacks to far more" in str(why), str(why))
    finally:
        _sh359.rmtree(box.root, ignore_errors=True)


# ── 3. a start on a config.json that does not read ───────────────────────────────────────────────
def _boot359(raw):
    """What a start on config.json's bytes `raw` puts in force: REQUIRE_2FA."""
    _p9_cfg_put(raw)
    app = _flask359.Flask("p359")
    _fl359.LoginManager(app)
    _as359.register(app)
    return app.config["REQUIRE_2FA"]


def _lost_config359():
    was = _P9_CFG_PATH.read_bytes() if _P9_CFG_PATH.exists() else None
    held, binds = _p9.config.get("REQUIRE_2FA"), dict(_p9_app._RESOLVED_BIND)
    uid = _user359("p359-staff", is_superadmin=True)
    with_2fa = _user359("p359-staff-2fa", is_superadmin=True, totp_enabled=True)
    suggested = ["0.0.0.0"]  # nosec B104 - a stand-in's answer, nothing binds it
    _p9_patch(_ts359, "suggest_best_bind", lambda *a, **k: {"bind_host": suggested[0]})
    _p9_patch(_nt359, "notify", lambda *a, **k: None)

    def _page(who=uid):
        r = _p9_client(who).get("/account")
        return r.status_code, "/2fa" in (r.headers.get("Location") or "")

    def _bind(answer):
        _p9_app._RESOLVED_BIND.clear()
        suggested[0] = answer
        return _p9_app._resolved_bind(_cfg359.load_config())
    try:
        eq("start: a config.json that reads puts its own 2FA setting in force (control)",
           (_boot359(b'{"require_2fa": true}'), _boot359(b'{"require_2fa": false}')), (True, False))
        _p9.config["REQUIRE_2FA"] = _boot359(b'{"require_2fa": fal')
        lost, theirs = _page(), _page(with_2fa)
        binds_lost = [_bind(a) for a in ("0.0.0.0", "100.64.0.9", "")]  # nosec B104 - as above
        _p9_cfg_put(b'{"require_2fa": false}')
        eq("start on a config.json that does not read: staff without 2FA are sent to set it up, until the file reads and "
           "says otherwise", (lost, _page()), ((302, True), (200, False)))
        eq("start on a config.json that does not read: an account with 2FA on still opens its Account page", theirs, (200, False))
        eq("start on a config.json that does not read: the panel listens on this host or its tailnet address, never on "
           "every address", binds_lost, ["127.0.0.1", "100.64.0.9", "127.0.0.1"])
        eq("start: with a config.json that reads and names no address, it is what it was (control)",
           [_bind(a) for a in ("0.0.0.0", "")], ["0.0.0.0", "0.0.0.0"])  # nosec B104 - as above
    finally:
        _p9_cfg_put(was)
        _p9.config["REQUIRE_2FA"] = held
        _p9_app._RESOLVED_BIND.clear()
        _p9_app._RESOLVED_BIND.update(binds)


# ── 4. what a session asked for ends with it ─────────────────────────────────────────────────────
def _transfer359():
    import pyotp
    from panel.core.config import encrypt_secret
    seed = pyotp.random_base32()
    with _p9.app_context():
        owners = [u.id for u in _U359.query.filter_by(is_owner=True)]
        _U359.query.update({"is_owner": False})
        _db359.session.commit()
        code = encrypt_secret(seed)
    kw = {"is_superadmin": True, "totp_enabled": True, "totp_secret": code}
    own = _user359("p359-own", is_owner=True, password_hash=_auth359.hash_password(_PASS359), **kw)
    new = _user359("p359-new", **kw)
    _p9_patch(_nt359, "notify", lambda *a, **k: None)
    real = _ot359.reauth_password
    end = [True]

    def _checked(user, password):
        out = real(user, password)
        if end[0]:                      # signed out everywhere, from another process, while the hash ran
            con = _sq359.connect(_db359.engine.url.database, timeout=5)
            con.execute("UPDATE user SET auth_epoch = 1 WHERE id = ?", (own,))
            con.commit()
            con.close()
        return out
    _p9_patch(_ot359, "reauth_password", _checked)

    def _post():
        with _p9.app_context():
            u = _db359.session.get(_U359, own)
            u.auth_epoch, u.last_totp_step = 0, 0
            _db359.session.commit()
            _p9_client(own).post("/account/owner/transfer", data={
                "new_owner": str(new), "password": _PASS359, "totp_code": pyotp.TOTP(seed).now()})
            _db359.session.expire_all()
            return [u.id for u in _U359.query.filter_by(is_owner=True)]
    try:
        with _p9.app_context():
            engine_ready = bool(_db359.engine.url.database)
        ended = _post() if engine_ready else None
        eq("ownership transfer: a session ended while its password was being checked moves nothing", ended, [own])
        end[0] = False
        eq("ownership transfer: ...and one that still stands does (control)", _post(), [new])
    finally:
        with _p9.app_context():
            _U359.query.update({"is_owner": False})
            _db359.session.commit()
            for uid in owners:
                _db359.session.get(_U359, uid).is_owner = True
            _db359.session.commit()


def _telegram359():
    uid = _user359("p359-tg")
    _tl359.reset()
    _p9_patch(_pa359, "_put", lambda item: None)
    _p9_patch(_tl359, "bot_token", lambda: _BOT359)
    _p9_patch(_nt359, "telegram_get_me", lambda token: "PanelBot")
    _p9_patch(_nt359, "send_telegram", lambda *a: (True, ""))
    _p9_patch(_ag359, "step_up_needed", lambda: False)

    def _linked(between):
        with _p9.app_context():
            _db359.session.get(_U359, uid).telegram_chat = None
            _db359.session.commit()
            epoch = _db359.session.get(_U359, uid).auth_epoch or 0
        c = _p9.test_client()
        with c.session_transaction() as s:
            s["_user_id"], s["_fresh"] = "%d:%d" % (uid, epoch), True
        url = _p9_json(c.post("/account/telegram/link")).get("url") or "="
        with _p9.app_context():
            u = _db359.session.get(_U359, uid)
            u.auth_epoch = epoch + between
            _db359.session.commit()
        _tl359.handle_update(_p9, _BOT359, {"text": "/start " + url.split("=", 1)[1], "chat": {"id": 7001, "type": "private"}})
        with _p9.app_context():
            return _db359.session.get(_U359, uid).telegram_chat
    eq("telegram link: a code asked for before the account's sessions were ended links nothing", _linked(1), None)
    eq("telegram link: ...and one asked for since links its chat (control)", _linked(0), "7001")
    _tl359.reset()


# ── 5. reads from outside ────────────────────────────────────────────────────────────────────────
def _served359(pieces, wait):
    """An http.client answer whose body arrives as `pieces`, `wait` seconds apart."""
    here, there = _sock359.socketpair()
    here.settimeout(2)

    def _serve():
        try:
            there.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % sum(map(len, pieces)))
            for p in pieces:
                there.sendall(p)
                _time359.sleep(wait)
        except OSError:
            pass                        # the reader has given up, as it should
        finally:
            there.close()
    worker = _p9_real_threading.Thread(target=_serve, daemon=True)
    worker.start()
    resp = _hc359.HTTPResponse(here)
    resp.begin()
    return resp, here, worker


def _drip359():
    resp, here, worker = _served359([b"x"] * 40, 0.1)
    began = _time359.monotonic()
    try:
        got = _hr359.read_capped(resp, 1 << 20, 0.5)
    except _hr359.DownloadTooSlow:
        got = "too slow"
    took = _time359.monotonic() - began
    resp.close()
    here.close()
    worker.join(5)
    check("downloads: a real answer sent a byte at a time ends at the deadline, not when the sender is done",
          got == "too slow" and took < 2.5, repr((got, took)))
    resp, here, worker = _served359([b"a" * 70000, b"b" * 70000], 0.01)
    body = _hr359.read_capped(resp, 1 << 20, 10)
    resp.close()
    here.close()
    worker.join(5)
    eq("downloads: ...while one that arrives is read whole (control)", (len(body), body[-1:]), (140000, b"b"))


class _Slow359:
    """An answer that never ends: each receive brings one byte and takes 100 s of http_read's clock."""

    status = 200

    def __init__(self):
        self.now, self.reads, self.whole = 0.0, 0, 0
        self.headers = {}

    def monotonic(self):
        return self.now

    def __enter__(self):
        return self

    def __exit__(self, *_a):
        return False

    def read1(self, _n=-1):
        self.reads += 1
        self.now += 100
        return b"x" if self.reads < 50 else b""

    def read(self, _n=-1):
        self.whole += 1             # a read with no overall deadline
        return b""


_LGSM359 = _ld359._download             # these two are the real ones: part12's tripwire stands in for them
_RANGE359 = _bp359._fetch_range
_FETCHES359 = {
    "web proxy allow list": lambda: _au359._get("https://lists.example.org/a.txt"),
    "bluemap": lambda: _bm359._get("https://piston-meta.mojang.com/mc/game/version_manifest_v2.json", 1 << 20),
    "game icons": lambda: _gi359._cmpd_http_get("https://linuxgsm.com/servers/", 1 << 20),
    "steam workshop": lambda: _sw359._wsc_http_post("GetPublishedFileDetails", {"itemcount": "0"}),
    "linuxgsm data": lambda: _LGSM359("https://raw.githubusercontent.com/x", "serverlist.csv"),
    "linuxgsm releases": _lr359._fetch,
    "breached passwords": lambda: _RANGE359("ABCDE"),
    "update check": lambda: _so359._ci_get_json("repos/a/b/commits/c/check-runs", {}),
    "telegram updates": lambda: _nt359.telegram_get_updates(_BOT359, timeout=0),
    "telegram name": lambda: _nt359.telegram_get_me(_BOT359),
}


def _through359(opener):
    """Each fetching module's own urllib, opening everything through `opener`."""
    request = _NS359(Request=_ur359.Request, build_opener=lambda *a: opener, urlopen=opener.open)
    for module in (_au359, _bm359, _gi359, _sw359, _ld359, _lr359, _bp359, _so359):
        _p9_patch(module, "urllib", _NS359(request=request, parse=urllib.parse, error=urllib.error))
    _p9_patch(_nt359, "_OPENER", opener)


def _deadlines359():
    got = {}
    _p9_patch(_out359, "enabled", lambda *_a: True)
    _p9_patch(_so359, "_ci_note_rate", lambda *_a: None)
    for name, fetch in _FETCHES359.items():
        slow = _Slow359()
        opener = _NS359(open=lambda req, timeout=None, r=slow: r)
        _p9_patch(_hr359, "time", slow)
        _through359(opener)
        try:
            fetch()
        except (OSError, ValueError):
            pass                    # the update check's caller answers these; the others never raise
        got[name] = (slow.whole, 1 <= slow.reads <= 3)
    eq("downloads: every outside read is held to an overall deadline", {k: v for k, v in got.items() if v != (0, True)}, {})


def _not_http359():
    def _open(req, timeout=None):
        raise _hc359.BadStatusLine("garbage")
    opener = _NS359(open=_open)
    _through359(opener)
    got = []
    for call in (lambda: _nt359.send_telegram(_BOT359, "7001", "x")[0], lambda: _nt359.telegram_get_updates(_BOT359, timeout=0),
                 lambda: _nt359.telegram_get_me(_BOT359), lambda: _RANGE359("ABCDE")):
        try:
            got.append(call())
        except _hc359.HTTPException as e:
            got.append(e.__class__.__name__)
    eq("outside services: an answer that is not HTTP is a failed send, no updates, no name and no breach count, never an "
       "error", got, [False, None, None, None])
    ok, why = _nt359.send_telegram(_BOT359, "7001", "x")
    check("alerts: ...and that send is not tried again, as the message may have been taken",
          not ok and not isinstance(why, _nt359.alert_retry.NotTaken) and "reach" in why, repr(why))


# ── 6. alerts ────────────────────────────────────────────────────────────────────────────────────
def _empty359():
    sids = {s: _p9_new_server(P9_HOST, "p359" + s, "cod4", 28990 + i, status=s) for i, s in enumerate(("offline", "online"))}
    said = []
    try:
        with _p9.app_context():
            for sid in sids.values():
                _db359.session.get(_GS359, sid).notify_when_empty = True
            _db359.session.commit()
        _p9_patch(_mon359, "_server_max_config", lambda gs: 16)
        _p9_patch(_mon359, "_batched_slots", lambda servers: {})
        _p9_patch(_mon359, "_server_slots", lambda gs, **k: (0, 16, None))
        _p9_patch(_nt359, "notify", lambda key, *a, server=None, **k: said.append((key, server.id if server else None)))
        _mon359._refresh_player_counts(_p9)
        with _p9.app_context():
            armed = {s: bool(_db359.session.get(_GS359, sid).notify_when_empty) for s, sid in sids.items()}
        eq("alerts: 'notify when empty' waits for a running server that says 0; one that is only down says nothing and "
           "stays armed", ([s for k, s in said if k == "server_empty"], armed),
           ([sids["online"]], {"offline": True, "online": False}))
    finally:
        for sid in sids.values():
            _p9_delete_server(sid)


def _reboot359():
    host = _NS359(id=935900, is_online=True, display_name="p359")
    for name in ("_rbhold_remark_unplanned", "_mark_all"):
        _p9_patch(_reb359, name, lambda *a, **k: None)
    _p9_patch(_reb359, "_bare_rebooted_text", lambda *a: "back")
    answers = {"with a plan": lambda now: _reb359._new_boot(host, [], {"sent": now - 200}, {"uptime": 1}, now),
               "without one": lambda now: _reb359._bare_answered(host, {"boot": "a"}, {"boot": "b", "uptime": 1}, now, now - 200)}
    got = {}
    try:
        for name, answered in answers.items():
            pages = []
            _p9_patch(_nt359, "notify", lambda key, *a, p=pages, **k: p.append(key))
            now = _time359.time()
            _ms359["remotes"][host.id] = True
            _ra359[host.id] = {"sent": now - 200, "back": None}
            for _i in range(3):
                _mon359._record_host_reachability(host, False)
            answered(now)               # the reboot's own check sees it up; the monitor never does
            _mon359._record_host_reachability(host, False)
            _mon359._record_host_reachability(host, False)
            quiet = list(pages)
            _ra359[host.id]["back"] = now - 301
            _mon359._record_host_reachability(host, False)
            got[name] = (quiet, pages)
            _ms359["remote_misses"].pop(host.id, None)
    finally:
        for m in (_ms359["remotes"], _ms359["remote_misses"], _ra359):
            m.pop(host.id, None)
    eq("monitor: a host that answered after its reboot and died before the next sweep is announced once the mute ends",
       got, {k: ([], ["remote_unreachable"]) for k in answers})


def _names359():
    """25 names full of Discord's markdown, then 25 of three bytes a character."""
    return ["my_eu_west_public_dm_%d" % i for i in range(25)] + ["\u6e38\u620f\u670d\u52a1\u5668" * 8 + str(i) for i in range(25)]


def _folded359():
    sent, names = [], _names359()
    _p9_patch(_nt359, "_send_to_channels", lambda keys, text: sent.append(text) or [])
    items = [("server_offline", "Server offline", "%s on game_host_eu_west is offline." % n) for n in names]
    for i in range(0, len(items), 25):
        _nt359._deliver_alerts(items[i:i + 25])
    posted = []
    _p9_patch(_nt359, "_post", lambda url, data, headers, **k: (posted.append(data.decode("utf-8")), (True, "sent"))[1])
    for text in sent:
        _nt359.send_ntfy("https://ntfy.example.org", "p359topic", "", text, private_network=False)
    eq("alerts: a full folded message reaches Discord (escaped) and ntfy (in bytes) whole, every alert in it",
       ([_nt359.discord_content(t) == _nt359.discord_plain(t) for t in sent], posted == sent,
        [n for n in names if not any(n + " on" in t for t in sent)]), ([True] * len(sent), True, []))
    check("alerts: ...and they are still folded, not one message each (control)", 2 < len(sent) < 12, str(len(sent)))


def _ntfy_bytes359():
    posted = []
    _p9_patch(_nt359, "_post", lambda url, data, headers, **k: (posted.append(data.decode("utf-8")), (True, "sent"))[1])
    _nt359.send_ntfy("https://ntfy.example.org", "p359topic", "", "\u6e38" * 3000, private_network=False)
    eq("alerts: ntfy's own limit is 4,096 bytes, so a longer message is cut by bytes, between two characters",
       (len(posted[0].encode()) <= 4096, set(posted[0])), (True, {"\u6e38"}))


# ── 7. what others may read ──────────────────────────────────────────────────────────────────────
def _privacy359():
    ctx = _base359.Ctx()
    text = ("ERROR panel.x: GET https://panel.zephyrclinic.sh/api failed\nERROR panel.x: GET https://m\u00fcnchen.example.de/ failed\n"
            "ERROR panel.x: at panel/services/website_txt.py: https://api.github.com/x\n"
            "WARNING panel.ssh: website 7: deploy.sh failed for brambleshop.example.net")
    out = _pv359.scrub(ctx, text)
    check("debug report: a URL's host is hidden whatever its ending (.sh) and alphabet",
          not any(w in out for w in ("zephyrclinic", "nchen", "brambleshop")), out)
    check("debug report: ...while a file's name on a website's line and a known service's address stay (control)",
          "deploy.sh" in out and "at panel/services/website_txt.py: https://api.github.com/x\n" in out, out)


def _tags359():
    with _p9.app_context():
        groups = {k: _add359(_G359(name="p359-" + k, description="p359", is_customer=k == "customer")) for k in ("customer", "staff")}
        _add359(_T359(name="p359-operators-own"))
    seen = {}
    for kind, gid in groups.items():
        uid = _user359("p359-tags-" + kind, groups=(gid,), totp_enabled=True)
        r = _p9_client(uid).get("/api/tags")
        seen[kind] = (r.status_code, "p359-operators-own" in [t["name"] for t in _p9_json(r).get("tags") or []])
    eq("tags: a website customer's list has no tag of a server they cannot open; a staff account's is unchanged",
       seen, {"customer": (200, False), "staff": (200, True)})


def _cleanup359():
    with _p9.app_context():
        _db359.session.rollback()
        for model, rid in reversed(_ROWS359):
            row = _db359.session.get(model, rid)
            if row is not None:
                _db359.session.delete(row)
                _db359.session.commit()


try:
    for _section359 in (_restore_signins359, _restore_whole359, _packing359, _upload359, _lost_config359, _transfer359,
                        _telegram359, _drip359, _deadlines359, _not_http359, _empty359, _reboot359, _folded359, _ntfy_bytes359,
                        _privacy359, _tags359):
        _p9_arm(who="part359")
        try:
            _section359()
        except Exception:  # noqa: BLE001 - one section's crash is its failure, and the others still run
            import traceback as _tb359
            check("part359: %s ran to its end" % _section359.__name__, False, _tb359.format_exc()[-1500:])
        finally:
            _p9_restore_all()
    check("part359: nothing tried to reach a host", len(_P9_TRIPPED) == _trips359, repr(_P9_TRIPPED[_trips359:]))
finally:
    _p9_restore_all()
    _cleanup359()
