"""Part 345 of the unit suite: sign-ins a reset overtakes, website grants, alert values, patterns, SSH pool.

1. A password reset (or "sign out everywhere", or 2FA switched on) that lands while a password is being hashed wins:
   POST /login, its two-factor prompt, the SFTP service's sign-in, /account/password, /account/2fa/disable, a new API
   token and a new SFTP key give no session and change nothing; a format upgrade never restores the old password.
2. Website permissions are pairs (a permission ON a site or a host): POST /groups/<id>/edit and /groups/add,
   POST /websites/customers/add, joining a group and POST /invite/<token> all refuse one the person lacks on that site.
3. POST /users/<id>/edit hashes the new password while the database's write lock is free.
4. TOTP: the current code and the one before it, not the next; the refusal mentions the phone's clock.
5. Outside services are off while config.json cannot be read; an emptied group description is saved.
6. POST /api/server/<id>/alerts writes `${name}` as text (read back by a real bash); an unchanged one stays live.
7. POST /api/servers/bulk-action: a refusal in the worker is audited and shown in that server's console.
8. A custom command whose pattern backtracks is refused within seconds instead of holding the process.
9. The SSH pool never keeps a client opened with a login that was changed while it connected.
10. POST /api/server/<id>/databases/<db>/reveal asks step-up, and answers 409 while a reset runs.

HOW IT RUNS. Through part12's app with its tripwire armed. "Meanwhile" is a second SQLite connection writing from
inside the wrapped hash, which is where the real code yields.
"""
import json as _json345
import os
import shutil as _sh345
import sqlite3 as _sql345
import subprocess as _sp345  # nosec B404 - bash over a scratch folder
import tempfile as _tf345
import time as _time345
from datetime import timedelta as _td345
from types import SimpleNamespace as _NS345

import pyotp as _pyotp345

from unit.part01 import check, eq
from unit.part12 import (P9_GS, _P9_TRIPPED, _p9, _p9_arm, _p9_client, _p9_json, _p9_patch, _p9_patch_sm,
                         _p9_restore_all)
from panel.core import config as _cfg345, outside_services as _out345
from panel.core.clock import utcnow as _now345
from panel.db.models import (AuditLog as _Audit345, CustomCommand as _Cmd345, GameDatabase as _GDB345,
                             GameServer as _GS345, Group as _Grp345, Invite as _Inv345, RemoteServer as _Remote345,
                             SftpKey as _Key345, User as _User345, UserSession as _Sess345, Website as _Site345,
                             db as _db345)
from panel.ops.ssh_manager import _core as _core345
from panel.routes import (admin_notifications as _an345, auth_routes as _ar345, databases as _d345,
                          server_detail as _sd345, sftp_settings as _ss345, tags as _tags345)
from panel.security import account_guard as _ag345, auth as _auth345
from panel.services import sftp_broker as _broker345

_PW345, _NEW345 = "Kettle-Harbour-4417-moss", "Lantern-Orchard-9023-fern"
_THIRD345, _ON345, _YES345 = "Copper-Meadow-7781-lark", "on", True
_AJAX345 = {"X-Requested-With": "XMLHttpRequest"}      # as the page's fetch wrapper sends
_MADE345 = []                 # (model, id) in the order made; deleted in reverse
_IP345 = iter(range(1, 250))


def _keep345(row):
    _db345.session.add(row)
    _db345.session.commit()
    _MADE345.append((type(row), row.id))
    return row


def _user345(name, **kw):
    """A new account's id, its password _PW345."""
    with _p9.app_context():
        groups = [_db345.session.get(_Grp345, g) for g in kw.pop("groups", ())]
        kw.setdefault("password_hash", _auth345.hash_password(_PW345))
        return _keep345(_User345(username=name, is_active=True, groups=groups, **kw)).id


def _group345(name, perms, sites=(), hosts=(), **kw):
    with _p9.app_context():
        g = _Grp345(name=name, description="p345", **kw)
        g.set_permissions(list(perms))
        g.websites = [_db345.session.get(_Site345, s) for s in sites]
        g.servers = [_db345.session.get(_Remote345, h) for h in hosts]
        return _keep345(g).id


def _get345(model, row_id, *names):
    """The named columns of a row, read fresh (None when it is gone)."""
    with _p9.app_context():
        row = _db345.session.get(model, row_id)
        return None if row is None else tuple(getattr(row, n) for n in names)


def _anon345():
    c = _p9.test_client()
    c.environ_base["REMOTE_ADDR"] = "198.51.100.%d" % next(_IP345)
    return c


def _signed345(c):
    with c.session_transaction() as s:
        return bool(s.get("_user_id"))


def _login345(name, password=_PW345):
    c = _anon345()
    c.post("/login", data={"username": name, "password": password})
    return c


def _write345(sql, *args):
    con = _sql345.connect(_url345, timeout=2)
    try:
        con.execute(sql, args)
        con.commit()
    finally:
        con.close()


def _reset345(uid, new_hash):
    """An administrator's reset, as another request commits it."""
    _write345("UPDATE user SET password_hash=?, auth_epoch=COALESCE(auth_epoch,0)+1 WHERE id=?", new_hash, uid)
    _write345("DELETE FROM user_session WHERE user_id=?", uid)


def _during345(owner, name, meanwhile, call):
    """`call()` with `meanwhile()` running once, at the end of `owner.name` (where the hash has yielded)."""
    real, ran = getattr(owner, name), []

    def wrapped(*a, **k):
        out = real(*a, **k)
        if not ran:
            ran.append(1)
            meanwhile()
        return out
    _p9_patch(owner, name, wrapped)
    try:
        return call(), bool(ran)
    finally:
        setattr(owner, name, real)


def _last345(action):
    with _p9.app_context():
        r = _Audit345.query.filter_by(action=action).order_by(_Audit345.id.desc()).first()
        return (None, "") if r is None else (r.success, r.detail or "")


# ── 1. a reset overtakes a sign-in or a credential change ───────────────────────────────────────
def _s1_login(_st):
    new_hash = _auth345.hash_password(_NEW345)
    uid = _user345("p345-login")
    c, ran = _during345(_ar345, "login_password_check", lambda: _reset345(uid, new_hash), lambda: _login345("p345-login"))
    with _p9.app_context():
        rows = _Sess345.query.filter_by(user_id=uid).count()
    eq("sign-in (POST /login): a password reset that lands while the password is checked wins: no session, no row for "
       "it, audited", (ran, _signed345(c), rows, "changed while signing in" in _last345("login_failed")[1]),
       (True, False, 0, True))
    eq("sign-in (POST /login): (control) the new password signs in", _signed345(_login345("p345-login", _NEW345)), True)
    c, _ran = _during345(_ar345, "login_password_check", lambda: _write345(
        "UPDATE user SET totp_enabled=1 WHERE id=?", uid), lambda: _login345("p345-login", _NEW345))
    eq("sign-in (POST /login): 2FA switched on while the password is checked: no session without the code",
       _signed345(c), False)


def _s1_upgrade(_st):
    import bcrypt
    old = bcrypt.hashpw(_PW345.encode(), bcrypt.gensalt(4)).decode()
    uid = _user345("p345-old", password_hash=old)
    new_hash = _auth345.hash_password(_NEW345)
    _c, ran = _during345(_ar345, "hash_password", lambda: _reset345(uid, new_hash), lambda: _login345("p345-old"))
    eq("sign-in (POST /login): upgrading an old hash never writes over a password reset meanwhile",
       (ran, _get345(_User345, uid, "password_hash")), (True, (new_hash,)))
    uid = _user345("p345-old2", password_hash=old)
    c = _login345("p345-old2")
    eq("sign-in (POST /login): (control) an old hash is still upgraded at sign-in",
       (_signed345(c), _auth345.needs_rehash(_get345(_User345, uid, "password_hash")[0])), (True, False))


def _s1_prompt(_st):
    secret = _pyotp345.random_base32()
    uid = _user345("p345-totp", totp_enabled=True, totp_secret=_cfg345.encrypt_secret(secret))
    c = _login345("p345-totp")
    _write345("UPDATE user SET auth_epoch=COALESCE(auth_epoch,0)+1 WHERE id=?", uid)      # sign out everywhere
    c.post("/login", data={"totp_code": _pyotp345.TOTP(secret).now()})
    eq("sign-in (two-factor prompt): one open since before a reset or 'sign out everywhere' is over, a right code or not",
       (_signed345(c), _get345(_User345, uid, "last_totp_step")[0] or 0), (False, 0))
    c = _login345("p345-totp")
    c.post("/login", data={"totp_code": _pyotp345.TOTP(secret).now()})
    eq("sign-in (two-factor prompt): (control) the right code signs in", _signed345(c), True)


def _s1_sftp(_st):
    secret = _pyotp345.random_base32()
    totp = _pyotp345.TOTP(secret)
    uid = _user345("p345-sftp", is_superadmin=True, totp_enabled=True, totp_secret=_cfg345.encrypt_secret(secret))
    new_hash, got = _auth345.hash_password(_NEW345), []
    with _p9.app_context():
        name = next(n for n in ("login_password_check", "check_password") if hasattr(_auth345, n))
        ans, ran = _during345(_auth345, name, lambda: _reset345(uid, new_hash), lambda: _broker345._h_auth_kbd(
            _p9, {"ip": "198.51.100.250", "username": "p345-sftp", "password": _PW345, "code": totp.now()},
            {"password": _YES345}))
        got.append((ran, ans.get("ok"), ans.get("epoch")))
        _write345("UPDATE user SET last_totp_step=0 WHERE id=?", uid)
        _db345.session.expire_all()
        ans = _broker345._h_auth_kbd(_p9, {"ip": "198.51.100.251", "username": "p345-sftp", "password": _NEW345,
                                           "code": totp.now()}, {"password": _YES345})
        got.append((ans.get("ok"), ans.get("epoch")))
    eq("SFTP sign-in: the epoch it hands out is the one the password was checked against, so a reset meanwhile ends "
       "the session at its first operation; (control) the next sign-in gets the new one",
       got, [(True, True, 0), (True, 1)])


def _changes345(uid):
    row = _get345(_User345, uid, "password_hash", "totp_enabled", "api_token")
    with _p9.app_context():
        return row[0], bool(row[1]), bool(row[2]), _Key345.query.filter_by(user_id=uid).count()


_KEY345 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIDm3yxH4b8kqLq1l5hZl6o1vYz1mJ6y3H2mJf0n5r9Q p345"
_FORMS345 = (
    ("/account/password", _tags345, "hash_password",
     {"current_password": _PW345, "new_password": _THIRD345, "confirm_password": _THIRD345}),
    ("/account/api-token/generate", _ar345, "reauth_password", {"password": _PW345}),
    ("/account/sftp-keys/add", _ss345, "reauth_password", {"password": _PW345, "public_key": _KEY345, "label": "p345"}),
)


def _s1_changes(_st):
    new_hash = _auth345.hash_password(_NEW345)
    for n, (url, owner, name, form) in enumerate(_FORMS345):
        who = "p345-chg%d" % n
        uid = _user345(who, is_superadmin=True)
        c = _login345(who)
        _r, ran = _during345(owner, name, lambda uid=uid: _reset345(uid, new_hash),
                             lambda c=c, url=url, form=form: c.post(url, data=form))
        eq("POST %s: a session ended by a password reset while its proof was checked changes nothing" % url,
           (ran, _changes345(uid)), (True, (new_hash, False, False, 0)))
        uid = _user345(who + "c", is_superadmin=True)
        before = _changes345(uid)
        _login345(who + "c").post(url, data=form)
        check("POST %s: (control) with the session still standing the change is made" % url,
              _changes345(uid) != before, repr(before[1:]))
    secret = _pyotp345.random_base32()
    for who, race in (("p345-off", True), ("p345-off2", False)):
        uid = _user345(who, totp_enabled=True, totp_secret=_cfg345.encrypt_secret(secret))
        totp = _pyotp345.TOTP(secret)
        c = _login345(who)
        c.post("/login", data={"totp_code": totp.now()})
        _write345("UPDATE user SET last_totp_step=0 WHERE id=?", uid)
        _r, ran = _during345(_tags345, "reauth_password", lambda uid=uid, race=race: race and _reset345(uid, new_hash),
                             lambda c=c: c.post("/account/2fa/disable", data={"password": _PW345, "totp_code": totp.now()}))
        eq("POST /account/2fa/disable: " + ("a session ended by a reset meanwhile leaves 2FA on" if race
                                            else "(control) turns it off"),
           (ran, _changes345(uid)[1]), (True, race))


def _s1_enrol(_st):
    new_hash = _auth345.hash_password(_NEW345)
    for who, race in (("p345-enrol", True), ("p345-enrol2", False)):
        uid, secret = _user345(who), _pyotp345.random_base32()
        c = _login345(who)
        with c.session_transaction() as s:
            s["_2fa_setup_secret"] = secret
        _r, ran = _during345(_ar345, "generate_backup_codes", lambda uid=uid, race=race: race and _reset345(uid, new_hash),
                             lambda c=c, secret=secret: c.post("/account/2fa/enable", data={
                                 "password": _PW345, "totp_code": _pyotp345.TOTP(secret).now()}))
        eq("POST /account/2fa/enable: " + ("a session ended by a reset meanwhile does not put its own secret on the account"
                                           if race else "(control) turns it on"),
           (ran, _changes345(uid)[1]), (True, not race))


# ── 2. website grants ───────────────────────────────────────────────────────────────────────────
def _editor345(st):
    """A group admin: may edit files on site B, only see site A, and reaches the host with no website grant on it."""
    V, E = _auth345.VIEW_WEBSITES, _auth345.EDIT_WEBSITE_FILES
    base = _group345("p345-admins", [_auth345.MANAGE_GROUPS, _auth345.MANAGE_USERS, V], sites=[st.a], hosts=[st.host])
    files = _group345("p345-files", [V, E], sites=[st.b])
    manage = _group345("p345-manage", [V, _auth345.MANAGE_WEBSITES], sites=[st.b])
    st.editor = _user345("p345-editor", groups=[base, files, manage])
    return _p9_client(st.editor)


def _s2_groups(st):
    V, E, M = _auth345.VIEW_WEBSITES, _auth345.EDIT_WEBSITE_FILES, _auth345.MANAGE_WEBSITES
    c = _editor345(st)
    sees_a = _group345("p345-sees-a", [V], sites=[st.a])
    sees_b = _group345("p345-sees-b", [V], sites=[st.b])
    codes = []
    for gid, name in ((sees_a, "p345-sees-a"), (sees_b, "p345-sees-b")):
        r = c.post("/groups/%d/edit" % gid, data={"name": name, "description": "", "permissions": [V, E]},
                   headers=_AJAX345)
        with _p9.app_context():
            codes.append((r.status_code == 403, E in _db345.session.get(_Grp345, gid).get_permissions()))
    eq("edit a group (POST /groups/<id>/edit): a website permission held for one site is refused on a group of another "
       "site; (control) on the site it is held for it is given", codes, [(True, False), (False, True)])
    eq("edit a group: an emptied description is saved as empty", _get345(_Grp345, sees_b, "description"), ("",))
    c.post("/groups/%d/edit" % sees_b, data={"name": "p345-sees-b", "permissions": [V, E]})
    r = c.post("/groups/add", data={"name": "p345-wide", "permissions": [V, M], "servers": [str(st.host)]},
               headers=_AJAX345)
    r2 = c.post("/groups/add", data={"name": "p345-narrow", "permissions": [V], "servers": [str(st.host)]})
    with _p9.app_context():
        made = [g.name for g in _Grp345.query.filter(_Grp345.name.in_(["p345-wide", "p345-narrow"])).all()]
        _MADE345.extend((_Grp345, g.id) for g in _Grp345.query.filter(_Grp345.name.in_(made or [""])).all())
    eq("add a group (POST /groups/add): manage_websites with a host is refused to someone who holds it for one site "
       "only; (control) the same host without it is added", (r.status_code, r2.status_code < 400, made),
       (403, True, ["p345-narrow"]))


def _s2_customer(st):
    c = _p9_client(st.editor)
    V, E = _auth345.VIEW_WEBSITES, _auth345.EDIT_WEBSITE_FILES
    mgr = _group345("p345-mgr-a", [V, _auth345.MANAGE_WEBSITES], sites=[st.a])
    elsewhere = _group345("p345-files-b", [V, E], sites=[st.b])
    only = _p9_client(_user345("p345-mgr", groups=[mgr, elsewhere]))
    r = only.post("/websites/customers/add", json={"name": "p345cust", "sites": [st.a], "permissions": [V, E]})
    r2 = c.post("/websites/customers/add", json={"name": "p345cust2", "sites": [st.b], "permissions": [V, E]})
    with _p9.app_context():
        got = {g.name.rsplit("p345", 1)[-1]: sorted(g.get_permissions())
               for g in _Grp345.query.filter(_Grp345.name.like("%p345cust%")).all()}
        _MADE345.extend((_Grp345, g.id) for g in _Grp345.query.filter(_Grp345.name.like("%p345cust%")).all())
        _MADE345.extend((_Inv345, i.id) for i in _Inv345.query.filter(_Inv345.note.like("%p345cust%")).all())
    eq("add a customer (POST /websites/customers/add): a permission the caller does not hold on that site is not handed "
       "on; (control) one held there is", (r.status_code, r2.status_code, got),
       (200, 200, {"cust": [V], "cust2": sorted([V, E])}))
    r = only.post("/websites/customers/add", json={"name": "p345cust3", "sites": [st.a], "permissions": [E]})
    eq("add a customer: asking only for what the caller lacks is refused, and adds nothing", r.status_code, 403)


def _s2_invite(st):
    V, E = _auth345.VIEW_WEBSITES, _auth345.EDIT_WEBSITE_FILES
    codes = []
    for site in (st.a, st.b):
        gid = _group345("p345-inv-%d" % site, [V, E], sites=[site])
        with _p9.app_context():
            token = "p345" + os.urandom(12).hex()
            inv = _Inv345(created_by_id=st.editor, expires_at=_now345() + _td345(hours=1),
                          group_ids=_json345.dumps([gid]), note="p345")
            inv.token_hash = _tokhash345(token)
            _keep345(inv)
        name = "p345-inv%d" % len(codes)
        r = _anon345().post("/invite/" + token, data={"username": name, "password": _PW345, "confirm_password": _PW345})
        with _p9.app_context():
            made = _User345.query.filter_by(username=name).first()
            if made is not None:
                _MADE345.append((_User345, made.id))
            codes.append((r.status_code, made is not None))
    eq("an invite (POST /invite/<token>) into a group with a site its creator does not hold that permission on makes no "
       "account; (control) for a site they do, it does", (codes[0], codes[1][1]), ((404, False), True))


def _tokhash345(token):
    import hashlib
    return hashlib.sha256(token.encode()).hexdigest()


# ── 3. an administrator's reset hashes before it writes ─────────────────────────────────────────
def _locked345():
    con = _sql345.connect(_url345, timeout=0.3)
    try:
        con.execute("BEGIN IMMEDIATE")
        con.rollback()
        return False
    except _sql345.OperationalError:
        return True
    finally:
        con.close()


def _s3_reset(st):
    uid = _user345("p345-target")
    before, seen = _get345(_User345, uid, "password_hash")[0], []
    _r, ran = _during345(_an345, "hash_password", lambda: seen.append(_locked345()), lambda: st.su.post(
        "/users/%d/edit" % uid, data={"username": "p345-renamed", "is_active": "on", "reset_password": _ON345}))
    name, after = _get345(_User345, uid, "username", "password_hash")
    eq("reset an account's password (POST /users/<id>/edit): the hash runs while the database's write lock is free, and "
       "the reset is made", (ran, seen, name, after != before), (True, [False], "p345-renamed", True))


# ── 4. TOTP window and its message ──────────────────────────────────────────────────────────────
def _s4_totp(_st):
    secret = _pyotp345.random_base32()
    uid = _user345("p345-window", totp_enabled=True, totp_secret=_cfg345.encrypt_secret(secret))
    got = []
    for ahead in (60, 0, -30):
        while _time345.time() % 30 > 25:
            _time345.sleep(0.5)
        # The next step's code, a whole step early; the current; the previous.
        code = _pyotp345.TOTP(secret).at(_time345.time() + (30 if ahead == 60 else ahead))
        _write345("UPDATE user SET last_totp_step=0 WHERE id=?", uid)
        c = _login345("p345-window")
        page = c.post("/login", data={"totp_code": code}).get_data(as_text=True)
        got.append((_signed345(c), "phone sets its clock" in page))
    eq("sign-in 2FA: the next code is refused, and the refusal says to check the phone's clock; the current and the "
       "previous one sign in", got, [(False, True), (True, False), (True, False)])


# ── 5. config.json that cannot be read ──────────────────────────────────────────────────────────
def _s5_outside(_st):
    path = _cfg345.CONFIG_FILE
    before = path.read_bytes() if path.exists() else None
    key = _out345.UPDATE_CHECK
    got = []
    try:
        for text in ('{"%s": false}' % key, '{"%s": false,,}' % key, "{}"):
            path.write_text(text, encoding="utf-8")
            os.utime(path, (_time345.time() + len(got) + 5,) * 2)
            got.append(_out345.enabled(key))
        path.unlink()
        got.append(_out345.enabled(key))
    finally:
        if before is None:
            path.unlink(missing_ok=True)
        else:
            path.write_bytes(before)
    eq("outside services: switched off, unreadable config.json (off), nothing stored (on), no file (on)",
       got, [False, False, True, True])


# ── 6. alert values are text ────────────────────────────────────────────────────────────────────
def _s6_alerts(st):
    home = _tf345.mkdtemp(prefix="p345-")
    with _p9.app_context():
        gs = _db345.session.get(_GS345, P9_GS)
        user, script = gs.short_name, gs.lgsm_name
    folder = os.path.join(home, "lgsm", "config-lgsm", script)
    os.makedirs(folder)
    cfg = os.path.join(folder, script + ".cfg")

    def shell(_server, _user, sh, *_a, stdin_text=None, **_k):
        feed = stdin_text if isinstance(stdin_text, (bytes, str, type(None))) else b"".join(stdin_text)
        r = _sp345.run(["bash", "-c", sh.replace("/home/" + user, home)],  # nosec B603 B607 - scratch folder
                       input=feed.encode() if isinstance(feed, str) else feed, capture_output=True, check=False)
        return r.stdout.decode(), r.stderr.decode(), r.returncode

    def in_force(name):
        return _sp345.run(["bash", "-c", '. "$1"; printf %s "${!2}"', "p345", cfg, name],  # nosec B603 B607
                          capture_output=True, text=True, check=False).stdout
    try:
        with open(cfg, "w", encoding="utf-8") as f:
            f.write('steampass="p345-hidden"\nntfytopic="${steampass}"\n')
        _p9_patch_sm("shell_as_game_user", shell)
        # The account's own check asks the host unless an earlier part left its answer cached: answered here.
        from panel.routes import server_files
        _p9_patch(server_files, "game_account_write_refusal", lambda *a, **k: None)
        r = st.su.post("/api/server/%d/alerts" % P9_GS, json={"values": {
            "discordwebhook": "https://example.org/${steampass}", "ntfytopic": "${steampass}", "discordalert": "on"}})
        with open(cfg, encoding="utf-8") as f:
            kept = 'ntfytopic="${steampass}"' in f.read()
        eq("alerts (POST /api/server/<id>/alerts): a value naming another setting is written as text, so LinuxGSM sends "
           "no password with an alert; (control) the rest is saved and an unchanged reference stays as it was",
           (_p9_json(r).get("success"), in_force("discordwebhook"), in_force("discordalert"), kept),
           (True, "https://example.org/${steampass}", "on", True))
    finally:
        _sh345.rmtree(home, ignore_errors=True)


# ── 7. bulk action refusals ─────────────────────────────────────────────────────────────────────
class _Now345:
    """threading.Thread's stand-in: the worker runs where it is started."""

    def __init__(self, target=None, args=(), kwargs=None, daemon=None, name=None):
        self.run, self.daemon, self.name = (lambda: target(*args, **(kwargs or {}))), daemon, name

    def start(self):
        self.run()


def _s7_bulk(st):
    pushed, ran = [], []
    _p9_patch(_sd345, "threading", _NS345(Thread=_Now345, Lock=_sd345.threading.Lock))
    _p9_patch(_sd345, "_console_push", lambda _app, sid, line: pushed.append((sid, line)))
    _p9_patch(_sd345, "_bulk_skip", lambda *a: None)
    _p9_patch(_sd345, "_run_action", lambda *a: ran.append(1) or (True, "ok"))
    for why in ("p345: this server is being wiped", ""):
        _p9_patch(_sd345, "_r40_action_blocked", lambda *a, why=why: why)
        st.su.post("/api/servers/bulk-action", json={"action": "restart", "server_ids": [P9_GS], "ids": [P9_GS],
                                                     "servers": [P9_GS]})
    ok, detail = _last345("restart_server")
    eq("bulk action (POST /api/servers/bulk-action): a server refused in the worker is audited with the reason and told "
       "in its console; (control) the next one runs, with neither",
       (pushed, ok, "being wiped" in detail, ran),
       ([(P9_GS, "[panel] restart: p345: this server is being wiped")], False, True, [1]))


# ── 8. custom command patterns ──────────────────────────────────────────────────────────────────
def _s8_pattern(st):
    sent = []
    _p9_patch(_sd345, "send_console_command", lambda *a, **k: sent.append(a) or ("", "", 0))
    with _p9.app_context():
        cid = _keep345(_Cmd345(name="p345", command_template="say {}", argument_label="Text",
                               argument_pattern=r"^(\w+\s?)+$")).id
    url, got = "/api/server/%d/custom-command/%d" % (P9_GS, cid), []
    for value in ("a" * 27 + "!", "hello there", "x" * 600):
        t = _time345.monotonic()
        r = _p9_json(st.su.post(url, json={"value": value}))
        got.append((bool(r.get("success")), "too long to check" in (r.get("message") or ""), _time345.monotonic() - t < 5))
    eq("custom command (POST /api/server/<id>/custom-command/<id>): a value that sends its pattern into runaway "
       "backtracking is refused in seconds; (control) a matching value is sent; an over-long one is refused",
       (got, len(sent)), ([(False, True, True), (True, False, True), (False, False, True)], 1))


# ── 9. the SSH pool ─────────────────────────────────────────────────────────────────────────────
class _Client345:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True

    def get_transport(self):
        return _NS345(is_active=lambda: not self.closed, set_keepalive=lambda *_a: None, is_authenticated=lambda: True)


def _s9_pool(_st):
    real = vars(_core345)["get_connection"] if "get_connection" not in _patched345() else _patched345()["get_connection"]
    with _p9.app_context():
        rid = _keep345(_Remote345(name="p345-pool", host="192.0.2.45", port=22, username="u", auth_method="password",
                                  auth_credential=_cfg345.encrypt_secret("old"))).id
    opened, change = [], []

    def open_client(_server):
        opened.append(_Client345())
        if change:
            change.pop()()
        return opened[-1]

    def rotate():
        with _p9.app_context():
            _db345.session.get(_Remote345, rid).auth_credential = _cfg345.encrypt_secret("new")
            _db345.session.commit()
    _p9_patch(_core345, "_open_client", open_client)
    got = []
    for changed in (True, False):
        change[:] = [rotate] if changed else []
        with _p9.app_context():
            row = _db345.session.get(_Remote345, rid)
            try:
                got.append(real(row) is opened[-1])
            except ConnectionError as e:
                got.append("changed while connecting" in str(e))
            got.append(opened[-1].closed)
            pooled = [c for c in _core345._connections.values() if getattr(c, "client", c) in opened]
            got.append(len(pooled))
    eq("SSH pool: a client opened with a password that was changed while it connected is closed and never pooled; "
       "(control) the next connection is", got, [True, True, 0, True, False, 1])
    for k in [k for k, c in list(_core345._connections.items()) if getattr(c, "client", c) in opened]:
        _core345._connections.pop(k, None)


def _patched345():
    """The real values behind part12's patches on ssh_manager._core."""
    from unit import part12
    return {n: v for (o, n), v in part12._P9_PATCHED.items() if o is _core345}


# ── 10. a game database's password ──────────────────────────────────────────────────────────────
def _s10_reveal(st):
    with _p9.app_context():
        gs = _db345.session.get(_GS345, P9_GS)
        db_id = _keep345(_GDB345(remote_id=gs.remote_id, game_server_id=gs.id, name="p345_db",
                                 secret=_cfg345.encrypt_secret("p345-stand-in"), max_conn=10, created_by="p345")).id
    url, got = "/api/server/%d/databases/%d/reveal" % (P9_GS, db_id), []
    with st.su.session_transaction() as s:
        s["_auth_at"] = _time345.time() - 3600
    r = st.su.post(url, json={})
    got.append((r.status_code, _p9_json(r).get("error"), "p345-stand-in" in r.get_data(as_text=True)))
    with st.su.session_transaction() as s:
        s["_auth_at"] = _time345.time()
    _d345._BUSY[db_id] = "password"
    try:
        r = st.su.post(url, json={})
    finally:
        _d345._BUSY.pop(db_id, None)
    got.append((r.status_code, "p345-stand-in" in r.get_data(as_text=True)))
    r = st.su.post(url, json={})
    got.append((r.status_code, "p345-stand-in" in r.get_data(as_text=True)))
    eq("a game database's password (POST /api/server/<id>/databases/<db>/reveal): asks the caller's own password after "
       "a while, is not shown while a reset runs, (control) and is shown otherwise",
       got, [(403, "reauth_required", False), (409, False), (200, True)])


# ── the run ─────────────────────────────────────────────────────────────────────────────────────
def _ran345(fn, *args):
    """Run one section; "" when it finished, else its traceback, so the rest still run."""
    import traceback
    try:
        fn(*args)
        return ""
    except Exception:  # noqa: BLE001 - reported by name below
        with _p9.app_context():
            _db345.session.rollback()
        return traceback.format_exc()[-1500:]


def _setup345():
    st = _NS345()
    with _p9.app_context():
        st.host = _keep345(_Remote345(name="p345-host", host="192.0.2.44", port=22, username="u", auth_method="key",
                                      auth_credential="", public_ip="198.51.100.144")).id
        for name in ("a", "b"):
            s = _Site345(remote_id=st.host, name="p345" + name, kind="static", state="running", php_version="",
                         proxy_secret=_cfg345.encrypt_secret("p" * 40))
            _keep345(s)
            s.account, s.port = "ws%d" % s.id, 20700 + s.id % 90
            _db345.session.commit()
            setattr(st, name, s.id)
    st.su = _p9_client(_user345("p345-super", is_superadmin=True))
    return st


def _cleanup345():
    with _p9.app_context():
        for uid in [i for m, i in _MADE345 if m is _User345]:
            _Sess345.query.filter_by(user_id=uid).delete()
            _Key345.query.filter_by(user_id=uid).delete()
        _db345.session.commit()
        for model, row_id in reversed(_MADE345):
            row = _db345.session.get(model, row_id)
            if row is not None:
                _db345.session.delete(row)
                _db345.session.commit()
    _ag345._FAILS.clear()


with _p9.app_context():
    _url345 = _db345.engine.url.database
_trips345 = len(_P9_TRIPPED)
try:
    _p9_arm(who="part345")
    _st345 = _setup345()
    for _sec345 in (_s1_login, _s1_upgrade, _s1_prompt, _s1_sftp, _s1_changes, _s1_enrol, _s2_groups, _s2_customer,
                    _s2_invite, _s3_reset, _s4_totp, _s5_outside, _s6_alerts, _s7_bulk, _s8_pattern, _s9_pool, _s10_reveal):
        _why345 = _ran345(_sec345, _st345)
        check("part345: %s ran to the end" % _sec345.__name__, not _why345, _why345)
        _p9_restore_all()
        _p9_arm(who="part345")
    eq("part345: nothing reached a host (part12's tripwire)", _P9_TRIPPED[_trips345:], [])
finally:
    _p9_restore_all()
    _cleanup345()
