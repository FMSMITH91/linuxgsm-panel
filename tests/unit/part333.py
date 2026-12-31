"""Part 333 of the unit suite: website step-up, one action per site and per database, game updates, throttles.

1. Step-up on a website's high-risk actions (POST /websites/<id>/enable, /delete, /backups/restore, /cert,
   /domains/cert, and /settings when it changes the full-internet switch): a stale password check is refused with
   the 403 reauth answer and nothing changes; a Settings save that leaves the switch alone asks for nothing; a fresh
   check passes the guard.
2. Add a customer (POST /websites/customers/add): the invite code is hashed while the database's write lock is free
   (a second connection can take it), and a name taken between the check and the write answers 409, not a 500.
3. One action per website (services/website_claims): while another thread holds a site, Delete, Update, a Settings
   save that reinstalls it, the nightly Update and a backup restore are refused with what runs, with no host call;
   a Delete twice removes it once with one audit row; a site removed after it was read is never installed again.
4. One action per website database (routes/databases.database_claim): reset, delete, reveal, the site backup's dump
   and the restore's load are refused while another holds the database, audited, with no host call.
5. Game Update now (POST /api/updates/game/<id>): one update of a server at a time, through _run_action's hold; Update
   when empty is refused while one runs, an accepted Update now takes the server off the queue, and the hold is let
   go when the update ends.
6. Throttles (security/action_throttle): reveal, database reset, app administrator reset and Unblock, per user and
   per site, 429 with Retry-After, the refusal audited once per window, every Unblock audited; Settings shows the
   limit with its recommended value and notes, stores it and puts it in force.
7. Check games now (POST /api/updates/games/check): one user's check no longer stops another's servers being read.
8. The listener (wsgi_serve.serve, in a child Python): a second panel on a port already served fails with "address in
   use" instead of sharing it.

HOW IT RUNS. The routes through part12's app (its tripwire armed, so nothing reaches a host), the host's answers
stubbed here; a hold "another request" has is taken by a thread of this part, which waits until it is told to let go.
The listener runs in a child Python on loopback.
"""
import os
import sqlite3 as _sql333
import subprocess as _sp333  # nosec B404 - a child Python over the panel's own listener
import sys as _sys333
import threading as _th333
import time as _time333

from flask import g as _g333

from unit.part01 import check, eq
from unit.part12 import _P9_TRIPPED, _p9, _p9_arm, _p9_client, _p9_json, _p9_patch, _p9_restore_all
from panel.core import config as _cfg333
from panel.db.models import (AuditLog as _Audit333, GameDatabase as _GDB333, GameServer as _GS333, Group as _Grp333,
                             Invite as _Inv333, RemoteServer as _Remote333, User as _User333, Website as _Site333,
                             db as _db333)
from panel.ops.ssh_manager import databases as _dbs333, websites as _sw333
from panel.routes import (_shared as _sh333, databases as _d333, server_detail as _sd333, websites as _w333,
                          websites_backups as _wbk333, websites_guard as _wg333)
from panel.security import account_guard as _ag333
from panel.services import (game_updates as _gu333, monitoring as _mon333, updates_auto as _ua333,
                            website_backup as _wb333, website_files as _wf333, websites_access as _wa333)

_TOKEN333 = "t" * 40
_ROWS333 = {"sites": [], "remotes": [], "users": [], "servers": [], "groups": []}
_BACKUP333 = "backup-20261128-010203.tar.gz"
# Each numbered block below adds its sections here (the listener's runs outside the app context) and what its
# cleanup needs; the run at the end goes through them in order.
_SECTIONS333, _OUTSIDE333, _CLEANUPS333 = [], [], []


class _Client333:
    def __init__(self, uid):
        self.c = _p9_client(uid)

    def post(self, *a, **k):
        _g333.pop("_login_user", None)
        _g333.__dict__.pop("_websites_access_cache", None)
        k.setdefault("headers", {"X-Requested-With": "XMLHttpRequest"})     # as the page's fetch wrapper sends
        return self.c.post(*a, **k)

    def get(self, *a, **k):
        _g333.pop("_login_user", None)
        _g333.__dict__.pop("_websites_access_cache", None)
        return self.c.get(*a, **k)


class _Holder333:
    """Another request holding something: `take()` runs in a thread of its own, which waits, then `give()` runs."""

    def __init__(self, take, give=None):
        self.held, self.go, self.got = _th333.Event(), _th333.Event(), []
        self.t = _th333.Thread(target=self._run, args=(take, give), daemon=True)
        self.t.start()
        self.held.wait(5)

    def _run(self, take, give):
        try:
            self.got.append(take())
            self.held.set()
            self.go.wait(20)
        finally:
            if give is not None:
                give()
            self.held.set()

    def done(self):
        self.go.set()
        self.t.join(5)


def _db_holder(db_id, what):
    """A thread holding database `db_id` for `what` through databases.database_claim, as a reset or dump does."""
    box = {}

    def take():
        box["cm"] = _d333.database_claim(db_id, what)
        return box["cm"].__enter__()

    return _Holder333(take, lambda: box["cm"].__exit__(None, None, None))


def _rows333():
    r = _Remote333(name="p333-host", host="127.0.0.1", port=22, username="u", auth_method="key", auth_credential="",
                   is_local=True, public_ip="198.51.100.133")
    su = _User333(username="p333-super", password_hash=os.urandom(8).hex(), is_superadmin=True, is_active=True)
    su2 = _User333(username="p333-super2", password_hash=os.urandom(8).hex(), is_superadmin=True, is_active=True)
    _db333.session.add_all([r, su, su2])
    _db333.session.commit()
    _ROWS333["remotes"].append(r.id)
    _ROWS333["users"] += [su.id, su2.id]
    return r, su, su2


def _site333(remote, name, kind="php", **kw):
    s = _Site333(remote_id=remote.id, name=name, kind=kind, state="running", php_version="8.4" if kind != "static" else "",
                 proxy_secret=_cfg333.encrypt_secret(_TOKEN333), **kw)
    _db333.session.add(s)
    _db333.session.flush()
    s.account, s.port = "ws%d" % s.id, 20800 + s.id % 90
    _db333.session.commit()
    _ROWS333["sites"].append(s.id)
    return s


def _sitedb333(site, slug="app"):
    row = _GDB333(remote_id=site.remote_id, game_server_id=None, website_id=site.id, name="ws%d_%s" % (site.id, slug),
                  secret=_cfg333.encrypt_secret("p333-stand-in-value"), max_conn=10, created_by="p333")
    _db333.session.add(row)
    _db333.session.commit()
    return row


def _audits333(site, action):
    _db333.session.expire_all()
    return [(a.detail, bool(a.success)) for a in
            _Audit333.query.filter_by(website_id=site.id, action=action).order_by(_Audit333.id)]


def _host333():
    """The host's website calls answered here, each one recorded by name."""
    calls = []

    def rec(name, answer):
        def _f(*a, **k):
            calls.append(name)
            return answer
        return _f
    _p9_patch(_sw333, "install", rec("install", (True, "Installed.")))
    _p9_patch(_sw333, "remove", rec("remove", (True, "Removed.")))
    _p9_patch(_sw333, "stop", rec("stop", (True, "")))
    _p9_patch(_sw333, "start", rec("start", (True, "")))
    _p9_patch(_sw333, "quota_set", rec("quota_set", (True, "")))
    _p9_patch(_w333, "note_installed", lambda site: None)
    _p9_patch(_w333, "reconcile_proxy", rec("proxy", (True, "")))
    _p9_patch(_wbk333, "game_account_write_refusal", lambda *a, **k: None)
    return calls


def _gs333(host, name, short):
    gs = _GS333(name=name, game_type="gmod", short_name=short, port=27215 + len(_ROWS333["servers"]), remote_id=host.id,
                installed=True, status="online")
    _db333.session.add(gs)
    _db333.session.commit()
    _ROWS333["servers"].append(gs.id)
    return gs


def _wait333(cond, secs=10):
    deadline = _time333.time() + secs
    while _time333.time() < deadline:
        _db333.session.expire_all()
        if cond():
            return True
        _time333.sleep(0.05)
    return False


# ── 1. step-up ──────────────────────────────────────────────────────────────────────────────────
def _s1_step_up(st):
    calls = _host333()
    site = _site333(st.remote, "p333step")
    stale = {}
    _p9_patch(_ag333, "step_up_needed", lambda: True)
    _p9_patch(_w333, "step_up_needed", lambda: True)
    for verb, body in (("enable", {}), ("delete", {"confirm": site.name}), ("backups/restore", {"name": _BACKUP333}),
                       ("cert", {"mode": "acme"}), ("domains/cert", {"id": 0, "mode": "acme"}),
                       ("settings", {"full_egress": True})):
        r = st.su.post("/websites/%d/%s" % (site.id, verb), json=body)
        stale[verb] = (r.status_code, _p9_json(r).get("error"))
    _db333.session.expire_all()
    row = _db333.session.get(_Site333, site.id)
    eq("website step-up (a stale password check): put online, delete, backup restore, the site's certificate, a "
       "domain's certificate and the full-internet switch each answer 403 reauth_required",
       stale, {v: (403, "reauth_required") for v in ("enable", "delete", "backups/restore", "cert", "domains/cert",
                                                     "settings")})
    eq("website step-up (refused): the site is still there, offline, without the full internet, and no host call ran",
       (row is not None, bool(row and row.enabled), bool(row and row.full_egress), calls), (True, False, False, []))
    note = st.su.post("/websites/%d/settings" % site.id, json={"customer_note": "p333 note"})
    eq("website step-up control: a Settings save that leaves the full-internet switch alone asks for nothing",
       (note.status_code, _p9_json(note).get("success")), (200, True))
    _p9_patch(_ag333, "step_up_needed", lambda: False)
    _p9_patch(_w333, "step_up_needed", lambda: False)
    fresh = st.su.post("/websites/%d/enable" % site.id, json={})
    eq("website step-up control: a fresh password check passes the guard (put online then answers for its domains)",
       (fresh.status_code, _p9_json(fresh).get("fix")), (409, "domains"))


_SECTIONS333.append(_s1_step_up)


# ── 2. add a customer ─────────────────────────────────────────────────────────────────────────────
def _locked333():
    """Whether the panel's database write lock is held now (a second connection cannot take it at once)."""
    con = _sql333.connect(_db333.engine.url.database, timeout=0)
    try:
        con.execute("BEGIN IMMEDIATE")
        con.rollback()
        return False
    except _sql333.OperationalError:
        return True
    finally:
        con.close()


def _s2_customer(st):
    site = _site333(st.remote, "p333cust")
    real = _Inv333.__dict__["new_code"]
    seen = {}

    def probing():
        seen.setdefault("locked", []).append(_locked333())
        if seen.get("race"):
            con = _sql333.connect(_db333.engine.url.database, timeout=2)
            try:
                con.execute('INSERT INTO "group" (name, is_customer, max_sites) VALUES (?, 0, 3)', (seen["race"],))
                con.commit()
            finally:
                con.close()
        return real.__func__()
    try:
        _Inv333.new_code = staticmethod(probing)
        r = st.su.post("/websites/customers/add", json={"name": "p333a", "sites": [site.id]})
        seen["race"] = _wa333.CUSTOMER_GROUP_PREFIX + "p333b"
        race = st.su.post("/websites/customers/add", json={"name": "p333b", "sites": [site.id]})
    finally:
        _Inv333.new_code = real
    eq("add a customer (POST /websites/customers/add): the invite code is hashed while the database's write lock is "
       "free, and the customer is added", (seen.get("locked"), r.status_code, _p9_json(r).get("success")),
       ([False, False], 200, True))
    _db333.session.expire_all()
    left = _Inv333.query.filter_by(note="customer p333b").count()
    eq("add a customer (a name taken between the check and the write): 409 'already exists', no invite left behind, "
       "never a 500", (race.status_code, "already exists" in (_p9_json(race).get("message") or ""), left),
       (409, True, 0))


_SECTIONS333.append(_s2_customer)


# ── 3. one action per website ───────────────────────────────────────────────────────────────────
def _site_holder(site_id, what):
    """A thread holding site `site_id` for `what` (services/website_claims), as an Update or a Delete does."""
    from panel.services import website_claims as _cl333
    return _Holder333(lambda: _cl333.claim(site_id, what), lambda: _cl333.release(site_id))


def _s3_held_update(st, calls):
    site = _site333(st.remote, "p333held")
    h = _site_holder(site.id, "update")
    try:
        d = st.su.post("/websites/%d/delete" % site.id, json={"confirm": site.name})
        u = st.su.post("/websites/%d/update-image" % site.id, json={})
        s = st.su.post("/websites/%d/settings" % site.id, json={"limits": {"mem_mb": 768}})
        rs = st.su.post("/websites/%d/backups/restore" % site.id, json={"name": _BACKUP333})
    finally:
        h.done()
    _db333.session.expire_all()
    eq("one action per website (an Update holds the site): Delete, Update and a backup restore answer 409 saying it is "
       "being updated",
       [(x.status_code, "being updated" in (_p9_json(x).get("message") or "")) for x in (d, u, rs)], [(409, True)] * 3)
    eq("one action per website (an Update holds the site): a Settings save that reinstalls it is not installed, and "
       "says why",
       (s.status_code, "being updated" in (_p9_json(s).get("message") or "")), (409, True))
    eq("one action per website (refused): the site is still there, no host call ran, no removal was audited",
       (_db333.session.get(_Site333, site.id) is not None, calls, _audits333(site, "website_delete")), (True, [], []))
    return site


def _s3_held_delete(st, calls, site):
    h = _site_holder(site.id, "delete")
    try:
        u = st.su.post("/websites/%d/update-image" % site.id, json={})
        _db333.session.expire_all()
        nightly = _ua333.update_site(_p9, _db333.session.get(_Site333, site.id), "automatic")
    finally:
        h.done()
    eq("one action per website (a Delete holds the site): Update answers 409 'being removed'; the nightly Update is "
       "not run, says so in the History, and installs nothing",
       (u.status_code, "being removed" in (_p9_json(u).get("message") or ""), nightly[0],
        [d for d, _ok in _audits333(site, "update_skipped")][-1:] and "being removed" in
        _audits333(site, "update_skipped")[-1][0], calls), (409, True, False, True, []))


def _s3_twice(st, calls, site):
    first = st.su.post("/websites/%d/delete" % site.id, json={"confirm": site.name})
    again = st.su.post("/websites/%d/delete" % site.id, json={"confirm": site.name})
    eq("one action per website: a Delete removes the site; a Delete again finds nothing (404, never a 500); the host "
       "was asked to remove it once, and one removal was audited",
       (first.status_code, again.status_code, calls.count("remove"), len(_audits333(site, "website_delete"))),
       (200, 404, 1, 1))


def _s3_gone(st, calls):
    site = _site333(st.remote, "p333gone")
    _db333.session.expire_all()
    site = _db333.session.get(_Site333, site.id)
    loaded = (site.id, site.name)         # the row read, as by a request that read it before a Delete
    con = _sql333.connect(_db333.engine.url.database, timeout=5)
    try:
        con.execute("DELETE FROM website WHERE id = ?", (loaded[0],))
        con.commit()
    finally:
        con.close()
    got = _ua333.update_site(_p9, site, "automatic")
    _db333.session.expunge(site)
    eq("one action per website: a site removed after the request read it is never installed again (the nightly "
       "Update answers 'removed' and asks the host nothing)", (got[0], str(got[1]), calls), (False, _w333.S_GONE, []))


def _s3_claims(st):
    from panel.services import website_claims as _cl333
    calls = _host333()
    site = _s3_held_update(st, calls)
    _s3_held_delete(st, calls, site)
    ok = st.su.post("/websites/%d/update-image" % site.id, json={})
    eq("one action per website control: with nothing holding it, Update installs the site once and lets it go",
       (ok.status_code, calls.count("install"), _cl333.running(site.id)), (200, 1, None))
    del calls[:]
    _s3_twice(st, calls, site)
    del calls[:]
    _s3_gone(st, calls)


_SECTIONS333.append(_s3_claims)


# ── 4. one action per website database ────────────────────────────────────────────────────────
def _s4_routes(st, site, row):
    h = _db_holder(row.id, "dump")
    try:
        reset = st.su.post("/websites/%d/databases/%d/reset-password" % (site.id, row.id), json={})
        delete = st.su.post("/websites/%d/databases/%d/delete" % (site.id, row.id), json={"confirm": row.name})
    finally:
        h.done()
    pw = _db_holder(row.id, "password")
    try:
        reveal = st.su.post("/websites/%d/databases/credentials" % site.id, json={"id": row.id})
    finally:
        pw.done()
    _db333.session.expire_all()
    eq("one action per website database (a dump holds it): reset and delete answer 409 saying so; a reveal during a "
       "reset answers 409 (the stored password is being replaced)",
       [(x.status_code, "password" not in _p9_json(x)) for x in (reset, delete, reveal)], [(409, True)] * 3)
    eq("one action per website database (refused): each refusal is audited, and the database is still there",
       ([ok for _d, ok in _audits333(site, "website_db_password")][-1:], [ok for _d, ok in
        _audits333(site, "website_db_delete")][-1:], _db333.session.get(_GDB333, row.id) is not None),
       ([False], [False], True))
    shown = st.su.post("/websites/%d/databases/credentials" % site.id, json={"id": row.id})
    eq("one action per website database control: with nothing holding it, the password is shown",
       (shown.status_code, bool(_p9_json(shown).get("password"))), (200, True))


def _s4_backup(st, site, row, calls):
    dumped, loaded = [], []
    _p9_patch(_d333, "_dump_rows", lambda *a: dumped.append(a[-1]) or "")
    _p9_patch(_d333, "_host_row", lambda rid: None)
    _p9_patch(_dbs333, "restore", lambda *a: loaded.append(a[3]) or (True, ""))
    _p9_patch(_wf333, "room_bytes", lambda remote, s: (10 ** 9, ""))
    _p9_patch(_wb333, "tidy", lambda *a: None)
    _p9_patch(_wb333, "create", lambda *a, **k: (True, "Backed up.", _BACKUP333))
    _p9_patch(_wb333, "check_archive", lambda *a: "")
    h = _db_holder(row.id, "password")
    try:
        made = st.su.post("/websites/%d/backups/create" % site.id, json={})
    finally:
        h.done()
    eq("one action per website database: Back up now while a reset holds a database is refused naming it, before "
       "anything is dumped",
       (made.status_code, row.name in (_p9_json(made).get("message") or ""), dumped), (502, True, []))
    later = {}

    def files_back(*a):
        later["h"] = _db_holder(row.id, "password")      # a reset starts between the files and the databases
        return True, ""
    _p9_patch(_wb333, "restore", files_back)
    try:
        rs = st.su.post("/websites/%d/backups/restore" % site.id, json={"name": _BACKUP333})
    finally:
        if later.get("h"):
            later["h"].done()
    eq("one action per website database: a restore whose database a reset holds does not load it, and says which",
       (rs.status_code, row.name in (_p9_json(rs).get("message") or ""), loaded), (502, True, []))
    _p9_patch(_wb333, "restore", lambda *a: (True, ""))
    ok = st.su.post("/websites/%d/backups/restore" % site.id, json={"name": _BACKUP333})
    eq("one action per website database control: with nothing holding it, a restore dumps first and loads the database",
       (ok.status_code, len(dumped) >= 1, loaded), (200, True, [row.name]))


def _s4_db_claims(st):
    calls = _host333()
    site = _site333(st.remote, "p333db")
    row = _sitedb333(site)
    _s4_routes(st, site, row)
    _s4_backup(st, site, row, calls)
    dropped = []
    _p9_patch(_d333, "drop_row", lambda *a: dropped.append(a[2].name) or (True, "Dropped."))
    gone = st.su.post("/websites/%d/databases/%d/delete" % (site.id, row.id), json={"confirm": row.name})
    eq("one action per website database control: with nothing holding it, Delete drops it once and lets it go",
       (gone.status_code, dropped, _d333._BUSY.get(row.id)), (200, [row.name], None))


_SECTIONS333.append(_s4_db_claims)


# ── 5. game Update now ──────────────────────────────────────────────────────────────────────────
def _s5_updates(st):
    gs = _gs333(st.remote, "p333-gmod", "p333gmod")
    gate, ran = _th333.Event(), []

    def teed(app, remote, sid, short, action, selfname, monitor=True):
        ran.append(action)
        gate.wait(20)
        return "", "", 0
    _p9_patch(_sh333, "game_account_write_refusal", lambda *a, **k: None)
    _p9_patch(_sd333, "_db_dump_before", lambda *a, **k: None)
    _p9_patch(_sd333, "_run_teed", teed)
    _p9_patch(_mon333, "_cached_player_count", lambda sid: 0)
    url = "/api/updates/game/%d" % gs.id
    try:
        first = st.su.post(url, json={"when": "now"})
        _wait333(lambda: bool(ran))
        burst = [st.su.post(url, json={"when": "now"}) for _ in range(3)]
        queued = st.su.post(url, json={"when": "empty"})
        page = st.su.post("/api/server/%d/action" % gs.id, json={"action": "update"})
        _db333.session.expire_all()
        pending = _db333.session.get(_GS333, gs.id).update_pending
    finally:
        gate.set()
    eq("game Update now x4 (POST /api/updates/game/<id>): the first starts; the others are refused 'already updating', "
       "and LinuxGSM's update ran once",
       ((_p9_json(first).get("success")), [(_p9_json(b).get("success"), "already updating" in
                                            (_p9_json(b).get("message") or "")) for b in burst], ran),
       (True, [(False, True)] * 3, ["update"]))
    eq("game updates: Update when empty is refused while an update runs (the server is not queued), and the server "
       "page's own Update is refused too",
       (_p9_json(queued).get("success"), bool(pending), "already updating" in (_p9_json(page).get("message") or "")),
       (False, False, True))
    _wait333(lambda: not _sh333.update_running(gs.id))
    st.su.post(url, json={"when": "empty"})
    _db333.session.expire_all()
    was = _db333.session.get(_GS333, gs.id).update_pending
    again = st.su.post(url, json={"when": "now"})
    _wait333(lambda: not _sh333.update_running(gs.id))
    _db333.session.expire_all()
    eq("game updates control: once the update ended its hold is gone; queued for when empty, then Update now runs and "
       "takes the server off the queue",
       (bool(was), _p9_json(again).get("success"), ran, bool(_db333.session.get(_GS333, gs.id).update_pending)),
       (True, True, ["update", "update"], False))


_SECTIONS333.append(_s5_updates)
_CLEANUPS333.append(lambda: [_sh333.update_release(i) for i in _ROWS333["servers"]])


# ── 6. throttles ─────────────────────────────────────────────────────────────────────────────────
def _s6_reveal(st, site, row):
    got = [st.su.post("/websites/%d/databases/credentials" % site.id, json={"id": row.id}) for _ in range(5)]
    last = got[3]
    eq("throttle (reveal, 3 a minute): three passwords shown, then 429 with Retry-After in whole seconds",
       ([r.status_code for r in got], last.headers.get("Retry-After", "").isdigit(),
        0 < int(last.headers.get("Retry-After") or 0) <= 61, "Try again in" in (_p9_json(last).get("message") or "")),
       ([200, 200, 200, 429, 429], True, True, True))
    eq("throttle (refused): audited once for the window, not once per refusal",
       [ok for _d, ok in _audits333(site, "website_throttled")], [False])
    other = st.su2.post("/websites/%d/databases/credentials" % site.id, json={"id": row.id})
    reset = st.su.post("/websites/%d/databases/%d/reset-password" % (site.id, row.id), json={})
    eq("throttle: the site is counted too (another user on it is refused); another kind of action is counted on its "
       "own (a reset by the same user is not refused by it)", (other.status_code, reset.status_code != 429), (429, True))


def _s6_unblock(st, site):
    _p9_patch(_wg333, "read", lambda remote: (True, []))
    before = len(_audits333(site, "website_unban"))
    got = [st.su.post("/websites/%d/blocked/unban" % site.id, json={"ip": "203.0.113.%d" % i}) for i in range(4)]
    rows = _audits333(site, "website_unban")[before:]
    eq("throttle (Unblock, 3 a minute): three answered (each already lifted), the fourth 429; every Unblock that ran "
       "is audited, an already-lifted one included",
       ([r.status_code for r in got], len(rows), all("already unblocked" in d for d, _ok in rows)),
       ([200, 200, 200, 429], 3, True))


def _s6_app_admin(st):
    wp = _site333(st.remote, "p333wp", kind="wordpress", app_recipe="wordpress")
    ran = []
    _p9_patch(_sw333, "app_admin_reset", lambda *a: ran.append(a[3]) or (True, "Done."))
    got = [st.su.post("/websites/%d/app-admin/reset" % wp.id, json={"user": "alice"}).status_code for _ in range(4)]
    eq("throttle (app administrator reset, 3 a minute): three resets reach WordPress, the fourth is refused 429",
       (got, len(ran)), ([200, 200, 200, 429], 3))


# What a Settings save puts in force on the app (session_policy.apply and the save route), put back after.
_LIVE_KEYS333 = ("SITE_ACTION_LIMIT", "STEP_UP_MINUTES", "PERMANENT_SESSION_LIFETIME", "SESSION_ABSOLUTE_SECONDS",
                 "REMEMBER_COOKIE_DURATION", "SESSION_PROTECTION", "REQUIRE_2FA")


def _s6_settings(st):
    saved, live = {}, {k: _p9.config.get(k) for k in _LIVE_KEYS333}
    form = {"session_idle_minutes": "30", "session_absolute_hours": "8", "remember_days": "3"}
    import panel.routes.admin_notifications as _an333
    pages = {}
    try:
        _p9_patch(_an333, "update_config", lambda mutate: mutate(saved))
        _p9_patch(_an333, "load_config", lambda: dict(saved))
        for value in (10, 50, 0):
            saved["site_action_limit"] = value
            pages[value] = st.su.get("/settings").get_data(as_text=True)
        saved["site_action_limit"] = 10
        r = st.su.c.post("/settings/save", data=dict(form, site_action_limit="50"))
        stored, applied = saved.get("site_action_limit"), _p9.config.get("SITE_ACTION_LIMIT")
        audit = _Audit333.query.filter_by(action="settings_update").order_by(_Audit333.id.desc()).first()
    finally:
        _p9.config.update(live)
        _p9_restore_all()

    def note(page, nid):
        i = page.find('id="%s"' % nid)
        return i >= 0 and "d-none" not in page[page.rfind("<div", 0, i):i]
    eq("throttle setting (Settings): the field shows the limit in force with the recommended value beside it",
       ['name="site_action_limit"' in pages[10], 'value="10"' in pages[10][pages[10].find('id="s-actions"'):][:300],
        "Recommended: 10." in pages[10]], [True, True, True])
    eq("throttle setting: 'Higher than recommended' past 10 and the 'Off' note at 0, neither inside the range",
       [(note(pages[v], "s-actions-note"), note(pages[v], "s-actions-off")) for v in (10, 50, 0)],
       [(False, False), (True, False), (False, True)])
    eq("throttle setting: a save stores it, puts it in force at once and names the change in the audit row",
       (r.status_code, stored, applied, bool(audit and "sensitive website actions 10 -> 50 a minute" in audit.detail)),
       (302, 50, 50, True))


def _s6_throttles(st):
    from panel.security import action_throttle as _thr333
    _host333()
    site = _site333(st.remote, "p333thr")
    row = _sitedb333(site)
    live = _p9.config.get("SITE_ACTION_LIMIT")
    _thr333.reset()
    _p9.config["SITE_ACTION_LIMIT"] = 3
    try:
        _s6_reveal(st, site, row)
        _s6_unblock(st, site)
        _s6_app_admin(st)
        _p9.config["SITE_ACTION_LIMIT"] = 0
        off = [st.su.post("/websites/%d/databases/credentials" % site.id, json={"id": row.id}).status_code
               for _ in range(6)]
        eq("throttle control: with the limit off (0) nothing is refused", off, [200] * 6)
    finally:
        _p9.config["SITE_ACTION_LIMIT"] = live
        _thr333.reset()


_SECTIONS333 += [_s6_throttles, _s6_settings]


# ── 7. Check games now ──────────────────────────────────────────────────────────────────────────
def _member333(name, perms, servers):
    import json
    u = _User333(username=name, password_hash=os.urandom(8).hex(), is_superadmin=False, is_active=True)
    grp = _Grp333(name=name + "-g", permissions=json.dumps(perms))
    grp.game_servers = list(servers)
    u.groups = [grp]
    _db333.session.add_all([u, grp])
    _db333.session.commit()
    _ROWS333["users"].append(u.id)
    _ROWS333["groups"].append(grp.id)
    return u


def _s7_check(st):
    from panel.routes import updates_game as _ug333
    a = _gs333(st.remote, "p333-chk-a", "p333chka")
    _gs333(st.remote, "p333-chk-b", "p333chkb")
    low = _Client333(_member333("p333-low", ["view_console"], [a]).id)
    gate, read = _th333.Event(), []

    def check_server(gs):
        read.append(gs.id)
        if gs.id == a.id:
            gate.wait(20)
    _p9_patch(_gu333, "check_server", check_server)
    mine = set(_ROWS333["servers"])
    _p9_patch(_ug333, "get_user_servers", lambda user: [g for g in _GS333.query.filter(_GS333.id.in_(mine))
                                                        if user.is_superadmin or g.id == a.id])
    try:
        first = _p9_json(low.post("/api/updates/games/check", json={}))
        _wait333(lambda: a.id in read)
        owner = _p9_json(st.su.post("/api/updates/games/check", json={}))
        _wait333(lambda: len(read) >= 2)
        again = _p9_json(low.post("/api/updates/games/check", json={}))
    finally:
        gate.set()
    _wait333(lambda: _ug333.checking() == 0)
    eq("Check games now: one user's check of their server does not stop another's (the owner's other servers are read); "
       "the same server is not read twice at once",
       (first.get("started"), owner.get("started"), sorted(read) == sorted([a.id] + [i for i in mine if i != a.id]),
        again.get("started")), (1, len(mine) - 1, True, 0))
    later = _p9_json(low.post("/api/updates/games/check", json={}))
    _wait333(lambda: _ug333.checking() == 0)
    eq("Check games now control: once a check ended, the server can be checked again", later.get("started"), 1)


_SECTIONS333.append(_s7_check)


# ── 8. the listener ─────────────────────────────────────────────────────────────────────────────
_LISTEN333 = r"""
import os, socket, sys
os.environ["EVENTLET_NO_GREENDNS"] = "yes"
sys.path.insert(0, sys.argv[2])
import eventlet.wsgi
from panel.core import wsgi_serve


class Served(Exception):
    pass


def _served(*a, **k):
    raise Served()


eventlet.wsgi.server = _served
port = int(sys.argv[1])
if sys.argv[3] == "held":
    first = socket.socket()
    first.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    first.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    first.bind(("127.0.0.1", port))
    first.listen(5)
try:
    wsgi_serve.serve(lambda env, start: [], "127.0.0.1", port)
except Served:
    print("SERVED")
except OSError as e:
    print("REFUSED %s" % e.errno)
"""


def _free333():
    import socket as _so333
    with _so333.socket() as so:
        so.bind(("127.0.0.1", 0))
        return so.getsockname()[1]


def _s8_listen():
    import errno
    from unit import REPO_ROOT as _root333
    out = {}
    for case in ("held", "free"):
        # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit.dangerous-subprocess-use-audit
        p = _sp333.run([_sys333.executable, "-c", _LISTEN333, str(_free333()), str(_root333), case],  # nosec B603
                       capture_output=True, text=True, timeout=60, check=False)
        out[case] = (p.stdout.strip().splitlines() or [p.stderr.strip()[-200:]])[-1]
    eq("the listener (wsgi_serve.serve): a second panel on a port another one serves fails with 'address in use' "
       "instead of joining it; on a free port it serves", (out["held"], out["free"]),
       ("REFUSED %d" % errno.EADDRINUSE, "SERVED"))


_OUTSIDE333.append(_s8_listen)


# ── running ─────────────────────────────────────────────────────────────────────────────────────
def _cleanup333():
    _db333.session.rollback()
    sites = _ROWS333["sites"] or [0]
    _Audit333.query.filter(_Audit333.website_id.in_(sites)).delete(synchronize_session=False)
    _Audit333.query.filter(_Audit333.game_server_id.in_(_ROWS333["servers"] or [0])).delete(synchronize_session=False)
    _GDB333.query.filter(_GDB333.website_id.in_(sites)).delete(synchronize_session=False)
    _Inv333.query.filter(_Inv333.note.like("customer p333%")).delete(synchronize_session=False)
    for g in _Grp333.query.filter(_Grp333.name.like(_wa333.CUSTOMER_GROUP_PREFIX + "p333%")).all():
        _db333.session.delete(g)
    for model, ids in ((_Site333, _ROWS333["sites"]), (_GS333, _ROWS333["servers"]), (_Grp333, _ROWS333["groups"]),
                       (_User333, _ROWS333["users"]), (_Remote333, _ROWS333["remotes"])):
        for i in ids:
            row = _db333.session.get(model, i)
            if row is not None:
                _db333.session.delete(row)
    _db333.session.commit()
    for done in _CLEANUPS333:
        done()


def _ran333(step, *args):
    """Run one section: True when it ran to the end, else False (the traceback kept in _ran333.last)."""
    import traceback
    try:
        step(*args)
        _ran333.last = ""
        return True
    except Exception:  # noqa: BLE001 - a section that raises is reported by name and the rest still run
        from flask import has_app_context
        if has_app_context():
            _db333.session.rollback()
        _ran333.last = traceback.format_exc()[-1500:]
        return False


_ran333.last = ""
for _sec333 in _OUTSIDE333:
    check("part333: %s ran to the end" % _sec333.__name__, _ran333(_sec333), _ran333.last)
_trips333 = len(_P9_TRIPPED)
with _p9.app_context():
    try:
        _p9_arm(who="part333")
        _r333, _su333, _su2333 = _rows333()

        class _St333:
            pass
        _st333 = _St333()
        _st333.su, _st333.su2, _st333.remote = _Client333(_su333.id), _Client333(_su2333.id), _r333
        for _sec333 in _SECTIONS333:
            check("part333: %s ran to the end" % _sec333.__name__, _ran333(_sec333, _st333), _ran333.last)
            _p9_restore_all()
            _p9_arm(who="part333")
        eq("part333: nothing reached a host (part12's tripwire)", _P9_TRIPPED[_trips333:], [])
    finally:
        _p9_restore_all()
        _cleanup333()
