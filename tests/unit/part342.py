"""Part 342 of the unit suite: a website's Update now runs in the background, so a long image build is never cut off.

A PHP site's Update builds its new image on its host (minutes on a small one). The request used to hold the whole
build: a phone that slept or a proxy that gave up ended it, and the Updates page said only "The update failed."
while the update went on. Now (routes/websites_update):

1. A quick Update answers as before: 200 with the install's sentence, its History row by the person who pressed it.
2. A long one answers 202 at WAIT_SECONDS with the address the page follows; that address says how long it has run,
   then how it ended. A second Update meanwhile is refused (409); another person's view is refused.
3. A failed Update says why, is put back on the image it ran before (the nightly window's own code), and sends no
   "Automatic update failed" alert (the person who pressed it sees it); the nightly window still sends it (control).
4. The pages: the Updates page follows the address and never calls an unanswered request a failed update; the site's
   page follows it too.

HOW IT RUNS. part12's app and its database; ssh_manager.websites.install is stubbed (nothing reaches a host:
part12's tripwire is armed). The update's thread is a real (green) thread, as in the panel.
"""
import os
import threading as _th342
import time as _time342

from flask import g as _g342

from unit.part01 import check, eq
from unit.part12 import _P9_TRIPPED, _p9, _p9_arm, _p9_client, _p9_patch, _p9_restore_all
from panel.core import config as _cfg342
from panel.db.models import AuditLog as _Audit342, RemoteServer as _Remote342, User as _User342
from panel.db.models import Website as _Site342, db as _db342
from panel.ops.ssh_manager import websites as _sw342
from panel.routes import websites as _w342
from panel.routes import websites_update as _wu342
from panel.services import notifications as _notif342
from panel.services import updates_auto as _ua342

_ROOT342 = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_ROWS342 = {"sites": [], "remotes": [], "users": []}
_CALLS342 = []          # (site id, rollback image) per install
_ALERTS342 = []
_GATE342 = {"event": None, "answer": (True, "The website was started.")}


def _install342(remote, site, db=None, start_it=True, restart=True):
    back = getattr(site, "rollback_image", "") or ""
    _CALLS342.append((site.id, back))
    ev = _GATE342["event"]
    if ev is not None and not back:
        ev.wait(10)
    return _GATE342["answer"] if not back else (True, "The website was started.")


def _seams342():
    _p9_patch(_sw342, "install", _install342)
    _p9_patch(_notif342, "notify", lambda *a, **k: _ALERTS342.append(a))
    _p9_patch(_w342, "current_image", lambda site: "sha256:new")


def _rows342():
    r = _Remote342(name="p342-host", host="127.0.0.1", port=22, username="u", auth_method="key", auth_credential="",
                   is_local=True, public_ip="198.51.100.82")
    su = _User342(username="p342-super", password_hash=os.urandom(8).hex(), is_superadmin=True, is_active=True)
    other = _User342(username="p342-other", password_hash=os.urandom(8).hex(), is_superadmin=False, is_active=True)
    _db342.session.add_all([r, su, other])
    _db342.session.commit()
    _ROWS342["remotes"].append(r.id)
    _ROWS342["users"] += [su.id, other.id]
    return r, su, other


def _site342(host, name):
    s = _Site342(remote_id=host.id, name=name, kind="php", state="running", php_version="8.4",
                 proxy_secret=_cfg342.encrypt_secret("p" * 40), image_digest="sha256:old", image_key="old")
    _db342.session.add(s)
    _db342.session.flush()
    s.account, s.port = "ws%d" % s.id, 20000 + s.id % 900
    _db342.session.commit()
    _ROWS342["sites"].append(s.id)
    return s


def _post342(uid, path):
    _g342.pop("_login_user", None)
    return _p9_client(uid).post(path, json={})


def _get342(uid, path):
    _g342.pop("_login_user", None)
    return _p9_client(uid).get(path)


def _rows_of342(site_id):
    _db342.session.expire_all()
    return [(a.action, a.username, bool(a.success), a.detail or "") for a in
            _Audit342.query.filter(_Audit342.website_id == site_id, _Audit342.action == "website_update")
            .order_by(_Audit342.id).all()]


def _wait_end342(site_id, limit=10.0):
    end = _time342.time() + limit
    while _time342.time() < end and _wu342.job(site_id).get("state") == "running":
        _time342.sleep(0.05)
    return _wu342.job(site_id).get("state")


# ── 1. quick ────────────────────────────────────────────────────────────────────────────────────
def _s1_quick(host, su, _other):
    site = _site342(host, "p342-quick")
    _GATE342.update(event=None, answer=(True, "The website was started."))
    r = _post342(su.id, "/websites/%d/update-image" % site.id)
    d = r.get_json() or {}
    eq("quick Update (POST /websites/<id>/update-image): answered as before, 200 with the install's sentence and no "
       "address to follow; its History row is the person's",
       (r.status_code, d.get("success"), d.get("message"), "status" in d, _rows_of342(site.id)),
       (200, True, "The website was started.", False, [("website_update", "p342-super", True,
                                                         "p342-super: image updated")]))


# ── 2. long ─────────────────────────────────────────────────────────────────────────────────────
def _s2_long(host, su, other):
    site = _site342(host, "p342-long")
    gate = _th342.Event()
    _GATE342.update(event=gate, answer=(True, "The website was started."))
    _p9_patch(_wu342, "WAIT_SECONDS", 0.3)
    t0 = _time342.time()
    r = _post342(su.id, "/websites/%d/update-image" % site.id)
    took = _time342.time() - t0
    d = r.get_json() or {}
    url = d.get("status") or ""
    try:
        run = _get342(su.id, url).get_json() or {} if url else {}
        again = _post342(su.id, "/websites/%d/update-image" % site.id)
        theirs = _get342(other.id, url).status_code if url else None
    finally:
        gate.set()
    ended = _wait_end342(site.id)
    fin = _get342(su.id, url).get_json() or {} if url else {}
    eq("long Update: answered 202 at WAIT_SECONDS (not held for the build) with the address to follow and the "
       "still-running sentence",
       (r.status_code, d.get("success"), d.get("started"), url, took < 5, d.get("message", "")[:14]),
       (202, True, True, "/websites/%d/update-status" % site.id, True, "Still updating"))
    eq("long Update (GET /websites/<id>/update-status): running, for how long; a second Update meanwhile is refused "
       "409; another person (no right on the site) is refused",
       (run.get("state"), isinstance(run.get("seconds"), int), run.get("message"), again.status_code, theirs),
       ("running", True, "", 409, 404))
    eq("long Update: it ran to the end in the background; the address then says done with its sentence, and the "
       "History row is the person's",
       (ended, fin.get("state"), fin.get("message"), _rows_of342(site.id)[-1][:3]),
       ("done", "done", "The website was started.", ("website_update", "p342-super", True)))


# ── 3. failed ───────────────────────────────────────────────────────────────────────────────────
def _s3_failed(host, su, _other):
    site = _site342(host, "p342-fail")
    _GATE342.update(event=None, answer=(False, "The site's image could not be built."))
    del _CALLS342[:]
    del _ALERTS342[:]
    r = _post342(su.id, "/websites/%d/update-image" % site.id)
    d = r.get_json() or {}
    row = (_rows_of342(site.id) or [("", "", None, "")])[-1]
    eq("failed Update: says why (502), is put back on the image it ran before (a second install from it), its History "
       "row says both, and no 'Automatic update failed' alert is sent for an Update a person pressed",
       (r.status_code, d.get("message"), _CALLS342, row[2], "put back on its previous image" in row[3], _ALERTS342),
       (502, "The site's image could not be built.", [(site.id, ""), (site.id, "sha256:old")], False, True, []))
    site2 = _site342(host, "p342-night")
    del _ALERTS342[:]
    with _p9.test_request_context():
        _ua342.update_site(_p9, _db342.session.get(_Site342, site2.id), _ua342.ACTOR)
    eq("failed Update (control): the nightly window's failed update still sends the alert", len(_ALERTS342), 1)


# ── 4. the pages ────────────────────────────────────────────────────────────────────────────────
def _read342(rel):
    with open(os.path.join(_ROOT342, rel), encoding="utf-8") as fh:
        return fh.read()


def _s4_pages(*_a):
    upd, site = _read342("panel/static/js/updates.js"), _read342("panel/static/js/website_site.js")
    eq("pages: the Updates page follows a still-running update's address, and an answer it cannot read (a request "
       "cut off) says the update may still be running, never 'The update failed.'; the site's page follows it too",
       ("follow(d.status, d.message)" in upd, "return {success: false};" in upd, "The panel did not answer. The update may still be running" in upd,
        "followUpdate(d.status" in site),
       (True, False, True, True))


def _cleanup342():
    _db342.session.rollback()
    for sid in _ROWS342["sites"]:
        _wu342.forget(sid)
    for model, ids in ((_Site342, _ROWS342["sites"]), (_User342, _ROWS342["users"]), (_Remote342, _ROWS342["remotes"])):
        for i in ids:
            row = _db342.session.get(model, i)
            if row is not None:
                _db342.session.delete(row)
    _db342.session.commit()


def _ran342(step, *args):
    """Run one section: True when it ran to the end, else False (the traceback kept in _ran342.last)."""
    import traceback
    try:
        step(*args)
        _ran342.last = ""
        return True
    except Exception:  # noqa: BLE001 - a section that raises is reported by name and the rest still run
        _db342.session.rollback()
        _ran342.last = traceback.format_exc()[-1500:]
        return False


_ran342.last = ""
_trips342 = len(_P9_TRIPPED)
with _p9.app_context():
    try:
        _p9_arm(who="part342")
        _seams342()
        _host342, _su342, _other342 = _rows342()
        for _sec342 in (_s1_quick, _s2_long, _s3_failed, _s4_pages):
            check("part342: %s ran to the end" % _sec342.__name__, _ran342(_sec342, _host342, _su342, _other342),
                  _ran342.last)
        eq("part342: nothing reached a host (part12's tripwire)", _P9_TRIPPED[_trips342:], [])
    finally:
        _GATE342["event"] = None
        _p9_restore_all()
        _w342._STATUS.clear()
        _cleanup342()
