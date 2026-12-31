"""Part 354 of the unit suite: a website's account is its own, and its run state is the one asked for.

1. A site being made never gets an account that is already on its host (a restored backup, a panel installed again): it is
   refused in words, and neither its undo nor its Delete touches that account; its number and port are clear of what the
   host has; a create whose answer was lost is undone; the superadmin's check of the host names the accounts left over.

HOW IT RUNS. part12's app and its database; the host is a scratch folder: its account list, homes and listening ports are
files, read by the panel's own shell text through real bash with stand-in getent and ss first on its PATH, and the helper
is a recorded stand-in that adds and removes accounts there. Nothing reaches a host (part12's tripwire is armed).
"""
import os
import shutil as _sh354
import subprocess as _sp354  # nosec B404 - bash runs the panel's own shell text over a scratch home
import tempfile as _tmp354
from types import SimpleNamespace as _NS354

from flask import g as _g354

from unit.part01 import eq
from unit.part12 import _P9_TRIPPED, _p9, _p9_arm, _p9_client, _p9_patch, _p9_restore_all
from panel.db.models import RemoteServer as _Remote354, User as _User354, Website as _Site354, db as _db354
from panel.ops.ssh_manager import _core as _core354
from panel.ops.ssh_manager import websites as _sw354
from panel.routes import websites as _w354
from panel.routes import websites_apps as _wapps354
from panel.security import account_guard as _guard354

_TREE354 = _tmp354.mkdtemp(prefix="lgsm-unit-p354-")
_REAL_ACCOUNTS354 = _sw354.host_accounts
_ROWS354 = {"remotes": [], "users": []}
_VERBS354 = []          # (verb, args) the helper was asked
_SHELLS354 = []         # (account, shell text) run as a site's account
_HOST354 = {"reads": True, "create": None, "made": (True, "ok")}


class _Inline354:
    """threading.Thread that runs its target at start(), in the caller's thread."""

    def __init__(self, target=None, args=(), kwargs=None, daemon=None):
        self._t, self._a, self._k = target, args, kwargs or {}

    def start(self):
        self._t(*self._a, **self._k)


# ── the scratch host ────────────────────────────────────────────────────────────────────────────
def _passwd354():
    with open(_TREE354 + "/passwd", encoding="ascii") as fh:
        return fh.read().split()


def _set_passwd354(names):
    with open(_TREE354 + "/passwd", "w", encoding="ascii") as fh:
        fh.write("".join("%s\n" % n for n in names))


def _add_account354(name, text="theirs"):
    """An account on the scratch host with a file in its home."""
    _set_passwd354(_passwd354() + [name])
    os.makedirs("%s/home/%s" % (_TREE354, name), exist_ok=True)
    with open("%s/home/%s/page.html" % (_TREE354, name), "w", encoding="ascii") as fh:
        fh.write(text)


def _drop_account354(name):
    _set_passwd354([n for n in _passwd354() if n != name])
    _sh354.rmtree("%s/home/%s" % (_TREE354, name), ignore_errors=True)


def _page354(name):
    """What the account's file holds, or None when it is gone."""
    try:
        with open("%s/home/%s/page.html" % (_TREE354, name), encoding="ascii") as fh:
            return fh.read()
    except OSError:
        return None


def _run354(remote, command, timeout=30, sudo=None, stdin_text=None):
    """run_command: the panel's account read by real bash over the scratch host; anything else is refused."""
    if not _HOST354["reads"] or "getent passwd" not in command:
        return "", "part354: no answer", 255
    env = dict(os.environ, PATH=_TREE354 + "/bin:" + os.environ["PATH"])
    # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit.dangerous-subprocess-use-audit
    r = _sp354.run(["bash", "-c", command.replace("/home/", _TREE354 + "/home/")],  # nosec B603 B607
                   capture_output=True, text=True, timeout=timeout, check=False, env=env)
    return r.stdout, r.stderr, r.returncode


def _verb354(remote, verb, args=(), timeout=120, doc=None):
    """The helper: website accounts made and removed on the scratch host as the real one does, old or new."""
    _VERBS354.append((verb, tuple(args)))
    if verb == "website-account-create":
        name = args[0]
        if name in _passwd354():
            return True, "account=present\nsubids=present\nlinger=on"
        _add_account354(name, "own")
        if _HOST354["create"] is not None:
            return _HOST354["create"]()
        return True, "account=created\nsubids=added\nlinger=on"
    if verb == "website-account-remove":
        _drop_account354(args[0])
        return True, "account=removed"
    return True, ""


def _as_site354(remote, account, sh, timeout=120, stdin_text=None):
    _SHELLS354.append((account, sh))
    return True, ""


def _script354(name, text):
    path = "%s/bin/%s" % (_TREE354, name)
    with open(path, "w", encoding="ascii") as fh:
        fh.write("#!/bin/sh\n" + text)
    # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- 0o700: owner-only, in this test's temp dir
    os.chmod(path, 0o700)


def _seams354():
    os.makedirs(_TREE354 + "/bin")
    os.makedirs(_TREE354 + "/home")
    _set_passwd354(["root", "daemon"])
    _script354("getent", "sed 's/$/:x:1:1::\\/:\\/bin\\/sh/' %s/passwd\n" % _TREE354)
    _script354("ss", "echo 'LISTEN 0 4096 127.0.0.1:20000 0.0.0.0:*'\n")
    _p9_patch(_sw354, "host_accounts", _REAL_ACCOUNTS354)
    _p9_patch(_core354, "run_command", _run354)
    _p9_patch(_sw354, "_helper", _verb354)
    _p9_patch(_sw354, "_as_site", _as_site354)
    _p9_patch(_sw354, "runtime_ready", lambda remote: "")
    _p9_patch(_sw354, "_install_made", lambda *a, **k: _HOST354["made"])
    _p9_patch(_w354, "threading", _NS354(Thread=_Inline354))
    _p9_patch(_w354, "reconcile_proxy", lambda *a, **k: (True, "ok"))
    _p9_patch(_guard354, "step_up_needed", lambda *a, **k: False)


def _rows354():
    r = _Remote354(name="p354-host", host="127.0.0.1", port=22, username="u", auth_method="key", auth_credential="",
                   is_local=True, public_ip="198.51.100.54")
    su = _User354(username="p354-super", password_hash=os.urandom(8).hex(), is_superadmin=True, is_active=True)
    _db354.session.add_all([r, su])
    _db354.session.commit()
    _ROWS354["remotes"].append(r.id)
    _ROWS354["users"].append(su.id)
    return r, su


def _asked354():
    """Forget who asked last and what they may reach, which a new request looks up."""
    _g354.pop("_login_user", None)
    _g354.pop("_websites_access_cache", None)


def _post354(uid, path, data=None):
    _asked354()
    return _p9_client(uid).post(path, json=data or {})


def _get354(uid, path):
    _asked354()
    return _p9_client(uid).get(path).get_json() or {}


def _named354(name):
    _db354.session.expire_all()
    return _Site354.query.filter_by(name=name).first()


def _seq354():
    return _db354.session.execute(_db354.text("SELECT seq FROM sqlite_sequence WHERE name = 'website'")).scalar() or 0


def _removed354():
    return [a[0] for v, a in _VERBS354 if v == "website-account-remove"]


# ── 1. a new site's account is its own ──────────────────────────────────────────────────────────
def _s1_number(host, su):
    old = "ws%d" % (_seq354() + 5)
    _add_account354(old)
    r = _post354(su.id, "/websites/add", {"name": "p354-first", "kind": "static", "host_id": host.id})
    site = _named354("p354-first")
    eq("accounts (POST /websites/add on a host with a website account past the database's numbers, as after a restored "
       "backup): the new site's number is above it, its port one nothing listens on, and it runs in an account made for it",
       (r.status_code, site.account, site.port, site.state, site.account_held, _page354(old), _page354(site.account)),
       (200, "ws%d" % (int(old[2:]) + 1), 20001, "running", True, "theirs", "own"))
    left = "ws%d" % (site.id + 3)
    os.makedirs("%s/home/%s" % (_TREE354, left))
    _post354(su.id, "/websites/add", {"name": "p354-second", "kind": "static", "host_id": host.id})
    second = _named354("p354-second")
    eq("accounts (POST /websites/add): a home folder left without its account counts too", second.account,
       "ws%d" % (int(left[2:]) + 1))
    got = _get354(su.id, "/websites/proxy/status?host_id=%d" % host.id)
    eq("accounts (GET /websites/proxy/status): the superadmin is told the website accounts and homes no website here has, "
       "and none of the ones that have one", got.get("left_accounts"), [old, left])
    _HOST354["reads"] = False
    r = _post354(su.id, "/websites/add", {"name": "p354-unread", "kind": "static", "host_id": host.id})
    unread = (r.status_code, (r.get_json() or {}).get("message"), _named354("p354-unread"))
    _HOST354["reads"] = True
    eq("accounts (POST /websites/add): a host whose accounts could not be read is refused in words and no site is made",
       unread, (502, _sw354.ACCOUNTS_UNREAD, None))
    del _VERBS354[:]
    account = second.account
    r = _post354(su.id, "/websites/%d/delete" % second.id, {"confirm": second.name})
    eq("accounts (POST /websites/<id>/delete, control): a site's own account is removed with it",
       (r.status_code, _removed354(), _named354("p354-second")), (200, [account], None))
    return old


def _late_account354():
    """Another website's account of the new site's name appears after its number was chosen (or its list was wrong)."""
    real = _w354.new_site

    def new_site(*a, **k):
        site = real(*a, **k)
        _add_account354(site.account)
        return site
    _p9_patch(_w354, "new_site", new_site)
    return real


def _s1_taken(host, su):
    real = _late_account354()
    del _VERBS354[:], _SHELLS354[:]
    _post354(su.id, "/websites/add", {"name": "p354-taken", "kind": "static", "host_id": host.id})
    site = _named354("p354-taken")
    sid, theirs = site.id, "ws%d" % site.id
    eq("accounts (POST /websites/add, an account of the site's name is already there): the first install refuses it in "
       "words, asks the helper nothing, and the row no longer names it",
       (site.state, site.state_reason, site.account, _VERBS354[:], _page354(theirs)),
       ("failed", _sw354.ACCOUNT_TAKEN[:200], None, [], "theirs"))
    _post354(su.id, "/websites/%d/start" % sid)
    _post354(su.id, "/websites/%d/stop" % sid)
    page = _get354(su.id, "/api/websites/%d" % sid)
    eq("accounts: Start and Stop on that site run nothing in the other website's account, and its page still opens",
       ([a for a, _s in _SHELLS354 if a], [a for _v, a in _VERBS354 if theirs in a], page.get("success"),
        _page354(theirs)), ([], [], True, "theirs"))
    r = _post354(su.id, "/websites/%d/delete" % sid, {"confirm": "p354-taken"})
    eq("accounts (POST /websites/<id>/delete): deleting that site leaves the other website's account and files",
       (r.status_code, _named354("p354-taken"), _removed354(), _page354(theirs)), (200, None, [], "theirs"))
    _w354.new_site = real


def _s1_present(host, su):
    """The helper's own answer, when the account was not on the list the panel read."""
    real = _late_account354()
    _p9_patch(_sw354, "host_accounts", lambda remote: {"accounts": set(), "homes": set(), "ports": set()})
    del _VERBS354[:]
    _post354(su.id, "/websites/add", {"name": "p354-present", "kind": "static", "host_id": host.id})
    site = _named354("p354-present")
    said, theirs = site.state_reason, "ws%d" % site.id
    r = _post354(su.id, "/websites/%d/delete" % site.id, {"confirm": site.name})
    eq("accounts (POST /websites/add, then Delete): an account the helper answers is `present` is refused by a first install "
       "and never removed", (said, _removed354(), r.status_code, _page354(theirs)),
       (_sw354.ACCOUNT_TAKEN[:200], [], 200, "theirs"))
    _w354.new_site = real
    _p9_patch(_sw354, "host_accounts", _REAL_ACCOUNTS354)


def _s1_lost(host, su):
    def lost():
        raise TimeoutError("no answer")
    _HOST354["create"] = lost
    del _VERBS354[:]
    _post354(su.id, "/websites/add", {"name": "p354-lost", "kind": "static", "host_id": host.id})
    _HOST354["create"] = None
    site = _named354("p354-lost")
    eq("accounts (POST /websites/add): a create whose answer never came is undone: the account it made is gone, and the site "
       "says it failed", (site.state, _removed354(), site.account in _passwd354(), site.account_held),
       ("failed", [site.account], False, False))
    _post354(su.id, "/websites/%d/start" % site.id)
    site = _named354("p354-lost")
    eq("accounts (POST /websites/<id>/start, control): setting that site up again makes its account and runs it",
       (site.state, site.account_held, _page354(site.account)), ("running", True, "own"))


def _s1_app(host, su):
    """An app install: its undo, over another website's account and over its own."""
    recipe = {"name": "Demo", "kind": "static", "version": "1.0"}
    _p9_patch(_wapps354, "_recipe", lambda name: (recipe, None))
    _p9_patch(_wapps354, "_steps", lambda site: [])
    form = {"app": "demo", "host_id": host.id, "admin_user": "siteowner", "admin_email": "owner@example.org"}
    real = _late_account354()
    del _VERBS354[:]
    r = _post354(su.id, "/websites/install-app", dict(form, name="p354-app", domain="p354-app.example.org"))
    sid = (r.get_json() or {}).get("id") or 0
    job = _wapps354.job_status(sid, su) or {}
    eq("accounts (POST /websites/install-app, an account of the site's name is already there): the install says why, and its "
       "undo leaves the account and files", (r.status_code, job.get("state"), job.get("gone"), _removed354(),
                                             (job.get("error") or "").startswith(_sw354.ACCOUNT_TAKEN[:200]),
                                             _page354("ws%d" % sid)), (200, "failed", True, [], True, "theirs"))
    _w354.new_site = real
    _HOST354["made"] = (False, _sw354.FAILED)
    del _VERBS354[:]
    r = _post354(su.id, "/websites/install-app", dict(form, name="p354-app2", domain="p354-app2.example.org"))
    _HOST354["made"] = (True, "ok")
    sid = (r.get_json() or {}).get("id") or 0
    eq("accounts (POST /websites/install-app, control): a failed install removes the account it made, and only that one",
       (set(_removed354()), "ws%d" % sid in _passwd354(), _named354("p354-app2")), ({"ws%d" % sid}, False, None))


def _s1_existing(su, old):
    """Sites that have their account: an update's install takes it as it is, one from before the column too."""
    for held in (True, None):
        site = _named354("p354-first")
        site.account_held = held
        _db354.session.commit()
        del _VERBS354[:]
        with _p9.test_request_context("/"):
            good = _w354.install_site(site)[0]
            _HOST354["made"] = (False, _sw354.FAILED)
            bad = _w354.install_site(site)[0]
        _HOST354["made"] = (True, "ok")
        eq("accounts (install_site on a site that has its account, account_held %s, control): `present` is accepted, and a "
           "failure removes nothing" % held, (good, bad, _removed354(), _page354(site.account)), (True, False, [], "own"))
    del _VERBS354[:]
    r = _post354(su.id, "/websites/%d/delete" % site.id, {"confirm": site.name})
    eq("accounts (POST /websites/<id>/delete on a site from before the column, control): its account goes with it",
       (r.status_code, _removed354(), _page354(old)), (200, ["ws%d" % (int(old[2:]) + 1)], "theirs"))


# ── the run ─────────────────────────────────────────────────────────────────────────────────────
def _cleanup354():
    _db354.session.rollback()
    for site in _Site354.query.filter(_Site354.name.like("p354-%")).all():
        _db354.session.delete(site)
    _db354.session.commit()
    for model, key in ((_User354, "users"), (_Remote354, "remotes")):
        for i in _ROWS354[key]:
            row = _db354.session.get(model, i)
            if row is not None:
                _db354.session.delete(row)
    _db354.session.commit()
    _db354.session.remove()


def _run_all354():
    trips = len(_P9_TRIPPED)
    with _p9.app_context():
        try:
            _p9_arm(who="part354")
            _seams354()
            host, su = _rows354()
            old = _s1_number(host, su)
            _s1_taken(host, su)
            _s1_present(host, su)
            _s1_lost(host, su)
            _s1_app(host, su)
            _s1_existing(su, old)
            eq("part354: nothing reached a host (part12's tripwire)", _P9_TRIPPED[trips:], [])
        finally:
            _p9_restore_all()
            _cleanup354()
            _sh354.rmtree(_TREE354, ignore_errors=True)


_run_all354()
