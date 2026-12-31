"""Part 354 of the unit suite: a website's account is its own, and its run state is the one asked for.

1. A site being made never gets an account that is already on its host (a restored backup, a panel installed again): it is
   refused in words, and neither its undo nor its Delete touches that account; its number and port are clear of what the
   host has; a create whose answer was lost is undone; the superadmin's check of the host names the accounts left over.
2. A Stop pressed while an Update or a restore runs holds; a restore needs its site stopped and says when it stays down;
   an Update that fails for good shows as failed.
3. A stopped site's units are kept from starting at a boot until its Start, those stopped before that too (real bash).
4. A disk reading is judged against the limit in force when it ends.
5. Take offline and a domain's removal the host did not take are put back; WordPress's address moves before its primary
   domain goes.
6. An allow list the host did not take is applied again; a DNS check that got no answer changes nothing.
7. A password reset and a new domain wait for a restore; one page cache build per host; a home left behind is named.

HOW IT RUNS. part12's app and its database; the host is a scratch folder: its account list, homes and listening ports are
files, read by the panel's own shell text through real bash with stand-in getent and ss first on its PATH, and the helper
is a recorded stand-in that adds and removes accounts there. Nothing reaches a host (part12's tripwire is armed).
"""
import contextlib as _ctx354
import fcntl as _fcntl354
import importlib.machinery as _mach354
import importlib.util as _ilu354
import io as _io354
import os
import shutil as _sh354
import socket as _socket354
import subprocess as _sp354  # nosec B404 - bash runs the panel's own shell text over a scratch home
import tempfile as _tmp354
import threading as _th354
from types import SimpleNamespace as _NS354

from flask import g as _g354

from unit.part01 import _root, eq
from unit.part12 import _P9_TRIPPED, _p9, _p9_arm, _p9_client, _p9_patch, _p9_restore_all
from panel.core import config as _cfg354
from panel.core.clock import utcnow as _utcnow354
from panel.db.models import AuditLog as _Audit354, WebsiteDomain as _Dom354, WebsiteProxy as _Proxy354
from panel.db.models import RemoteServer as _Remote354, User as _User354, Website as _Site354, db as _db354
from panel.ops.ssh_manager import _core as _core354
from panel.ops.ssh_manager import websites as _sw354
from panel.routes import websites as _w354
from panel.routes import databases_sites as _dbsites354, databases_sites_reset as _reset354
from panel.routes import websites_apps as _wapps354, websites_backups as _wbk354
from panel.routes import websites_proxy as _wpx354
from panel.security import account_guard as _guard354
from panel.services import updates_auto as _ua354
from panel.services import website_claims as _claims354, website_disk as _disk354, website_dns as _dns354
from panel.services import website_ownership as _own354
from panel.services import websites as _ws354, websites_allow_url as _allow354

_TREE354 = _tmp354.mkdtemp(prefix="lgsm-unit-p354-")
_REAL_ACCOUNTS354, _REAL_MADE354 = _sw354.host_accounts, _sw354._install_made
_REAL_THREADING354 = _w354.threading
_PUBLIC354, _OTHER354 = "93.184.216.34", "1.0.0.1"          # the host's address, and one that is not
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
def _accounts354():
    with open(_TREE354 + "/accounts", encoding="ascii") as fh:
        return fh.read().split()


def _set_accounts354(names):
    with open(_TREE354 + "/accounts", "w", encoding="ascii") as fh:
        fh.write("".join("%s\n" % n for n in names))


def _add_account354(name, text="theirs"):
    """An account on the scratch host with a file in its home."""
    _set_accounts354(_accounts354() + [name])
    os.makedirs("%s/home/%s" % (_TREE354, name), exist_ok=True)
    with open("%s/home/%s/page.html" % (_TREE354, name), "w", encoding="ascii") as fh:
        fh.write(text)


def _drop_account354(name):
    _set_accounts354([n for n in _accounts354() if n != name])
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
        if name in _accounts354():
            return True, "account=present\nsubids=present\nlinger=on"
        _add_account354(name, "own")
        answer = _HOST354["create"]
        if callable(answer):
            return answer()
        return True, "account=created\nsubids=added\nlinger=on"
    if verb == "website-account-remove":
        _drop_account354(args[0])
        return True, "account=removed" + ("\nhome=left" if _HOST354.get("home_left") else "")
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
    _set_accounts354(["root", "daemon"])
    _script354("getent", "sed 's/$/:x:1:1::\\/:\\/bin\\/sh/' %s/accounts\n" % _TREE354)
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
                   is_local=True, public_ip=_PUBLIC354)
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
       "says it failed", (site.state, _removed354(), site.account in _accounts354(), site.account_held),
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
       (set(_removed354()), "ws%d" % sid in _accounts354(), _named354("p354-app2")), ({"ws%d" % sid}, False, None))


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


# ── the site's own shells, run by real bash over its scratch home ───────────────────────────────
_SYSTEMCTL354 = """
case "$*" in
  *is-active*) cat "$SITE_HOME/active" 2>/dev/null ;;
  *" stop "*lgsm-site.service*) echo inactive > "$SITE_HOME/active" ;;
  *start*lgsm-site.service*)
    [ -e "$SITE_HOME/.config/systemd/user/lgsm-site.service.d/50-lgsm-stopped.conf" ] || echo active > "$SITE_HOME/active" ;;
esac
true
"""
_STEP354 = {"install": None, "start": None, "fail": ()}      # what happens during a step; the steps that fail


def _kind354(sh):
    """Which of the panel's shells `sh` is: install, start, stop, or "" (a reading)."""
    for word, mark in (("install", _ws354._MARK_INSTALLED), ("start", _ws354._MARK_STARTED), ("stop", _ws354._MARK_STOPPED)):
        if "echo " + mark in sh:
            return word
    return ""


def _bash354(remote, account, sh, timeout=120, stdin_text=None):
    """_as_site: the start, stop and measuring shells run for real; an install only lays out the site's folders."""
    kind, home = _kind354(sh), "%s/home/%s" % (_TREE354, account)
    _SHELLS354.append((account, kind))
    then = _STEP354.get(kind)
    if then is not None:
        _STEP354[kind] = None
        then()
    if kind in _STEP354["fail"]:
        return False, ""
    if kind == "install":
        return True, _ws354._MARK_INSTALLED
    text = sh.replace(_ws354._ENV, 'cd "$SITE_HOME" || exit 1; ').replace("/home/%s" % account, home)
    env = dict(os.environ, PATH=_TREE354 + "/bin:" + os.environ["PATH"], SITE_HOME=home)
    # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit.dangerous-subprocess-use-audit
    r = _sp354.run(["bash", "-c", text], capture_output=True, text=True, timeout=timeout, check=False,  # nosec B603 B607
                   env=env)
    return r.returncode == 0, r.stdout


def _running354(site, on=None):
    """Whether the stand-in systemctl says the site's container runs (set to `on` when given)."""
    path = "%s/home/%s/active" % (_TREE354, site.account)
    if on is not None:
        with open(path, "w", encoding="ascii") as fh:
            fh.write("active\n" if on else "inactive\n")
    with open(path, encoding="ascii") as fh:
        return fh.read() == "active\n"


def _kept354(site):
    """The units of the site that a boot of its host would skip."""
    got = []
    for path in _ws354._kept_files():
        with _ctx354.suppress(OSError):
            with open("%s/home/%s/%s" % (_TREE354, site.account, path), encoding="utf-8") as fh:
                if "\n[Unit]\nConditionPathExists=!/\n" in fh.read():
                    got.append(path.split("/")[-2])
    return got


def _boot354(site):
    """The host starts again: the account's manager starts the site's unit, as `systemctl start` would."""
    _running354(site, False)
    _bash354(None, site.account, "systemctl --user start lgsm-site.service")
    return _running354(site)


def _site354(host, name, state="running", kind="static", **cols):
    s = _Site354(remote_id=host.id, name=name, kind=kind, state=state, disk_mb=100, account_held=True,
                 proxy_secret=_cfg354.encrypt_secret("p" * 40), **cols)
    _db354.session.add(s)
    _db354.session.flush()
    s.account, s.port = "ws%d" % s.id, 20100 + s.id % 800
    _db354.session.commit()
    _add_account354(s.account, "own")
    os.makedirs("%s/home/%s/site/html" % (_TREE354, s.account))
    _running354(s, state == "running")
    return s


def _domain354(site, name, primary=True, **cols):
    d = _Dom354(website_id=site.id, domain=name, is_primary=primary,
                **dict({"verified_at": _utcnow354(), "dns_state": "matching", "owner_proof": "host"}, **cols))
    _db354.session.add(d)
    _db354.session.commit()
    return d


def _in_thread354(fn, *args):
    """Run `fn` in a thread of its own (so with a database session of its own): what it returned."""
    got = []
    t = _th354.Thread(target=lambda: got.append(fn(*args)))
    t.start()
    t.join(60)
    return got[0] if got else None


def _stop354(uid, sid):
    """A person's Stop from another request, while this one runs."""
    return _in_thread354(lambda: _p9_client(uid).post("/websites/%d/stop" % sid, json={}).status_code)


def _again354(site_id):
    _db354.session.expire_all()
    return _db354.session.get(_Site354, site_id)


def _seams354_2():
    _script354("systemctl", _SYSTEMCTL354)
    _p9_patch(_sw354, "_as_site", _bash354)
    _p9_patch(_sw354, "_install_made", _REAL_MADE354)
    _p9_patch(_sw354, "_ids", lambda remote, site: ((1001, 1001), {"os": "24.04", "podman": "podman version 5.4.0",
                                                                   "cpu_delegated": True}))
    _p9_patch(_sw354, "_site_bundle", lambda *a, **k: ("", "docker.io/library/x@sha256:" + "a" * 64, None))
    _p9_patch(_w354, "threading", _REAL_THREADING354)
    _p9_patch(_wbk354, "game_account_write_refusal", lambda *a, **k: None)
    _p9_patch(_wbk354._wb, "check_archive", lambda *a, **k: "")
    _p9_patch(_wbk354, "make_backup", lambda site, spare="": (True, "ok", "backup-safety.tar.gz"))
    _p9_patch(_dbsites354, "restore_after_backup", lambda site: (True, "Backup restored."))
    _p9_patch(_disk354, "PAUSE", 0)


# ── 2. a Stop while something runs, a restore, a failed update ──────────────────────────────────
def _s2_stop(host, su):
    got = {}
    for name, step in (("the image build", "install"), ("the start", "start"), ("nothing (control)", None)):
        site = _site354(host, "p354-up%d" % len(got))
        sid = site.id
        pressed = []
        if step:
            _STEP354[step] = lambda pressed=pressed, sid=sid: pressed.append(_stop354(su.id, sid))
        r = _post354(su.id, "/websites/%d/update-image" % sid)
        site = _again354(sid)
        got[name] = (r.status_code, pressed, site.state, _running354(site))
    eq("Stop during an Update (POST /websites/<id>/stop beside /update-image): the site stays stopped, on its page and on "
       "its host, whether it lands in the image build or in the start; an Update nobody stops runs (control)", got,
       {"the image build": (200, [200], "stopped", False), "the start": (200, [200], "stopped", False),
        "nothing (control)": (200, [], "running", True)})


def _restore354(su, site):
    r = _post354(su.id, "/websites/%d/backups/restore" % site.id, {"name": "backup-20261231-010203.tar.gz"})
    return r.status_code, (r.get_json() or {}).get("message") or ""


def _s2_restore(host, su):
    unpacked, during = [], []

    def restore(remote, account, name):
        unpacked.append(account)
        for fn in during:
            fn()
        return True, "ok"
    _p9_patch(_wbk354._wb, "restore", restore)
    site = _site354(host, "p354-restore")
    sid = site.id
    code, said = _restore354(su, site)
    site = _again354(sid)
    eq("restore (POST /websites/<id>/backups/restore, control): a running site is restored and runs again",
       (code, said, site.state, _running354(site)), (200, "Backup restored.", "running", True))
    during.append(lambda: _stop354(su.id, sid))
    code, _said = _restore354(su, site)
    del during[:]
    site = _again354(sid)
    eq("restore: a Stop pressed while it runs holds: the site is not started again",
       (code, site.state, _running354(site)), (200, "stopped", False))
    site = _site354(host, "p354-restore2")
    del unpacked[:]
    _STEP354["fail"] = ("stop",)
    code, said = _restore354(su, site)
    _STEP354["fail"] = ()
    eq("restore: a site that could not be stopped is refused, its files and databases untouched",
       (code, said.startswith("The website could not be stopped, so nothing was restored."), unpacked,
        _again354(site.id).state), (502, True, [], "running"))
    _STEP354["fail"] = ("start",)
    code, said = _restore354(su, site)
    _STEP354["fail"] = ()
    site = _again354(site.id)
    eq("restore: a site that does not start again is said and shown as failed", (code, "did not start again" in said,
                                                                                 site.state), (502, True, "failed"))


def _s2_failed_update(host, su):
    site = _site354(host, "p354-noback", image_digest="docker.io/library/x@sha256:" + "b" * 64)
    _STEP354["fail"] = ("start",)
    ok, _said = _ua354.update_site(_p9, site, su.username, su)
    _STEP354["fail"] = ()
    site = _again354(site.id)
    bad = (ok, site.state)
    r = _post354(su.id, "/websites/%d/start" % site.id)
    site = _again354(site.id)
    eq("Update (updates_auto.update_site): when neither the new image nor the previous one starts, the site's page says "
       "failed, and its Start sets it up again", (bad, r.status_code, site.state, _running354(site)),
       ((False, "failed"), 200, "running", True))
    sid = site.id
    _STEP354["fail"] = ("install",)
    _STEP354["install"] = lambda: _stop354(su.id, sid)
    _ua354.update_site(_p9, site, su.username, su)
    _STEP354["fail"] = ()
    eq("Update: one stopped while it failed stays stopped, never failed (control)", _again354(sid).state, "stopped")


# ── 3. stopped over a host's restart ────────────────────────────────────────────────────────────
def _pass354():
    """One pass of the disk check, every site due."""
    _disk354._PASS["at"] = None
    _disk354._NEXT.clear()
    _disk354.tick(_p9)
    _db354.session.expire_all()


def _s3_boot(host, su):
    site = _site354(host, "p354-boot")
    sid = site.id
    up = _boot354(site)
    _post354(su.id, "/websites/%d/stop" % sid)
    down = (_kept354(site), _boot354(site), _again354(sid).state)
    _post354(su.id, "/websites/%d/start" % sid)
    eq("host restart (POST /websites/<id>/stop, then /start, the panel's shells in real bash): a running site comes back "
       "(control), a stopped one does not, none of its units, and Start lets it again",
       (up, down, _kept354(site), _running354(site), _boot354(site)),
       (True, (["lgsm-site.service.d", "lgsm-site-gate.service.d", "lgsm-site-cache.service.d", "lgsm-site-egress.service.d"],
               False, "stopped"), [], True, True))
    others = _Site354.query.filter(_Site354.name.like("p354-%"), _Site354.id != sid)
    others.update({"state": "removing"}, synchronize_session=False)
    _db354.session.commit()
    before, after = _site354(host, "p354-old", state="stopped"), _site354(host, "p354-ran", state="stopped")
    _running354(after, True)
    del _SHELLS354[:]
    _pass354()
    rows = [a.detail for a in _Audit354.query.filter_by(action="website_stop", website_id=after.id).all()
            if "although it is stopped" in (a.detail or "")]
    got = (len(_kept354(before)), _boot354(before), len(_kept354(after)), _running354(after), len(rows))
    stops = [a for a, k in _SHELLS354 if k == "stop"]
    _pass354()
    again = [a for a, k in _SHELLS354 if k == "stop"]
    eq("host restart (the disk check's pass): a site stopped before Stop kept it so is kept stopped, one that runs although "
       "its page says stopped is stopped again and that is in the History, a running site is left alone, and the next pass "
       "does nothing more", (got, sorted(stops), again == stops, _running354(_again354(sid))),
       ((4, False, 4, False, 1), sorted([before.account, after.account]), True, True))


# ── 4. a limit raised during a reading ──────────────────────────────────────────────────────────
def _s4_limit(host, _su):
    got = {}
    for name, raised in (("raised", 5000), ("not raised (control)", None)):
        _Site354.query.filter(_Site354.name.like("p354-%")).update({"state": "removing"}, synchronize_session=False)
        _db354.session.commit()
        site = _site354(host, "p354-du%d" % len(got))
        sid = site.id

        def save(value=raised, sid=sid):
            with _p9.app_context():
                _db354.session.get(_Site354, sid).disk_mb = value
                _db354.session.commit()

        def read(remote, site, value=raised, save=save):
            if value:
                _in_thread354(save)
            return {"used": 1300.0, "own": 1300.0, "active": True, "kept": False}
        real = _disk354.read
        _p9_patch(_disk354, "read", read)
        _pass354()
        _disk354.read = real
        site = _again354(sid)
        got[name] = (site.state, site.disk_state, _running354(site))
    eq("disk (website_disk's pass): a site whose limit was raised while its files were measured is judged by the new limit and "
       "keeps running; one still over its limit is stopped (control)", got,
       {"raised": ("running", "ok", True), "not raised (control)": ("stopped", "stopped", False)})


# ── 5. offline, and a domain's removal ──────────────────────────────────────────────────────────
_PROXY354 = {"answers": [], "calls": 0}
_REFUSED354 = "The host did not take it."


def _reconcile354(remote):
    _PROXY354["calls"] += 1
    return _PROXY354["answers"].pop(0) if _PROXY354["answers"] else (True, "Applied.")


def _domains354(site_id):
    return [(d.domain, bool(d.is_primary), d.verified_at is not None)
            for d in _Dom354.query.filter_by(website_id=site_id).order_by(_Dom354.id)]


def _remove354(su, site_id, name):
    r = _post354(su.id, "/websites/%d/domains/remove" % site_id, {"domain": name})
    _db354.session.expire_all()
    return r.status_code, (r.get_json() or {}).get("message") or ""


def _s5_offline(host, su):
    _p9_patch(_w354, "reconcile_proxy", _reconcile354)
    site = _site354(host, "p354-off", enabled=True)
    _domain354(site, "off.p354.example.org")
    _PROXY354["answers"] = [(False, _REFUSED354)]
    r = _post354(su.id, "/websites/%d/disable" % site.id)
    said, still = (r.get_json() or {}).get("message") or "", _again354(site.id).enabled
    r2 = _post354(su.id, "/websites/%d/disable" % site.id)
    eq("Take offline (POST /websites/<id>/disable): one the host did not take leaves the site online on its page and says so; "
       "pressed again, it goes offline (control)",
       (r.status_code, "still online" in said, _REFUSED354 in said, still, r2.status_code, _again354(site.id).enabled),
       (502, True, True, True, 200, False))


def _s5_domain(host, su):
    site = _site354(host, "p354-dom", enabled=True)
    names = ["a.p354.example.org", "b.p354.example.org"]
    ids = [_domain354(site, n, primary=i == 0).id for i, n in enumerate(names)]
    sid = site.id
    _PROXY354["answers"] = [(False, _REFUSED354)]
    code, said = _remove354(su, sid, names[0])
    eq("domain (POST /websites/<id>/domains/remove): one the host did not take is put back as it was, and the answer says so",
       (code, "was not removed" in said, _domains354(sid), [d.id for d in _Dom354.query.filter_by(website_id=sid)]),
       (502, True, [(names[0], True, True), (names[1], False, True)], ids))
    code, _said = _remove354(su, sid, names[0])
    after = _domains354(sid)
    _PROXY354["answers"] = [(False, _REFUSED354)]
    last = _remove354(su, sid, names[1])[0], _again354(sid).enabled
    gone = _remove354(su, sid, names[1])[0], _domains354(sid), _again354(sid).enabled
    eq("domain: pressed again it goes and the next one is primary (control); the last one the host did not take leaves the "
       "site online", (code, after, last, gone), (200, [(names[1], True, True)], (502, True), (200, [], False)))


def _s5_wordpress(host, su):
    told, answers = [], []
    _p9_patch(_sw354, "wp_set_address", lambda remote, site, address: told.append(address) or (
        answers.pop(0) if answers else (True, "")))
    site = _site354(host, "p354-wp", kind="wordpress", php_version="8.4", app_recipe="wordpress", enabled=True)
    sid = site.id
    names = ["%s.p354wp.example.org" % n for n in ("old", "waiting", "new")]
    for i, n in enumerate(names):
        _domain354(site, n, primary=i == 0, verified_at=None if i == 1 else _utcnow354())
    answers.append((False, _sw354.WP_NOT_RUNNING))
    before = _PROXY354["calls"]
    code, said = _remove354(su, sid, names[0])
    eq("WordPress (POST /websites/<id>/domains/remove of its primary domain): when its address could not be changed the "
       "removal is refused in words and nothing else changes",
       (code, _sw354.WP_NOT_RUNNING in said, _domains354(sid)[0], len(_domains354(sid)), _PROXY354["calls"] - before),
       (502, True, (names[0], True, True), 3, 0))
    del told[:]
    _PROXY354["answers"] = [(False, _REFUSED354)]
    code, _said = _remove354(su, sid, names[0])
    back = _domains354(sid)
    code2, said = _remove354(su, sid, names[0])
    eq("WordPress: its address moves to the next served domain, which is primary from then on, also when the host did not "
       "take the removal; then the old one goes",
       (told, code, [n for n, primary, _v in back if primary], len(back), code2, _domains354(sid)),
       ([names[2]], 502, [names[2]], 3, 200, [(names[1], False, False), (names[2], True, True)]))
    del told[:]
    _remove354(su, sid, names[1])
    eq("WordPress: removing a domain that is not the primary one leaves its address alone (control)",
       (told, _domains354(sid)), ([], [(names[2], True, True)]))


# ── 6. an allow list not applied, a DNS check not answered ──────────────────────────────────────
def _s6_allow(host, _su):
    row = _Proxy354.query.filter_by(remote_id=host.id).first()
    row = row or _Proxy354(remote_id=host.id)
    row.exposure_mode, row.allow_url, row.allow_url_nets = "restricted", "https://lists.example.org/a.txt", '["192.0.2.0/24"]'
    row.allow_url_at, row.last_error, row.installed_version = None, "", "2.11.9"
    _db354.session.add(row)
    _site354(host, "p354-allowed", enabled=True)
    _p9_patch(_allow354, "load", lambda url: (["198.51.100.0/24"], None))
    _PROXY354["answers"], start = [(False, _REFUSED354)], _PROXY354["calls"]
    counts = []
    for _n in range(3):
        _allow354._TRIED.clear()            # RETRY_S later
        _allow354._tick_rows()
        _db354.session.expire_all()
        counts.append((_PROXY354["calls"] - start, row.last_error == "", row.allow_url_at is not None))
    eq("allow list (websites_allow_url's pass): a changed list the host did not take is applied at the next try, though it "
       "reads the same by then; once in force it waits for its day", (counts, row.url_nets()),
       ([(1, False, False), (2, True, True), (2, True, True)], ["198.51.100.0/24"]))


def _lookup354(answer):
    """website_dns's socket module: getaddrinfo answers the address `answer`, or raises that resolver error."""
    def getaddrinfo(name, *_a):
        if isinstance(answer, int):
            raise _socket354.gaierror(answer, "part354")
        return [(2, 1, 6, "", (answer, 0))]
    _p9_patch(_dns354, "socket", _NS354(getaddrinfo=getaddrinfo, gaierror=_socket354.gaierror,
                                        SOCK_STREAM=_socket354.SOCK_STREAM))


def _check354(su, site_id, name):
    calls = _PROXY354["calls"]
    r = _post354(su.id, "/websites/%d/domains/check" % site_id, {"domain": name})
    _db354.session.expire_all()
    row = _Dom354.query.filter_by(domain=name).first()
    return r.status_code, row.dns_state, row.owner_proof, row.verified_at is not None, _PROXY354["calls"] - calls


def _s6_dns(host, su):
    _p9_patch(_dns354, "refresh_public_ip", lambda *a, **k: False)
    _p9_patch(_dns354, "local_addresses", lambda now=None: set())
    _p9_patch(_own354, "record_found", lambda *a, **k: False)
    _p9_patch(_own354, "needs_record", lambda site, state, user=None: state != "matching")
    site = _site354(host, "p354-dns", enabled=True)
    _domain354(site, "dns.p354.example.org")
    served = (200, "matching", "host", True, 0)
    got = {}
    for name, answer in (("try again", _socket354.EAI_AGAIN), ("server failure", _socket354.EAI_FAIL),
                         ("answered (control)", _PUBLIC354)):
        _lookup354(answer)
        got[name] = _check354(su, site.id, "dns.p354.example.org")
    eq("DNS (POST /websites/<id>/domains/check): a resolver that did not answer leaves a served domain as it is, nothing "
       "taken out of the web proxy", got, dict.fromkeys(got, served))
    _lookup354(_socket354.EAI_NONAME)
    none = _check354(su, site.id, "dns.p354.example.org")
    eq("DNS: a name the resolver says has no address is measured: the domain is no longer served (control)", none,
       (200, "failed", "", False, 1))


def _s6_dns_host(su):
    far = _Remote354(name="p354-far", host="p354-far.example.org", port=22, username="u", auth_method="key",
                     auth_credential="", is_local=False, public_ip=_PUBLIC354)
    _db354.session.add(far)
    _db354.session.commit()
    _ROWS354["remotes"].append(far.id)
    site = _site354(far, "p354-dnsfar", enabled=True)
    _domain354(site, "far.p354.example.org")
    _lookup354(_OTHER354)
    _p9_patch(_dns354, "_read_remote_ip", lambda remote: "")
    silent = _check354(su, site.id, "far.p354.example.org")
    _p9_patch(_dns354, "_read_remote_ip", lambda remote: "2: eth0    inet %s/24 brd 0.0.0.0 scope global eth0\n" % _PUBLIC354)
    read = _check354(su, site.id, "far.p354.example.org")
    eq("DNS: a managed host that did not say which addresses it has changes nothing; once it did, a domain that points "
       "elsewhere is no longer served (control)", (silent, read),
       ((200, "matching", "host", True, 0), (200, "mismatch", "", False, 1)))


# ── 7. holds, one build per host, a home left behind ────────────────────────────────────────────
def _s7_holds(host, su):
    ran = []
    _p9_patch(_dbsites354, "_row", lambda site, db_id: _NS354(id=9354, name="ws1_app"))
    _p9_patch(_dbsites354.action_throttle, "refusal", lambda *a, **k: None)
    _p9_patch(_reset354, "reset", lambda site, r: ran.append(site.id) or _w354.done(True, "Done."))
    site = _site354(host, "p354-held")
    paths = (("/websites/%d/databases/1/reset-password" % site.id, {}),
             ("/websites/%d/domains/add" % site.id, {"domain": "held.p354.example.org"}))
    _claims354._BUSY[site.id] = ("restore", -1, 1)          # another request restores it
    held = [_post354(su.id, path, form).status_code for path, form in paths]
    _claims354._BUSY.pop(site.id, None)
    none = (list(ran), _Dom354.query.filter_by(website_id=site.id).count())
    free = [_post354(su.id, path, form).status_code for path, form in paths]
    eq("holds: a database password reset and a new domain are refused while a restore holds the site, with nothing done, and "
       "go on once it ended (control)", (held, none, free, ran, _claims354.running(site.id)),
       ([409, 409], ([], 0), [200, 200], [site.id], None))


def _s7_build(host, su):
    from flask_login import login_user
    started = []

    class _Later:
        def __init__(self, target=None, args=(), daemon=None):
            self.run = lambda: target(*args)

        def start(self):
            started.append(self.run)
    _p9_patch(_wpx354, "threading", _NS354(Thread=_Later))
    _p9_patch(_sw354, "proxy_status", lambda *a, **k: (True, ""))
    _p9_patch(_sw354, "proxy_install_cache", lambda remote: (False, _sw354.CACHE_BUILD_FAILED))
    counts = []
    with _p9.test_request_context("/"):
        login_user(_db354.session.get(_User354, su.id))
        for _n in range(2):
            _wpx354.cache_build_start([host.id])
        counts.append(len(started))
        started[0]()
        _wpx354.cache_build_start([host.id])
        counts.append(len(started))
    _wpx354._BUILDING.clear()
    eq("page cache build (websites_proxy.cache_build_start): a host whose build runs gets no second one, and may build again "
       "once it ended (control)", counts, [1, 2])


def _helper_module354():
    spec = _ilu354.spec_from_loader("panel_helper_p354", _mach354.SourceFileLoader(
        "panel_helper_p354", os.path.join(_root, "tools", "panel-helper")))
    h = _ilu354.module_from_spec(spec)
    spec.loader.exec_module(h)
    h.pwd = _NS354(getpwnam=lambda name: _NS354(pw_name=name, pw_uid=4354, pw_gid=4354, pw_dir="/home/" + name))
    return h


def _s7_helper_build(h):
    h.WEB_PROXY_BIN = _TREE354 + "/proxy/caddy"
    os.makedirs(_TREE354 + "/proxy")
    with open(h.WEB_PROXY_BIN, "w", encoding="ascii") as fh:
        fh.write("x")
    built = []
    h._web_cache_build = lambda args, d: built.append(args)

    def build():
        with _ctx354.redirect_stdout(_io354.StringIO()) as out, _ctx354.redirect_stderr(_io354.StringIO()):
            rc = h.do_website_proxy_install_cache(["2.11.9", "b", "c", "v0"], "")
        return rc, out.getvalue().strip()
    other = os.open(_TREE354 + "/proxy", os.O_RDONLY)
    _fcntl354.flock(other, _fcntl354.LOCK_EX)
    held = build(), len(built)
    os.close(other)
    eq("page cache build (the helper's website-proxy-install-cache): refused as busy with nothing built while another build "
       "holds the proxy's folder, and built once it is free (control); the panel has a sentence for it",
       (held, build(), len(built), _sw354.CACHE_FAILURES["busy"] == _sw354.CACHE_BUSY),
       (((1, "failed=busy"), 0), (1, "failed=build"), 1, True))


def _s7_helper_remove(h):
    h.HOME_ROOT, h.WEB_MARK_DIR = _TREE354 + "/helper-home", _TREE354 + "/marks"
    os.makedirs(h.HOME_ROOT + "/ws54")
    os.makedirs(h.WEB_MARK_DIR)
    h._web_made, h._web_guard_refresh = lambda user: True, lambda: 0
    h._run_quiet = lambda argv, timeout=60, **kw: (12 if "userdel" in argv[0] else 0, "")
    h.resolve = lambda name: "/usr/sbin/" + name
    h._addon_forget_account, h._forget_account_tmp = lambda uid, linger: 0, lambda user, uid: 0
    got = []
    for left in (True, False):
        _sh354.copyfile(_TREE354 + "/accounts", h.WEB_MARK_DIR + "/ws54")     # the mark the removal takes away
        if not left:
            os.rmdir(h.HOME_ROOT + "/ws54")
        with _ctx354.redirect_stdout(_io354.StringIO()) as out:
            rc = h.do_website_account_remove(["ws54"], "")
        got.append((rc, "home=left" in out.getvalue().split()))
    eq("removal (the helper's website-account-remove): an account whose home userdel could not delete is home=left; one whose "
       "home was gone already is not (control)", got, [(0, True), (0, False)])


def _s7_left(host, su):
    got = []
    for left in (True, False):
        site = _site354(host, "p354-left%d" % left)
        name, folder = site.name, "/home/%s" % site.account
        _HOST354["home_left"] = left
        r = _post354(su.id, "/websites/%d/delete" % site.id, {"confirm": name})
        said = (r.get_json() or {}).get("message") or ""
        got.append((r.status_code, folder in said, _named354(name) is None))
    _HOST354["home_left"] = False
    eq("removal (POST /websites/<id>/delete): a folder the host could not delete is named in the answer; else it only says "
       "removed (control)", got, [(200, True, True), (200, False, True)])


# ── the run ─────────────────────────────────────────────────────────────────────────────────────
def _cleanup354():
    _db354.session.rollback()
    for site in _Site354.query.filter(_Site354.name.like("p354-%")).all():
        _db354.session.delete(site)
    _Proxy354.query.filter(_Proxy354.remote_id.in_(_ROWS354["remotes"])).delete()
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
            _seams354_2()
            _s2_stop(host, su)
            _s2_restore(host, su)
            _s2_failed_update(host, su)
            _s3_boot(host, su)
            _s4_limit(host, su)
            _s5_offline(host, su)
            _s5_domain(host, su)
            _s5_wordpress(host, su)
            _s6_allow(host, su)
            _s6_dns(host, su)
            _s6_dns_host(su)
            _s7_holds(host, su)
            _s7_build(host, su)
            helper = _helper_module354()
            _s7_helper_build(helper)
            _s7_helper_remove(helper)
            _s7_left(host, su)
            eq("part354: nothing reached a host (part12's tripwire)", _P9_TRIPPED[trips:], [])
        finally:
            _p9_restore_all()
            _cleanup354()
            _sh354.rmtree(_TREE354, ignore_errors=True)


_run_all354()
