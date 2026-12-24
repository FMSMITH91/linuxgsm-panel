"""Part 348 of the unit suite: a website's disk limit while it runs, its backups and restores, and its shared jobs.

1. Disk: the auto-updates loop measures each site (real du over a scratch home), warns at 80 %, stops a site whose own
   files reach 120 % and alerts once; backups never stop a site; an unreadable folder is "unread", never a stop; a
   stopped site starts again only under its limit; the page and the Settings tab say it.

HOW IT RUNS. part12's app and its database; the host is real bash with /home/ws<id> moved under a scratch folder and a
stand-in systemctl first on its PATH; ssh_manager.websites' own start, stop and install are recorded stand-ins. Nothing
reaches a host (part12's tripwire is armed).
"""
import os
import shutil as _sh348
import subprocess as _sp348  # nosec B404 - bash runs the panel's own shell text over a scratch home
import tempfile as _tmp348
import time as _time348
from types import SimpleNamespace as _NS348

from flask import g as _g348

from unit.part01 import check, eq, skip
from unit.part12 import _P9_TRIPPED, _p9, _p9_arm, _p9_client, _p9_patch, _p9_restore_all
from panel.core import config as _cfg348
from panel.db.models import AuditLog as _Audit348, Group as _Group348, RemoteServer as _Remote348, User as _User348
from panel.db.models import Website as _Site348, db as _db348
from panel.ops.ssh_manager import _core as _core348
from panel.ops.ssh_manager import websites as _sw348
from panel.routes import _shared as _shared348
from panel.routes import websites as _w348
from panel.services import notifications as _notif348
from panel.services import updates_auto as _ua348
from panel.services import website_claims as _claims348
from panel.services import website_disk as _wd348
from panel.services import websites as _svc348

_TREE348 = _tmp348.mkdtemp(prefix="lgsm-unit-p348-")
_ROWS348 = {"sites": [], "remotes": [], "users": [], "groups": []}
_CALLS348 = []          # (what, site id, extra) per stand-in host call
_ALERTS348 = []
_ANSWER348 = {}         # stand-in name -> its next answers (a list), else success
_QUOTA348 = {"out": "quota=unavailable"}


def _bash348(server, user, sh, timeout=30, selfname=None, scope=False, stdin_text=None):
    """shell_as_game_user, run by real bash with /home/<user> moved under this part's tree."""
    feed = None
    if stdin_text is not None:
        feed = stdin_text if isinstance(stdin_text, (bytes, str)) else b"".join(
            c if isinstance(c, bytes) else c.encode() for c in stdin_text)
        feed = feed.encode() if isinstance(feed, str) else feed
    if "/home/%s" % user not in sh:
        return "", "part348: refusing a command that does not name the scratch home", 99
    env = dict(os.environ, PATH=_TREE348 + "/bin:" + os.environ["PATH"])
    # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit.dangerous-subprocess-use-audit
    r = _sp348.run(["bash", "-c", sh.replace("/home/%s" % user, _home348(user))], input=feed,  # nosec B603 B607
                   capture_output=True, timeout=timeout, check=False, env=env)
    return r.stdout.decode("utf-8", "surrogateescape"), r.stderr.decode("utf-8", "replace"), r.returncode


def _home348(account):
    return "%s/home/%s" % (_TREE348, account)


def _html348(site, *parts):
    return os.path.join(_home348(site.account), "site", "html", *parts)


def _active348(site, on=None):
    """Whether the stand-in systemctl says the site's container runs (set to `on` when given)."""
    path = _home348(site.account) + "/active"
    if on is not None:
        with open(path, "w", encoding="ascii") as fh:
            fh.write("active\n" if on else "inactive\n")
    with open(path, encoding="ascii") as fh:
        return fh.read() == "active\n"


def _host348(name, running=None, said="done"):
    """A recorded ssh_manager.websites stand-in: _ANSWER348's next answer, else success; it (de)activates the site."""
    def fn(remote, site, *args, **kwargs):
        _CALLS348.append((name, site.id, args))
        waiting = _ANSWER348.get(name)
        ok, text = waiting.pop(0) if waiting else (True, said)
        if ok and running is not None:
            _active348(site, running)
        return ok, text
    return fn


def _seams348():
    os.makedirs(_TREE348 + "/bin")
    with open(_TREE348 + "/bin/systemctl", "w", encoding="ascii") as fh:
        fh.write("#!/bin/sh\ncase \"$*\" in *is-active*) cat ../active;; esac\n")
    os.chmod(_TREE348 + "/bin/systemctl", 0o700)
    _p9_patch(_core348, "shell_as_game_user", _bash348)
    _p9_patch(_shared348, "game_account_write_refusal", lambda *a, **k: None)
    _p9_patch(_sw348, "start", _host348("start", True, _sw348.OK_STARTED))
    _p9_patch(_sw348, "stop", _host348("stop", False, _sw348.OK_STOPPED))
    _p9_patch(_sw348, "_helper", lambda remote, verb, args=(), timeout=0, doc=None: (True, _QUOTA348["out"]))
    _p9_patch(_notif348, "notify", lambda *a, **k: _ALERTS348.append(a))
    _p9_patch(_wd348, "PAUSE", 0)


def _rows348():
    r = _Remote348(name="p348-host", host="127.0.0.1", port=22, username="u", auth_method="key", auth_credential="",
                   is_local=True, public_ip="198.51.100.88")
    su = _User348(username="p348-super", password_hash=os.urandom(8).hex(), is_superadmin=True, is_active=True)
    _db348.session.add_all([r, su])
    _db348.session.commit()
    _ROWS348["remotes"].append(r.id)
    _ROWS348["users"].append(su.id)
    return r, su


def _site348(host, name, kind="php", **cols):
    s = _Site348(remote_id=host.id, name=name, kind=kind, php_version="8.4", proxy_secret=_cfg348.encrypt_secret("p" * 40),
                 **dict({"state": "running", "disk_mb": 4}, **cols))
    _db348.session.add(s)
    _db348.session.flush()
    s.account, s.port = "ws%d" % s.id, 20000 + s.id % 900
    _db348.session.commit()
    _ROWS348["sites"].append(s.id)
    os.makedirs(_html348(s))
    os.makedirs(_home348(s.account) + "/site/backups")
    _active348(s, s.state == "running")
    return s


def _fill348(path, kib):
    """`kib` KiB no file system can compress away, at `path`."""
    with open(path, "wb") as fh:
        fh.write(os.urandom(kib * 1024))


def _post348(uid, path, data=None):
    _g348.pop("_login_user", None)
    return _p9_client(uid).post(path, json=data or {})


def _get348(uid, path):
    _g348.pop("_login_user", None)
    return _p9_client(uid).get(path).get_json() or {}


def _calls348(site, name):
    return [c for c in _CALLS348 if c[0] == name and c[1] == site.id]


def _alerts348(site):
    return [a[2] for a in _ALERTS348 if a[0] == "website_disk" and site.name in a[2]]


# ── 1. the disk limit while a site runs ─────────────────────────────────────────────────────────
class _Stop348(Exception):
    """Ends the auto-updates loop after its first pass."""


def _loop348():
    """One pass of the real auto-updates loop: every site due again, its updates' own pass left out."""
    _wd348._PASS["at"] = None
    _wd348._NEXT.clear()
    naps = []

    def nap(seconds):
        naps.append(seconds)
        if len(naps) > 1:
            raise _Stop348()
    real = _ua348.time
    _p9_patch(_ua348, "tick", lambda app, now=None: None)
    _p9_patch(_ua348, "time", _NS348(sleep=nap, time=_time348.time))
    try:
        _ua348.loop(_p9)
    except _Stop348:
        pass
    finally:
        _ua348.time = real
    _db348.session.expire_all()


def _s1_stops(host, su):
    site, calm = _site348(host, "p348-loop"), _site348(host, "p348-calm")
    _fill348(_html348(site, "log.txt"), 3400)
    _loop348()
    eq("disk (the auto-updates loop, real du): at 80 % of its limit a site keeps running, and its page's state and one "
       "alert say so; a small one says nothing",
       (site.state, site.disk_state, len(_alerts348(site)), calm.disk_state, _alerts348(calm)),
       ("running", "warn", 1, "ok", []))
    _fill348(_html348(site, "more.txt"), 1900)
    _loop348()
    rows = [(a.username, bool(a.success)) for a in _Audit348.query.filter_by(website_id=site.id, action="website_stop")]
    eq("disk (the auto-updates loop, real du): a site whose own files pass 120 % of its limit is stopped, with an audit "
       "row and an alert, and the one beside it is not",
       (site.state, site.disk_state, len(_calls348(site, "stop")), rows, len(_alerts348(site)),
        calm.state, _calls348(calm, "stop")), ("stopped", "stopped", 1, [("automatic", True)], 2, "running", []))
    _loop348()
    eq("disk: a stopped site is not stopped or alerted about again at the next pass",
       (len(_calls348(site, "stop")), len(_alerts348(site))), (1, 2))
    got = _get348(su.id, "/api/websites/%d" % site.id).get("site") or {}
    eq("disk (GET /api/websites/<id>): the site's page says why it is stopped and what to do, and that the host has no "
       "user quotas", ((got.get("disk_note") or {}).get("level"), "120 %" in (got.get("disk_note") or {}).get("text", ""),
                       "no user quotas" in (got.get("quota_note") or "")), ("danger", True, True))
    return site


def _s1_start(host, su, site):
    first = _post348(su.id, "/websites/%d/start" % site.id)
    again = _post348(su.id, "/websites/%d/restart" % site.id)
    eq("disk (POST /websites/<id>/start and /restart): a site stopped for its disk use is refused while its own files are "
       "over the limit, with the figures", (first.status_code, again.status_code, _calls348(site, "start"),
                                            "of 4 MB" in (first.get_json() or {}).get("error", "")), (507, 507, [], True))
    os.remove(_html348(site, "more.txt"))
    r = _post348(su.id, "/websites/%d/start" % site.id)
    _db348.session.expire_all()
    eq("disk (POST /websites/<id>/start): once files are deleted it starts, and its page says nothing of a stop",
       (r.status_code, site.state, site.disk_state), (200, "running", ""))
    _db348.session.refresh(site)
    app = _site348(host, "p348-app", kind="app", state="stopped", disk_state="stopped", disk_mb=1)
    _fill348(_html348(app, "a"), 1500)
    built = [_post348(su.id, "/websites/%d/app%s" % (app.id, end), {"env": {}}).status_code for end in ("", "/build")]
    eq("disk (POST /websites/<id>/app and /app/build): neither starts an app stopped for its disk use", built, [507, 507])


def _s1_backups(host, _su):
    site = _site348(host, "p348-kept", disk_mb=1)
    _fill348(_html348(site, "index.php"), 200)
    _fill348(_home348(site.account) + "/site/backups/backup-20261201-000000.tar.gz", 2000)
    _loop348()
    eq("disk: backups count toward the limit (full) but never stop a site", (site.state, site.disk_state, _calls348(site, "stop")),
       ("running", "full", []))


def _s1_unread(host, su):
    if os.geteuid() == 0:
        skip("disk: an unreadable folder is 'unread', alerted once and never a stop", "root reads every folder")
        return
    site = _site348(host, "p348-locked", disk_mb=1)
    _fill348(_html348(site, "big"), 1600)
    os.makedirs(_html348(site, "locked"))
    os.chmod(_html348(site, "locked"), 0)
    try:
        states = []
        for _ in range(4):
            _loop348()
            states.append((site.state, site.disk_state or ""))
        eq("disk: a folder du cannot read to its end is 'unread' after three readings, alerted once, never 'ok' and never "
           "a stop", (states, len(_alerts348(site)), _calls348(site, "stop")),
           ([("running", ""), ("running", ""), ("running", "unread"), ("running", "unread")], 1, []))
        site.state, site.disk_state = "stopped", "stopped"
        _db348.session.commit()
        _active348(site, False)
        r = _post348(su.id, "/websites/%d/start" % site.id)
        eq("disk (POST /websites/<id>/start): one stopped for its disk use is not started unmeasured",
           (r.status_code, _calls348(site, "start")), (507, []))
    finally:
        os.chmod(_html348(site, "locked"), 0o700)


def _s1_edges(host, _su):
    held, stuck = _site348(host, "p348-held", disk_mb=1), _site348(host, "p348-stuck", disk_mb=1)
    for s in (held, stuck):
        _fill348(_html348(s, "big"), 1600)
    _ANSWER348["stop"] = [(False, "no")]
    _p9_patch(_claims348, "claim", lambda sid, what, real=_claims348.claim: "restore" if sid == held.id else real(sid, what))
    _loop348()
    eq("disk: a site another action holds is left to the next pass; one that could not be stopped is alerted about and "
       "still running", (held.state, _calls348(held, "stop"), stuck.state, stuck.disk_state,
                         [("could not be stopped" in t) for t in _alerts348(stuck)]), ("running", [], "running", "full", [True]))
    asked = []
    _p9_patch(_core348, "shell_as_game_user", lambda server, user, sh, **k: asked.append(user) or ("", "timed out", 255))
    before = [(s.id, s.disk_state) for s in _Site348.query.order_by(_Site348.id)]
    _loop348()
    eq("disk: a host that does not answer is asked once per pass, and changes no site's state",
       (len(asked), [(s.id, s.disk_state) for s in _Site348.query.order_by(_Site348.id)] == before), (1, True))
    _p9_patch(_core348, "shell_as_game_user", _bash348)
    _wd348.tick(_p9)
    eq("disk: a second tick inside five minutes measures nothing", len(asked), 1)


def _s1_disk(host, su):
    site = _s1_stops(host, su)
    _s1_start(host, su, site)
    _s1_backups(host, su)
    _s1_unread(host, su)
    _s1_edges(host, su)


# ── the run ─────────────────────────────────────────────────────────────────────────────────────
def _cleanup348():
    _db348.session.rollback()
    for model, key in ((_Site348, "sites"), (_User348, "users"), (_Group348, "groups"), (_Remote348, "remotes")):
        for i in _ROWS348[key]:
            row = _db348.session.get(model, i)
            if row is not None:
                _db348.session.delete(row)
    _db348.session.commit()
    _wd348._NEXT.clear()
    _wd348._PASS["at"] = None
    _w348._STATUS.clear()


def _ran348(step, *args):
    """Run one section: True when it ran to the end, else False (the traceback kept in _ran348.last)."""
    import traceback
    try:
        step(*args)
        _ran348.last = ""
        return True
    except Exception:  # noqa: BLE001 - a section that raises is reported by name and the rest still run
        _db348.session.rollback()
        _ran348.last = traceback.format_exc()[-1500:]
        return False


_ran348.last = ""
_trips348 = len(_P9_TRIPPED)
with _p9.app_context():
    try:
        _p9_arm(who="part348")
        _seams348()
        _hostrow348, _su348 = _rows348()
        for _sec348 in (_s1_disk,):
            check("part348: %s ran to the end" % _sec348.__name__, _ran348(_sec348, _hostrow348, _su348), _ran348.last)
        eq("part348: nothing reached a host (part12's tripwire)", _P9_TRIPPED[_trips348:], [])
    finally:
        _p9_restore_all()
        _cleanup348()
        _sh348.rmtree(_TREE348, ignore_errors=True)
