"""Part 348 of the unit suite: a website's disk limit while it runs, its backups and restores, and its shared jobs.

1. Disk: the auto-updates loop measures each site (real du over a scratch home), warns at 80 %, stops a site whose own
   files reach 120 % and alerts once; backups never stop a site; an unreadable folder is "unread", never a stop; a
   stopped site starts again only under its limit; the page and the Settings tab say it.
2. Backups (real tar): the oldest kept backup restores and stays; a built Node.js site restores with its links; links
   out of the document root are left out and named, and an archive holding one is refused; a backup without a dump, or
   one that does not unpack whole, never passes current data off as restored.
3. A stopped site gets its update, limits, PHP version and php.ini and is not started; Start still starts it.
4. Start, Restart, Put it online and Back up now are refused while a restore or Delete holds the site, or once its
   removal began; they hold it themselves meanwhile.
5. A settings, PHP version, object cache or app Save the host did not take leaves the old values, so the same Save again
   is applied; one while another action holds the site stores nothing.
6. Upload archive and extract: a tar.gz that expands without end is refused, a real one arrives whole and is never held
   in memory, and one is unpacked at a time.
7. A customer's site quota holds when two adds overlap, for a plain site and an app.
8. Only a superadmin is told the customers' names.
9. An app install whose database write fails ends failed, and the site can be deleted.
10. An SFTP upload to a website counts against its disk limit.

HOW IT RUNS. part12's app and its database; the host is real bash with /home/ws<id> moved under a scratch folder and a
stand-in systemctl first on its PATH; ssh_manager.websites' own start, stop and install are recorded stand-ins. Nothing
reaches a host (part12's tripwire is armed).
"""
import os
import shutil as _sh348
import subprocess as _sp348  # nosec B404 - bash runs the panel's own shell text over a scratch home
import tempfile as _tmp348
import threading as _th348
import time as _time348
from types import SimpleNamespace as _NS348

from flask import g as _g348

from unit.part01 import check, eq, skip
from unit.part12 import _P9_TRIPPED, _p9, _p9_arm, _p9_client, _p9_patch, _p9_restore_all
from panel.core import config as _cfg348
from panel.db.models import AuditLog as _Audit348, Group as _Group348, RemoteServer as _Remote348, User as _User348
from panel.db.models import Website as _Site348, db as _db348
from panel.ops.ssh_manager import _core as _core348
from panel.ops.ssh_manager import firewall as _fw348
from panel.ops.ssh_manager import websites as _sw348
from panel.routes import _shared as _shared348
from panel.routes import websites as _w348
from panel.routes import websites_backups as _wbk348
from panel.security import account_guard as _guard348
from panel.services import notifications as _notif348
from panel.services import sftp_backend as _bk348, sftp_broker as _br348
from panel.services import sftp_files as _sf348, sftp_server as _ss348
from panel.services import updates_auto as _ua348
from panel.services import website_claims as _claims348
from panel.services import website_disk as _wd348
from panel.services import websites as _ws348

_TREE348 = _tmp348.mkdtemp(prefix="lgsm-unit-p348-")
_BLANK348 = ""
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
            if not running:            # as websites.stop_sh does: a site without it is stopped again by the next pass
                kept = "%s/%s" % (_home348(site.account), _ws348._kept_files()[0])
                os.makedirs(os.path.dirname(kept), exist_ok=True)
                open(kept, "w", encoding="ascii").close()
        return ok, text
    return fn


def _seams348():
    os.makedirs(_TREE348 + "/bin")
    with open(_TREE348 + "/bin/systemctl", "w", encoding="ascii") as fh:
        fh.write("#!/bin/sh\ncase \"$*\" in *is-active*) cat ../active;; esac\n")
    # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- 0o700: owner-only, in this test's temp dir
    os.chmod(_TREE348 + "/bin/systemctl", 0o700)
    _p9_patch(_core348, "shell_as_game_user", _bash348)
    _p9_patch(_shared348, "game_account_write_refusal", lambda *a, **k: None)
    _p9_patch(_wbk348, "game_account_write_refusal", lambda *a, **k: None)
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


def _asked348():
    """Forget who asked last and what they may reach, which a new request looks up."""
    _g348.pop("_login_user", None)
    _g348.pop("_websites_access_cache", None)


def _post348(uid, path, data=None):
    _asked348()
    return _p9_client(uid).post(path, json=data or {})


def _get348(uid, path):
    _asked348()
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
        pass  # nap() ends the loop that never returns: one pass is what was asked for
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
        # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- 0o700: owner-only, in this test's temp dir
        os.chmod(_html348(site, "locked"), 0o700)


def _s1_edges(host, _su):
    _loop348()              # the sites stopped above only in the database are kept stopped now, not in the pass below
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


# ── 2. backups and restores ─────────────────────────────────────────────────────────────────────
def _backups348(site):
    """The site's backups, oldest first."""
    folder = _home348(site.account) + "/site/backups/"
    return sorted(os.listdir(folder), key=lambda name: os.stat(folder + name).st_mtime_ns)


def _create348(su, site):
    r = _post348(su.id, "/websites/%d/backups/create" % site.id)
    return r.status_code, (r.get_json() or {}).get("message", "")


def _restore348(su, site, name):
    r = _post348(su.id, "/websites/%d/backups/restore" % site.id, {"name": name})
    d = r.get_json() or {}
    return r.status_code, d.get("message") or d.get("error") or ""


def _text348(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def _write348(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def _s2_oldest(host, su):
    site = _site348(host, "p348-oldest", backup_keep=2, disk_mb=64)
    for n, text in enumerate(("first", "second")):
        _write348(_html348(site, "index.php"), text)
        _create348(su, site)
        os.utime(_home348(site.account) + "/site/backups/" + _backups348(site)[-1], (1000 * (n + 1),) * 2)     # apart by age
    oldest = _backups348(site)[0]
    code = _restore348(su, site, oldest)[0]
    eq("backups (POST /websites/<id>/backups/restore, real tar): restoring the oldest kept backup puts it back and keeps it",
       (code, _text348(_html348(site, "index.php")), oldest in _backups348(site)), (200, "first", True))
    _create348(su, site)
    eq("backups: the next backup keeps to the number again (control)", len(_backups348(site)), 2)


def _s2_node(host, su):
    site = _site348(host, "p348-node", kind="app", disk_mb=64)
    _write348(_html348(site, "node_modules/semver/bin/semver.js"), "run")
    _write348(_html348(site, "caf\u00e9 \"menu\" \\ 1.txt"), "menu")
    os.makedirs(_html348(site, "node_modules/.bin"))
    os.symlink("../semver/bin/semver.js", _html348(site, "node_modules/.bin/semver"))
    os.link(_html348(site, "node_modules/semver/bin/semver.js"), _html348(site, "node_modules/semver/copy.js"))
    made = _create348(su, site)
    _sh348.rmtree(_html348(site))
    os.makedirs(_html348(site))
    got = _restore348(su, site, _backups348(site)[0])
    link = _html348(site, "node_modules/.bin/semver")
    eq("backups (POST /websites/<id>/backups/restore, real tar): a built Node.js site comes back, with npm's own links and "
       "names of any letters", (made, got[0], os.path.islink(link) and _text348(link), sorted(os.listdir(_html348(site)))),
       ((200, "Backup made."), 200, "run", ["caf\u00e9 \"menu\" \\ 1.txt", "node_modules"]))


def _s2_outside(host, su):
    site = _site348(host, "p348-links", disk_mb=64)
    _write348(_html348(site, "index.php"), "kept")
    _write348(_html348(site, "x"), "x")
    bad = {"abs": "/etc/passwd", "up": "../conf/panel", "x ": "..", "new\nline*": "/etc", "sub/deep": "../../../x"}
    os.makedirs(_html348(site, "sub"))
    for name, to in bad.items():
        os.symlink(to, _html348(site, name))
    os.symlink("index.php", _html348(site, "home.php"))
    os.mkfifo(_html348(site, "pipe"))
    code, said = _create348(su, site)
    got = _restore348(su, site, _backups348(site)[0])
    eq("backups (POST /websites/<id>/backups/create, real tar): links that lead outside the document root and pipes are "
       "left out and named, so the backup restores; what stays inside is kept",
       (code, "leaves out" in said and "abs" in said, got[0], sorted(os.listdir(_html348(site))), os.listdir(_html348(site, "sub"))),
       (200, True, 200, ["home.php", "index.php", "sub", "x"], []))


def _s2_hostile(host, su):
    import io
    import tarfile
    site = _site348(host, "p348-hostile", disk_mb=64)
    _write348(_html348(site, "index.php"), "kept")
    lnk, hard = tarfile.SYMTYPE, tarfile.LNKTYPE
    cases = {"climbs": [("site/html/a", lnk, "../conf")], "climbs through a folder link": [
                ("site/html/d", lnk, "."), ("site/html/e", lnk, "d/..")],
             "writes through a link": [("site/html/d", lnk, "sub"), ("site/html/d/x", None, "")],
             "absolute": [("site/html/a", lnk, "/etc/passwd")], "a link over a folder": [
                ("site/html/a", tarfile.DIRTYPE, ""), ("site/html/a", lnk, "b")],
             "hard link outside": [("site/html/h", hard, "site/conf/app.env")],
             "a link among the dumps": [("panel-db-dumps/x.sql.gz", lnk, "y")], "odd name": [("site/html/./a", None, "")]}
    got = {}
    for n, (what, entries) in enumerate(sorted(cases.items())):
        name = "backup-20261201-00000%d.tar.gz" % n
        with tarfile.open(_home348(site.account) + "/site/backups/" + name, "w:gz") as tf:
            for path, kind, to in entries:
                info = tarfile.TarInfo(path)
                info.type, info.linkname = kind or tarfile.REGTYPE, to
                tf.addfile(info, io.BytesIO(b"") if kind is None else None)
        got[what] = _restore348(su, site, name)[0]
    eq("backups (POST /websites/<id>/backups/restore, real tar): an archive whose links leave the document root, or that "
       "writes through a link, is refused and nothing changes", (got, _text348(_html348(site, "index.php"))),
       ({k: 422 for k in cases}, "kept"))


def _s2_dumps(host, su):
    from panel.db.models import GameDatabase
    from panel.ops.ssh_manager import databases as dbs
    from panel.routes import databases as d
    site, loaded = _site348(host, "p348-dumps", disk_mb=64), []
    dump = _home348(site.account) + "/panel-db-dumps/"

    def dump_rows(remote, account, hd, rows):
        for r in rows:
            _write348(dump + r.name, "now")

    def load(remote, hd, account, name, pw):
        if not os.path.exists(dump + name):
            return None, "no dump"
        loaded.append((name, _text348(dump + name)))
        return True, "ok"
    _p9_patch(d, "_dump_rows", dump_rows)
    _p9_patch(dbs, "restore", load)
    _write348(_html348(site, "index.php"), "old")
    _create348(su, site)
    before = _backups348(site)[0]
    row = GameDatabase(remote_id=host.id, website_id=site.id, name="ws%d_app" % site.id, secret=_BLANK348)
    _db348.session.add(row)
    _db348.session.commit()
    try:
        code, said = _restore348(su, site, before)
        eq("backups (POST /websites/<id>/backups/restore): a backup made before the database was added never loads the "
           "current data back as if restored, and names that database", (code, row.name in said, loaded), (200, True, []))
        _create348(su, site)
        name = _backups348(site)[-1]
        again = _restore348(su, site, name)
        eq("backups: a backup that holds the dump loads it (control)", (again, loaded), ((200, "Backup restored."), [(row.name, "now")]))
        del loaded[:]
        _write348(_TREE348 + "/bin/tar", "#!/bin/bash\nfor a in \"$@\"; do [ \"$a\" = -C ] && { /usr/bin/tar \"$@\"; exit 2; }; done\n"
                  "exec /usr/bin/tar \"$@\"\n")
        # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- 0o700: owner-only, in this test's temp dir
        os.chmod(_TREE348 + "/bin/tar", 0o700)
        _write348(_html348(site, "index.php"), "newer")
        cut = _restore348(su, site, name)
        os.remove(_TREE348 + "/bin/tar")
        eq("backups (POST /websites/<id>/backups/restore): an archive that does not unpack whole (a full disk) changes neither "
           "the files nor the data, and says so", (cut[0], loaded, _text348(_html348(site, "index.php")),
                                                   sorted(os.listdir(_home348(site.account) + "/site"))),
           (502, [], "newer", ["backups", "html"]))
    finally:
        _db348.session.delete(row)
        _db348.session.commit()


def _s2_backups(host, su):
    _s2_oldest(host, su)
    _s2_node(host, su)
    _s2_outside(host, su)
    _s2_hostile(host, su)
    _s2_dumps(host, su)


# ── 3. a stopped site stays stopped ─────────────────────────────────────────────────────────────
_AS_SITE348 = _sw348._as_site


def _install348(remote, site, db=None, start_it=True, restart=True, progress=None):
    """ssh_manager.websites.install, recorded as (start_it, memory, full egress, object cache); it starts the site."""
    _CALLS348.append(("install", site.id, (bool(start_it), site.mem_mb, bool(site.full_egress), bool(site.object_cache))))
    waiting = _ANSWER348.get("install")
    ok, text = waiting.pop(0) if waiting else (True, _sw348.OK_STARTED if start_it else _sw348.OK_INSTALLED)
    if ok and start_it:
        _active348(site, True)
    return ok, text


def _s3_stopped(host, su):
    _p9_patch(_sw348, "install", _install348)
    _p9_patch(_w348, "current_image", lambda site: "new")
    off, live = _site348(host, "p348-off", state="stopped"), _site348(host, "p348-live")
    got = {}
    for s in (off, live):
        done = _ua348.update_site(_p9, s, _ua348.ACTOR)
        _db348.session.expire_all()
        got[s.name] = (done, s.state, _active348(s), s.image_digest, _calls348(s, "install")[-1][2][0])
    eq("stopped (the nightly update, updates_auto.update_site): a stopped site gets its new image and stays stopped; a "
       "running one is restarted (control)", got,
       {"p348-off": ((True, _sw348.OK_KEPT_STOPPED), "stopped", False, "new", False),
        "p348-live": ((True, _sw348.OK_STARTED), "running", True, "new", True)})
    said = [_post348(su.id, "/websites/%d/%s" % (off.id, path), form).get_json() for path, form in (
        ("settings", {"limits": {"mem_mb": 700}}), ("performance", {"object_cache": True}), ("php", {"version": "8.3"}))]
    _db348.session.expire_all()
    eq("stopped (POST /websites/<id>/settings, /performance and /php): a new limit, object cache or PHP version starts "
       "nothing, and says the site is still stopped",
       ([(d.get("success"), d.get("message")) for d in said], off.state, _active348(off)),
       ([(True, _sw348.OK_KEPT_STOPPED)] * 3, "stopped", False))
    ran = []
    _p9_patch(_sw348, "_as_site", lambda remote, account, sh, timeout=0, stdin_text=None: (ran.append(sh) or True, ""))
    kept = _post348(su.id, "/websites/%d/php" % off.id, {"settings": {"memory_limit": "256M"}}).get_json()
    _post348(su.id, "/websites/%d/php" % live.id, {"settings": {"memory_limit": "256M"}})
    _p9_patch(_sw348, "_as_site", _AS_SITE348)
    eq("stopped (POST /websites/<id>/php): a stopped site's php.ini is written without starting it, a running one is "
       "restarted (control)", (["user try-restart " in sh for sh in ran], ["user restart " in sh for sh in ran],
                               kept.get("message")), ([True, False], [False, True], _sw348.OK_KEPT_STOPPED))
    r = _post348(su.id, "/websites/%d/start" % off.id)
    _db348.session.expire_all()
    eq("stopped (POST /websites/<id>/start): Start still starts it (control)", (r.status_code, off.state), (200, "running"))


# ── 4. one thing at a time on a site ────────────────────────────────────────────────────────────
_HELD348 = ("start", "restart", "enable", "backups/create")


def _s4_held(host, su):
    site = _site348(host, "p348-busy", state="stopped")
    _write348(_html348(site, "index.php"), "x")
    seen = []
    _p9_patch(_w348, "reconcile_proxy", lambda remote: seen.append(("proxy", _claims348.running(site.id))) or (True, ""))
    _p9_patch(_w348, "online_refusal", lambda s: None)
    _p9_patch(_sw348, "start", lambda remote, s, *a, **k: seen.append(("start", _claims348.running(s.id))) or (True, "ok"))
    _p9_patch(_wbk348, "make_backup", lambda s, spare="": seen.append(("backup", _claims348.running(s.id))) or (True, "ok", "b"))
    before, got = len(_calls348(site, "stop")), {}
    for what in ("restore", "delete"):
        _claims348._BUSY[site.id] = (what, -1, 1)           # another request's thread holds it
        try:
            got[what] = [_post348(su.id, "/websites/%d/%s" % (site.id, path)).status_code for path in _HELD348]
        finally:
            _claims348._BUSY.pop(site.id, None)
    _db348.session.expire_all()
    eq("held (POST /websites/<id>/start, /restart, /enable, /backups/create): each is refused while a restore or a Delete "
       "holds the site, and touches nothing", (got, seen, len(_calls348(site, "stop")) - before, bool(site.enabled)),
       ({"restore": [409] * 4, "delete": [409] * 4}, [], 0, False))
    site.state = "removing"
    _db348.session.commit()
    codes = [_post348(su.id, "/websites/%d/%s" % (site.id, path)).status_code for path in _HELD348 + ("stop",)]
    _db348.session.expire_all()
    eq("held: a site whose removal began is only ever deleted: Start, Restart, Put it online, Back up now and Stop are "
       "refused", (codes, seen, site.state), ([409] * 5, [], "removing"))
    site.state = "stopped"
    _db348.session.commit()
    codes = [_post348(su.id, "/websites/%d/%s" % (site.id, path)).status_code for path in _HELD348]
    _db348.session.expire_all()
    eq("held (control): with nothing running each does its work, holding the site meanwhile and letting go after",
       (codes, seen, site.state, bool(site.enabled), _claims348.running(site.id)),
       ([200] * 4, [("start", "change"), ("start", "change"), ("proxy", "change"), ("backup", "backup")], "running", True, None))
    site.enabled = False
    _db348.session.commit()
    _p9_patch(_sw348, "start", _host348("start", True, _sw348.OK_STARTED))


# ── 5. a Save the host did not take ─────────────────────────────────────────────────────────────
def _twice348(su, site, path, form, columns):
    """`form` saved while the host fails, then again: [(status, the columns, Update offered)] after each."""
    out = []
    for _ in range(2):
        code = _post348(su.id, "/websites/%d/%s" % (site.id, path), form).status_code
        _db348.session.expire_all()
        out.append((code, tuple(getattr(site, c) for c in columns), _w348.update_available(site)))
    return out


def _s5_settings(host, su):
    site = _site348(host, "p348-open", full_egress=True, mem_mb=512, access_log=False, image_digest="new", image_key="1")
    _w348.note_installed(site)
    down = (False, _w348.S_UNREACHABLE)
    form = {"limits": {"mem_mb": 900}, "full_egress": False}
    _ANSWER348["install"] = [down]
    got = _twice348(su, site, "settings", form, ("mem_mb", "full_egress"))
    eq("a failed Save (POST /websites/<id>/settings): full internet access turned off and a limit changed while the host "
       "does not answer stay as they were, with Update offered; the same Save again is applied",
       (got, [c[2][1:3] for c in _calls348(site, "install")]),
       ([(502, (512, True), True), (200, (900, False), False)], [(900, False), (900, False)]))
    site.enabled = True
    _db348.session.commit()
    proxied = [(False, "no"), (True, "")]
    _p9_patch(_w348, "reconcile_proxy", lambda remote: proxied.pop(0))
    got = _twice348(su, site, "settings", {"access_log": True}, ("access_log",))
    eq("a failed Save (POST /websites/<id>/settings): the access log the web proxy did not take is put back, and the same "
       "Save again applies it", (got, proxied), ([(502, (False,), False), (200, (True,), False)], []))
    before = len(_calls348(site, "install"))
    _claims348._BUSY[site.id] = ("update", -1, 1)
    try:
        held = _twice348(su, site, "settings", {"limits": {"mem_mb": 700}}, ("mem_mb",))[0]
    finally:
        _claims348._BUSY.pop(site.id, None)
    eq("a Save while an Update holds the site is refused and stores nothing", (held, len(_calls348(site, "install")) - before),
       ((409, (900,), False), 0))


def _s5_tabs(host, su):
    down = (False, _w348.S_UNREACHABLE)
    site = _site348(host, "p348-php", image_digest="new")
    _w348.note_installed(site)
    _ANSWER348["install"] = [down]
    php = _twice348(su, site, "php", {"version": "8.3"}, ("php_version",))
    _ANSWER348["install"] = [down]
    cache = _twice348(su, site, "performance", {"object_cache": True}, ("object_cache",))
    eq("a failed Save (POST /websites/<id>/php and /performance): a PHP version or object cache the host did not take is put "
       "back; the same Save again installs it", (php, [r[:2] for r in cache], len(_calls348(site, "install"))),
       ([(502, ("8.4",), True), (200, ("8.3",), False)], [(502, (False,)), (200, (True,))], 4))
    app = _site348(host, "p348-cmd", kind="app", runtime="node", runtime_version="22", app_port=3000,
                   start_command="npm start", image_digest="new")
    _p9_patch(_sw348, "app_rebuild", _host348("rebuild", True, _sw348.OK_BUILT_STARTED))
    _ANSWER348["install"] = [down]
    got = _twice348(su, app, "app", {"start_command": "node a.js", "app_port": 4000}, ("start_command", "app_port"))
    eq("a failed Save (POST /websites/<id>/app): an app's command and port the host did not take are put back; the same Save "
       "again writes its units and rebuilds it",
       ([r[:2] for r in got], len(_calls348(app, "install")), len(_calls348(app, "rebuild"))),
       ([(502, ("npm start", 3000)), (200, ("node a.js", 4000))], 2, 1))


def _s5_failed(host, su):
    _s5_settings(host, su)
    _s5_tabs(host, su)


# ── 6. archives ─────────────────────────────────────────────────────────────────────────────────
def _targz348(entries, pax=""):
    import io
    import tarfile
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.PAX_FORMAT) as tf:
        for name, blob in entries:
            info = tarfile.TarInfo(name)
            info.size = len(blob)
            if pax:
                info.pax_headers = {"comment": pax}
            tf.addfile(info, io.BytesIO(blob))
    buf.seek(0)
    return buf


def _extract348(su, site, fh):
    _g348.pop("_login_user", None)
    r = _p9_client(su.id).post("/websites/%d/files/extract" % site.id, data={"path": "", "file": (fh, "site.tar.gz")},
                               content_type="multipart/form-data")
    d = r.get_json() or {}
    return r.status_code, d.get("message") or ""


def _s6_archives(host, su):
    import tracemalloc
    from panel.routes import websites_files as wfr
    from panel.services import website_files as wf
    _p9_patch(wfr, "game_account_write_refusal", lambda *a, **k: None)
    site = _site348(host, "p348-zip", disk_mb=2000)
    got = [_extract348(su, site, _targz348([("zeros.bin", b"\0" * (120 * 1024 * 1024))])),
           _extract348(su, site, _targz348([("a.txt", b"a")], pax="c" * (12 * 1024 * 1024)))]
    eq("archives (POST /websites/<id>/files/extract): a tar.gz of zeros, and one whose header alone is 12 MB, are refused "
       "with nothing written", (got, os.listdir(_html348(site))), ([(422, wf.S_EXPANDS)] * 2, []))
    blob, held = os.urandom(16384) * 2560, []              # 40 MiB that gzip makes about 130 times smaller

    def host_shell(*args, **kwargs):
        if kwargs.get("stdin_text") is not None:
            held.append(tracemalloc.get_traced_memory()[0] >> 20)
        return _bash348(*args, **kwargs)
    real = _targz348([("big.bin", blob), ("sub/caf\u00e9.txt", b"menu")])
    _p9_patch(_core348, "shell_as_game_user", host_shell)
    tracemalloc.start()
    ok = _extract348(su, site, real)
    tracemalloc.stop()
    _p9_patch(_core348, "shell_as_game_user", _bash348)
    with open(_html348(site, "big.bin"), "rb") as fh:
        same = fh.read() == blob
    eq("archives (POST /websites/<id>/files/extract, real tar): a real archive arrives whole (control)",
       (ok, same, _text348(_html348(site, "sub/caf\u00e9.txt"))), ((200, "Unpacked."), True, "menu"))
    check("archives: 40 MB of unpacked files are sent to the host from a temporary file, not from memory",
          len(held) == 1 and held[0] < 24, "%r MB held when the host is asked" % held)
    _s6_one(su, site, wf)


def _s6_one(su, site, wf):
    free = []

    def room(remote, s, real=wf.room_bytes):
        got = wf._UNPACKING.acquire(blocking=False)
        if got:
            wf._UNPACKING.release()
        free.append(got)
        return real(remote, s)
    _p9_patch(wf, "room_bytes", room)
    _p9_patch(wf, "UNPACK_WAIT", 0.05)
    wf._UNPACKING.acquire()                 # another request's archive is being unpacked
    try:
        busy = _extract348(su, site, _targz348([("b.txt", b"b")]))
    finally:
        wf._UNPACKING.release()
    then = _extract348(su, site, _targz348([("c.txt", b"c")]))
    eq("archives: a second archive while one is being unpacked is told to try again, unmeasured; an archive's room is "
       "measured inside its own turn", (busy, then, free, sorted(os.listdir(_html348(site)))),
       ((409, wf.S_UNPACKING), (200, "Unpacked."), [False], ["big.bin", "c.txt", "sub"]))


# ── 7. a customer's quota ───────────────────────────────────────────────────────────────────────
def _customer348(host, name, max_sites):
    from panel.security.auth import CREATE_WEBSITES, VIEW_WEBSITES
    g = _Group348(name=name, is_customer=True, max_sites=max_sites)
    g.set_permissions([CREATE_WEBSITES, VIEW_WEBSITES])
    u = _User348(username=name + "-u", password_hash=os.urandom(8).hex(), is_active=True)
    u.groups = [g]
    _db348.session.add_all([g, u])
    _db348.session.commit()
    _ROWS348["groups"].append(g.id)
    _ROWS348["users"].append(u.id)
    g.websites.append(_site348(host, name + "-first", kind="static"))
    _db348.session.commit()
    return g, u


def _s7_quota(host, _su):
    from panel.routes import websites_apps as wa
    _p9_patch(_guard348, "twofa_required", lambda user: False)      # that gate has its own tests
    group, user = _customer348(host, "p348-quota", 2)
    gid, started = group.id, []
    _p9_patch(_w348, "start_install", lambda site: started.append(site.id))
    worker = wa._worker
    _p9_patch(wa, "_worker", lambda app, site_id, uid, vals: started.append(site_id))
    recipe = {"kind": "php", "version": "1"}
    _p9_patch(wa, "_start_refusal", lambda form: (
        ("demo", dict(recipe, _php_version="8.4"), ("p348", "a@example.org", "x" * 20, False, []), host, asked["group"], "p348-app2"),
        None))
    asked = {"group": group}
    other = []

    def meanwhile(remote):
        """The host is asked whether it is ready; another request of this customer adds a site meanwhile."""
        if not other:
            other.append(_site348(host, "p348-quota-other", kind="static"))
            _db348.session.get(_Group348, gid).websites.append(other[0])
            _db348.session.commit()
        return None
    _p9_patch(_w348, "host_refusal", meanwhile)
    r = _post348(user.id, "/websites/add", {"name": "p348-quota-late", "kind": "static"})
    _db348.session.expire_all()
    held = sorted(s.name for s in _db348.session.get(_Group348, gid).websites)
    asked["group"] = _db348.session.get(_Group348, gid)
    app = wa._start
    with _p9.test_request_context("/"):
        from flask_login import login_user
        login_user(_db348.session.get(_User348, user.id))
        late = app({"app": "demo"})
    _db348.session.expire_all()
    eq("quota (POST /websites/add and the app install): a site another request added while the host was asked counts, so "
       "neither passes the customer's number", (r.status_code, held, late[1], started,
                                                len(_db348.session.get(_Group348, gid).websites)),
       (403, ["p348-quota-first", "p348-quota-other"], 403, [], 2))
    group = _db348.session.get(_Group348, gid)
    group.max_sites = 3
    _db348.session.commit()
    r = _post348(user.id, "/websites/add", {"name": "p348-quota-third", "kind": "static"})
    _ROWS348["sites"].append((r.get_json() or {}).get("id") or 0)
    eq("quota: with room for it the same add is made (control)", (r.status_code, len(started)), (200, 1))
    wa._worker = worker                     # section 9 runs it


# ── 8. the customers' names ─────────────────────────────────────────────────────────────────────
def _s8_names(host, su):
    from panel.security.auth import MANAGE_WEBSITES, VIEW_WEBSITES
    _customer348(host, "p348-tenant", 1)
    g = _Group348(name="p348-admins")
    g.set_permissions([MANAGE_WEBSITES, VIEW_WEBSITES])
    admin = _User348(username="p348-admin", password_hash=os.urandom(8).hex(), is_active=True)
    admin.groups = [g]
    _db348.session.add_all([g, admin])
    _db348.session.commit()
    _ROWS348["groups"].append(g.id)
    _ROWS348["users"].append(admin.id)
    g.websites.append(_site348(host, "p348-theirs", kind="static"))
    _db348.session.commit()
    _p9_patch(_fw348, "remote_ufw_status", lambda *a, **k: {})      # the superadmin's list says each proxy's ports
    seen, whole = _get348(admin.id, "/api/websites"), _get348(su.id, "/api/websites")
    eq("customers (GET /api/websites): an administrator of one group is not told the customers' names and still adds as an "
       "administrator; a superadmin is told them (control)",
       ("p348-tenant" in repr(seen), "hosts" in seen, "p348-tenant" in [c["name"] for c in whole.get("customers") or []]),
       (False, True, True))


# ── 9. an install job the database fails ────────────────────────────────────────────────────────
def _s9_job(host, su):
    import sqlite3
    from sqlalchemy import event
    from panel.routes import websites_apps as wa
    _p9_patch(wa, "_steps", lambda site: [])
    _p9_patch(_sw348, "remove", lambda remote, site: (True, "gone"))
    broken = {"left": 0}

    def fail(_conn, _cursor, statement, _params, _context, _many):
        if statement.startswith("UPDATE website SET") and broken["left"]:
            broken["left"] -= 1
            raise sqlite3.OperationalError("database is locked")
    event.listen(_db348.engine, "before_cursor_execute", fail)
    got = {}
    try:
        for what, times in (("once", 1), ("every write", 99), ("installed, its result not stored", 2)):
            if times == 2:
                _p9_patch(wa, "_install", lambda site, vals: (True, "", "", []))
            site = _site348(host, "p348-job%d" % times, state="creating", app_recipe="demo", install_steps_done="[]")
            sid, name = site.id, site.name
            wa._job(sid, state="running", step="account", error="", uid=su.id, gone=False)
            broken["left"] = times
            worker = _th348.Thread(target=wa._worker, args=(_p9, sid, su.id, {}))
            worker.start()
            worker.join(60)
            broken["left"] = 0
            _db348.session.expire_all()
            job = wa.job_status(sid, su)
            code = _post348(su.id, "/websites/%d/delete" % sid, {"confirm": name}).status_code
            _db348.session.expire_all()
            got[what] = (job["state"], bool(job["error"]), _db348.session.get(_Site348, sid) is None,
                         code != 409)
    finally:
        event.remove(_db348.engine, "before_cursor_execute", fail)
    eq("install job (websites_apps._worker, then POST /websites/<id>/delete): a database that refuses a write, once or every "
       "time, ends the job failed with its reason, and the site is gone or can be deleted", got,
       dict.fromkeys(("once", "every write", "installed, its result not stored"), ("failed", True, True, True)))


# ── 10. SFTP and the disk limit ─────────────────────────────────────────────────────────────────
class _Host348:
    """The host's sftp-server as the file layer calls it: every upload is new, and the free space is unknown."""

    def stat(self, path, follow=True):
        raise _bk348.BackendError(_bk348.NO_SUCH_FILE, "No such file")

    def free_bytes(self, path):
        return None

    def open(self, path, pflags, attrs=None):
        return b"h"

    def __getattr__(self, name):
        return lambda *a, **k: None


def _s10_upload(user, name, size):
    """What an SFTP client is told about an upload of `size` bytes to `name` through the service and the panel's answers."""
    srv = object.__new__(_ss348.VirtualSftp)
    ask = _NS348(ask=lambda req, timeout=60: _br348.handle(_p9, dict(req, ip="198.51.100.9"), {}))
    files = _sf348.Files({"cap_mb": 64})
    srv.conn = _NS348(signed_in=lambda: {"uid": user.id, "epoch": user.auth_epoch or 0, "fp": ""}, ip="198.51.100.9")
    srv.service, srv.open_count = _NS348(panel=ask, files=files), 0

    def resolve(path, write=False, follow=True):
        target = srv.ask_folder(srv.split(path)[0], write)
        rel = srv.split(path)[1]
        return target, _Host348(), target.home + "/" + rel, rel
    srv.resolve = resolve
    wh = files.open(srv, "/" + name + "/new.bin", os.O_WRONLY | os.O_CREAT, None)
    try:
        return wh._size_problem(size)
    finally:
        srv.audit(wh.target, "upload_file", "new.bin")


def _s10_sftp(host, su):
    from panel.services import website_files as wf
    site = _site348(host, "p348-sftp", disk_mb=2)
    _p9_patch(_br348, "editable", lambda user: {})
    _fill348(_html348(site, "a.bin"), 1500)
    mb = 1024 * 1024
    first = [_s10_upload(su, site.name, n) for n in (mb, 300 * 1024)]
    _fill348(_html348(site, "b.bin"), 400)
    if site.id in wf._USED:                 # 6 seconds later: measured again because the uploads above were audited
        at, until, used = wf._USED[site.id]
        wf._USED[site.id] = (at - 6, until - 6, used)
    after = _s10_upload(su, site.name, 300 * 1024)
    eq("sftp (the service's upload, the panel's own answer, real du): an upload past the website's disk limit is refused in "
       "words, one inside it goes on, and the next one counts what was uploaded", (first, after),
       ([_sf348.SITE_FULL, None], _sf348.SITE_FULL))
    _p9_patch(_core348, "shell_as_game_user", lambda *a, **k: ("", "", 1))
    wf._USED.clear()
    unread = [_s10_upload(su, site.name, n) for n in (mb, 65 * mb)]
    _p9_patch(_core348, "shell_as_game_user", _bash348)
    wf._USED.clear()
    eq("sftp: a website whose use can't be read keeps the size limit alone (control)", unread, [None, _sf348.TOO_BIG])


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
        for _sec348 in (_s1_disk, _s2_backups, _s3_stopped, _s4_held, _s5_failed, _s6_archives, _s7_quota, _s8_names, _s9_job, _s10_sftp):
            check("part348: %s ran to the end" % _sec348.__name__, _ran348(_sec348, _hostrow348, _su348), _ran348.last)
        eq("part348: nothing reached a host (part12's tripwire)", _P9_TRIPPED[_trips348:], [])
    finally:
        _p9_restore_all()
        _cleanup348()
        _sh348.rmtree(_TREE348, ignore_errors=True)
