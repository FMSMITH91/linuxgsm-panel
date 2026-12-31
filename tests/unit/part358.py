"""Part 358 of the unit suite: hosts, their firewall, OS updates and the panel's own update.

1. Prepare & Secure (remote_bootstrap_vps): failed apt steps, what switching UFW on closed, outgoing deny, an
   operator's own jail.local, the panel's whitelist.
2. OS updates whose package lists could not be refreshed: the check, the route, the panel host's job, a remote's job.
3. Migrate to Tailscale SSH stores the row, then closes public SSH, then says what the firewall answers.
4. Firewall page: One source under a block, Open over a rate limit.
5. A host edited while it is tested, or to another machine: its key, its cached facts, the SSH pool's change count.
6. A distribution's package list that could not be fetched; the panel host's Tailscale install that runs long.
7. A branch switch that did not take effect; the installer's lock against a restore or repair.
8. install.sh: no unverified version left by a dropped session; needrestart leaves the panel's jobs alone.

HOW IT RUNS. part12's app and database, part337's ufw stand-in, tools/panel-helper loaded by path, install.sh's own
functions under bash. Nothing reaches a host (part12's tripwire is armed).
"""
import fcntl as _fcntl358
import importlib.machinery as _mach358
import importlib.util as _ilu358
import os
import pathlib as _pl358
import re as _re358
import shutil as _sh358
import subprocess as _sp358  # nosec B404 - fixed argv, this part's own scripts
import tempfile as _tf358
import threading as _thr358
import time as _time358
import traceback as _tb358
import urllib.error as _ue358
from types import SimpleNamespace as _NS358

from flask import g as _g358

from unit.part01 import _root, check, eq
from unit.part04 import _lgd_real_fetch as _fetch358
from unit.part12 import P9_ADMIN, _P9_TRIPPED, _p9, _p9_arm, _p9_client, _p9_json, _p9_patch, _p9_restore_all
from unit.part337 import _both337, _r337, _Ufw337
from panel.core import config as _cfg358
from panel.db.models import RemoteServer as _Remote358, db as _db358
from panel.ops import backup as _bk358
from panel.ops import conn_changes as _cc358
from panel.ops import system_ops as _so358
from panel.ops import tailscale_integration as _ts358
from panel.ops.ssh_manager import _core as _core358
from panel.ops.ssh_manager import firewall as _fw358
from panel.ops.ssh_manager import hosts as _hosts358
from panel.routes import remote_tailscale as _rts358
from panel.routes import remotes as _rem358
from panel.security import privileged as _priv358
from panel.services import lgsm_data as _lgd358

_XHR358 = {"X-Requested-With": "XMLHttpRequest"}
_TMP358 = _tf358.mkdtemp(prefix="p358-")
_IDS358 = []


def _read358(*rel):
    with open(os.path.join(_root, *rel), encoding="utf-8") as fh:
        return fh.read()


def _host358(name="p358-host", host="198.51.100.58", **kw):
    """A remote host's row of this part's own, removed at the end."""
    row = _Remote358(**dict({"name": name, "host": host, "port": 22, "username": "u", "auth_method": "key",
                             "auth_credential": "", "is_local": False, "public_ip": "198.51.100.58"}, **kw))
    _db358.session.add(row)
    _db358.session.commit()
    _IDS358.append(row.id)
    return row


def _client358():
    """The admin's client. flask-login keeps its answer on the app context these sections share, so it is dropped."""
    _g358.pop("_login_user", None)
    return _p9_client(P9_ADMIN)


def _row358(rid):
    _db358.session.expire_all()
    return _db358.session.get(_Remote358, rid)


# ── 1. Prepare & Secure ────────────────────────────────────────────────────────────────────────────

def _prepare358(ufw=None, settings=None, fail=(), jail="LGSM-NO-JAIL-LOCAL", jail_up=True, whitelist=(), **opts):
    """remote_bootstrap_vps over a stand-in host: its (ok, message, log), the files written and the verbs sent."""
    ufw = ufw or _Ufw337(_both337("22/tcp"))
    files, verbs = {}, []

    def _verb(server, verb, args=(), **kw):
        verbs.append((verb, [str(a) for a in args]))
        if verb in fail:
            return "", "E: p358 %s" % verb, 100
        if verb == "f2b-status-jail":
            return "", "", 0 if jail_up else 255
        if verb == "dpkg-lock-held":
            return "", "", 1
        return ufw.run_privileged(server, verb, args, **kw)
    for name, value in (("run_privileged", _verb), ("ufw_lock", ufw.ufw_lock), ("is_local_server", lambda s: False),
                        ("run_command", lambda s, cmd, **k: ((jail if "jail.local" in cmd else "NO") + "\n", "", 0)),
                        ("write_root_file", lambda s, n, text, **k: (files.__setitem__(n, text), ("", "", 0))[1]),
                        ("_restart_sshd", lambda *a, **k: ("", "", 0)), ("_f2b_reload", lambda s: ("", "", 0))):
        _p9_patch(_core358, name, value)
    conn = _NS358(dport=22, src="203.0.113.9")
    for name, value in (("_bootstrap_node", lambda s: []), ("install_gamedig", lambda s, timeout=600: ("", 0)),
                        ("_write_node_tools_cron", lambda s: True), ("_bootstrap_ssh_ports", lambda s: ["22"]),
                        ("_r38a_session_conn", lambda s: conn), ("_F2B_JAIL_SETTLE_S", 0)):
        _p9_patch(_hosts358, name, value)
    st = dict({"read_ok": True, "installed": True, "enabled": ufw.active, "ipv6": True, "incoming": "deny",
               "outgoing": "allow"}, **(settings or {}))
    _p9_patch(_fw358, "_fwa_checked_settings", lambda s: (st, None))
    on = _Ufw337(ufw.rules)
    _p9_patch(_fw358, "_fwa_rule_groups", lambda s, st=None: _groups358(on))
    _p9_patch(_fw358, "_fwa_policy_refusal", lambda *a, **k: None)
    _p9_patch(_cfg358, "load_config", lambda: {"security_whitelist": list(whitelist)})
    host = _NS358(id=9358, name="p358", host="203.0.113.58", auth_method="key", port=22)
    ok, msg, log = _hosts358.remote_bootstrap_vps(
        host, **dict({"set_timezone": "", "install_lgsm_deps": False, "do_reboot": False}, **opts))
    return _NS358(ok=ok, msg=str(msg), log=log, files=files, verbs=verbs)


def _groups358(ufw):
    """The stand-in's rules as firewall.remote_ufw_status groups them."""
    return _fw358._group_ufw_rules([{"num": str(i + 1), "detail": _re358.sub(r"\s{2,}", "  ", ufw.detail(r).strip())}
                                    for i, r in enumerate(ufw.ordered())])


def _s1_packages(_st):
    r = _prepare358()
    check("prepare: with every step through, the job is complete and says the updates needed no reboot (control)",
          r.ok and "VPS bootstrap complete" in r.msg and "Updates applied without" in r.log, repr((r.ok, r.msg)))
    r = _prepare358(fail=("apt-full-upgrade",))
    check("prepare: updates that were not installed are told in the final message, never 'complete', and the log does "
          "not say they were applied",
          not r.ok and "the package updates were not installed (E: p358 apt-full-upgrade)" in r.msg
          and "Updates applied" not in r.log, repr((r.ok, r.msg)))
    r = _prepare358(fail=("apt-update",))
    check("prepare: package lists that could not be refreshed are told in the final message",
          not r.ok and "the package lists could not be refreshed" in r.msg, repr(r.msg))
    r = _prepare358(fail=("apt-install",))
    check("prepare: essential packages that were not installed are told in the final message",
          not r.ok and "the essential packages were not installed" in r.msg, repr(r.msg))
    r = _prepare358(fail=("apt-add-repo",))
    check("prepare: a host with no 'universe' to add is not a failure while its packages install (control)", r.ok, r.msg)


def _s1_ufw(_st):
    r = _prepare358(ufw=_Ufw337([], active=False))
    said = "UFW was off, so SSH on port 22 was open to everyone. From now on only 203.0.113.9 can reach it"
    check("prepare: UFW switched on over a host whose SSH was open to everyone says so in the log and the final message, "
          "and who still gets in; no public rule is added",
          r.ok and said in r.msg and said in r.log and "was kept to the way it is reached" not in r.log
          and not [v for v in r.verbs if v[0] == "ufw-limit-port"], repr((r.msg, r.verbs)))
    r = _prepare358(ufw=_Ufw337([_r337("22/tcp", src="192.0.2.7")]))
    check("prepare: ...and nothing of the kind where UFW was on already (control)",
          r.ok and "was open to everyone" not in r.msg + r.log, repr(r.msg))
    allow_out = ("ufw-default", ["allow", "outgoing"])
    r = _prepare358(settings={"outgoing": "deny"})
    check("prepare: an operator's default deny of outgoing connections on a running firewall is kept, and said",
          allow_out not in r.verbs and "that was kept" in r.log, repr(r.verbs))
    r = _prepare358(ufw=_Ufw337([], active=False), settings={"outgoing": "deny"})
    check("prepare: ...with UFW off it is set to allow, and that is said",
          allow_out in r.verbs and "it is set to allow now" in r.log, repr(r.log))
    r = _prepare358()
    check("prepare: ...and outgoing is set to allow as before otherwise (control)", allow_out in r.verbs, repr(r.verbs))


def _s1_fail2ban(_st):
    mine = "[DEFAULT]\nbantime = 4w\nignoreip = 192.0.2.1\n"
    r = _prepare358(jail=mine)
    check("prepare: a jail.local that is not the panel's is kept as it is, and said; fail2ban is still switched on",
          r.ok and "fail2ban-jail-local" not in r.files and "it was kept as it is" in r.log
          and ("service-enable-now", ["fail2ban"]) in r.verbs, repr((r.msg, r.files)))
    r = _prepare358(jail=mine, jail_up=False)
    check("prepare: ...and when that file leaves the sshd jail off, the job says SSH is not protected",
          not r.ok and "its sshd jail is not running" in r.msg, repr(r.msg))
    for what, text in (("no jail.local", "LGSM-NO-JAIL-LOCAL"),
                       ("the panel's own", _hosts358._BOOTSTRAP_JAIL % "2222,22")):
        r = _prepare358(jail=text)
        check("prepare: the panel's jail is written over %s (control)" % what,
              "port = 22\n" in r.files.get("fail2ban-jail-local", ""), repr(r.files))
    r = _prepare358(whitelist=["192.0.2.44"])
    check("prepare: the panel's whitelist is sent to the fail2ban just set up",
          "192.0.2.44" in r.files.get("fail2ban-panel-whitelist", ""), repr(r.files))
    r = _prepare358()
    check("prepare: ...and with an empty whitelist no file is written (control)",
          "fail2ban-panel-whitelist" not in r.files, repr(r.files))


def _s1_added(_st):
    """A host added as "existing" gets the whitelist too: the add's own step, over a stand-in worker."""
    row, sent = _host358("p358-added", "198.51.100.60"), []
    done = _thr358.Event()
    _p9_patch(_rem358, "_apply_whitelist_to_remotes", lambda app, only=None: (sent.append(only), done.set()))
    for listed in ([], ["192.0.2.44"]):
        _p9_patch(_rem358, "_security_whitelist", lambda listed=listed: listed)
        with _p9.test_request_context("/remotes/add", method="POST", data={"setup_type": "existing"}, headers=_XHR358):
            _rem358._after_add_remote(_p9, row, row.name, "", True)
        if not listed:
            eq("add host: with an empty whitelist nothing is sent (control)", sent, [])
    done.wait(10)
    eq("add host: an existing server added to the panel gets the panel's whitelist now, that host only", sent, [row.id])


# ── 2. OS updates from lists that could not be refreshed ───────────────────────────────────────────

_ONE358 = "Listing...\ncurl/noble-updates 8.5.0-2 amd64 [upgradable from: 8.5.0-1]\n"


def _checked358(st, rc, listed):
    """Both update checks, a remote's route and the panel host's own: apt-get update answers `rc`, apt list `listed`."""
    def _verb(verb):
        return "", "", rc if verb == "apt-update" else 0

    def _cmd(cmd):
        return listed if "apt list" in cmd else "", "", 0
    _p9_patch(_core358, "run_privileged", lambda s, v, a=(), **k: _verb(v))
    _p9_patch(_core358, "run_command", lambda s, cmd, **k: _cmd(cmd))
    _p9_patch(_so358, "_run_verb", lambda v, a=(), **k: _verb(v))
    _p9_patch(_so358, "_run", lambda cmd, **k: _cmd(cmd))
    return {"remote": _p9_json(_client358().get("/api/remote/%d/check-updates" % st.rid)),
            "panel host": _so358.os_update_available(refresh=True)}


def _s2_check(st):
    none, one, fresh = (_checked358(st, *a) for a in ((100, "Listing...\n"), (100, _ONE358), (0, "Listing...\n")))
    for where in ("remote", "panel host"):
        check("os update check (%s): lists that could not be refreshed are never 'up to date': not ok, with why" % where,
              none[where].get("ok") is False and "could not be refreshed" in str(none[where].get("message")), repr(none))
        check("os update check (%s): ...while updates the old lists name are still shown, with a note" % where,
              (one[where].get("ok"), one[where].get("count")) == (True, 1) and "may be more" in str(one[where].get("note")),
              repr(one))
        check("os update check (%s): refreshed lists with nothing waiting read as up to date (control)" % where,
              (fresh[where].get("ok"), fresh[where].get("count"), fresh[where].get("note") or None) == (True, 0, None),
              repr(fresh))
    eq("os update check: the page is told by code, so it shows the reason", none["remote"].get("code"), "lists_stale")
    for table in (_priv358._ARGV, _H358.VERBS):
        check("apt-update asks apt to fail when a list could not be fetched (exit 0 otherwise)",
              "APT::Update::Error-Mode=any" in table["apt-update"][1]([]), repr(table["apt-update"][1]([])))


def _job358(where, rcs):
    """The OS-update job over a stand-in apt-get whose update and full-upgrade answer `rcs`: its log."""
    d = _tf358.mkdtemp(prefix="job-", dir=_TMP358)
    log, apt = os.path.join(d, "log"), os.path.join(d, "apt-get")
    with open(apt, "w", encoding="utf-8") as fh:
        fh.write("#!/bin/bash\ncase \"$*\" in *-s*) exit 0;; *full-upgrade*) exit %d;; *update*) exit %d;; esac\n"
                 % (rcs[1], rcs[0]))
    # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
    os.chmod(apt, 0o700)  # nosec B103 - this part's own temp dir
    if where == "remote":
        _p9_patch(_priv358, "OS_UPDATE_LOG", log)
        cmd = _priv358._REMOTE_ACTIONS["os-update-run"]([])
        _sp358.run(["bash", "-c", cmd], capture_output=True, timeout=60, check=False,  # nosec B603 B607
                   env={"PATH": d + ":/usr/bin:/bin", "HOME": d, "LC_ALL": "C.UTF-8"})
    else:
        real = _H358.resolve
        _p9_patch(_H358, "OS_UPDATE_LOG", log)
        _p9_patch(_H358, "resolve", lambda prog: apt if prog == "apt-get" else real(prog))
        _H358._os_update_run()
    text, deadline = "", _time358.time() + 30
    while _priv358.OS_UPDATE_DONE not in text and _time358.time() < deadline:
        _time358.sleep(0.05)
        if os.path.exists(log):
            with open(log, encoding="utf-8") as fh:
                text = fh.read()
    return text


def _s2_job(_st):
    for where in ("remote", "panel host"):
        text = _job358(where, (100, 0))
        check("os update job (%s): an upgrade from lists that were not refreshed ends with apt-get update's code, and the "
              "log says why" % where,
              text.rstrip().endswith(_priv358.OS_UPDATE_DONE + "100") and _priv358.R1231_STALE_LISTS in text, repr(text))
        text = _job358(where, (0, 0))
        check("os update job (%s): a clean run ends with 0 and no such line (control)" % where,
              text.rstrip().endswith(_priv358.OS_UPDATE_DONE + "0") and "could not be refreshed" not in text, repr(text))
        text = _job358(where, (0, 7))
        check("os update job (%s): a failed upgrade keeps its own code (control)" % where,
              text.rstrip().endswith(_priv358.OS_UPDATE_DONE + "7"), repr(text))
    eq("os update job: the helper and the remote form say it in the same words", _H358.R1231_STALE_LISTS,
       _priv358.R1231_STALE_LISTS)


# ── 3. Migrate to Tailscale SSH ────────────────────────────────────────────────────────────────────

def _migrate358(after, store_fails=False):
    """The migrate route over a stand-in host whose firewall reads `after` once closed: (answer, row at the close)."""
    row = _host358("p358-mig%d" % len(_IDS358), "198.51.100.%d" % (100 + len(_IDS358)))
    rid, at_close = row.id, []
    _p9_patch(_hosts358, "remote_check_tailscale",
              lambda s: {"running": True, "dns_name": "", "tailscale_ip": "100.99.58.%d" % len(_IDS358)})
    _p9_patch(_hosts358, "_tailscale_conn_state", lambda s: (True, True))
    _p9_patch(_hosts358, "ssh_test_connection", lambda *a, **k: (True, "ok"))
    _p9_patch(_hosts358, "_r15c_delete_port_22", lambda s, ports=None: at_close.append(
        _db358.session.execute(_db358.text("select auth_method from remote_server where id=:i"), {"i": rid}).scalar()))

    def _status(_server, *_a):
        if isinstance(after, Exception):
            raise after
        return after
    _p9_patch(_hosts358, "remote_public_ssh_status", _status)
    if store_fails:
        _p9_patch(_rts358, "r36j_commit", lambda *a, **k: (_db358.session.rollback(), "p358 taken")[1])
    body = _p9_json(_client358().post("/api/remote/%d/tailscale-migrate" % rid, headers=_XHR358))
    return body, at_close


def _s3_migrate(_st):
    body, at = _migrate358({"active": True, "mode": "off"})
    check("migrate: public SSH is closed only after the row is stored on the tailnet address, and the answer says so",
          body.get("success") and at == ["tailscale"] and body.get("public_ssh_closed") is True
          and "Public SSH is closed on this host now" in body["message"], repr((body, at)))
    body, _at = _migrate358({"active": True, "mode": "limit", "rule_port": 22, "rule": "22 LIMIT"})
    check("migrate: a rule that still lets the public in is named, and public SSH is said NOT to be closed",
          body.get("success") and body.get("public_ssh_closed") is False and "`22 LIMIT`" in body["message"], repr(body))
    body, _at = _migrate358(ConnectionError("p358 gone"))
    check("migrate: a firewall that could not be read afterwards is told as unknown, and the move still stands",
          body.get("success") and body.get("public_ssh_closed") is False and "could not be read" in body["message"],
          repr(body))
    body, _at = _migrate358({"active": False, "mode": "off"})
    check("migrate: with UFW off nothing is said to be closed", "UFW is not active" in str(body.get("message")), repr(body))
    body, at = _migrate358({"active": True, "mode": "off"}, store_fails=True)
    check("migrate: a row that could not be stored leaves public SSH open", body.get("success") is False and at == [],
          repr((body, at)))


# ── 4. The Firewall page's One source and Open ─────────────────────────────────────────────────────

def _press358(st, path, ufw, **body):
    _p9_patch(_core358, "run_privileged", ufw.run_privileged)
    _p9_patch(_core358, "ufw_lock", ufw.ufw_lock)
    return _p9_json(_client358().post("/api/remote/%d/firewall/%s" % (st.rid, path), json=body))


def _s4_rules(st):
    block = [_r337("27015/tcp", "DENY")]
    d = _press358(st, "allow-from", _Ufw337(block), source="192.0.2.4", port="27015", protocol="tcp")
    check("one source: a block above the new rule is told, since the port stays closed",
          d.get("success") and "A block above it still drops 27015/tcp (192.0.2.4)" in d["message"], repr(d))
    d = _press358(st, "allow-from", _Ufw337([_r337("27015/tcp", "DENY", src="192.0.2.99")]), source="192.0.2.4",
                  port="27015", protocol="tcp")
    check("one source: ...but not a block of some other address, nor one below it (control)",
          d.get("success") and "still drops" not in d["message"], repr(d))
    d = _press358(st, "open", _Ufw337(_both337("22/tcp", "LIMIT")), port="22", protocol="tcp")
    check("open a port: replacing its rate limit is told", d.get("success") and "the limit is gone" in d["message"], repr(d))
    d = _press358(st, "open", _Ufw337(_both337("22/tcp", "LIMIT")), port="27015", protocol="tcp")
    check("open a port: ...and another port's limit is not mentioned (control)",
          d.get("success") and "limit" not in d["message"], repr(d))


# ── 5. A host edited while it is tested, or pointed at another machine ─────────────────────────────

def _s5_test(_st):
    got = {}
    for case in ("edited meanwhile", "left alone (control)"):
        row = _host358("p358-t%d" % len(_IDS358), "198.51.100.%d" % (100 + len(_IDS358)))
        rid = row.id

        def _login(*_a, captured=None, case=case, rid=rid, **_k):
            captured.append("ssh-ed25519 AAAAp358")
            if case.startswith("edited"):
                with _db358.engine.begin() as c:
                    c.execute(_db358.text("update remote_server set host='198.51.100.250' where id=:i"), {"i": rid})
            return True, "ok"
        _p9_patch(_rem358, "ssh_test_connection", _login)
        body = _p9_json(_client358().post("/remotes/%d/test" % rid, headers=_XHR358))
        got[case] = (bool(body.get("success")), bool(_row358(rid).host_key))
        _db358.session.delete(_row358(rid))
        _db358.session.commit()
    eq("test a host: the key learned is not stored on a row that was pointed at another address meanwhile", got,
       {"edited meanwhile": (False, False), "left alone (control)": (True, True)})


def _s5_caches(_st):
    row = _host358("p358-c", "198.51.100.200")
    lock = _thr358.Lock()
    _p9_patch(_core358, "_remote_caches", _core358._remote_caches + [{}])
    locks = _core358._remote_caches[-1]
    locks[row.id] = lock
    seen = {}
    for case, field, value in (("renamed (control)", "name", "p358-c2"), ("moved", "host", "198.51.100.201")):
        _fw358._specs_cache[row.id] = {"os": "old"}
        _hosts358._OS_SLUG_CACHE[row.id] = "ubuntu-22.04"
        setattr(row, field, value)
        _db358.session.commit()
        seen[case] = (row.id in _fw358._specs_cache, row.id in _hosts358._OS_SLUG_CACHE, locks.get(row.id) is lock)
    _core358.forget_remote_caches(row.id)
    eq("edit a host: another address forgets the old machine's cached facts, but not a lock someone may hold; a new "
       "name forgets nothing", seen, {"renamed (control)": (True, True, True), "moved": (False, False, True)})


def _s5_count(_st):
    row = _host358("p358-n", "198.51.100.210")
    row.host = "198.51.100.211"
    _db358.session.flush()
    between = _cc358._COUNTS[row.id]        # what a row read now, still the old one, is stamped with
    _db358.session.commit()
    client = _NS358(closed=False, close=lambda: None)
    try:
        _cc358.refuse_replaced(_NS358(id=row.id), between, client)
        refused = False
    except ConnectionError:
        refused = True
    _cc358.refuse_replaced(row, _cc358.read_at(row), client)       # the changed row itself is current (control)
    check("ssh pool: a login from a row read between a change's flush and its commit is refused", refused,
          repr(_cc358._COUNTS.get(row.id)))
    row.host = "198.51.100.212"
    _db358.session.flush()
    _db358.session.rollback()
    after = _cc358._COUNTS[row.id]
    _db358.session.commit()
    eq("ssh pool: a change that was rolled back is not counted at the next commit (control)", _cc358._COUNTS[row.id], after)


# ── 6. Package lists of a distribution; Tailscale's install ────────────────────────────────────────

def _s6_deps(_st):
    d = _tf358.mkdtemp(prefix="lgsm-", dir=_TMP358)
    default = "all,curl,wget\n" + "".join("g%d,lib%d\n" % (i, i) for i in range(40))
    kept = {}
    for case, err in (("404", _ue358.HTTPError("u", 404, "no", None, None)), ("timeout", TimeoutError())):
        _p9_patch(_lgd358, "_CACHE_DIR", _pl358.Path(d))
        with open(os.path.join(d, _lgd358.DEPS), "w", encoding="utf-8") as fh:
            fh.write(default)
        _p9_patch(_lgd358, "_mem", {})
        _p9_patch(_lgd358, "_last_error", {})
        _p9_patch(_lgd358, "_fetch", _fetch358)      # part04 leaves its own stand-in there
        _p9_patch(_lgd358._outside, "enabled", lambda *_a: True)

        def _open(*_a, err=err, **_k):
            raise err
        _p9_patch(_lgd358, "urllib", _NS358(request=_NS358(urlopen=_open, Request=lambda *a, **k: a), error=_ue358))
        got = _lgd358.deps("debian-12")
        kept[case] = ("all" in got, _lgd358._mem["deps:" + _lgd358.deps_name("debian-12")][0] - _time358.time())
    check("package lists: a list that could not be fetched is asked for again within the hour, the default standing in",
          kept["timeout"][0] and 0 < kept["timeout"][1] <= 3600, repr(kept))
    check("package lists: ...a distribution LinuxGSM has no list for keeps the default while it is fresh (control)",
          kept["404"][0] and kept["404"][1] > 86400, repr(kept))


def _s6_tailscale(_st):
    asked = []
    for rc, out in ((-1, "Command timed out"), (1, "curl: no"), (0, "done")):
        _p9_patch(_so358, "_run_verb", lambda v, a, timeout=0, rc=rc, out=out, **k: (asked.append(timeout), (out, "", rc))[1])
        asked.append(_ts358.install_tailscale_local())
    check("tailscale install: the panel waits longer than the helper's own limits (120 + 600 s)", asked[0] > 720, repr(asked))
    check("tailscale install: one that did not end in time is said to be possibly still running, not failed",
          asked[1][0] is False and "may still be running" in asked[1][1], repr(asked))
    eq("tailscale install: a failure and a success read as before (control)", [asked[3], asked[5]],
       [(False, "curl: no"), (True, "done")])


# ── 7. A branch switch's outcome; the installer's lock ─────────────────────────────────────────────

def _s7_switch(_st):
    old, new = "a" * 40, "b" * 40
    cfg = {"panel_branch": "stable"}
    state = {"head": old, "running": False}
    _p9_patch(_cfg358, "load_config", lambda: dict(cfg))
    _p9_patch(_cfg358, "update_config", lambda fn: (fn(cfg), dict(cfg))[1])
    for name, value in (("_is_git_checkout", lambda: True), ("_r37c_switch_target", lambda b: (new, "go")),
                        ("_launch_installer", lambda **k: (True, "started")),
                        ("_update_in_progress", lambda: state["running"]), ("panel_version", lambda: "1"),
                        ("_compute_update_status", lambda: {"branch": _so358._tracked_branch()}),
                        ("_git", lambda a, **k: ((old + "\trefs/heads/test-x", "", 0) if a[0] == "ls-remote"
                                                 else (state["head"], "", 0)))):
        _p9_patch(_so358, name, value)
    _p9_patch(_so358._outside, "enabled", lambda *_a: True)
    seen = {}
    for case, head in (("rolled back", old), ("applied (control)", new)):
        cfg.clear()
        cfg["panel_branch"] = "stable"
        state.update(head=old, running=False)
        _so358.panel_switch_branch("test-x")
        state.update(running=True)
        during = _so358.panel_update_status(force=True)
        state.update(head=head)
        moved = _so358.panel_update_status(force=True).get("switch_applied")
        state.update(running=False)
        after = _so358.panel_update_status(force=True)["branch"]
        seen[case] = (during["branch"], during["switch_applied"], moved, after, sorted(cfg))
    eq("switch branch: one that ended on the old code follows the old branch again; one that moved keeps the new one, and "
       "while it runs the status says whether the code is there", seen,
       {"rolled back": ("test-x", False, False, "stable", ["panel_branch"]),
        "applied (control)": ("test-x", False, True, "test-x", ["panel_branch"])})


def _s7_card(_st):
    """The update card's own verdict, run under node."""
    node = _sh358.which("node")
    if not node:
        check("SKIP switch branch: no node here to run the card's verdict", True)
        return
    js = _read358("panel", "static", "js", "remote_manage_host.js")
    i = js.index("function panelRestartOutcome(")
    script = js[i:js.index("\n}\n", i) + 3] + """
var A = {branch:'main', current_sha:'a'}, B = {branch:'test-x', current_sha:'b'};
var F = {branch:'test-x', current_sha:'a', switch_applied:false};
console.log([panelRestartOutcome(A, B, 'test-x', ['Update ABORTED partway through (exit 1)']),
  panelRestartOutcome(A, F, 'test-x', []), panelRestartOutcome(A, B, 'test-x', ['[5/6] Starting'])].join(' '));
"""
    out = _sp358.run([node, "-e", script], capture_output=True, text=True, timeout=30, check=False)  # nosec B603
    eq("switch branch (card): an aborted switch, or a followed branch whose code is not there, is not 'moved'; one that "
       "applied is (control)", out.stdout.strip() or out.stderr[-300:], "rolledback unchanged moved")


def _s7_lock(_st):
    lock, ran = os.path.join(_TMP358, "install.lock"), []
    _p9_patch(_H358, "R1231_INSTALL_LOCK", lock)
    _p9_patch(_H358, "_restore_target", lambda: _TMP358)
    _p9_patch(_H358, "_db_repair_target", lambda: "/p358/panel.db")
    _p9_patch(_H358, "_job_launcher_available", lambda: True)
    _p9_patch(_H358, "_launch_job", lambda job, args: (ran.append(job), 0)[1])
    _p9_patch(_H358, "_restore_locked", lambda d: (ran.append("swap"), 0)[1])
    _p9_patch(_H358, "_db_repair_locked", lambda p: (ran.append("repair"), 0)[1])
    _p9_patch(_H358, "_r23a_remove_stage", lambda d: ran.append("stage removed"))

    def _all():
        del ran[:]
        return ([_H358.do_panel_restore([], None), _H358.do_panel_db_repair([], None), _H358._restore_run(_TMP358),
                 _H358._db_repair_run("x")], list(ran))
    free = _all()
    with open(lock, "r+", encoding="ascii") as held:
        _fcntl358.flock(held, _fcntl358.LOCK_EX | _fcntl358.LOCK_NB)
        busy = {}
        for case, name in (("held", "%d %s\n" % (os.getpid(), _H358._r1231_proc_start(os.getpid()))),
                           ("left behind", "%d 1\n" % os.getpid())):
            held.seek(0)
            held.truncate()
            held.write(name)
            held.flush()
            busy[case] = _all()
    eq("restore and repair (helper): refused, with the panel not stopped, while an install.sh holds its lock",
       busy["held"], ([75, 75, 1, 1], ["stage removed"]))
    eq("restore and repair (helper): they run with the lock free, or left behind by a run that is gone (control)",
       (free, busy["left behind"]), (([0, 0, 0, 0], ["panel-restore", "panel-db-repair", "swap", "repair"]),) * 2)
    _p9_patch(_so358, "_run_verb", lambda *a, **k: ("", "", 75))
    _p9_patch(_bk358, "_run_verb", lambda *a, **k: ("", "", 75))
    for mod in (_so358, _bk358):
        _p9_patch(mod, "_helper_present", lambda: True)
        _p9_patch(mod, "_is_system_service", lambda: True)
    stage, tree = (_tf358.mkdtemp(prefix=n, dir=_TMP358) for n in ("stage-", "tree-"))
    os.makedirs(os.path.join(tree, "venv", "bin"))
    for rel in ("venv/bin/python3", "db_maintenance.py"):
        with open(os.path.join(tree, rel), "w", encoding="utf-8"):
            pass
    _p9_patch(_so358, "PANEL_DIR", tree)
    _p9_patch(_so358, "install_dir", lambda: tree)
    said = [str(_bk358._dispatch_restore(stage, "n", "s", False)[1]), str(_so358.panel_repair_database()[1])]
    check("restore and repair (panel): the operator is told a panel update is being installed",
          all("update is being installed right now" in m for m in said) and not os.path.exists(stage), repr(said))


# ── 8. install.sh ──────────────────────────────────────────────────────────────────────────────────

def _verdict358(signal, healthy):
    """install.sh from the service's start to the health verdict, `signal` arriving during the check: its output."""
    src = _read358("install.sh")
    i = src.index('    info "[5/6] Starting the service')
    j = src.index("    # ── Health check FAILED", i)
    body = src[i:src.index("    trap '' HUP TERM\n", j)]
    stubs = "".join("%s() { :; }\n" % f for f in (
        "ensure_service_unit", "ensure_service_tuning", "ensure_system_tuning", "ensure_needrestart_rule", "svc",
        "install_recovery_command", "install_gamedig", "_r22a_prune_snapshots", "ensure_no_orphan_crontabs",
        "_post_update_scheme_hint"))
    script = ("set -euo pipefail\nCYAN= GREEN= YELLOW= RED= NC= UNIT_FILE=u HEALTH_CODE=500 FROM_VER=1 TO_VER=2 "
              "PANEL_SCHEME=http PANEL_NO_UPGRADE=1\n" + stubs
              + "".join(ln + "\n" for ln in src.splitlines() if ln.startswith(("info() ", "ok() ", "warn() ")))
              + "health_check() { kill -%s $$; sleep 0.1; return %d; }\n" % (signal, 0 if healthy else 1)
              + "trap 'echo ABORT-HANDLER' EXIT\n" + body + "echo ROLLBACK\n")
    r = _sp358.run(["bash", "-c", script], capture_output=True, text=True, timeout=60, check=False,  # nosec B603 B607
                   start_new_session=True)
    return r.returncode, r.stdout + r.stderr


def _s8_verdict(_st):
    got = {s: _verdict358(s, False) for s in ("HUP", "INT", "TERM")}
    check("install.sh: a dropped session, Ctrl-C or a stop during the health check still reaches the rollback",
          all(rc == 0 and out.rstrip().endswith("ROLLBACK") for rc, out in got.values()), repr(got))
    rc, out = _verdict358("HUP", True)
    check("install.sh: ...and a healthy release finishes its update (control)",
          rc == 0 and "Update complete" in out and "ROLLBACK" not in out, repr((rc, out)))
    say = "".join(ln + "\n" for ln in _read358("install.sh").splitlines() if ln.startswith(("info() ", "ok() ", "warn() ")))
    r = _sp358.run(["bash", "-c", "set -e\nCYAN= GREEN= YELLOW= NC=\n" + say  # nosec B603 B607
                    + "{ info a; ok b; warn c; } >&-\necho WENT-ON"], capture_output=True, text=True, timeout=30, check=False)
    check("install.sh: a message that cannot be written (the terminal is gone) does not end the run",
          "WENT-ON" in r.stdout, repr((r.returncode, r.stdout, r.stderr)))


def _s8_needrestart(_st):
    src = _read358("install.sh")
    i = src.index("\nensure_needrestart_rule() {")
    fn = src[i:src.index("\n}\n", i) + 3].replace("/etc/needrestart", _TMP358 + "/needrestart")
    conf = os.path.join(_TMP358, "needrestart", "conf.d", "linuxgsm-panel.conf")

    def _go(root):
        _sp358.run(["bash", "-c", "set -euo pipefail\nRUN_AS_ROOT=%d\n%s\nensure_needrestart_rule" % (root, fn)],  # nosec B603 B607
                   capture_output=True, timeout=30, check=True)
        return os.path.exists(conf)
    absent = _go(1)
    os.makedirs(os.path.join(_TMP358, "needrestart"))
    eq("needrestart: the rule is written on a system install where needrestart is, and nowhere else (control)",
       (absent, _go(0), _go(1)), (False, False, True))
    units = sorted(_H358.JOB_UNITS.values()) + ["linuxgsm-panel.service", "ssh.service"]
    perl = _sh358.which("perl")
    if perl:
        code = ("our %nrconf = (override_rc => {}); do $ARGV[0]; die $@ if $@; shift; for my $u (@ARGV) { "
                "print $u, ' ', (grep { $u =~ /$_/ } keys %{$nrconf{override_rc}}) ? 'left' : 'restarted', \"\\n\" }")
        r = _sp358.run([perl, "-e", code, conf] + units, capture_output=True, text=True, timeout=30, check=False)  # nosec B603
        eq("needrestart: perl reads the rule, and it covers each of the panel's one-off jobs and no other service",
           r.stdout.split() or r.stderr, " ".join(u + (" left" if u in _H358.JOB_UNITS.values() else " restarted")
                                                  for u in units).split())
    calls = [ln for ln in src.splitlines() if ln.split("#")[0].strip() == "ensure_needrestart_rule"]
    eq("needrestart: install.sh writes it on a fresh install and on an update", len(calls), 2)
    check("needrestart: the uninstaller removes it", "rm -f /etc/needrestart/conf.d/linuxgsm-panel.conf"
          in _read358("panel", "install", "uninstall.sh"))


def _load_helper358():
    path = os.path.join(_root, "tools", "panel-helper")
    spec = _ilu358.spec_from_loader("panel_helper_p358", _mach358.SourceFileLoader("panel_helper_p358", path))
    mod = _ilu358.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _ran358(step, st):
    """Run one section: "" when it ran to the end, else the traceback."""
    try:
        step(st)
        return ""
    except Exception:  # noqa: BLE001 - a section that raises is reported by name and the rest still run
        _db358.session.rollback()
        return _tb358.format_exc()[-1500:]
    finally:
        _p9_restore_all()


_H358 = _load_helper358()
_trips358 = len(_P9_TRIPPED)
with _p9.app_context():
    try:
        _st358 = _NS358(rid=_host358().id)
        for _step358 in (_s1_packages, _s1_ufw, _s1_fail2ban, _s1_added, _s2_check, _s2_job, _s3_migrate, _s4_rules, _s5_test,
                         _s5_caches, _s5_count, _s6_deps, _s6_tailscale, _s7_switch, _s7_card, _s7_lock, _s8_verdict,
                         _s8_needrestart):
            _p9_arm(who="part358")
            _why358 = _ran358(_step358, _st358)
            check("part358: %s ran to the end" % _step358.__name__, not _why358, _why358)
        eq("part358: nothing reached a host (part12's tripwire)", _P9_TRIPPED[_trips358:], [])
    finally:
        _p9_restore_all()
        _db358.session.rollback()
        for _id358 in _IDS358:
            _gone358 = _db358.session.get(_Remote358, _id358)
            if _gone358 is not None:
                _db358.session.delete(_gone358)
        _db358.session.commit()
_sh358.rmtree(_TMP358, ignore_errors=True)
