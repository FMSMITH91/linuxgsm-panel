"""Part 346 of the unit suite: file and crontab operations that act on exactly what they checked.

4. A crontab line that is not UTF-8 text survives a rewrite, and the upgrade pass leaves such a crontab.
5. Leaving tunnel mode removes the connector's unit and token, and says when it could not.

HOW IT RUNS. part12's app and database, through the routes; the panel's own shell text runs in real bash
with /home/ws<id> moved under a scratch folder. What the site's code would do is a shell function in
front of one named command, so each swap happens at the same moment every time. Nothing reaches a host.
"""
import io as _io346
import os as _os346
import shutil as _shutil346
import subprocess as _sp346  # nosec B404 - bash runs the panel's own shell text over a scratch home
import tarfile as _tar346
import tempfile as _tmp346
import time as _time346
from types import SimpleNamespace as _NS346

from flask import g as _g346

from unit.part01 import check, eq
from unit.part12 import _P9_TRIPPED, _p9, _p9_arm, _p9_client, _p9_json, _p9_patch, _p9_restore_all
from panel.db.models import (GameServer as _Game346, RemoteServer as _Remote346, User as _User346,
                             Website as _Site346, db as _db346)
from panel.ops.ssh_manager import _core as _core346
from panel.ops.ssh_manager import cron as _cron346
from panel.ops.ssh_manager import files as _files346
from panel.ops.ssh_manager import websites as _sw346
from panel.routes import server_files as _sf346
from panel.routes import websites as _w346
from panel.routes import websites_files as _wfr346
from panel.routes import websites_proxy as _wpr346

_TREE346 = _tmp346.mkdtemp(prefix="p346-")
_ROWS346 = []
# What runs in front of the panel's shell text: {"text": shell functions}, "" for none.
_HOOK346 = {"text": "", "path": "", "after": None}


def _shell346(user, sh, feed=None, timeout=60):
    text = sh.replace("/home/%s" % user, "%s/home/%s" % (_TREE346, user))
    # The websites' shell reads its home from the account database, which here is the developer's own.
    text = text.replace('HOME=$(getent passwd "$(id -un)" | cut -d: -f6); ', "")
    if "getent" in text:
        raise AssertionError("part346: refusing shell text that finds a real home by itself")
    env = dict(_os346.environ, HOME="%s/home/%s" % (_TREE346, user), LC_ALL="C.UTF-8")
    if _HOOK346["path"]:
        env["PATH"] = _HOOK346["path"] + ":" + env.get("PATH", "")
    # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit.dangerous-subprocess-use-audit
    return _sp346.run(["bash", "-c", "umask 022; " + _HOOK346["text"] + text], input=feed,  # nosec B603 B607
                      capture_output=True, timeout=timeout, check=False, env=env)


def _run346(_server, user, sh, timeout=30, selfname=None, scope=False, stdin_text=None):
    """shell_as_game_user's stand-in: the same text in real bash, the account's home in the scratch folder."""
    feed = None if stdin_text is None else b"".join(
        c if isinstance(c, bytes) else c.encode() for c in ([stdin_text] if isinstance(stdin_text, (str, bytes)) else stdin_text))
    r = _shell346(user, sh, feed, timeout)
    if _HOOK346["after"]:
        _HOOK346["after"](sh)
    return r.stdout.decode("utf-8", "replace").strip(), r.stderr.decode("utf-8", "replace"), r.returncode


class _Client346:
    """A test client that never reuses another request's signed-in user (see part300's)."""

    def __init__(self, uid):
        self.c = _p9_client(uid)

    def get(self, *a, **k):
        _g346.pop("_login_user", None)
        return self.c.get(*a, **k)

    def post(self, *a, **k):
        _g346.pop("_login_user", None)
        return self.c.post(*a, **k)


def _put346(path, data=b"", mode=None):
    _os346.makedirs(_os346.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data)
    if mode is not None:
        _os346.chmod(path, mode)
    return path


def _read346(path):
    with open(path, "rb") as fh:
        return fh.read()


def _state346():
    remote = _Remote346(name="p346", host="198.51.100.46", port=22, username="u", auth_method="key",
                        auth_credential="", is_local=False)
    su = _User346(username="p346-super", password_hash=_os346.urandom(8).hex(), is_superadmin=True, is_active=True)
    _db346.session.add_all([remote, su])
    _db346.session.flush()
    site = _Site346(remote_id=remote.id, name="p346site", kind="php", state="running", disk_mb=2048)
    game = _Game346(name="p346game", short_name="p346u", game_type="csgoserver", remote_id=remote.id,
                    port=27015, installed=True)
    _db346.session.add_all([site, game])
    _db346.session.flush()
    site.account, site.port = "ws%d" % site.id, 20000 + site.id % 900
    _db346.session.commit()
    _ROWS346.extend([(type(o), o.id) for o in (site, game, su, remote)])
    home = "%s/home/%s" % (_TREE346, site.account)
    return _NS346(remote=remote, su=su, site=site, game=game, home=home, root=home + "/site/html",
                  out=home + "/panel-websites", ghome="%s/home/p346u" % _TREE346, c=_Client346(su.id),
                  base="/websites/%d/files/" % site.id)


def _fresh346(st):
    """A document root with sub/a.txt, and beside it the folder the site's code must not reach."""
    _HOOK346.update(text="", after=None)
    _shutil346.rmtree(st.home, ignore_errors=True)
    _put346(st.root + "/sub/a.txt", b"one\n")
    _put346(st.out + "/a.txt", b"host file\n")
    _put346(st.out + "/keep/deep.txt", b"host deep\n")


def _swap346(st, command, folder="sub", when="before", count=1):
    """Shell functions: at the `count`th call of `command`, `folder` becomes a link to the folder outside."""
    f, q = "%s/%s" % (st.root, folder), "%s/swapped" % st.home
    do = '[ -e "%s" ] || { mv "%s" "%s"; ln -s "%s" "%s"; }' % (q, f, q, st.out, f)
    n = "%s/calls" % st.home
    do = 'echo x >> "%s"; [ "$(command wc -l < "%s")" -lt %d ] || { %s; }; ' % (n, n, count, do.replace("mv ", "command mv ", 1))
    call = 'builtin cd "$@"' if command == "cd" else 'command %s "$@"' % command
    body = do + call if when == "before" else call + "; r=$?; " + do + "return $r"
    return "%s() { %s; }; " % (command, body)


def _outside346(st):
    """Everything outside the document root, by path: {path: bytes}."""
    got = {}
    for dp, _ds, fs in _os346.walk(st.out):
        for n in fs:
            got[_os346.path.relpath(_os346.path.join(dp, n), st.out)] = _read346(_os346.path.join(dp, n))
    return got


_HOST346 = {"a.txt": b"host file\n", "keep/deep.txt": b"host deep\n"}


# ── 4. Crontabs ─────────────────────────────────────────────────────────────────────────────────
def _s4_crontab(st):
    bindir, tab = _TREE346 + "/bin", _TREE346 + "/crontab"
    _put346(bindir + "/crontab", ('#!/bin/sh\nif [ "$1" = -l ]; then cat "%s"; else cat "$1" > "%s"; fi\n' % (tab, tab)).encode(),
            0o755)
    mine = "# caf\xe9 backup\n".encode("latin-1") + b"5 4 * * * /opt/own.sh\n"
    _put346(tab, mine)
    _HOOK346.update(text="", path=bindir)
    try:
        ok = _core346.set_autostart(st.remote, "p346u", True, "csgoserver")[0]
        after = _read346(tab)
        check("crontab: turning Autostart on keeps an operator's line that is not UTF-8 text",
              ok and mine in after and after != mine, repr((ok, after)))
        _core346.set_autostart(st.remote, "p346u", False, "csgoserver")
        eq("crontab: ...and turning it off takes only the panel's own lines", _read346(tab), mine)
        ok = _core346._rewrite_crontab(st.remote, "p346u", "", [], drop_line="5 4 * * * /opt/own.sh")[0]
        eq("crontab: ...and deleting one job leaves it", (ok, _read346(tab)), (True, mine.split(b"\n")[0] + b"\n"))
        weekly = b"0 5 * * * /home/p346u/csgoserver update > /dev/null 2>&1\n"
        got = {}
        for name, data in (("not UTF-8", mine + weekly), ("UTF-8", weekly)):
            _put346(tab, data)
            _p9_patch(_core346, "run_privileged", lambda *a, **k: (_read346(tab).decode("utf-8", "replace"), "", 0))
            got[name] = (_cron346.upgrade_managed_cron_tracking(st.remote, "p346u", "csgoserver"), _read346(tab) == data)
        eq("crontab: the daily upgrade leaves a crontab it cannot read exactly, and upgrades one it can (control)",
           got, {"not UTF-8": (False, True), "UTF-8": (True, False)})
    finally:
        _HOOK346["path"] = ""


# ── 5. Leaving tunnel mode ──────────────────────────────────────────────────────────────────────
def _s5_tunnel(st):
    from panel.services import websites as ws
    home = "%s/home/%s" % (_TREE346, ws.TUNNEL_ACCOUNT)
    unit = "%s/%s/%s.container" % (home, ws.QUADLET_DIR, ws.TUNNEL_UNIT)
    token = home + "/tunnel/token"
    bindir = _TREE346 + "/sysbin"
    _put346(bindir + "/systemctl", b'#!/bin/sh\necho "$*" >> "$HOME/calls"\n'
            b'case "$*" in *"-p ActiveState"*) cat "$HOME/state";; esac\n', 0o755)
    said = {"account": "account=yes"}
    _p9_patch(_core346, "run_command", lambda *a, **k: (said["account"], "", 0))
    from panel.routes import _shared
    _p9_patch(_shared, "game_account_write_refusal", lambda *a, **k: None)
    applied = []
    _p9_patch(_w346, "reconcile_proxy", lambda remote: applied.append(1) or (True, "applied"))
    row = _NS346(exposure_mode="public", tunnel_provider="", tunnel_token_enc="", last_error="")
    _HOOK346.update(text="", path=bindir)
    try:
        got = {}
        for state in ("inactive", "active"):
            _put346(unit, b"unit")
            _put346(token, b"tk")
            _put346(home + "/state", state.encode() + b"\n")
            got[state] = _wpr346._apply(st.remote, row) + (_os346.path.exists(unit), _os346.path.exists(token))
        eq("tunnel: leaving tunnel mode takes the connector's unit and token off the host, so a reboot does not start it",
           got["inactive"], (True, "applied", False, False))
        eq("tunnel: a connector that would not stop is said, its files are gone all the same, and the new mode is applied",
           (got["active"], len(applied)), ((False, _sw346.TUNNEL_NOT_REMOVED, False, False), 2))
        check("tunnel: the account's user manager is told its unit is gone",
              b"daemon-reload" in _read346(home + "/calls"), "")
        said["account"] = "account=no"
        _os346.remove(home + "/calls")
        eq("tunnel: a host that never had a connector is left alone (control)",
           (_sw346.tunnel_apply(st.remote, row), _os346.path.exists(home + "/calls")), ((True, _sw346.OK_TUNNEL), False))
    finally:
        _HOOK346["path"] = ""


# ── the run ─────────────────────────────────────────────────────────────────────────────────────
def _seams346():
    _p9_patch(_core346, "shell_as_game_user", _run346)
    _p9_patch(_wfr346, "game_account_write_refusal", lambda *a, **k: None)
    _p9_patch(_sf346, "game_account_write_refusal", lambda *a, **k: None)


def _cleanup346():
    _db346.session.rollback()
    for model, rid in _ROWS346:
        row = _db346.session.get(model, rid)
        if row is not None:
            _db346.session.delete(row)
    _db346.session.commit()
    _shutil346.rmtree(_TREE346, ignore_errors=True)


def _ran346(step, st):
    """Run one section; "" when it ran to its end, else its traceback."""
    import traceback
    _HOOK346.update(text="", path="", after=None)
    try:
        step(st)
        return ""
    except Exception:  # noqa: BLE001 - a section that raises is reported by name and the rest still run
        _db346.session.rollback()
        return traceback.format_exc()[-1500:]


_trips346 = len(_P9_TRIPPED)
with _p9.app_context():
    try:
        _p9_arm(who="part346")
        _seams346()
        _st346 = _state346()
        for _step346 in (_s4_crontab, _s5_tunnel):
            _why346 = _ran346(_step346, _st346)
            check("part346: %s ran to the end" % _step346.__name__, not _why346, _why346)
        eq("part346: nothing reached a host (part12's tripwire)", _P9_TRIPPED[_trips346:], [])
    finally:
        _p9_restore_all()
        _cleanup346()
