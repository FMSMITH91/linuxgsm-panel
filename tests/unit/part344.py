"""Part 344 of the unit suite: the root helper's own boundary, and the host hardening steps.

1. The web proxy's binary is never run as root by the helper (status, the check of a new build, the check of a
   configuration), and its page cache build takes images from Caddy's official repository only, in the helper's
   table, the panel's and the catalog's check; every pin the catalog ships or a followed release gives passes.
2. fail2ban, which reads its log files as root, cannot be made to show the panel's account a line of a file it may
   not open: the panel jail's filter is the helper's own text, a `logpath` is only the install's own auth.log, and
   the reads of fail2ban's log leave out what it quotes from the files it watches.
3. The kept copies of databases go after their days on every host, a website's too, whether or not new ones are made.
4. A root-written file is whole or as it was: a write that takes part of the bytes is finished or fails.
The host hardening of Prepare & Secure (remote_bootstrap_vps), numbered with an h:
h1. A PermitRootLogin at least as strict as the panel's is never written over, and one that could not be read is
    left alone and said.
h2. sshd is restarted only on a configuration `sshd -t` accepts, and a restart that failed is said.

h4. Setting an sshd directive changes no line inside a Match block, in the helper and in the remote rendering.
h5. An Ubuntu Pro service change that failed while apt updated its lists is a failure.
h6. A host's specs and distribution are read again after an hour, not once for the panel's whole run.

5. The websites' ban events are numbered under the deny list's lock, a jail's flush too.
6. A swap file that could not be finished is switched off and removed, a step that never ends included.
7. The panel's own narrow database login makes a website's databases too; one made before is told the line it lacks.
8. A database dump into a game's files ends: its dumper after its deadline, its writer soon after that.

HOW IT RUNS. tools/panel-helper is loaded by path (it runs nothing at import) with its folders under a scratch
tree and its subprocess a recording stand-in; the panel's side runs over stand-in hosts. Nothing reaches a host.
"""
import ast as _ast344
import contextlib as _ctx344
import importlib.machinery as _mach344
import importlib.util as _ilu344
import io as _io344
import json as _json344
import os
import subprocess as _sp344  # nosec B404 - fixed argv, this part's own scripts
import sys
import tempfile as _tf344
import time as _time344
from types import SimpleNamespace as _NS344

from unit.part01 import _root, check, eq
from unit.part12 import P9_ADMIN, P9_HOST, _p9, _p9_client, _p9_json, _p9_patch, _p9_restore_all
from panel.db.models import GameDatabase as _GD344, HostDatabaseServer as _HDS344, Website as _Site344, db as _db344
from panel.ops import system_ops as _so344
from panel.ops.ssh_manager import _core as _core344
from panel.ops.ssh_manager import firewall as _fw344
from panel.ops.ssh_manager import hosts as _hosts344
from panel.routes import _shared as _sh344
from panel.routes import databases as _dbr344
from panel.routes import websites as _w344
from panel.security import privileged as _priv344
from panel.security import privileged_websites as _pw344
from panel.services import upstream_sources as _src344
from panel.services import websites_catalog as _wc344


def _helper344():
    """A copy of the installed helper's module, this part's own: its folders and tools can be replaced freely."""
    path = os.path.join(_root, "tools", "panel-helper")
    spec = _ilu344.spec_from_loader("panel_helper_p344", _mach344.SourceFileLoader("panel_helper_p344", path))
    mod = _ilu344.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_H344 = _helper344()
_TREE344 = _tf344.mkdtemp(prefix="p344-")
_HEX344 = "c" * 64


@_ctx344.contextmanager
def _swap344(obj, **names):
    """`obj` with the attributes in `names` replaced, put back at the end."""
    saved = {n: getattr(obj, n) for n in names}
    try:
        for n, v in names.items():
            setattr(obj, n, v)
        yield obj
    finally:
        for n, v in saved.items():
            setattr(obj, n, v)


def _said344(fn):
    """(result or the exception's name, everything `fn` printed on either stream)."""
    out = _io344.StringIO()
    with _ctx344.redirect_stdout(out), _ctx344.redirect_stderr(out):
        try:
            rc = fn()
        except Exception as exc:   # noqa: BLE001 - a crash is this check's answer, named
            rc = type(exc).__name__
    return rc, out.getvalue()


def _refused344(call, verb, args):
    try:
        call(verb, args)
    except ValueError:
        return True
    return False


# ── 1. the web proxy's binary is never root's to run ─────────────────────────────────────────────
class _ProxySub344:
    """The helper's subprocess: records (program, first word, user) of every run; the proxy answers as Caddy does."""

    PIPE, STDOUT = _sp344.PIPE, _sp344.STDOUT
    TimeoutExpired, SubprocessError = _sp344.TimeoutExpired, _sp344.SubprocessError
    ANSWERS = {"version": b"v2.11.9 h1:abc\n", "list-modules": b"http.handlers.cache\n"}

    def __init__(self):
        self.runs = []

    def run(self, argv, **kw):
        self.runs.append((os.path.basename(argv[0]), argv[1], kw.get("user")))
        if argv[1] == "create":
            return _NS344(returncode=0, stdout=b"c0ffee\n", stderr=b"")
        if argv[1] == "cp":
            with open(argv[3], "wb") as fh:
                fh.write(b"built")
        return _NS344(returncode=0, stdout=self.ANSWERS.get(argv[1], b"inactive\n"), stderr=b"")

    def proxy(self):
        return [(word, user) for name, word, user in self.runs if name.startswith("caddy")]


def _plain_write344(path, data, *_a, **_k):
    with open(path, "wb") as fh:
        fh.write(data)


def _with_proxy344(verb, args, user=True):
    """`verb` run over a stand-in installed proxy: ((rc, printed), the _ProxySub344)."""
    sub, binary = _ProxySub344(), os.path.join(_TREE344, "caddy")
    _plain_write344(binary, b"plain")

    def getpwnam(name):
        if not user:
            raise KeyError(name)
        return _NS344(pw_uid=1500, pw_gid=1500, pw_dir="/")
    with _swap344(_H344, subprocess=sub, resolve=lambda name: "/usr/bin/" + name, WEB_PROXY_BIN=binary,
                  WEB_PROXY_STATE=_TREE344, WEB_PROXY_CONF=os.path.join(_TREE344, "Caddyfile"),
                  pwd=_NS344(getpwnam=getpwnam), _web_write=_plain_write344):
        return _said344(lambda: verb(args)), sub


def _s344_never_root():
    c = _wc344.pins("caddy_cache")
    (rc, said), sub = _with_proxy344(lambda a: _H344.do_website_proxy_status(a, ""), [])
    eq("website-proxy-status: the installed proxy binary is asked for its version and its modules as the proxy's own "
       "user (it was run as root, whatever it was built from), and the answers are as before",
       (rc, sub.proxy(), "version=v2.11.9\n" in said, "cache=yes\n" in said),
       (0, [("version", 1500), ("list-modules", 1500)], True, True))
    (rc, _said), sub = _with_proxy344(lambda a: _H344.do_website_proxy_install_cache(a, ""),
                                      [c["caddy"], c["builder"], c["base"], c["version"]])
    eq("website-proxy-install-cache: the new binary is run as the proxy's user only", (rc, sub.proxy()),
       (0, [("list-modules", 1500)]))
    (rc, _said), sub = _with_proxy344(lambda a: _H344._web_validated(a, _H344.pwd.getpwnam("x")), "example.org {}\n")
    eq("website-proxy-apply's check of a configuration runs the binary as the proxy's user only (control)",
       (rc, sub.proxy()), (True, [("validate", 1500)]))
    (rc, said), sub = _with_proxy344(lambda a: _H344.do_website_proxy_status(a, ""), [], user=False)
    eq("website-proxy-status: with the proxy's user gone the binary is not run at all and the state is still answered",
       (rc, sub.proxy(), "installed=yes\nversion=\n" in said or "version=\n" in said, "active=inactive" in said),
       (0, [], True, True))


def _s344_build_images():
    c, ver = _wc344.pins("caddy_cache"), "2.11.9"
    elsewhere = ["registry.example/library/caddy@sha256:" + _HEX344, "docker.io/someone/caddy@sha256:" + _HEX344,
                 "docker.io/library/caddy/x@sha256:" + _HEX344, "docker.io/library/caddy:2@sha256:" + _HEX344,
                 "docker.io/library/caddy@sha256:" + _HEX344 + "\n"]
    good = "docker.io/library/caddy@sha256:" + _HEX344

    def let_in(call):
        return [i for i in elsewhere for args in ([ver, i, good, "v0.17.0"], [ver, good, i, "v0.17.0"])
                if not _refused344(call, "website-proxy-install-cache", args)]
    eq("website-proxy-install-cache (the helper's table): a builder or base image from any other registry, account or "
       "repository than Caddy's official one is refused (any image with a digest was built from, as root)",
       let_in(_H344.validate), [])
    eq("website-proxy-install-cache (the panel's table): the same images are refused", let_in(_priv344.check_args), [])
    args = [c["caddy"], c["builder"], c["base"], c["version"]]
    eq("website-proxy-install-cache: the catalog's own pins pass both tables (control)",
       [_refused344(call, "website-proxy-install-cache", args) for call in (_H344.validate, _priv344.check_args)],
       [False, False])


def _s344_catalog_images():
    with open(os.path.join(_root, "panel", "addon_images", "catalog.json"), encoding="utf-8") as fh:
        floor = _json344.load(fh)
    bad = _json344.loads(_json344.dumps(floor["sites"]))
    bad["caddy_cache"]["builder"] = "docker.io/someone/caddy@sha256:" + _HEX344
    problems = [p for p in _wc344.sites_problems(bad) if p.startswith("caddy_cache")]
    eq("the catalog's check: a page cache builder outside Caddy's official repository is refused there, and the "
       "shipped catalog passes; the two sides hold one pattern",
       (len(problems), _wc344.sites_problems(floor["sites"]), _wc344.CACHE_IMAGE_RE == _pw344.CADDY_IMAGE_RE),
       (1, [], True))
    # A followed release changes a pin's digest only: what it resolves to passes the helper as the shipped pin does.
    path, tag = "sites/caddy_cache/builder", floor["upstream"]["images"]["sites/caddy_cache/builder"]
    moved = "sha256:" + "d" * 64
    with _swap344(_src344, image_digest=lambda _get, image, _tag, _tokens=None: "%s@%s" % (image, moved)):
        sets, failed = _src344.resolve({"sites": floor["sites"], "addons": floor["addons"]},
                                       {"images": {path: tag}, "releases": {}}, None, min_age_days=0, seen={})
    got = [v for p, v in sets if tuple(p) == tuple(path.split("/"))]
    eq("an upstream-resolved builder image stays in Caddy's official repository and passes the helper",
       (failed, got, [_refused344(_H344.validate, "website-proxy-install-cache", ["2.11.9", v, v, "v0.17.0"]) for v in got]),
       ([], ["docker.io/library/caddy@" + moved], [False]))


# ── 2. fail2ban reads as root: what it may be pointed at, and what comes back ────────────────────
_DATA344 = os.path.join(_TREE344, "panel", "data")


def _write344(target, content, conf=None):
    """`write-file <target>` through the helper's main() with `content` on stdin: (rc, what landed, or None)."""
    path = os.path.join(_TREE344, "etc", target)
    if os.path.exists(path):
        os.unlink(path)
    with _swap344(_H344, WRITE_TARGETS=dict(_H344.WRITE_TARGETS, **{target: (path, 0o644)}),
                  panel_conf=lambda: {"data_dir": _DATA344} if conf is None else conf,
                  sys=_NS344(stdin=_io344.StringIO(content), stdout=_io344.StringIO(), stderr=_io344.StringIO())):
        rc, _out = _said344(lambda: _H344.main(["panel-helper", "write-file", target]))
    if not os.path.exists(path):
        return rc, None
    with open(path, encoding="utf-8") as fh:
        return rc, fh.read()


def _jail344(log, **kw):
    return _so344._panel_f2b_jail_body(log, 5000, ["203.0.113.0/24"], **kw)


def _s344_f2b_writes():
    os.makedirs(_DATA344, exist_ok=True)
    own = os.path.join(_DATA344, "auth.log")
    hostile = "[Definition]\nfailregex = ^<F-ID>root:.*</F-ID>$\nignoreregex =\n"
    eq("write-file fail2ban-panel-filter: the filter written is the helper's own text whatever is sent (a caller's "
       "failregex chose which lines of a root-only file fail2ban copied into its log), and it is the panel's text",
       [_write344("fail2ban-panel-filter", b) for b in (hostile, _so344._panel_f2b_filter_body())],
       [(0, _so344._panel_f2b_filter_body())] * 2)
    others = [("fail2ban-panel-jail", _jail344(p)) for p in (
        "/etc/shadow", "/root/auth.log", "/var/log/auth.log", own + ".1", os.path.join(_DATA344, "..", "x", "auth.log"))]
    others += [("fail2ban-panel-jail", _jail344(own) + "logpath = /etc/shadow\n"),
               ("fail2ban-panel-jail", _jail344(own).replace("filter = linuxgsm-panel", "filter = recidive")),
               ("fail2ban-panel-jail", "[sshd]\nport = 22\n"),
               ("fail2ban-jail-local", "[sshd]\nenabled = true\nlogpath = /etc/shadow\n"),
               ("fail2ban-jail-local", "[DEFAULT]\nlogpath = %s\n" % own),
               ("fail2ban-jail-local", "[linuxgsm-panel]\nlogpath = /etc/shadow\n"),
               ("fail2ban-panel-whitelist", "[DEFAULT]\nignoreip = 127.0.0.1\nlogpath = /etc/shadow\n")]
    eq("write-file, the fail2ban jails: a logpath that is not this install's own auth.log, another filter and a "
       "section another file is for are refused and nothing is written",
       [i for i, (t, b) in enumerate(others) if _write344(t, b) != (2, None)], [])
    eq("write-file fail2ban-panel-jail: with no data folder recorded in panel.conf no logpath is taken",
       _write344("fail2ban-panel-jail", _jail344(own), conf={}), (2, None))
    linked = os.path.join(_TREE344, "by-link")
    if not os.path.islink(linked):
        os.symlink(os.path.join(_TREE344, "panel"), linked)
    bodies = [_jail344(own, allports=False), _jail344(own, allports=True), _jail344(os.path.join(linked, "data", "auth.log"))]
    eq("write-file fail2ban-panel-jail (control): the jail the panel sends is written as sent, direct, behind a proxy, "
       "and for an install reached through a link", [_write344("fail2ban-panel-jail", b) for b in bodies],
       [(0, b) for b in bodies])


# What fail2ban 0.11.2, 1.0.2 and 1.1.0 write around a line they read (server/filter.py, server/actions.py).
_QUOTED344 = (
    "WARNING [linuxgsm-panel] Match without a timestamp: SECRET344",
    "WARNING [linuxgsm-panel] Found a match but no valid date/time found for 'SECRET344'.",
    "WARNING [linuxgsm-panel] Please check jail has possibly a timezone issue. Line with odd timestamp: SECRET344",
    "WARNING Continuing to process line ignoring invalid characters: b'SECRET344'",
    "ERROR   Failed to process line: 'SECRET344', caught exception: ValueError()",
    "ERROR   Failed to execute ban jail 'x' action 'y' info 'ActionInfo({'matches': 'SECRET344'})': Error")
_PLAIN344 = ("INFO    [sshd] Found 203.0.113.5 - 2026-12-24 08:00:00", "NOTICE  [sshd] Ban 203.0.113.5",
             "ERROR   Have not found any log file for sshd jail", "INFO    Jail 'sshd' uses timestamp lines")


class _TailSub344(_ProxySub344):
    """The helper's subprocess: `tail` and `journalctl` print _LOG344."""

    def run(self, argv, **kw):
        return _NS344(returncode=0, stdout=_LOG344, stderr="")


_LOG344 = "".join("2026-12-24 08:00:00,123 fail2ban.filter         [812]: %s\n" % m for m in _QUOTED344 + _PLAIN344)


def _read344(argv):
    out = _io344.StringIO()
    with _swap344(_H344, subprocess=_TailSub344(), resolve=lambda name: "/usr/bin/" + name,
                  sys=_NS344(stdin=_io344.StringIO(""), stdout=out, stderr=_io344.StringIO())):
        rc, _said = _said344(lambda: _H344.main(["panel-helper"] + argv))
    return rc, out.getvalue()


def _s344_f2b_reads():
    got = [_read344(["log-tail", "fail2ban", "200"]), _read344(["journal", "fail2ban", "200"])]
    eq("log-tail and journal fail2ban: a line fail2ban quotes from a file it read as root is left out, each line kept",
       [(rc, "SECRET344" in out, out.count("\n"), out.count(_H344.F2B_HIDDEN)) for rc, out in got],
       [(0, False, len(_QUOTED344 + _PLAIN344), len(_QUOTED344))] * 2)
    eq("log-tail and journal fail2ban (control): the Found, Ban and start-up lines are shown whole",
       [all(m + "\n" in out for m in _PLAIN344) for _rc, out in got], [True, True])
    eq("log-tail auth (control): another log is printed as it is", _read344(["log-tail", "auth", "200"]), (0, _LOG344))


# ── 3. the kept copies of databases go after their days ──────────────────────────────────────────
_OLD344 = ("gs7_lp-20260901T000000Z.sql.gz", "ws9_shop-20260901T000000Z.sql.gz")
_NEW344 = ("gs7_lp-20261220T000000Z.sql.gz", "notes-20260901.txt", "ws9_shop-20261220T000000Z.sql.gz")


def _archive344():
    """(its parent, an archive of the _OLD344 copies, 40 days old, and _NEW344, whose text file is as old)."""
    root = _tf344.mkdtemp(prefix="archive-", dir=_TREE344)
    d = os.path.join(root, "databases")
    os.mkdir(d)
    for name in _OLD344 + _NEW344:
        _plain_write344(os.path.join(d, name), b"x")
        if name in _OLD344 or name.startswith("notes"):
            os.utime(os.path.join(d, name), (_time344.time() - 40 * 86400,) * 2)
    return root, d


def _bash344(verb, args, d):
    """The remote rendering of `verb` run by bash with the archive at `d`: its exit status."""
    cmd = _priv344.remote_command(verb, args).replace(_priv344.DB_ARCHIVE_DIR, d)
    return _sp344.run(["/bin/bash", "-c", cmd], capture_output=True, timeout=60).returncode  # nosec B603


def _s344_archive_prune():
    root, d = _archive344()
    with _swap344(_H344, DB_ARCHIVE_ROOT=root, DB_ARCHIVE_DIR=d):
        rc, _said = _said344(lambda: _H344.main(["panel-helper", "database-archive-prune"]))
    _root2, far = _archive344()
    eq("database-archive-prune: a game server's and a website's copy older than 30 days go with no new copy made, and "
       "a newer one and another file stay, through the helper and the remote rendering",
       [(rc, sorted(os.listdir(d))), (_bash344("database-archive-prune", [], far), sorted(os.listdir(far)))],
       [(0, sorted(_NEW344))] * 2)
    none = os.path.join(root, "none")
    with _swap344(_H344, DB_ARCHIVE_ROOT=none, DB_ARCHIVE_DIR=none + "/databases"):
        rc, _said = _said344(lambda: _H344.main(["panel-helper", "database-archive-prune"]))
    eq("database-archive-prune (control): a host with no archive is left without one",
       (rc, _bash344("database-archive-prune", [], none), os.path.exists(none)), (0, 0, False))
    script = _priv344.remote_command("db-dump", ["mariadb", "socket", "archive", "-", "gs1_a"])
    find = script[script.index("find "):].split(";")[0]
    _root3, by_dump = _archive344()
    _sp344.run(["/bin/bash", "-c", 'A=$1; ' + find, "_", by_dump], check=False, timeout=60)  # nosec B603
    eq("db-dump's remote rendering: a new copy prunes a website's old copies too (only a game server's went)",
       sorted(os.listdir(by_dump)), sorted(_NEW344))


def _s344_prune_daily():
    asked, gone = [], []

    def run_privileged(server, verb, args=(), **_k):
        asked.append((server.id, verb))
        if len(asked) == 1:
            raise OSError("unreachable")
        return "", "panel-helper: unknown verb", 2
    with _p9.app_context():
        hosts = [r.id for r in _sh344.RemoteServer.query.all()]
    try:
        _p9_patch(_core344, "run_privileged", run_privileged)
        _p9_patch(_sh344, "lg265_refresh_commands", gone.append)
        _sh344.lg265_refresh_pass(_p9, lambda row: True)
    finally:
        _p9_restore_all()
    eq("the daily pass asks every host to remove its old database copies; one that cannot be reached and one whose "
       "helper is older than the verb stop neither the others nor the command lists",
       ([a for a in asked if a[1] == "database-archive-prune"], len(gone) > 0),
       ([(h, "database-archive-prune") for h in hosts], True))


# ── 4. a write takes every byte or the file stays as it was ──────────────────────────────────────
class _Disk344:
    """The helper's `os`: write() takes at most `step` bytes a call, and `room` bytes in all; owners are not changed."""

    def __init__(self, step, room=None):
        self.step, self.room = step, room

    def __getattr__(self, name):
        return getattr(os, name)

    def fchown(self, *_a):
        """Only root may give a file away."""

    def write(self, fd, data):
        n = min(self.step, len(data)) if self.room is None else min(self.step, len(data), self.room)
        if data and not n:
            raise OSError(28, "No space left on device")
        if self.room is not None:
            self.room -= n
        return os.write(fd, bytes(data[:n]))


def _prolong344(disk):
    """website-guard-prolong over a deny list with one entry: (rc, the entry read back, the folder's names)."""
    deny = _tf344.mkdtemp(prefix="deny-", dir=_TREE344)
    entry = os.path.join(deny, "203.0.113.9")
    _plain_write344(entry, _H344.web_guard_entry_text("lgsm-web-login", 1000, 2000, "example.org").encode())
    with _swap344(_H344, os=disk, WEB_DENY_DIR=deny, pwd=_NS344(getpwnam=lambda n: _NS344(pw_uid=1500, pw_gid=1500))):
        rc, _said = _said344(lambda: _H344.do_website_guard_prolong(["203.0.113.9", "lgsm-web-login", "1000", "9000"], ""))
        got = _H344._web_deny_entries().get("203.0.113.9") or {}
    return rc, got.get("until"), sorted(os.listdir(deny))


def _le_copy344(disk):
    """tls-le-copy of a 4000-byte chain and key: (rc, the sizes that landed)."""
    ssl = _tf344.mkdtemp(prefix="ssl-", dir=_TREE344)
    with _swap344(_H344, os=disk, _tls_le_refusal=lambda n: "", _tls_le_read=lambda *_a: b"x" * 4000,
                  _tls_le_ssl_dir=lambda: os.open(ssl, os.O_RDONLY | os.O_DIRECTORY)):
        rc, _said = _said344(lambda: _H344.do_tls_le_copy(["example.org"], ""))
    return rc, sorted({os.path.getsize(os.path.join(ssl, n)) for n in os.listdir(ssl)})


def _s344_whole_writes():
    eq("a web file the helper replaces is written whole when the disk takes it in parts, and on a disk that fills "
       "part-way the call fails, the file stays as it was and no temporary file is left (the first part was installed "
       "over it and reported done)", [_prolong344(_Disk344(7)), _prolong344(_Disk344(7, room=10))],
       [(0, 10000, ["203.0.113.9"]), ("OSError", 2000, ["203.0.113.9"])])
    eq("tls-le-copy: the certificate and key are copied whole when the disk takes them in parts",
       _le_copy344(_Disk344(1024)), (0, [4000]))
    eq("the helper's writes on a disk with room (control)", [_prolong344(os), _le_copy344(os)][1:], [(0, [4000])])


# ── 5. every ban event is written under the deny list's lock ─────────────────────────────────────
def _flush344(jail_of_entry):
    """website-guard-flush of the login jail: (rc and what it printed, [(event kind, was the lock held)], names left)."""
    deny, seen = _tf344.mkdtemp(prefix="deny-", dir=_TREE344), []
    _plain_write344(os.path.join(deny, "203.0.113.9"),
                    _H344.web_guard_entry_text(jail_of_entry, 1000, 2000, "example.org").encode())

    def event(kind, *_a, **_k):
        fd = os.open(deny, os.O_RDONLY | os.O_DIRECTORY)
        try:
            _H344.fcntl.flock(fd, _H344.fcntl.LOCK_EX | _H344.fcntl.LOCK_NB)
            seen.append((kind, False))
        except BlockingIOError:
            seen.append((kind, True))
        finally:
            os.close(fd)
    with _swap344(_H344, WEB_DENY_DIR=deny, _web_guard_event=event):
        got = _said344(lambda: _H344.do_website_guard_flush([_JAILS344[0]], ""))
    return got, seen, os.listdir(deny)


_JAILS344 = sorted(_H344.WEB_GUARD_JAILS)


def _s344_flush_event():
    eq("website-guard-flush: its event is recorded while the deny list's lock is held (a ban landing between the two "
       "took the same event number, and one was never shown)", _flush344(_JAILS344[0]),
       ((0, "flushed=1\n"), [("flush", True)], []))
    eq("website-guard-flush (control): with no entry of the jail nothing is removed and no event is recorded",
       _flush344(_JAILS344[1]), ((0, "flushed=0\n"), [], ["203.0.113.9"]))


# ── 6. a swap file that could not be finished is switched off and removed ────────────────────────
def _swap344_run(slow):
    """create-swapfile whose `slow` step never ends: (rc, file left, the steps run, fstab lines)."""
    d = _tf344.mkdtemp(prefix="swap-", dir=_TREE344)
    swapfile, fstab, ran = os.path.join(d, "swapfile"), os.path.join(d, "fstab"), []
    _plain_write344(fstab, b"# fstab\n")

    def run(argv, **kw):
        ran.append(os.path.basename(argv[0]))
        if ran[-1] == "fallocate":
            _plain_write344(swapfile, b"half")
        if ran[-1] == slow:
            raise _sp344.TimeoutExpired(argv, kw.get("timeout"))
        return _NS344(returncode=0, stdout=b"", stderr=b"")

    def resolve(name):      # the helper's own table, as if each tool in it were installed
        if name not in _H344.TOOLS:
            raise FileNotFoundError(name)
        return _H344.TOOLS[name][0]
    with _swap344(_H344, SWAPFILE=swapfile, FSTAB=fstab, resolve=resolve, _swap_in_use=lambda p: False,
                  SWAP_FSTAB_LINE=swapfile + " none swap sw 0 0",
                  subprocess=_NS344(run=run, TimeoutExpired=_sp344.TimeoutExpired, PIPE=_sp344.PIPE)):
        rc, _said = _said344(lambda: _H344.do_create_swapfile([], ""))
    with open(fstab, encoding="utf-8") as fh:
        return rc, os.path.exists(swapfile), ran, len(fh.read().splitlines())


def _s344_swap():
    steps = ["fallocate", "mkswap", "swapon"]
    eq("create-swapfile: a step that does not end in time fails the verb, and the file is switched off and removed "
       "(it stayed, 2 GB of it, and every later try was refused over it)",
       [_swap344_run(s) for s in steps],
       [(124, False, steps[:i + 1] + ["swapoff"], 1) for i in range(len(steps))])
    eq("create-swapfile (control): one whose steps all end is kept and persisted", _swap344_run(None), (0, True, steps, 2))


def _s344_tools_named():
    with open(os.path.join(_root, "tools", "panel-helper"), encoding="utf-8") as fh:
        tree = _ast344.parse(fh.read())
    named = {n.args[0].value for n in _ast344.walk(tree) if isinstance(n, _ast344.Call) and n.args
             and getattr(n.func, "id", "") == "resolve" and isinstance(n.args[0], _ast344.Constant)}
    eq("the helper: every tool a verb resolves by name is in TOOLS (one that is not raises each time: the swap file's "
       "clean-up never switched it off)", (sorted(named - set(_H344.TOOLS)), len(named) > 20), ([], True))


# ── 7. the narrow database login and the websites' databases ─────────────────────────────────────
def _site_db344(answers):
    """POST /websites/<id>/databases/add with the host's db-create answering each of `answers`: [(status, message)]."""
    with _p9.app_context():
        site = _Site344(remote_id=P9_HOST, name="p344-site", kind="php", php_version="8.4", state="stopped",
                        proxy_secret=str())
        hd = _HDS344(remote_id=P9_HOST, flavor="mysql", version="8.0.46", auth_mode="socket", port=3306,
                     checked_at=_dbr344._now())
        _db344.session.add_all([site, hd])
        _db344.session.commit()
        sid, asked = site.id, []
        site.account, site.port = "ws%d" % sid, 20344
        _db344.session.commit()

        def run_privileged(server, verb, args=(), **_k):
            asked.append(verb)
            return answers.pop(0) if verb == "db-create" else ("", "", 0)
        got = []
        try:
            _p9_patch(_dbr344, "host_state", lambda remote, may_probe=None: ("ready", hd, {}))
            _p9_patch(_core344, "run_privileged", run_privileged)
            _p9_patch(_w344, "host_install", lambda *_a: (True, ""))     # the site's own reinstall: not this check's
            while answers:
                r = _p9_client(P9_ADMIN).post("/websites/%d/databases/add" % sid, json={"name": "shop"})
                got.append((r.status_code, _p9_json(r).get("message") or ""))
        finally:
            _p9_restore_all()
            _GD344.query.filter_by(website_id=sid).delete()
            _db344.session.delete(_db344.session.get(_HDS344, hd.id))
            _db344.session.delete(_db344.session.get(_Site344, sid))
            _db344.session.commit()
    return sid, asked, got


def _s344_site_grant():
    denied = ("ERROR 1044 (42000) at line 1: Access denied for user 'linuxgsm_panel'@'127.0.0.1' to database 'ws1_shop'\n",
              "", 1)
    sid, asked, got = _site_db344([denied, ("ERROR 1064 (42000) at line 1: syntax\n", "", 1), ("created\n", "", 0)])
    eq("a website's database (POST /websites/<id>/databases/add) the panel's narrow login may not make: the refusal "
       "names the one statement that login lacks, for the account the server named (it was the general failure)",
       (asked.count("db-create"), got[0][1].endswith("try again: GRANT ALL PRIVILEGES ON `ws%`.* TO "
                                                     "'linuxgsm_panel'@'127.0.0.1' WITH GRANT OPTION;"),
        "refused to create ws%d_shop: " % sid in got[0][1]), (3, True, True))
    eq("a website's database (control): another refusal keeps the general sentence, and one that is made says neither",
       (got[1][1], got[2][0], "GRANT" in got[2][1]),
       ("The database server refused to create ws%d_shop. Nothing was kept." % sid, 200, False))


# ── 8. a dump into a game's files has a deadline ─────────────────────────────────────────────────
# Its own Python, as the helper has: this suite's is green (eventlet), where a forked child's sleep never ends.
_DUMP_PY344 = r"""
import importlib.machinery, importlib.util, json, sys, time
from types import SimpleNamespace
path, home, script, names, stuck = sys.argv[1], sys.argv[2], sys.argv[3], json.loads(sys.argv[4]), sys.argv[5]
spec = importlib.util.spec_from_loader("h", importlib.machinery.SourceFileLoader("h", path))
h = importlib.util.module_from_spec(spec)
sys.dont_write_bytecode = True
spec.loader.exec_module(h)
me = SimpleNamespace(pw_uid=1500, pw_gid=1500, pw_dir=home)
h.pwd, h._drop_to = SimpleNamespace(getpwnam=lambda n: me), lambda pw: True
h._db_dump_argv = lambda sess, name: ["/bin/sh", "-c", script]
if stuck == "stuck":
    h._db_game_writer = lambda *a: time.sleep(25)
for name, value in names.items():
    setattr(h, name, value)
sys.exit(h._db_dump({"secrets": []}, ["mariadb", "socket", "game", "p344u", "gs7_lp"]))
"""


def _game_dump344(script, stuck="", **names):
    """db-dump's game half with a /bin/sh dumper: (rc, what it printed, it ended in time, files left)."""
    home = _tf344.mkdtemp(prefix="home-", dir=_TREE344)
    names = dict({"DB_JOB_SECONDS": 1, "DB_WRITER_SECONDS": 1, "DB_DUMP_TIMEOUT": 4}, **names)
    argv = [sys.executable, "-c", _DUMP_PY344, os.path.join(_root, "tools", "panel-helper"), home, script,
            _json344.dumps(names), stuck]
    began = _time344.monotonic()
    p = _sp344.run(argv, capture_output=True, text=True, timeout=90, check=False)  # nosec B603 - this part's own script
    folder = os.path.join(home, _H344.DB_DUMP_DIR)
    return (p.returncode, p.stdout.strip(), _time344.monotonic() - began < 12,
            sorted(os.listdir(folder)) if os.path.isdir(folder) else [])


def _s344_dump_deadline():
    eq("db-dump into a game's files: a dumper that never ends is stopped at its deadline, reported failed, and "
       "nothing half-made is kept (the wait raised, and the dumper and the writer ran on)",
       _game_dump344("printf half; exec sleep 25"), (1, "failed=gs7_lp", True, []))
    eq("db-dump into a game's files: a writer stuck on the account's disk is stopped too (nothing bounded it)",
       _game_dump344("exec head -c 4000000 /dev/zero", "stuck"),
       (1, "failed=gs7_lp", True, []))
    eq("db-dump into a game's files (control): a dump that ends is kept",
       _game_dump344("printf dump", DB_JOB_SECONDS=30, DB_WRITER_SECONDS=30), (0, "dumped=gs7_lp", True, ["gs7_lp.sql.gz"]))


# ── h1, h2. Prepare & Secure's SSH step ──────────────────────────────────────────────────────────
_EFFECTIVE344 = ("clientaliveinterval 300\nclientalivecountmax 2\npermitrootlogin %s\npasswordauthentication no\n")


def _bootstrap344(effective, rcs=None):
    """remote_bootstrap_vps on a key-auth host: (ok, message, log, the directives written, the units restarted).

    `effective`: sshd -T's answers in turn (the last one repeats), None for a read that fails. `rcs`: a verb's status.
    """
    answers, written, restarted = list(effective), [], []

    def run_privileged(server, verb, args=(), **_k):
        if verb == "sshd-set-directive":
            written.append(tuple(args))
        elif verb == "service-restart":
            restarted.append(args[0])
        elif verb == "sshd-effective-config":
            got = answers.pop(0) if len(answers) > 1 else answers[0]
            return ("", "bad configuration", 255) if got is None else (got, "", 0)
        return "", "", (rcs or {}).get(verb, 0)
    with _swap344(_core344, run_privileged=run_privileged, run_command=lambda *a, **k: ("NO\n", "", 0),
                  _wait_for_dpkg_lock=lambda *a, **k: True):
        ok, msg, log = _hosts344.remote_bootstrap_vps(
            _NS344(id=934400, host="203.0.113.44", auth_method="key"), set_timezone="", enable_ufw=False,
            install_lgsm_deps=False, username="", install_fail2ban=False, do_reboot=False)
    return ok, str(msg), log, written, restarted


def _s344_root_login():
    strict = {v: _bootstrap344([_EFFECTIVE344 % v]) for v in ("no", "forced-commands-only", "prohibit-password")}
    eq("Prepare & Secure: a host whose root login is already at least as strict keeps it (prohibit-password was "
       "written over `no`, which let root in with a key again)",
       {v: (r[0], [w for w in r[3] if w[0] == "PermitRootLogin"]) for v, r in strict.items()},
       {v: (True, []) for v in strict})
    loose = _bootstrap344([_EFFECTIVE344 % "yes", _EFFECTIVE344 % "prohibit-password"])
    eq("Prepare & Secure (control): a host that lets root in with a password has that closed, and is complete",
       (loose[0], loose[3], loose[1].startswith("VPS bootstrap complete (")),
       (True, [("PermitRootLogin", "prohibit-password")], True))
    unread = {"no answer": _bootstrap344([None]), "then an answer": _bootstrap344([None, _EFFECTIVE344 % "yes"]),
              "not in the answer": _bootstrap344([(_EFFECTIVE344 % "x").replace("permitrootlogin x\n", "")])}
    eq("Prepare & Secure: a root login setting that could not be read is not written, and the job says so",
       {k: ([w for w in r[3] if w[0] == "PermitRootLogin"], "could not be verified" in r[1],
            "PermitRootLogin) could not be read, so it was left as it is" in r[2]) for k, r in unread.items()},
       {k: ([], True, True) for k in unread})
    eq("Prepare & Secure (control): with sshd unread, password sign-in is still turned off",
       ("PasswordAuthentication", "no") in unread["no answer"][3], True)


def _s344_sshd_restart():
    bad = _bootstrap344([None], {"sshd-validate": 255})
    eq("Prepare & Secure: sshd is not restarted on a configuration sshd -t refuses, and the job says so (the restart "
       "stopped the running sshd, the new one would not start, and the job said complete)",
       (bad[0], bad[4], "sshd -t did not accept the host's SSH configuration" in bad[1]), (False, [], True))
    failed = _bootstrap344([_EFFECTIVE344 % "no"], {"service-restart": 1})
    eq("Prepare & Secure: a restart of sshd that failed is said (the settings are not in effect)",
       (failed[0], failed[4], "the SSH service was not restarted" in failed[1]), (False, ["ssh", "sshd"], True))
    good = _bootstrap344([_EFFECTIVE344 % "no"])
    eq("Prepare & Secure (control): sshd is restarted on a configuration it accepts", (good[0], good[4]), (True, ["ssh"]))


# ── h4. a Match block's lines are the operator's ─────────────────────────────────────────────────
_BLOCK344 = "Match Address 192.0.2.0/24\n    PasswordAuthentication yes\n    PermitRootLogin no\n"
_SSHD344 = {        # (sshd_config as it was, as it must be after `PasswordAuthentication no`)
    "set before the block": ("Port 22\nPasswordAuthentication yes\n" + _BLOCK344,
                             "Port 22\nPasswordAuthentication no\n" + _BLOCK344),
    "set only in the block": ("Port 22\n" + _BLOCK344, "Port 22\nPasswordAuthentication no\n" + _BLOCK344),
    "the block first, in capitals": (_BLOCK344.replace("Match", "MATCH"),
                                     "PasswordAuthentication no\n" + _BLOCK344.replace("Match", "MATCH")),
    "no block, commented (control)": ("#   PasswordAuthentication yes\nPort 22\n", "PasswordAuthentication no\nPort 22\n"),
    "no block, absent, no last newline (control)": ("Port 22", "Port 22\nPasswordAuthentication no\n")}


def _set_directive344(before, remote):
    """sshd_config after sshd-set-directive PasswordAuthentication no, by the remote rendering or the helper."""
    d = _tf344.mkdtemp(prefix="sshd-", dir=_TREE344)
    conf, args = os.path.join(d, "sshd_config"), ["PasswordAuthentication", "no"]
    _plain_write344(conf, before.encode())
    if remote:
        cmd = _priv344.remote_command("sshd-set-directive", args).replace(os.path.dirname(_priv344.SSHD_CONFIG), d)
        _sp344.run(["/bin/bash", "-c", cmd], capture_output=True, check=False, timeout=60)  # nosec B603
    else:
        with _swap344(_H344, SSHD_CONFIG=conf, _sshd_includes_dropin_dir=lambda: False,
                      subprocess=_NS344(run=lambda *a, **k: _NS344(returncode=1, stdout="", stderr=""),
                                        TimeoutExpired=_sp344.TimeoutExpired)):
            _said344(lambda: _H344.do_sshd_set_directive(args, ""))
    with open(conf, encoding="utf-8") as fh:
        return fh.read()


def _s344_match_blocks():
    for remote, where in ((True, "remote rendering"), (False, "helper")):
        eq("sshd-set-directive (%s): the directive is set before the first Match block, and no line inside one changes "
           "(the operator's exception for some addresses was overwritten, or the new line became part of it)" % where,
           {k: _set_directive344(before, remote) for k, (before, _after) in _SSHD344.items()},
           {k: after for k, (_before, after) in _SSHD344.items()})


# ── h5. an Ubuntu Pro service change that failed is a failure ────────────────────────────────────
def _pro344(out, rc, action="disable"):
    with _swap344(_core344, run_privileged=lambda *a, **k: (out, "", rc)):
        return _hosts344.pro_service(_NS344(id=934401, host="203.0.113.45"), "esm-apps", action)[0]


def _s344_pro_service():
    eq("Ubuntu Pro: turning a service off that failed after its \"Updating package lists\" line is a failure (the line "
       "is printed before apt runs, and it was read as success)",
       _pro344("Updating package lists\nE: Failed to fetch https://esm.example/dists\n", 1), False)
    eq("Ubuntu Pro (control): a change that worked, and one that was made already, still succeed",
       [_pro344("Updating package lists\n", 0), _pro344("Ubuntu Pro: ESM Apps is already disabled\n", 1),
        _pro344("One moment\nUbuntu Pro: ESM Apps now enabled\n", 1, "enable")], [True, True, True])


# ── h6. a host's specs and distribution are read again ───────────────────────────────────────────
def _facts344(read, answers, field):
    """`read` of one host at 0, 50, 70 and 71 minutes, the host answering each of `answers` in turn: (values, reads)."""
    asked, now, answers = [], [1000.0], list(answers)

    def run_command(*_a, **_k):
        asked.append(now[0])
        got = answers.pop(0)
        return ("", "timed out", -1) if got is None else (got, "", 0)
    values, server = [], _NS344(id=934402, host="203.0.113.46")
    try:
        with _swap344(_core344, run_command=run_command), _swap344(
                _hosts344, time=_NS344(monotonic=lambda: now[0], time=lambda: now[0])):
            for minute in (0, 50, 70, 71):
                now[0] = 1000.0 + minute * 60
                values.append(field(read(server)))
    finally:
        _core344.forget_remote_caches(934402)
    return values, len(asked)


def _s344_host_facts():
    eq("the distribution a game's packages are chosen by: a host moved to a new release while the panel runs is read "
       "again within the hour (the old release's list was used until a restart), and not at every call",
       _facts344(_hosts344.host_os_slug, ["ubuntu-22.04", "ubuntu-24.04"], str),
       (["ubuntu-22.04", "ubuntu-22.04", "ubuntu-24.04", "ubuntu-24.04"], 2))
    specs = ["OS\tUbuntu\nKERNEL\t%s\nARCH\tx86_64\nCORES\t2\nMEM\t4.0\n" % k for k in ("5.15", "6.8")]
    eq("a host's specs: a new kernel shows within the hour (the old one was shown until a panel restart)",
       _facts344(_fw344.host_specs, specs, lambda d: d.get("kernel")), (["5.15", "5.15", "6.8", "6.8"], 2))
    eq("a host's specs and distribution (control): a host that does not answer the second read keeps what was read, and "
       "is asked again", [_facts344(_fw344.host_specs, [specs[0], None, specs[1]], lambda d: d.get("kernel")),
                          _facts344(_hosts344.host_os_slug, ["debian-12", None, "debian-13"], str)],
       [(["5.15", "5.15", "5.15", "6.8"], 3), (["debian-12", "debian-12", "debian-12", "debian-13"], 3)])


_STEPS344 = [_s344_never_root, _s344_build_images, _s344_catalog_images, _s344_f2b_writes, _s344_f2b_reads,
             _s344_whole_writes, _s344_flush_event, _s344_swap, _s344_tools_named,
             _s344_dump_deadline, _s344_site_grant,
             _s344_archive_prune, _s344_prune_daily, _s344_root_login, _s344_sshd_restart,
             _s344_match_blocks, _s344_pro_service, _s344_host_facts]
for _step344 in _STEPS344:
    try:
        _step344()
    except Exception as _exc344:   # noqa: BLE001 - one step's crash is its own FAIL, not the part's
        check("part344: %s ran (%s: %s)" % (_step344.__name__, type(_exc344).__name__, _exc344), False)
