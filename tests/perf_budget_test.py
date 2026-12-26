#!/usr/bin/env python3
"""Every page's query count must be bounded by HOSTS, never by the number of game servers.

The repo already budgets two hot paths inside smoke_test (the dashboard and /api/servers). That
caught the regression it was written for and nothing else: it names two endpoints, so an N+1 on
any of the other eighty-odd pages is invisible. One was — /api/panel/backups issued 644 queries
at 300 servers, roughly two per server, and no gate said a word.

This asserts the SHAPE instead of a number. It renders every GET page twice: once with a small
set of game servers, once with five times as many spread over the SAME hosts. A query count that
is host-bounded does not move. A per-server one grows with the data, which is the definition of
the bug, and it shows up whatever the absolute numbers are — so nobody has to keep a budget
per endpoint up to date, and a new page is covered the day it is added.

Deliberately NOT a wall-clock benchmark: timings on a CI runner are too noisy to gate on, and the
query count is the thing that actually explains why a page gets slow as an install grows.
tools/perf_bench.py is the one that walks the timing curve.

No SSH, no sudo, no git in the checkout and no GitHub API: ssh_manager's exec primitives are
stubbed at the definition site, which is the one target that reaches both the route modules and
ssh_manager's own internals, and system_ops' own (the panel-host pages never go through
ssh_manager) are refused too. A tripwire records anything that still reaches a process, and a
check fails on it.

    python tests/perf_budget_test.py     # exits 0 if all pages stay host-bounded
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "panel", "install"))   # app.py, manage.py, db_maintenance.py
# A suite past its time limit prints every thread's and greenlet's stack, then exits 124
# (tests/suite_deadline.py). Armed before anything that could block;
# tests/ is on the path only for the import.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import suite_deadline as _suite_deadline  # noqa: E402
del sys.path[0]
_suite_deadline.arm(globals())

from panel.core.config import DB_PATH, SECRET_FILE, CRED_KEY_FILE, CONFIG_FILE  # noqa: E402

if DB_PATH.exists():
    print("SKIP: %s already exists — this only runs against a throwaway DB." % DB_PATH)
    sys.exit(0)

# Record what was here BEFORE, and put it back in cleanup(). The suites all write into the repo's
# data/ dir; the ones that do it safely note the pre-existing files and restore the config they
# edited. A probe that skipped this step rewrote a real config.json and the loss was not
# recoverable from the checkout — hence the care here.
# panel.db.backup is in here, and it is the one that matters. It is not scratch: models.
# _ensure_db_healthy keeps it as the rolling KNOWN-GOOD copy and restores from it when the live
# database is corrupt. The cleanup below unlinks it, and "not in _PREEXISTING" was the only thing
# standing between a developer's data and that unlink — so it was deleted every run.
#
# The window is narrow and it is exactly the wrong one: these harnesses refuse to run at all while
# panel.db EXISTS, so the only state in which they run and the backup is present is "the live
# database is missing and this copy is the last one left". The WAL/SHM pair is here for the same
# reason — they hold committed pages the main file may not have yet.
_PREEXISTING = {p for p in (SECRET_FILE, CRED_KEY_FILE, CONFIG_FILE,
                            DB_PATH.with_name("panel.db.backup"),
                            DB_PATH.with_name("panel.db-wal"),
                            DB_PATH.with_name("panel.db-shm")) if p.exists()}

# A config that was already on disk is RESTORED BYTE-FOR-BYTE at the end. Every DB-owning suite
# has to edit config.json to boot the app, and deleting it only when the suite CREATED it is not
# enough: on a developer's tree the file is theirs and the edits stay behind. That is not
# hypothetical — a leftover ssh_timeout=1 makes the UNIT suite's "no override -> the documented
# default" check fail, in a different suite, pointing at config rather than at whoever wrote it.
# tools/smoke-local.sh sidesteps this by copying to a throwaway tree; running a suite in-tree
# (which CI does, where no config pre-exists) should not behave differently.
_CONFIG_SNAPSHOT = CONFIG_FILE.read_bytes() if CONFIG_FILE in _PREEXISTING else None
_CFG_BACKUP = CONFIG_FILE.read_bytes() if CONFIG_FILE in _PREEXISTING else None

from panel.core.config import load_config, save_config  # noqa: E402
_cfg = load_config()
_cfg["setup_complete"] = True
_cfg["ssh_timeout"] = 1
_cfg["outside_lgsm_github"] = False   # no LinuxGSM file from GitHub: the suite reads its seeded cache
save_config(_cfg)

from panel.ops import system_ops as _so  # noqa: E402
from panel.ops import backup as _pb_backup  # noqa: E402
from panel.ops import tailscale_integration as _pb_ts  # noqa: E402
_so._check_sudo = lambda force=False: False

# ...and system_ops' OWN exec primitives, which the ssh_manager stubs below never reach: the
# panel-host pages call them directly, and _run_verb never consults _check_sudo. Without these the
# every-GET sweep ran `sudo apt-get update` (the OS-update check, twice per sweep), `sudo ufw status
# verbose` and a sudo read of the fail2ban log - each waiting at a password prompt on a machine
# without passwordless sudo, each really running as root on one with it (CI, or a host with the
# helper, where it is `sudo -n <helper>`) - and, in a git checkout, `git remote set-branches origin
# '*'` plus `git fetch --prune --unshallow` against the checkout itself (the branch list) and the
# GitHub check-runs API (update-status). Every caller already handles "could not run it", which is
# what an unprivileged install answers, so refusing changes no query count. backup.py imported
# _run_verb by name, so it holds its own reference.
_PB_REFUSED = []


def _pb_refuse(what):
    def _refused(*a, **k):
        _PB_REFUSED.append(what)
        return "", "refused by perf_budget", 1
    return _refused


_so._run_verb = _pb_refuse("_run_verb")
_pb_backup._run_verb = _pb_refuse("_run_verb")
_so._git = _pb_refuse("_git")
_so._remote_ci_state = lambda *a, **k: (_PB_REFUSED.append("_remote_ci_state") or "unknown")

# The tripwire. It sits in front of whatever these modules would run a process through (under
# tools/nosudo_runner that is its shim, which refuses sudo itself - so a stub missing above would
# otherwise read green there), records any command that escalates or runs git, and runs /bin/false
# in its place. The stubs above are the fix; this is how a check below knows they are on the path.
import re as _pb_re  # noqa: E402
_PB_TRIPPED = []


def _pb_hits(cmd):
    text = cmd if isinstance(cmd, str) else " ".join(str(c) for c in cmd)
    first = text.split(None, 1)[0] if text.strip() else ""
    if text.split()[1:] == ["--version"] and os.path.basename(first).startswith("sudo"):
        return False    # the debug report's version read (debug_report/install.py): nothing runs as root
    return bool(_pb_re.search(r"(?:^|[\s;&|(/])sudo(?:\s|$)", text)
                or os.path.basename(first) == "git")


class _PbTrip:
    def __init__(self, inner, where):
        self._inner, self._where = inner, where

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def _hit(self, cmd):
        if _pb_hits(cmd):
            _PB_TRIPPED.append((self._where, (cmd if isinstance(cmd, str) else " ".join(map(str, cmd)))[:100]))
            return True
        return False

    def run(self, cmd, *a, **k):
        if self._hit(cmd):
            return self._inner.CompletedProcess(cmd, 1, "", "refused by perf_budget's tripwire")
        return self._inner.run(cmd, *a, **k)

    def Popen(self, cmd, *a, **k):
        if self._hit(cmd):
            k.pop("shell", None)
            return self._inner.Popen(["/bin/false"], *a, **k)
        return self._inner.Popen(cmd, *a, **k)

    def check_output(self, cmd, *a, **k):
        if self._hit(cmd):
            raise self._inner.CalledProcessError(1, cmd)
        return self._inner.check_output(cmd, *a, **k)


# Every other panel module that starts a process through its own `subprocess` is watched too: the debug
# report's `sudo -n` verbs, its systemd and `sudo --version` reads, the cron and file transfers, the
# terminal. GET /api/panel/debug-report is in the sweep, and with only the three above wrapped the check
# "started no sudo" stayed green whatever those ran (review 1109). _r40_pb_coverage holds the list to
# every module that imports subprocess.
from panel.ops.debug_report import network as _pb_dr_net, _src_systemd as _pb_dr_sysd  # noqa: E402
from panel.ops.debug_report import install as _pb_dr_inst  # noqa: E402
from panel.ops.ssh_manager import cron as _pb_cron, files as _pb_files  # noqa: E402
from panel.ops import terminal_session as _pb_term  # noqa: E402
from panel.services import sftp_backend as _pb_sftp_bk, sftp_broker as _pb_sftp_br  # noqa: E402
from panel.core import pattern_match as _pb_pat  # noqa: E402
_R40_PB_WATCHED = (_so, _pb_backup, _pb_ts, _pb_dr_net, _pb_dr_sysd, _pb_dr_inst, _pb_cron, _pb_files, _pb_term,
                   _pb_sftp_bk, _pb_sftp_br, _pb_pat)
for _pb_mod in _R40_PB_WATCHED:
    if getattr(_pb_mod, "subprocess", None) is not None:
        _pb_mod.subprocess = _PbTrip(_pb_mod.subprocess, _pb_mod.__name__)


def _r40_pb_coverage():
    """The panel modules that import subprocess at their top whose `subprocess` is not the tripwire.

    Left out by design: ssh_manager/_core (watched through `_real_subprocess`, below) and the installer's
    db_maintenance (it runs only the sqlite3 CLI, and host_local imports it under its own top-level name).
    """
    import importlib as _il
    top = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    root = os.path.join(top, "panel")
    left_out = {"panel.ops.ssh_manager._core", "panel.install.db_maintenance"}
    missing = []
    for d, _dirs, names in os.walk(root):
        for n in names:
            path = os.path.join(d, n)
            if not n.endswith(".py"):
                continue
            with open(path, encoding="utf-8") as fh:
                if not _pb_re.search(r"^import subprocess\b", fh.read(), _pb_re.M):
                    continue
            mod = os.path.relpath(path, top)[:-3].replace(os.sep, ".")
            if mod not in left_out and not isinstance(getattr(_il.import_module(mod), "subprocess", None), _PbTrip):
                missing.append(mod)
    return sorted(missing)


_pb_inner_run = _so._run


def _pb_so_run(cmd, timeout=30, sudo=False, text=True):
    if sudo or _pb_hits(cmd):
        _PB_TRIPPED.append(("system_ops._run", str(cmd)[:100]))
        return "", "refused by perf_budget's tripwire", 1
    return _pb_inner_run(cmd, timeout=timeout, sudo=sudo, text=text)


_so._run = _pb_so_run

from panel.services import lgsm_data as _lgsm  # noqa: E402
import tempfile as _tf  # noqa: E402
import pathlib as _pl  # noqa: E402
_lgsm._CACHE_DIR = _pl.Path(_tf.mkdtemp())
__import__("atexit").register(__import__("shutil").rmtree, str(_lgsm._CACHE_DIR), True)   # not left in /tmp
_lgsm._CACHE_DIR.mkdir(parents=True, exist_ok=True)
(_lgsm._CACHE_DIR / _lgsm.SERVERLIST).write_text(
    "shortname,gameservername,gamename,os\ncsgo,csgoserver,CS,ubuntu-24.04\n", encoding="utf-8")
(_lgsm._CACHE_DIR / _lgsm.DEPS).write_text("all,bc\n", encoding="utf-8")
_lgsm._mem.clear()

from app import create_app  # noqa: E402
from panel.db.models import db, User, Group, RemoteServer, GameServer, SetupState, Website, WebsiteDomain  # noqa: E402
from panel.security import auth  # noqa: E402
from panel.ops.ssh_manager import _core as _sm_core  # noqa: E402

app = create_app()
# nosemgrep: python.flask.security.audit.wtf-csrf-disabled.flask-wtf-csrf-disabled -- the test client posts forms without a browser-issued token
app.config.update(WTF_CSRF_ENABLED=False, SESSION_PROTECTION=None, SESSION_COOKIE_SECURE=False)

# Stub at the DEFINITION site: panel.ops.ssh_manager resolves names through __getattr__, so this one
# target is seen by the route modules AND by ssh_manager's own internal call sites.
for _name in ("run_command", "run_privileged", "run_as_game_user"):
    setattr(_sm_core, _name, lambda *a, **k: ("", "", 0))
# The host's answer that each game account is a plain one: with run_command answering "" the
# account check could not read it, so every file read (the logs, the Minecraft lists) was refused
# with a 409 before the route's own queries ran, and the sweep measured the refusal.
from panel.routes import _shared as _pb_shared  # noqa: E402
_pb_shared._probe_accounts = lambda remote, users, local: {u: "ok" for u in users}
# ...and the tripwire in front of _core's own local transport: _run_local and _exec_local_shell start
# their process through _real_subprocess, and the file and content-cron writers reach them past the
# three stubs above, so a page that did would have run sudo unseen (review 1016f lead).
_sm_core._real_subprocess = _PbTrip(_sm_core._real_subprocess, _sm_core.__name__)

HOSTS = 4
SERVERS_SMALL = 20
SERVERS_LARGE = 100      # same hosts, 5x the servers

results = []


def check(name, cond, detail=""):
    results.append((bool(cond), name, detail))


def cleanup():
    try:
        with app.app_context():
            db.session.remove()
            db.engine.dispose()
    except Exception:  # nosec B110
        pass
    if _CFG_BACKUP is not None:
        CONFIG_FILE.write_bytes(_CFG_BACKUP)
    for p in (DB_PATH, SECRET_FILE, CRED_KEY_FILE, CONFIG_FILE,
              DB_PATH.with_name("panel.db-wal"), DB_PATH.with_name("panel.db-shm"),
              DB_PATH.with_name("panel.db.backup")):
        if p not in _PREEXISTING and p.exists():
            try:
                p.unlink()
            except OSError as e:
                # Said, not swallowed: a panel.db left behind makes the NEXT run of every
                # DB-owning suite print SKIP and exit 0, with nothing to say why.
                print("cleanup: could not remove %s (%s)" % (p, e), file=sys.stderr)
    if _CONFIG_SNAPSHOT is not None:
        try:
            CONFIG_FILE.write_bytes(_CONFIG_SNAPSHOT)   # undo our edits to someone else's config
        except OSError:
            pass  # cleanup only: a config it cannot restore must not hide the result


def seed_servers(first, count):
    with app.app_context():
        remotes = RemoteServer.query.all()
        for i in range(first, first + count):
            db.session.add(GameServer(name="srv%03d" % i, short_name="srv%03d" % i,
                                      game_type="csgo", port=27015 + i,
                                      remote_id=remotes[i % len(remotes)].id, installed=True))
        db.session.commit()


def seed_websites(first, count):
    """`count` websites (each with a domain) spread over the hosts; the first one's id.

    Seeded beside the game servers, so the second sweep has 5x the websites too and a Websites page whose
    queries grow with the number of sites fails the N+1 check like any other page.
    """
    with app.app_context():
        remotes = RemoteServer.query.all()
        ids = []
        for i in range(first, first + count):
            site = Website(name="site%03d" % i, kind="php", state="running", remote_id=remotes[i % len(remotes)].id)
            db.session.add(site)
            db.session.flush()
            site.account, site.port = "ws%d" % site.id, 20000 + i
            db.session.add(WebsiteDomain(website_id=site.id, domain="site%03d.example.org" % i, is_primary=True))
            ids.append(site.id)
        db.session.commit()
        return ids[0]


def seed_minecraft_server():
    """One Java Minecraft server, the only kind the Minecraft lists page reads; its id.

    Seeded once, before both sweeps, so it adds the same to every count in each.
    """
    with app.app_context():
        remotes = RemoteServer.query.all()
        gs = GameServer(name="mcperf", short_name="mcserver", game_type="mc", port=25565,
                        remote_id=remotes[1 % len(remotes)].id, installed=True)
        db.session.add(gs)
        db.session.commit()
        return gs.id


def seed_addon_server():
    """One Call of Duty 4 server, a game both add-ons are offered for; its id.

    The add-on pages answer 404 for a game no add-on is offered for (every seeded csgo server), before any
    read, so they are swept through this one. Seeded once, before both sweeps, like the Minecraft one.
    """
    with app.app_context():
        remotes = RemoteServer.query.all()
        gs = GameServer(name="codperf", short_name="cod4server", game_type="cod4", port=28960,
                        remote_id=remotes[2 % len(remotes)].id, installed=True)
        db.session.add(gs)
        db.session.commit()
        return gs.id


GROUPS_SMALL = 3
GROUPS_LARGE = 24        # same servers, 8x the groups


def seed_groups(user_id, first, count):
    """Put `user_id` in `count` more groups, each granting one whole host.

    MANAGE_GROUPS and MANAGE_USERS too: /groups is one of the two pages the group axis exists for
    (190 queries at sixty groups), and with view rights alone the probed user got a 302 from it
    and from /users, so a per-group N+1 there could never show.
    """
    with app.app_context():
        u = db.session.get(User, user_id)
        remotes = RemoteServer.query.all()
        for i in range(first, first + count):
            g = Group(name="perfgrp%03d" % i, description="", is_default=False)
            g.set_permissions([auth.VIEW_SERVERS, auth.VIEW_CONSOLE, auth.MANAGE_GROUPS,
                               auth.MANAGE_USERS])
            g.servers.append(remotes[i % len(remotes)])
            db.session.add(g)
            u.groups.append(g)
        db.session.commit()


def probe(client, paths, statuses=None):
    """{path: query_count} for one pass over every page; each page's status into `statuses`."""
    from sqlalchemy import event as sa_event
    counter = {"n": 0}

    def _count(conn, cur, stmt, params, ctx, many):
        counter["n"] += 1

    with app.app_context():
        engine = db.engine
    sa_event.listen(engine, "before_cursor_execute", _count)
    try:
        out = {}
        for path in paths:
            counter["n"] = 0
            try:
                _resp = client.get(path)
            except Exception:  # nosec B112 - a page that raises is smoke_test's business, not this gate's
                continue
            if statuses is not None:
                statuses[path] = _resp.status_code
            out[path] = counter["n"]
        return out
    finally:
        sa_event.remove(engine, "before_cursor_execute", _count)


def _seed_admin_and_hosts():
    """Complete setup and seed the superadmin the sweep runs as, plus HOSTS hosts; return its id."""
    with app.app_context():
        db.create_all()
        st = SetupState.query.first() or SetupState(step="done", data="{}")
        st.complete = True
        db.session.add(st)
        if not Group.query.filter_by(name="Everyone").first():
            db.session.add(Group(name="Everyone"))
        admin = User(username="perf", password_hash=auth.hash_password("Sufficient1!pass"),
                     display_name="Perf", is_superadmin=True, is_active=True)
        db.session.add(admin)
        db.session.commit()
        for h in range(HOSTS):
            db.session.add(RemoteServer(name="host%d" % h, host="192.0.2.%d" % h,
                                        username="u", is_local=(h == 0)))
        db.session.commit()
        return admin.id


def _get_page_paths(admin_id, mc_server, addon_server, site_id):
    """Every GET page in the url map, with a real row's id in place of each id placeholder.

    The Minecraft lists page gets the Minecraft server and the add-on pages the Call of Duty 4 one: any
    other game is refused before a read.
    """
    with app.app_context():
        one_server = GameServer.query.filter(GameServer.id.notin_((mc_server, addon_server))).first().id
        one_remote = RemoteServer.query.first().id

    subs = {"<int:server_id>": str(one_server), "<int:remote_id>": str(one_remote),
            "<int:user_id>": str(admin_id), "<int:group_id>": "1", "<int:tag_id>": "1",
            "<int:cmd_id>": "1", "<int:ban_id>": "1", "<int:db_id>": "1",
            # An add-on id is a catalog name, not a row: the first one stands in for the add-on routes.
            "<addon_id>": "b3",
            # A B3 player id is a row of B3's own database, not the panel's: any id stands in.
            "<int:client_id>": "1",
            # A website's pages read the first seeded website.
            "<int:site_id>": str(site_id)}
    with app.app_context():
        paths = []
        for rule in app.url_map.iter_rules():
            if "GET" not in (rule.methods or set()):
                continue
            p = str(rule)
            if p.startswith("/static"):
                continue
            if "/mc-lists/" in p:
                p = p.replace("<int:server_id>", str(mc_server))
            if "/addons" in p:
                p = p.replace("<int:server_id>", str(addon_server))
            for k, v in subs.items():
                p = p.replace(k, v)
            # <any(a, b):x> is a fixed list: its first option is a real page of that rule.
            p = _pb_re.sub(r"<any\(\s*([^,)\s]+)[^)]*\):[a-z_]+>", r"\1", p)
            if "<" not in p:
                paths.append(p)
            else:
                _r41t_unswept.append(str(rule))
    paths.sort()
    return paths


# The GET rules the sweep cannot request (no row id stands in for a name, a token or a file).
# Pinned, so a new page the sweep skips fails by name instead of dropping out unseen.
_r41t_unswept = []
_r41t_unswept_known = {"/api/i18n/<lang>", "/api/panel/backup/download/<path:name>", "/game-icon/<script>",
                       "/invite/<token>", "/set-language/<lang>"}


def _signed_in_client(user_id):
    """A test client whose session is already signed in as `user_id`."""
    client = app.test_client()
    with client.session_transaction() as sess:
        sess["_user_id"] = str(user_id)
        sess["_fresh"] = True
    return client


def _check_the_sweep_ran(small, large):
    """The sweep rendered pages, reached the privileged path, and ran no sudo and no git."""
    check("perf: the probe actually rendered pages (a run that measures nothing proves nothing)",
          len(small) >= 40 and len(large) >= 40, "%d / %d pages answered 200"
          % (len(small), len(large)))
    check("perf: the sweep started no sudo, and no git in the checkout",
          not _PB_TRIPPED, "%d: %r" % (len(_PB_TRIPPED), _PB_TRIPPED[:4]))
    check("perf: ...and it did reach the privileged path, where the stub refused it",
          "_run_verb" in _PB_REFUSED, repr(sorted(set(_PB_REFUSED))))
    _trip_before = len(_PB_TRIPPED)
    _so.subprocess.run(["sudo", "-n", "true"])
    _so._run("true", sudo=True)
    _sm_core._real_subprocess.Popen(["sudo", "-n", "true"]).wait()
    check("perf: the tripwire catches a sudo argv and a sudo shell run, and one through _core's local "
          "transport (its positive control)",
          len(_PB_TRIPPED) == _trip_before + 3, repr(_PB_TRIPPED[_trip_before:]))
    _trip_before = len(_PB_TRIPPED)
    _pb_dr_net.subprocess.Popen(["sudo", "-n", "true"]).wait()
    _pb_cron.subprocess.Popen(["sudo", "-n", "true"]).wait()
    _pb_files.subprocess.run(["sudo", "-n", "true"])
    check("perf: ...and the tripwire is in front of every panel module that imports subprocess (the debug "
          "report's sudo -n verbs, the cron and file transfers, the terminal: the check above covered three "
          "modules only), caught by one sudo argv through the debug report, cron and files",
          not _r40_pb_coverage() and len(_PB_TRIPPED) == _trip_before + 3,
          repr((_r40_pb_coverage(), _PB_TRIPPED[_trip_before:])))


# Host-bounded pages do not move at all. Allow a couple of queries of slack for pagination and
# the like; a real per-server N+1 adds ~80 here (4x the servers added), not 2.
SLACK = 2


def _pages_that_grew(before, after):
    """Pages whose query count rose by more than SLACK between two sweeps, described."""
    grew = []
    for p in sorted(before):
        if p not in after:
            continue
        delta = after[p] - before[p]
        if delta > SLACK:
            grew.append("%s %d->%d (+%d)" % (p, before[p], after[p], delta))
    return grew


def _check_no_growth_with_groups(paths):
    """No page's query count grows with the number of groups a (non-superadmin) user is in."""
    # ── Second axis: GROUPS ───────────────────────────────────────────────────────────────────
    # The sweep above varies servers and holds groups fixed, which is a blind spot rather than a
    # choice — and something was hiding in it. Group.servers / Group.game_servers are lazy, so
    # get_user_servers and accessible_remote_ids fired two queries PER GROUP: a user in 60 groups
    # cost /api/dashboard/metrics — which the dashboard POLLS — 125 queries instead of 9, and
    # /groups cost 190. Neither moved by a single query as the servers grew, so this file said
    # nothing. Probed as a NON-superadmin, because is_superadmin short-circuits both functions
    # and an admin never walks the path that had the bug.
    with app.app_context():
        _ru = User(username="perf_restricted",
                   password_hash=auth.hash_password("Sufficient1!pass"),
                   display_name="Perf restricted", is_superadmin=False, is_active=True)
        db.session.add(_ru)
        db.session.commit()
        restricted_id = _ru.id
    seed_groups(restricted_id, 0, GROUPS_SMALL)

    cu = _signed_in_client(restricted_id)
    few_st, many_st = {}, {}
    few = probe(cu, paths, few_st)
    seed_groups(restricted_id, GROUPS_SMALL, GROUPS_LARGE - GROUPS_SMALL)
    many = probe(cu, paths, many_st)

    # Rendered means 200: a redirect or a 403 answers before any per-group work, so counting every
    # response let a sweep of refusals pass as "rendered".
    _few_ok = [p for p, c in few_st.items() if c == 200]
    _many_ok = [p for p, c in many_st.items() if c == 200]
    check("perf: the group probe rendered pages too", len(_few_ok) >= 10 and len(_many_ok) >= 10,
          "%d / %d pages answered 200" % (len(_few_ok), len(_many_ok)))
    check("perf: ...among them /groups and /users, the pages the group axis is for",
          all(few_st.get(p) == 200 and many_st.get(p) == 200 for p in ("/groups", "/users")),
          "/groups %s/%s, /users %s/%s" % (few_st.get("/groups"), many_st.get("/groups"),
                                           few_st.get("/users"), many_st.get("/users")))
    grew_g = _pages_that_grew(few, many)
    check("perf: no page's query count grows with the number of GROUPS a user is in",
          not grew_g, "; ".join(grew_g[:4]))


def _check_api_servers_scans_concurrently(client):
    """/api/servers scans the hosts concurrently, not one after another."""
    # ── /api/servers must scan the HOSTS concurrently, not one after another ──────────────────
    # Query counts cannot see this one: the cost is SSH round trips, and they were serial. The
    # dashboard polls this every 8 seconds, so with an 80ms link it cost hosts x 80ms — 404ms at
    # 5 hosts and 1.61s at 20, measured. /api/dashboard/metrics already ran its per-host pass in a
    # pool; this endpoint did not.
    #
    # Asserted as OVERLAP rather than wall-clock, so it states the property instead of a timing a
    # loaded CI runner could fail on: each stubbed scan holds a counter up while it sleeps, and
    # serial code can never drive that counter above 1.
    import threading
    from panel.routes import api as _apimod
    _inflight, _peak, _lk = [0], [0], threading.Lock()

    def _counting_scan(remote):
        with _lk:
            _inflight[0] += 1
            _peak[0] = max(_peak[0], _inflight[0])
        try:
            time.sleep(0.05)      # long enough that genuine concurrency overlaps; eventlet-friendly
            return set()
        finally:
            with _lk:
                _inflight[0] -= 1

    _saved_scan = _apimod._remote_listening_ports
    try:
        _apimod._remote_listening_ports = _counting_scan
        client.get("/api/servers")
    finally:
        _apimod._remote_listening_ports = _saved_scan
    check("perf: /api/servers scans the hosts concurrently (peak %d of %d in flight)"
          % (_peak[0], HOSTS),
          _peak[0] > 1,
          "every host scanned in sequence — this endpoint costs hosts x SSH latency")


# The History ranges: the sweep above asks each history page once, at its default range (24h). This asks
# every range, with no history and then with a year of it (a day of per-minute samples and 8,760 hourly
# rows for one server and its host), and holds each to no more queries with the year than without: a read that grew
# with the rows (a query per hour, a lazy load per row) would run thousands at a year.
HIST_RANGES = ("24h", "7d", "30d", "90d", "6mo", "1y")
HIST_QUERY_BUDGET = 12


def _seed_year_of_history(sid, rid):
    """A day of per-minute samples and a year of hourly rows for server `sid` and host `rid`."""
    from datetime import timedelta
    from panel.core.clock import utcnow
    from panel.db.models import HostHourly, HostSample, MetricHourly, MetricSample
    now = utcnow().replace(minute=0, second=0, microsecond=0)
    with app.app_context():
        db.session.execute(MetricSample.__table__.insert(), [
            {"server_id": sid, "ts": now - timedelta(minutes=m), "cpu": 1.0, "ram_mb": 1, "players": 1}
            for m in range(1, 1441)])
        db.session.execute(HostSample.__table__.insert(), [
            {"remote_id": rid, "ts": now - timedelta(minutes=m), "cpu": 1.0, "ram_pct": 1.0, "disk_pct": 1.0}
            for m in range(1, 1441)])
        hours = [now - timedelta(hours=h) for h in range(1, 8761)]
        db.session.execute(MetricHourly.__table__.insert(), [
            {"server_id": sid, "hour": h, "n": 60, "cpu_avg": 1.0, "players_max": 1} for h in hours])
        db.session.execute(HostHourly.__table__.insert(), [
            {"remote_id": rid, "hour": h, "n": 60, "cpu_avg": 1.0, "rx_avg": 1.0} for h in hours])
        db.session.commit()


def _history_paths():
    """The server and host History reads at every range, for the first server that has a host."""
    with app.app_context():
        gs = GameServer.query.filter(GameServer.remote_id.isnot(None)).order_by(GameServer.id.asc()).first()
        sid, rid = gs.id, gs.remote_id
    return sid, rid, (["/api/server/%d/history?range=%s" % (sid, r) for r in HIST_RANGES]
                      + ["/api/remote/%d/history?range=%s" % (rid, r) for r in HIST_RANGES])


def _history_grew(paths, empty, year):
    """The reads that ran more queries with a year of rows than with none, or went past HIST_QUERY_BUDGET.

    An empty reply runs a few more than a full one (it looks up the longer range that has history), so the
    year may read fewer; never more.
    """
    return ["%s %d->%d" % (p, empty.get(p, -1), year.get(p, -1)) for p in paths
            if year.get(p, 99) > min(empty.get(p, -1), HIST_QUERY_BUDGET)]


def _check_history_ranges_bounded(client):
    """Each History range of the server and host pages reads no more queries with a year of rows than with none."""
    sid, rid, paths = _history_paths()
    st_empty, st_year = {}, {}
    empty = probe(client, paths, st_empty)
    _seed_year_of_history(sid, rid)
    year = probe(client, paths, st_year)
    replies = [len((client.get(p).get_json() or {}).get("host") or []) for p in paths[len(HIST_RANGES):]]
    answered = [(p, st_empty.get(p), st_year.get(p)) for p in paths]
    check("perf: every History range of the server and host pages answers 200, with no history and with a year "
          "of it (the year's replies are not empty)",
          {(a, b) for _p, a, b in answered} == {(200, 200)} and all(replies), repr((answered, replies)))
    grew = _history_grew(paths, empty, year)
    check("perf: each History range reads no more queries with a year of rows than with none (at most %d)"
          % HIST_QUERY_BUDGET, not grew, "; ".join(grew[:6]))


try:
    admin_id = _seed_admin_and_hosts()
    seed_servers(0, SERVERS_SMALL)
    site_id = seed_websites(0, SERVERS_SMALL)
    mc_server = seed_minecraft_server()
    addon_server = seed_addon_server()
    paths = _get_page_paths(admin_id, mc_server, addon_server, site_id)
    check("perf: the sweep requests every GET page but the pinned few it cannot (a new page left out "
          "is named here)", set(_r41t_unswept) == _r41t_unswept_known,
          repr(sorted(set(_r41t_unswept) ^ _r41t_unswept_known)))
    check("perf: an <any(...)> page is swept through its first option",
          any(p.endswith("/mc-lists/ops") for p in paths) and any(p.endswith("/log/script") for p in paths),
          repr([p for p in paths if "/mc-lists/" in p or "/log/" in p]))
    c = _signed_in_client(admin_id)

    t0 = time.perf_counter()
    small_st, large_st = {}, {}
    small = probe(c, paths, small_st)
    seed_servers(SERVERS_SMALL, SERVERS_LARGE - SERVERS_SMALL)
    seed_websites(SERVERS_SMALL, SERVERS_LARGE - SERVERS_SMALL)
    large = probe(c, paths, large_st)
    elapsed = time.perf_counter() - t0

    _anypages = sorted(p for p in paths if p.endswith(("/mc-lists/ops", "/log/script")))
    check("perf: ...and each <any(...)> page answered 200 in both sweeps (the Minecraft lists page read a "
          "Minecraft server's list, not refused another game's)",
          len(_anypages) == 2 and all(small_st.get(p) == 200 and large_st.get(p) == 200 for p in _anypages)
          and "/api/server/%d/mc-lists/ops" % mc_server in _anypages,
          repr([(p, small_st.get(p), large_st.get(p)) for p in _anypages]))
    _addonpages = sorted(p for p in paths if "/addons" in p)
    # ...and each page's 200 is its answer (the offered add-ons; the log), not a refusal said with a 200:
    # the log page answers "the host did not answer" with a 200 too, and the sweep then measured that.
    _addonlist = c.get("/api/server/%d/addons" % addon_server).get_json() or {}
    _addonlog = c.get("/api/server/%d/addons/b3/logs" % addon_server).get_json() or {}
    # The B3 players section's two GET pages (penalties, one player) are swept too; B3 is not installed on the
    # seeded server, so theirs is the "not installed" sentence, still a 200 the sweep measures.
    check("perf: ...and the add-on pages answered 200 in both sweeps (each read the add-on state of a server "
          "an add-on is offered for, not a 404 for another game), the list and the log each with its own answer, "
          "not a refusal",
          _addonpages == ["/api/server/%d/addons" % addon_server, "/api/server/%d/addons/b3/logs" % addon_server,
                          "/api/server/%d/addons/b3/penalties" % addon_server,
                          "/api/server/%d/addons/b3/players/1" % addon_server]
          and all(small_st.get(p) == 200 and large_st.get(p) == 200 for p in _addonpages)
          and _addonlist.get("success") is True and len(_addonlist.get("addons") or []) == 2
          and _addonlog.get("success") is True and "log" in _addonlog,
          repr(([(p, small_st.get(p), large_st.get(p)) for p in _addonpages], _addonlist, _addonlog)))
    _check_the_sweep_ran({p: n for p, n in small.items() if small_st.get(p) == 200},
                         {p: n for p, n in large.items() if large_st.get(p) == 200})
    grew = _pages_that_grew(small, large)
    check("perf: no page's query count grows with the number of game servers (N+1)",
          not grew, "; ".join(grew[:4]))
    _site_pages = [p for p in paths if p.startswith(("/websites", "/api/websites"))]
    check("perf: the Websites pages were in both sweeps (the list and a site's own pages, with 5x the websites "
          "in the second), and the list answered 200 in both",
          len(_site_pages) >= 12 and small_st.get("/api/websites") == 200 and large_st.get("/api/websites") == 200,
          repr((len(_site_pages), small_st.get("/api/websites"), large_st.get("/api/websites"))))
    _check_no_growth_with_groups(paths)
    _check_api_servers_scans_concurrently(c)
    _check_history_ranges_bounded(c)

    worst = sorted(large.items(), key=lambda kv: -kv[1])[:5]
    print("busiest pages at %d hosts / %d servers: %s"
          % (HOSTS, SERVERS_LARGE, ", ".join("%s=%d" % (p, n) for p, n in worst)))
    print("probed %d pages twice in %.1fs" % (len(paths), elapsed))

except BaseException:
    # BaseException, not Exception: the finally below ends in sys.exit(), which REPLACES an
    # exception still in flight. An eventlet Timeout (a BaseException) raised mid-suite
    # therefore ended the run early with "N / N checks passed" and exit 0. Recorded here,
    # it is a failure with its traceback, like any other crash.
    import traceback
    traceback.print_exc()
    results.append((False, "suite crashed before finishing — see the traceback above", ""))
finally:
    passed = sum(1 for ok, _, _ in results if ok)
    for ok, name, detail in results:
        line = ("PASS" if ok else "FAIL") + "  " + name
        if detail and not ok:
            # (detail,) not detail: a multi-element TUPLE detail made this raise, for a FAILING
            # check only, taking the tally with it.
            line += "   [%s]" % (detail,)
        print(line)
    print("\n%d / %d checks passed" % (passed, len(results)))
    cleanup()
    sys.exit(0 if results and passed == len(results) else 1)
