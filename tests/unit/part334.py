"""Part 334 of the unit suite: polish and hardening (stdin writes, the row editor, upload sweeps, deadlines, websites).

1. A command's stdin on a direct-SSH remote (core/stdin_chunks.write_channel_stdin, through files.write_file and
   run_command): a write the channel timed out on fails the command instead of sending EOF early and reporting the
   cut-short copy saved; a command that exited without reading its stdin still answers with its own status. The
   file write itself (files._write_one_shot, run by bash over this part's own tree) renames its staged copy only
   when it holds every byte sent: a stdin cut short at a 4-character boundary leaves the file as it was.
2. The outside downloads (services/geoip._get, services/modrinth._mdr_http_get) end at an overall deadline: a
   server trickling a byte inside every read timeout no longer holds the worker for as long as it likes.
3. B3's RCON password (routes/addons._install_refusal): one that starts with ';' is refused, as B3's ini reader
   takes it for an empty password.
4. A wipe schedule's save (POST /api/server/<id>/wipe-schedule) reads and writes the stored entry in one write: a
   wipe the sweep finished meanwhile is not carried over as pending (it ran again).
5. Backup upload part files (services/upload_sweep, routes/backup_upload): a game upload's start records its
   server, and the sweep removes stale part files there (and in the panel's own backup dir) after a restart,
   not at the next upload; never beside a running upload or as an account the host has not confirmed.
6. Editing a user (POST /users/<id>/edit) changes only the switches and lists the request carries: the form names
   them in hidden `fields` inputs, and one a scripted POST leaves out keeps the account's value.
7. The helper's restore swap (tools/panel-helper restore_copy_members, _restore_run): every member is copied before
   any is renamed, and a failed rename puts the renamed ones back, so a restore is never half old, half new; the
   old WAL/SHM pair goes only when the new database is in place.
8. A root file written where there is no helper (security/privileged.remote_write_command, and the content cron's)
   goes to a temp beside it and is renamed into place: a write cut off part-way leaves the file as it was.
9. The panel's own host's CPU% (system_ops._local_cpu_percent) counts I/O wait as busy, as every remote sampler does.
10. Root's crontab write (the helper's root-crontab-write, and the remote rendering) holds one flock on cron's spool
    folder across its hash check and its install.
11. The debug report's redaction (system_ops._redact, through privacy.scrub_text): any Authorization header value,
    and an unquoted secret's value past its first word.
12. create-swapfile (the helper's verb and its remote rendering): a step that fails removes the file it made and the
    verb fails; a swap file there but not in use is not reported made.
13. A Minecraft kick or ban (ssh_manager.game.moderate) refuses a name that is a target selector (@a, @e, ...).
14. The helper's database jobs: db-import fails on a dump cut short or damaged, and kills its client at its deadline;
    a dump into the archive kills its dumper when the copy fails or the dumper stalls.
15. Reset admin password for phpBB, Drupal, MyBB and Simple Machines Forum (POST /websites/<id>/app-admin/users and
    /reset; services/website_app_admin, website_app_admin_php): each app's administrators listed, the password set
    in the app's own scheme with its sessions ended, by a one-off container of the site's image; the values on
    stdin only, audited without the password; an email (WordPress only), a password past bcrypt's 72 bytes, or a
    name that is not one refused before any host call.
16. "Jump to" (templates/_jump_to.html) on Settings and the Websites page: every section (and Settings' Save button)
    in page order, each link naming an element of the page; js/fold_memory.js opens the closed folds a link
    leads into (run in node).
17. Moving a WordPress site (POST /websites/<id>/domains/add, routes/websites_wp_move, services/website_wp_move): its
    first address moves it into a folder, out of one or to another domain: the site's backup, its address, a dry
    run of wp-cli's search-replace, the rewrite, its server; a failure before the rewrite changes nothing, one at
    or after it puts the backup back; the address is added only when the move succeeds.
18. Website routes the earlier parts left least covered: the PHP settings and app environment forms' refusals (POST
    /websites/<id>/php and /app: nothing stored, nothing written) and the backups routes' refusals, a failed
    safety backup before a restore (nothing restored, the site started again), and a host that does not answer.
19. Ownership (POST /websites/<id>/domains/check, website_ownership.prove, websites_proxy._served): a domain an
    operator showed by its exact A/AAAA answer stays shown, and served, after its site is given to a customer, while
    that answer holds; a check that drops its proof stops serving it at once; no proof, never served.
20. Drupal's recipe (catalog.json): settings.php trusts the panel's web proxy, so Drupal stays on https.

HOW IT RUNS. The direct-SSH transport over a stand-in client (no network); the file writer's command by bash over a
temporary home of this part's own, with the stdin it would have read. Nothing reaches a host.
"""
import os
import shutil as _shutil334
import socket as _socket334
import subprocess as _sp334  # nosec B404 - runs bash over this part's own fixture tree
import tempfile as _tempfile334
import time as _time334
from types import SimpleNamespace as _NS334

from unit.part01 import check
from unit.part12 import (P9_ADMIN, P9_HOST, _P9_TRIPPED, _p9, _p9_arm, _p9_client, _p9_delete_server, _p9_new_server,
                         _p9_patch, _p9_patch_sm, _p9_restore_all)
from panel.db.models import GameServer as _GS334, db as _db334
from panel.ops.ssh_manager import _core as _core334, files as _files334

_TMP334 = _tempfile334.mkdtemp(prefix="p334-")
_SECTIONS334, _CLEANUPS334 = [], [lambda: _shutil334.rmtree(_TMP334, ignore_errors=True)]


# ════════════════════════════════════════════════════════════════════════════════════════════════
# 1. stdin on a direct-SSH remote, and the file write's byte count
# ════════════════════════════════════════════════════════════════════════════════════════════════
class _Chan334:
    """An exec channel: the command has ended already (`ended`), or ends once its stdin is shut."""

    def __init__(self, ended=False, rc=0):
        self.closed, self.ended, self.rc, self.shut = ended, ended, rc, False

    def exit_status_ready(self):
        return self.ended or self.shut

    def shutdown_write(self):
        self.shut = True

    def settimeout(self, _t):
        return None

    def recv_ready(self):
        return False

    def recv_stderr_ready(self):
        return False

    def recv(self, _n):
        return b""

    def recv_stderr(self, _n):
        return b""

    def recv_exit_status(self):
        return self.rc

    def close(self):
        self.closed = True


class _Stdin334:
    """A channel's stdin file: the second write raises `fails` (the first goes through)."""

    def __init__(self, chan, fails):
        self.channel, self.fails, self.writes = chan, fails, 0

    def write(self, _piece):
        self.writes += 1
        if self.writes >= 2:
            raise self.fails

    def flush(self):
        return None


class _Client334:
    def __init__(self, chan, fails):
        self.chan, self.fails, self.stdin = chan, fails, None

    def exec_command(self, _command, timeout=None):
        self.stdin = _Stdin334(self.chan, self.fails)
        return self.stdin, _NS334(channel=self.chan), _NS334(channel=self.chan)


def _ssh_write334(chan, fails):
    """files.write_file over the direct-SSH transport and a stand-in client: its answer, or the exception's class name."""
    client = _Client334(chan, fails)
    _p9_patch(_core334, "get_connection", lambda _server: client)
    remote = _NS334(is_local=False, auth_method="password", sudo_enabled=False, id=334)
    try:
        return _files334.write_file(remote, "p334u", "serverfiles/a.cfg", "x" * (200 * 1024)), client.stdin.writes, ""
    except Exception as e:  # noqa: BLE001 - which exception is what the check reads
        return type(e).__name__, client.stdin.writes, str(e)[:300]
    finally:
        _p9_restore_all()


def _stdin_checks334():
    timed_out = _ssh_write334(_Chan334(), _socket334.timeout("timed out"))
    check("stdin (direct SSH): a write the channel timed out on (the remote stopped reading) fails the file write "
          "(ConnectionError from run_command) instead of sending EOF and reporting the file saved",
          timed_out[:2] == ("ConnectionError", 2), repr(timed_out))
    ended = _ssh_write334(_Chan334(ended=True, rc=1), OSError("Socket is closed"))
    check("stdin (direct SSH): ...while a command that exited without reading its stdin (a host-side refusal) "
          "still answers with its own status, no exception (control)", ended == ((False, ""), 2, ""), repr(ended))


_HOME334 = os.path.join(_TMP334, "home", "p334u")


def _shell334(cut):
    """shell_as_game_user over bash and this part's home; the stdin cut to `cut` of its length (4-char boundary)."""
    def run(_server, _user, script, timeout=30, selfname=None, stdin_text=None):
        feed = b"".join(bytes(p) for p in stdin_text)
        n = int(len(feed) * cut) // 4 * 4
        r = _sp334.run(["/bin/bash", "-c", script.replace("/home/p334u", _HOME334)], capture_output=True,  # nosec B603
                       timeout=60, input=feed[:n], env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        return r.stdout.decode(), r.stderr.decode(), r.returncode
    return run


def _bytes_checks334():
    target = os.path.join(_HOME334, "serverfiles", "a.cfg")
    got = {}
    for name, cut in (("cut", 0.5), ("whole", 1)):
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "w", encoding="utf-8") as fh:
            fh.write("old\n")
        _p9_patch(_core334, "shell_as_game_user", _shell334(cut))
        try:
            ok = _files334.write_file(_NS334(), "p334u", "serverfiles/a.cfg", "n" * (120 * 1024))
        finally:
            _p9_restore_all()
        with open(target, encoding="utf-8") as fh:
            body = fh.read()
        got[name] = (ok[0], body if len(body) < 10 else len(body), sorted(os.listdir(os.path.dirname(target))))
    check("files: a stdin cut short at a 4-character boundary (base64 -d still exits 0) fails the write, and the "
          "file keeps its old text with no staged copy left", got["cut"] == (False, "old\n", ["a.cfg"]), repr(got))
    check("files: ...while the whole stdin replaces the file (control)",
          got["whole"] == (True, 120 * 1024, ["a.cfg"]), repr(got))


_SECTIONS334 += [_stdin_checks334, _bytes_checks334]


# ════════════════════════════════════════════════════════════════════════════════════════════════
# 2. the outside downloads end at a deadline (geoip._get, modrinth._mdr_http_get)
# ════════════════════════════════════════════════════════════════════════════════════════════════
class _Clock334:
    """time for core/http_read: each read the slow server answers moves it on 100 s."""

    def __init__(self):
        self.now = 1000.0

    def monotonic(self):
        return self.now


class _Resp334:
    """A 200 answer: `body` whole, or one byte per read for ever (`slow`), the clock moved on each read."""

    status = 200

    def __init__(self, body, slow, clock):
        self.body, self.slow, self.clock = body, slow, clock

    def __enter__(self):
        return self

    def __exit__(self, *_a):
        return False

    def read(self, n=-1):
        if self.slow:
            self.clock.now += 100
            return b"x"
        out, self.body = (self.body, b"") if n is None or n < 0 else (self.body[:n], self.body[n:])
        return out


def _opener334(resp):
    return _NS334(open=lambda req, timeout=None: resp)


def _download334(module, get, slow):
    """`get`'s answer over a stand-in opener and clock: (body or None, why)."""
    import urllib.error as _ue334
    import urllib.parse as _up334
    import urllib.request as _ur334
    from panel.core import http_read as _hr334, outside_services as _out334
    clock = _Clock334()
    resp = _Resp334(b"the whole body", slow, clock)
    req = _NS334(Request=_ur334.Request, HTTPRedirectHandler=_ur334.HTTPRedirectHandler,
                 build_opener=lambda *a: _opener334(resp))
    _p9_patch(module, "urllib", _NS334(request=req, parse=_up334, error=_ue334))
    _p9_patch(_hr334, "time", clock)
    _p9_patch(_out334, "enabled", lambda *_a: True)
    try:
        return get()
    finally:
        _p9_restore_all()


def _deadline_checks334():
    from panel.services import geoip as _geo334, modrinth as _mr334
    gets = {"geoip": (_geo334, lambda: _geo334._get("https://db-ip.com/db/download/ip-to-country-lite", 1 << 20)),
            "modrinth": (_mr334, lambda: _mr334._mdr_http_get(_mr334.API + "/search", 1 << 20,
                                                               frozenset({"api.modrinth.com"})))}
    slow = {k: _download334(m, g, True) for k, (m, g) in gets.items()}
    check("downloads: a server that trickles a byte per read (each inside the read timeout) is cut off at the "
          "download's deadline — the country database and Modrinth both",
          slow == {"geoip": (None, "DownloadTooSlow"), "modrinth": (None, "DownloadTooSlow")}, repr(slow))
    whole = {k: _download334(m, g, False) for k, (m, g) in gets.items()}
    check("downloads: ...while an answer that arrives whole is read as before (control)",
          whole == {"geoip": (b"the whole body", None), "modrinth": (b"the whole body", None)}, repr(whole))


_SECTIONS334 += [_deadline_checks334]


# ════════════════════════════════════════════════════════════════════════════════════════════════
# 3. B3's RCON password: one B3's ini would read as something else is refused before the install
# ════════════════════════════════════════════════════════════════════════════════════════════════
def _b3_rcon_checks334():
    from panel.routes import addons as _ra334
    from panel.services import addons as _ad334
    _p9_patch(_ad334, "runtime_refusal", lambda *_a: "")
    _p9_patch(_ra334, "_host_refusal", lambda *_a: "")
    plan = {"id": _ad334.B3, "db": None, "ports": 0}
    try:
        got = {pw: _ra334._install_refusal(None, plan, {"installed": False, "rcon": pw, "os": "", "podman": True})
               for pw in (";secret", "; secret", "pass ;word", "pa;ss%word", "secret")}
    finally:
        _p9_restore_all()
    no = _ad334._B3_RCON_REFUSAL
    check("b3: an RCON password that starts with ';' (B3's ini reads `rcon_password: ;...` as an empty password) is "
          "refused before the install, as one with a blank before a ';' already was",
          [got[k] for k in (";secret", "; secret", "pass ;word")] == [no, no, no], repr(got))
    check("b3: ...while a ';' or a '%' inside the password, or a plain one, installs (control: interpolation is off "
          "in B3's parser)", [got["pa;ss%word"], got["secret"]] == ["", ""], repr(got))


_SECTIONS334 += [_b3_rcon_checks334]


# ════════════════════════════════════════════════════════════════════════════════════════════════
# 4. A wipe schedule's save and the sweep finishing a wipe: never a finished wipe stored as pending again
# ════════════════════════════════════════════════════════════════════════════════════════════════
def _wipe_save334(sid, finish_between):
    """POST the wipe schedule (the same schedule, "wait until empty" unticked) while a wipe is pending.

    With `finish_between`, the sweep finishes that wipe right after the save first reads the stored entry.
    The stored entry after it: (pending_since, last's detail).
    """
    _p9_arm(who="part334")     # armed for each request: a _p9_restore_all() before it disarmed the tripwire
    from panel.services import wipe_schedule as _wsvc334
    real_get = _wsvc334.get
    with _p9.app_context():
        gs = _db334.session.get(_GS334, sid)
        _wsvc334.put(sid, dict(_wsvc334.identity(gs), kind="map", preset="custom", at="", cron="0 4 * * *", tz="UTC",
                               wait_empty=True, anchor=1.0, pending_since=1000.0, backed_up=0, tried=0, wait="players"))
    reads = []

    def _get(s):
        old = real_get(s)
        if finish_between and not reads:
            _wsvc334.patch(s, pending_since=0, backed_up=0, tried=0, wait="", last={"at": 2, "ok": True, "detail": "wiped"})
        reads.append(s)
        return old
    _p9_patch(_wsvc334, "get", _get)
    try:
        code = _p9_client(P9_ADMIN).post("/api/server/%d/wipe-schedule" % sid, json={
            "enabled": True, "kind": "map", "preset": "custom", "cron": "0 4 * * *", "tz": "UTC",
            "wait_empty": False}).status_code
    finally:
        _p9_restore_all()
    got = real_get(sid) or {}
    _wsvc334.put(sid, None)
    return code, got.get("pending_since"), (got.get("last") or {}).get("detail")


def _wipe_checks334():
    _p9_arm(who="part334")
    trips = len(_P9_TRIPPED)
    sid = _p9_new_server(P9_HOST, "p334rust", "rust", 28334, name="p334-rust")
    try:
        raced = _wipe_save334(sid, True)
        plain = _wipe_save334(sid, False)
    finally:
        _p9_delete_server(sid)
    check("wipe schedule: a wipe the sweep finishes while the save runs is not stored as pending again (the save's "
          "read-modify-write is one write): it would have run a second time", raced == (200, 0, "wiped"), repr(raced))
    check("wipe schedule: ...while a save during a wipe still pending carries it over under the new settings "
          "(control), and nothing reached a host", plain == (200, 1000.0, None) and len(_P9_TRIPPED) == trips,
          repr((plain, _P9_TRIPPED[trips:])))


_SECTIONS334 += [_wipe_checks334]


# ════════════════════════════════════════════════════════════════════════════════════════════════
# 5. Upload part files a restart left behind: swept once stale, without waiting for the next upload
# ════════════════════════════════════════════════════════════════════════════════════════════════
_UPHOME334 = os.path.join(_TMP334, "uphome", "p334up")


def _parts334(folder, names_ages):
    os.makedirs(folder, exist_ok=True)
    for name, age in names_ages:
        path = os.path.join(folder, name)
        with open(path, "wb") as fh:
            fh.write(b"part")
        os.utime(path, (_time334.time() - age, _time334.time() - age))


def _up_shell334(seen):
    def run(_server, user, script, timeout=30, selfname=None, stdin_text=None):
        seen.append(user)
        r = _sp334.run(["/bin/bash", "-c", script.replace("/home/p334up", _UPHOME334)], capture_output=True,  # nosec B603
                       timeout=60, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        return r.stdout.decode(), r.stderr.decode(), r.returncode
    return run


def _sweep_once334(sid, live, refusal=None):
    """One upload_sweep pass over this part's folders: (panel dir left, game dir left, accounts asked, still recorded)."""
    import pathlib as _pl334
    from panel.core.config import update_config as _uc334
    from panel.ops import backup as _bk334
    from panel.routes import _shared as _shd334
    from panel.services import upload_sweep as _us334
    panel_dir = os.path.join(_TMP334, "panel-backups")
    game_dir = os.path.join(_UPHOME334, "lgsm", "backup")
    _parts334(panel_dir, ((".upload-%s.part" % ("a" * 32), 3 * 3600), (".upload-%s.part" % ("b" * 32), 60)))
    _parts334(game_dir, ((".panel-upload-%s.part" % ("c" * 32), 3 * 3600), (".panel-upload-%s.part" % ("d" * 32), 60)))
    _uc334(lambda cfg: cfg.setdefault("backup_upload_parts", {}).update({str(sid): _time334.time() - 3 * 3600}))
    seen = []
    _p9_patch(_bk334, "BACKUP_DIR", _pl334.Path(panel_dir))
    _p9_patch(_shd334, "game_account_write_refusal", lambda *_a, **_k: refusal)
    _p9_patch_sm("shell_as_game_user", _up_shell334(seen))
    try:
        _us334.sweep_pass(_p9, live)
    finally:
        _p9_restore_all()
    left = (sorted(n[-10:] for n in os.listdir(panel_dir)), sorted(n[-10:] for n in os.listdir(game_dir)), seen,
            str(sid) in (_load334().get("backup_upload_parts") or {}))
    _shutil334.rmtree(panel_dir, ignore_errors=True)
    _shutil334.rmtree(game_dir, ignore_errors=True)
    _us334.forget(sid)
    return left


def _load334():
    from panel.core.config import load_config as _lc334
    return _lc334()


def _upload_route334(sid):
    """Start then cancel a game backup upload through the routes, the host's answers stubbed: the record after each."""
    _p9_arm(who="part334")     # armed for each request: a _p9_restore_all() before it disarmed the tripwire
    from panel.routes import _shared as _shd334, backup_upload as _bu334
    _p9_patch(_shd334, "game_account_write_refusal", lambda *_a, **_k: None)
    _p9_patch(_bu334, "_bup_game_run", lambda gs, script, timeout, stdin=None: ("ok", ""))
    c = _p9_client(P9_ADMIN)
    try:
        uid = (c.post("/api/panel/backup/game/%d/upload" % sid, json={"size": 10}).get_json() or {}).get("id")
        started = str(sid) in (_load334().get("backup_upload_parts") or {})
        c.post("/api/panel/backup/game/%d/upload/%s/cancel" % (sid, uid))
        cancelled = str(sid) in (_load334().get("backup_upload_parts") or {})
    finally:
        _p9_restore_all()
    return bool(uid), started, cancelled


def _sweep_checks334():
    _p9_arm(who="part334")
    trips = len(_P9_TRIPPED)
    sid = _p9_new_server(P9_HOST, "p334up", "rust", 28335, name="p334-up")
    try:
        swept = _sweep_once334(sid, set())
        live = _sweep_once334(sid, {sid})
        refused = _sweep_once334(sid, set(), refusal="not a plain game account")
        route = _upload_route334(sid)
    finally:
        _p9_delete_server(sid)
    fresh = "b" * 5 + ".part"
    check("uploads: the sweep removes a part file a restart left once it is stale — the panel's own and a game "
          "server's an upload was recorded on, as its account — keeps the fresh ones and forgets the server",
          swept == ([fresh], ["d" * 5 + ".part"], ["p334up"], False), repr(swept))
    check("uploads: ...a game server with an upload of this process running is not swept, and its record stays",
          live[1:] == (["c" * 5 + ".part", "d" * 5 + ".part"], [], True) and live[0] == [fresh], repr(live))
    check("uploads: ...nor one whose account the host has not confirmed is a plain game account (asked again next "
          "pass)", refused[1:] == (["c" * 5 + ".part", "d" * 5 + ".part"], [], True), repr(refused))
    check("uploads: a game upload's start records its server and its cancel forgets it (control), nothing reaching a "
          "host", route == (True, True, False) and len(_P9_TRIPPED) == trips, repr((route, _P9_TRIPPED[trips:])))


_SECTIONS334 += [_sweep_checks334]


# ════════════════════════════════════════════════════════════════════════════════════════════════
# 6. Editing a user changes only what the request carries
# ════════════════════════════════════════════════════════════════════════════════════════════════
def _edit_user334(data):
    """POST /users/<id>/edit for a fresh active account in a group with an e-mail: (status, active, groups, e-mail)."""
    _p9_arm(who="part334")     # armed for each request: a _p9_restore_all() before it disarmed the tripwire
    from panel.core.config import decrypt_secret as _dec334, encrypt_secret as _enc334
    from panel.db.models import Group as _Grp334, User as _U334
    from panel.security import auth as _auth334
    with _p9.app_context():
        g = _Grp334(name="p334_edit", description="", is_default=False)
        u = _U334(username="p334_edit", password_hash=_auth334.hash_password("Str0ng!passw0rd-p334"), display_name="p334",
                  is_superadmin=False, is_active=True, email=_enc334("p334@example.com"))
        u.groups.append(g)
        _db334.session.add_all([g, u])
        _db334.session.commit()
        uid, gid = u.id, g.id
    try:
        body = dict(data, username="p334_edit")
        code = _p9_client(P9_ADMIN).post("/users/%d/edit" % uid, data=body).status_code
        with _p9.app_context():
            u = _db334.session.get(_U334, uid)
            return code, bool(u.is_active), [x.id == gid for x in u.groups], _dec334(u.email) if u.email else None
    finally:
        with _p9.app_context():
            for row in (_db334.session.get(_U334, uid), _db334.session.get(_Grp334, gid)):
                if row is not None:
                    _db334.session.delete(row)
            _db334.session.commit()


def _edit_checks334():
    scripted = _edit_user334({"display_name": "renamed"})
    check("users: an edit that leaves out the switches, the groups and the e-mail (a scripted POST) keeps the "
          "account active, in its groups and with its e-mail (it was deactivated, emptied and its address cleared)",
          scripted[1:] == (True, [True], "p334@example.com") and scripted[0] in (200, 302), repr(scripted))
    form = _edit_user334({"display_name": "renamed", "email": "", "fields": ["groups", "is_active"]})
    check("users: ...while the edit form, which names the switches and lists it carries, still deactivates, empties "
          "the groups and clears the e-mail when they are unticked or empty (control)",
          form[1:] == (False, [], None) and form[0] in (200, 302), repr(form))


_SECTIONS334 += [_edit_checks334]


# ════════════════════════════════════════════════════════════════════════════════════════════════
# 7. The helper's restore swap: every member or none, the sidecars dropped only with a new database
# ════════════════════════════════════════════════════════════════════════════════════════════════
def _helper334():
    """A fresh copy of tools/panel-helper (its module state is this section's to change)."""
    import importlib.machinery as _mach334
    import importlib.util as _ilu334
    from unit.part01 import _root
    spec = _ilu334.spec_from_loader("ph334", _mach334.SourceFileLoader("ph334", os.path.join(_root, "tools", "panel-helper")))
    mod = _ilu334.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _restore_tree334(h):
    """A live folder with the members (OLD) and a WAL/SHM pair, and a stage in it with every member (NEW)."""
    live = _tempfile334.mkdtemp(prefix="p334-restore-", dir=_TMP334)
    stage = os.path.join(live, h.RESTORE_STAGE)
    os.makedirs(stage)
    for m in h.RESTORE_MEMBERS:
        for folder, text in ((live, "OLD " + m), (stage, "NEW " + m)):
            with open(os.path.join(folder, m), "w", encoding="utf-8") as fh:
                fh.write(text)
    for side in ("panel.db-wal", "panel.db-shm"):
        with open(os.path.join(live, side), "w", encoding="utf-8") as fh:
            fh.write("old sidecar")
    return live, stage


def _restore_state334(h, live):
    """(each live member's first word, the sidecars left, any temp or kept file left)."""
    words = {}
    for m in h.RESTORE_MEMBERS:
        with open(os.path.join(live, m), encoding="utf-8") as fh:
            words[m] = fh.read().split()[0]
    names = os.listdir(live)
    return (words, sorted(n for n in names if n.startswith("panel.db-")),
            sorted(n for n in names if ".restoring-" in n or ".before-restore-" in n))


def _restore_case334(fail):
    """restore_copy_members over a fresh tree, `fail` making one step raise: (raised, state after)."""
    from unit.part01 import _R20dOver
    h = _helper334()
    live, stage = _restore_tree334(h)
    calls = {"copy": 0, "rename": 0}
    real_copy, real_rename = h.shutil.copyfileobj, h.os.rename

    def _copy(a, b, *x):
        calls["copy"] += 1
        if fail == "copy" and calls["copy"] == 2:
            raise OSError(28, "No space left on device")
        return real_copy(a, b, *x)

    def _rename(src, dst, **kw):
        if ".restoring-" in str(src):
            calls["rename"] += 1
            if fail == "rename" and calls["rename"] == 3:
                raise OSError(5, "Input/output error")
        return real_rename(src, dst, **kw)
    h.shutil = _R20dOver(h.shutil, copyfileobj=_copy)
    h.os = _R20dOver(h.os, rename=_rename)
    try:
        h.restore_copy_members(stage, live)
        raised = False
    except OSError:
        raised = True
    return raised, _restore_state334(h, live)


def _restore_run334(fail):
    """_restore_run (systemctl stood in for) over a fresh tree: (systemctl verbs, state after)."""
    from unit.part01 import _R20dOver
    h = _helper334()
    live, _stage = _restore_tree334(h)
    verbs, seen = [], []
    real_copy = h.shutil.copyfileobj

    def _copy(a, b, *x):
        seen.append(1)
        if fail and len(seen) == 3:
            raise OSError(28, "No space left on device")
        return real_copy(a, b, *x)
    h.resolve = lambda prog: "/bin/true"
    h.subprocess = _R20dOver(h.subprocess, run=lambda argv, **k: verbs.append(argv[1]))
    h.shutil = _R20dOver(h.shutil, copyfileobj=_copy)
    h._restore_run(live)
    return verbs, _restore_state334(h, live)


def _restore_checks334():
    old = {m: "OLD" for m in ("panel.db", "config.json", "secret_key", "cred_key")}
    new = {m: "NEW" for m in old}
    sides = ["panel.db-shm", "panel.db-wal"]
    got = {k: _restore_case334(k) for k in ("copy", "rename", None)}
    check("helper restore: a copy that fails part-way (the disk full on the second member) replaces no member, so "
          "the new database never sits beside the old keys, and leaves no temp behind",
          got["copy"] == (True, (old, sides, [])), repr(got["copy"]))
    check("helper restore: ...a rename that fails part-way puts the members already renamed back",
          got["rename"] == (True, (old, sides, [])), repr(got["rename"]))
    check("helper restore: ...and a set that copies whole replaces every member (control)",
          got[None] == (False, (new, sides, [])), repr(got[None]))
    run = {k: _restore_run334(k) for k in (True, False)}
    check("helper restore run: a failed set keeps the old database AND its WAL/SHM, and the panel is started again",
          run[True] == (["stop", "start"], (old, sides, [])), repr(run[True]))
    check("helper restore run: ...a whole set drops the old sidecars beside the new database (control)",
          run[False] == (["stop", "start"], (new, [], [])), repr(run[False]))


_SECTIONS334 += [_restore_checks334]


# ════════════════════════════════════════════════════════════════════════════════════════════════
# 8. A root file written on a host with no helper is replaced whole, never left half written
# ════════════════════════════════════════════════════════════════════════════════════════════════
def _root_write334(cmd, cut):
    """Run a remote root-file write under a temp root; `cut` makes its base64 stop part-way (a dropped session).

    (exit status, the file's text, its mode, what else is in its folder).
    """
    import stat as _stat334
    root = _tempfile334.mkdtemp(prefix="p334-root-", dir=_TMP334)
    folder = os.path.join(root, "etc", "fail2ban", "jail.d")
    os.makedirs(folder)
    target = os.path.join(folder, "zz-panel-whitelist.local")
    with open(target, "w", encoding="utf-8") as fh:
        fh.write("old whitelist\n")
    fake = os.path.join(root, "bin")
    os.makedirs(fake)
    with open(os.path.join(fake, "base64"), "w", encoding="utf-8") as fh:
        fh.write("#!/bin/sh\nhead -c 3\nexit 1\n")
    # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- a stand-in in this part's temp dir
    os.chmod(os.path.join(fake, "base64"), 0o755)  # nosec B103 - this part's own stand-in program
    path = (fake + ":" if cut else "") + "/usr/bin:/bin"
    r = _sp334.run(["/bin/bash", "-c", cmd.replace(" /etc/", " %s/etc/" % root)], capture_output=True,  # nosec B603
                   timeout=30, env={"PATH": path, "LC_ALL": "C"})
    with open(target, encoding="utf-8") as fh:
        text = fh.read()
    return r.returncode != 0, text, oct(_stat334.S_IMODE(os.stat(target).st_mode)), sorted(os.listdir(folder))


def _root_write_checks334():
    from panel.security import privileged as _priv334
    body = "[DEFAULT]\nignoreip = 10.0.0.1/8\n"
    cmd = _priv334.remote_write_command("fail2ban-panel-whitelist", body)
    cut = _root_write334(cmd, True)
    check("remote root write: a write cut off part-way (its decode stopped) fails and leaves the file as it was, no "
          "temp beside it (it was written over in place: jail.local or a drop-in left half written)",
          cut == (True, "old whitelist\n", oct(0o644), ["zz-panel-whitelist.local"]), repr(cut))
    whole = _root_write334(cmd, False)
    check("remote root write: ...while a whole write replaces the file at its mode (control)",
          whole == (False, body, oct(0o644), ["zz-panel-whitelist.local"]), repr(whole))


_SECTIONS334 += [_root_write_checks334]


# ════════════════════════════════════════════════════════════════════════════════════════════════
# 9. The panel's own host's CPU% is counted as every remote host's is
# ════════════════════════════════════════════════════════════════════════════════════════════════
def _local_cpu334(before, after):
    """system_ops._local_cpu_percent over two /proc/stat `cpu` lines (the first as the previous call's sample)."""
    import io as _io334
    from panel.ops import system_ops as _so334
    f = [int(x) for x in before.split()[1:]]
    saved = dict(_so334._CPU_SAMPLE)
    _so334._CPU_SAMPLE.update(idle=f[3], total=sum(f))
    _p9_patch(_so334, "open", lambda path, *a, **k: _io334.StringIO(after + "\n"))
    try:
        return _so334._local_cpu_percent()
    finally:
        _p9_restore_all()
        _so334._CPU_SAMPLE.clear()
        _so334._CPU_SAMPLE.update(saved)


def _cpu_checks334():
    from panel.ops import live_read as _lr334
    a, b = "cpu  100 0 100 700 100 0 0 0", "cpu  200 0 200 800 200 0 0 0"
    remote = _lr334.cpu_pct({"cpu": [int(x) for x in a.split()[1:]]}, {"cpu": [int(x) for x in b.split()[1:]]}, "cpu")
    local = _local_cpu334(a, b)
    check("cpu%: the panel's own host counts a window with I/O wait as the remote hosts do (it added iowait to "
          "idle, so the same load read 50% here and 75% on a remote)", (local, remote) == ("75.0", 75.0),
          repr((local, remote)))
    calm = _local_cpu334("cpu  100 0 100 700 0 0 0 0", "cpu  200 0 200 800 0 0 0 0")
    check("cpu%: ...and a window with no I/O wait reads the same as before (control)", calm == "66.7", repr(calm))


_SECTIONS334 += [_cpu_checks334]


# ════════════════════════════════════════════════════════════════════════════════════════════════
# 10. Root's crontab: the hash check and the install hold one lock
# ════════════════════════════════════════════════════════════════════════════════════════════════
def _helper_cron_order334():
    """The helper's do_root_crontab_write with cron stood in for: the order of lock, read, install and unlock."""
    from unit.part01 import _R20dOver
    h = _helper334()
    spool = _tempfile334.mkdtemp(prefix="p334-spool-", dir=_TMP334)
    order, lockfds = [], set()
    h.ROOT_CRON_SPOOL = spool
    real_close = h.os.close

    def _flock(fd, op):
        lockfds.add(fd)
        order.append("lock")

    def _close(fd):
        if fd in lockfds:
            order.append("unlock")
        return real_close(fd)

    def _run(argv, **k):
        order.append("install" if argv[-1] == "-" else "read")
        return _NS334(returncode=0, stdout=b"" if argv[-1] == "-" else b"# old\n", stderr=b"")
    h.fcntl = _R20dOver(h.fcntl, flock=_flock)
    h.os = _R20dOver(h.os, close=_close)
    h.subprocess = _R20dOver(h.subprocess, run=_run)
    h.resolve = lambda prog: "/usr/bin/" + prog
    import hashlib as _hl334
    rc = h.do_root_crontab_write([_hl334.sha256(b"# old\n").hexdigest()], "# new\n")
    return rc, order


def _remote_cron_order334():
    """The remote rendering run by bash, with crontab and flock stood in for: the order they ran in."""
    import hashlib as _hl334
    from panel.security import privileged as _priv334
    d = _tempfile334.mkdtemp(prefix="p334-rcron-", dir=_TMP334)
    spool, fake, log = os.path.join(d, "spool"), os.path.join(d, "bin"), os.path.join(d, "log")
    os.makedirs(spool)
    os.makedirs(fake)
    progs = {"crontab": '[ "$3" = "-l" ] && { echo read >> "%s"; echo "# old"; exit 0; }; cat > /dev/null; '
                        'echo install >> "%s"' % (log, log),
             "flock": 'echo lock >> "%s"' % log}
    for name, body in progs.items():
        with open(os.path.join(fake, name), "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\n" + body + "\n")
        # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- a stand-in in this part's temp dir
        os.chmod(os.path.join(fake, name), 0o755)  # nosec B103 - this part's own stand-in programs
    cmd = _priv334.remote_root_crontab_write_command("# new\n", _hl334.sha256(b"# old\n").hexdigest())
    r = _sp334.run(["/bin/bash", "-c", cmd.replace("/var/spool/cron", spool)], capture_output=True,  # nosec B603
                   timeout=30, env={"PATH": fake + ":/usr/bin:/bin", "LC_ALL": "C"})
    with open(log, encoding="utf-8") as fh:
        return r.returncode, fh.read().split()


def _cron_lock_checks334():
    helper = _helper_cron_order334()
    check("root crontab (helper): the hash check and the install run under one exclusive lock (two writes at once "
          "both passed the check, and the second dropped the first one's change)",
          helper == (0, ["lock", "read", "install", "unlock"]), repr(helper))
    remote = _remote_cron_order334()
    check("root crontab (remote): ...and the remote rendering takes the same lock before its check",
          remote == (0, ["lock", "read", "install"]), repr(remote))


_SECTIONS334 += [_cron_lock_checks334]


# ════════════════════════════════════════════════════════════════════════════════════════════════
# 11. The debug report hides an Authorization header's value, and an unquoted secret past its first word
# ════════════════════════════════════════════════════════════════════════════════════════════════
def _redaction_checks334():
    from panel.ops.debug_report import privacy as _pv334
    from panel.ops.debug_report._base import Ctx as _Ctx334
    ctx = _Ctx334()
    ctx._memo["privacy"] = (True, _pv334._State())
    lines = {"bearer": "GET /x Authorization: Bearer s3cr3tShort", "basic": "proxy said authorization=Basic dXNlcjpwYXNz",
             "proxy": "Proxy-Authorization: Basic Zm9vOmJhcg", "words": "password=correct horse battery user=bob",
             "control": "passed: 3 tests; x-authorization-mode: none; token=abc next=1"}
    out = {k: _pv334.scrub_text(ctx, v) for k, v in lines.items()}
    leaked = [k for k, word in (("bearer", "s3cr3tShort"), ("basic", "dXNlcjpwYXNz"), ("proxy", "Zm9vOmJhcg"),
                                ("words", "horse"), ("words", "battery")) if word in out[k]]
    check("debug report: an Authorization header's value is hidden whatever its scheme and length, and an unquoted "
          "secret's value is hidden past its first word (short Bearer/Basic values and `horse battery` printed)",
          not leaked and "user=bob" in out["words"], repr((leaked, out)))
    check("debug report: ...while a test count, a header merely named like one and the key after a secret print as "
          "before (control)", out["control"] == "passed: 3 tests; x-authorization-mode: none; token=[redacted] next=1",
          repr(out["control"]))


_SECTIONS334 += [_redaction_checks334]


# ════════════════════════════════════════════════════════════════════════════════════════════════
# 12. A swap file that could not be turned on is removed and the verb fails
# ════════════════════════════════════════════════════════════════════════════════════════════════
def _swap_bin334(d, swapon_ok):
    """Stand-in fallocate/mkswap/swapon/swapoff in `d`/bin; swapon succeeds only when `swapon_ok`."""
    fake = os.path.join(d, "bin")
    os.makedirs(fake, exist_ok=True)
    progs = {"fallocate": 'printf swap > "$3"', "mkswap": "exit 0", "swapoff": "exit 0",
             "swapon": "exit 0" if swapon_ok else "echo 'swapon: Invalid argument' >&2; exit 255"}
    for name, body in progs.items():
        with open(os.path.join(fake, name), "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\n" + body + "\n")
        # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- a stand-in in this part's temp dir
        os.chmod(os.path.join(fake, name), 0o755)  # nosec B103 - this part's own stand-in programs
    return fake


def _swap_helper334(swapon_ok, existing=False):
    """The helper's create-swapfile over a temp swap file, fstab and /proc/swaps: (rc, file left, fstab lines)."""
    h = _helper334()
    d = _tempfile334.mkdtemp(prefix="p334-swap-", dir=_TMP334)
    fake = _swap_bin334(d, swapon_ok)
    h.SWAPFILE, h.FSTAB, h.PROC_SWAPS = os.path.join(d, "swapfile"), os.path.join(d, "fstab"), os.path.join(d, "swaps")
    h.SWAP_FSTAB_LINE = h.SWAPFILE + " none swap sw 0 0"
    for path, text in ((h.FSTAB, "# fstab\n"), (h.PROC_SWAPS, "Filename Type Size Used Priority\n")):
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
    if existing:
        with open(h.SWAPFILE, "w", encoding="utf-8") as fh:
            fh.write("half")
    h.resolve = lambda prog: os.path.join(fake, prog)
    rc = h.do_create_swapfile([], "")
    with open(h.FSTAB, encoding="utf-8") as fh:
        return rc, os.path.exists(h.SWAPFILE), len(fh.read().splitlines())


def _swap_remote334(swapon_ok):
    """The remote rendering run by bash over temp paths: (rc != 0, file left)."""
    from panel.security import privileged as _priv334
    d = _tempfile334.mkdtemp(prefix="p334-rswap-", dir=_TMP334)
    fake = _swap_bin334(d, swapon_ok)
    swaps, fstab, swapfile = os.path.join(d, "swaps"), os.path.join(d, "fstab"), os.path.join(d, "swapfile")
    for path in (swaps, fstab):
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("#\n")
    cmd = (_priv334.remote_command("create-swapfile", []).replace("/proc/swaps", swaps).replace("/etc/fstab", fstab)
           .replace("/swapfile", swapfile))
    r = _sp334.run(["/bin/bash", "-c", cmd], capture_output=True, timeout=30,  # nosec B603
                   env={"PATH": fake + ":/usr/bin:/bin", "LC_ALL": "C"})
    return r.returncode != 0, os.path.exists(swapfile)


def _swap_checks334():
    failed, again, made = _swap_helper334(False), _swap_helper334(True, existing=True), _swap_helper334(True)
    check("swap file (helper): a swapon that fails removes the 2 GB file it made and fails the verb, and fstab is "
          "not touched", failed[0] != 0 and failed[1:] == (False, 1), repr(failed))
    check("swap file (helper): ...a swap file there but not in use is not reported made (the next try said it was)",
          again[0] != 0 and again[1:] == (True, 1), repr(again))
    check("swap file (helper): ...and one that turns on is kept and persisted (control)", made == (0, True, 2), repr(made))
    remote = {k: _swap_remote334(k) for k in (False, True)}
    check("swap file (remote): the remote rendering removes the file and fails when swapon fails, and keeps it when "
          "it turns on (control)", remote == {False: (True, False), True: (False, True)}, repr(remote))


_SECTIONS334 += [_swap_checks334]


# ════════════════════════════════════════════════════════════════════════════════════════════════
# 13. A Minecraft kick or ban never takes a target selector for a name
# ════════════════════════════════════════════════════════════════════════════════════════════════
def _mc_moderate334(action, target):
    """ssh_manager.game.moderate on a Minecraft server, the console stood in for: (answer, commands sent)."""
    from panel.ops.ssh_manager import game as _game334
    sent = []
    _p9_patch(_core334, "send_console_command", lambda server, user, cmd, timeout=15, selfname=None: (
        sent.append(cmd), "")[1])
    _p9_patch(_game334, "_send_rc", lambda out: 0)
    try:
        return _game334.moderate(_NS334(), "p334mc", "pmc", action, target=target, selfname="pmcserver"), sent
    finally:
        _p9_restore_all()


def _selector_checks334():
    from panel.ops.ssh_manager import game as _game334
    got = {t: _mc_moderate334("ban", t) for t in ("@a", "@e[type=player]", "@r")}
    got["kick @p"] = _mc_moderate334("kick", "@p")
    no = (False, getattr(_game334, "R40_MC_SELECTOR", "(no selector refusal)"))
    check("minecraft: a kick or ban whose player name is a target selector (@a, @e[...], @r, @p) is refused and "
          "nothing is sent (`ban @a` banned every player on)", all(v == (no, []) for v in got.values()), repr(got))
    plain = _mc_moderate334("ban", "Steve_99")
    check("minecraft: ...while a player's own name is banned as before (control)",
          plain == ((True, "Done."), ["ban Steve_99"]), repr(plain))


_SECTIONS334 += [_selector_checks334]


# ════════════════════════════════════════════════════════════════════════════════════════════════
# 14. A database import fails on a cut-short dump and ends its client at its deadline; a dump ends its dumper
# ════════════════════════════════════════════════════════════════════════════════════════════════
def _db_prog334(d, name, body):
    path = os.path.join(d, name)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("#!/bin/sh\n" + body + "\n")
    # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- a stand-in in this part's temp dir
    os.chmod(path, 0o755)  # nosec B103 - this part's own stand-in program
    return path


def _db_feed334(cut, client_body, seconds=None):
    """The helper's _db_feed over a dump (gzip'd, `cut` to half when asked) and a stand-in client: (rc, said, s)."""
    import contextlib as _ctx334
    import gzip as _gz334
    import io as _io334
    h = _helper334()
    if seconds is not None:
        h.DB_JOB_SECONDS = seconds
    d = _tempfile334.mkdtemp(prefix="p334-dbimp-", dir=_TMP334)
    blob = _gz334.compress(b"".join(b"INSERT INTO t VALUES (%d, 'row');\n" % i for i in range(20000)))
    dump = os.path.join(d, "dump.sql.gz")
    with open(dump, "wb") as fh:
        fh.write(blob[:len(blob) // 2] if cut else blob)
    client = _db_prog334(d, "client", client_body.replace("{d}", d))
    out = _io334.StringIO()
    t0 = _time334.monotonic()
    with _ctx334.redirect_stdout(out):
        rc = h._db_feed({"secrets": []}, [client], os.open(dump, os.O_RDONLY), _NS334(pw_dir=d))
    return rc, out.getvalue(), round(_time334.monotonic() - t0)


def _db_dump334(fail_copy):
    """The helper's _db_dump_one_archive with a stand-in dumper that writes a little, then waits: (ok, dumper left)."""
    from unit.part01 import _R20dOver
    h = _helper334()
    h.DB_JOB_SECONDS = 1
    d = _tempfile334.mkdtemp(prefix="p334-dbdump-", dir=_TMP334)
    dumper = _db_prog334(d, "dumper", 'echo "-- dump"; exec sleep 30')
    h._db_dump_argv = lambda sess, name: [dumper]
    made = []
    real_popen = h.subprocess.Popen
    h.subprocess = _R20dOver(h.subprocess, Popen=lambda *a, **k: (made.append(real_popen(*a, **k)), made[-1])[1])
    if fail_copy:
        def _full(src, dst, *a):
            raise OSError(28, "No space left on device")
        h.shutil = _R20dOver(h.shutil, copyfileobj=_full)
    try:
        ok = h._db_dump_one_archive({"secrets": []}, d, "gs1_lp", "20261128T000000Z")
    except OSError:
        ok = "raised"
    _time334.sleep(0.2)
    alive = bool(made) and made[0].poll() is None
    if alive:
        made[0].kill()
        made[0].wait()
    return ok, alive


def _db_job_checks334():
    reader = 'cat > "{d}/got"; exit 0'
    cut, whole = _db_feed334(True, reader), _db_feed334(False, reader)
    check("db import: a dump cut short (gzip ends early) fails the import even though the client ran what it got and "
          "exited 0 (it printed \"restored\" for a partial restore)",
          cut[0] == 5 and "restored" not in cut[1].splitlines() and "cut short" in cut[1], repr(cut))
    check("db import: ...while a whole dump is restored (control)", whole[0] == 0 and "restored" in whole[1], repr(whole))
    slow = _db_feed334(False, 'cat > /dev/null; exec sleep 20', seconds=1)
    check("db import: a client still running at the job's deadline is killed and the import fails, without waiting it "
          "out", slow[0] == 124 and "restored" not in slow[1].splitlines() and slow[2] < 10, repr(slow))
    dumps = {k: _db_dump334(k) for k in (True, False)}
    check("db dump: a dump whose copy fails (the disk full), or whose dumper stalls past the deadline, ends its "
          "dumper and counts as failed", dumps == {True: ("raised", False), False: (False, False)}, repr(dumps))


_SECTIONS334 += [_db_job_checks334]


# ════════════════════════════════════════════════════════════════════════════════════════════════
# 15. Reset admin password for phpBB, Drupal, MyBB and Simple Machines Forum
# ════════════════════════════════════════════════════════════════════════════════════════════════
class _AppHost334:
    """ssh_manager.websites._as_site answered here: each call's (account, shell, stdin) kept, `out` answered."""

    def __init__(self, out):
        self.out, self.calls = out, []

    def __call__(self, remote, account, sh, timeout=120, stdin_text=None):
        self.calls.append((account, sh, stdin_text or ""))
        return "SITE_STEP_FAILED" not in self.out, self.out


def _app_sites334():
    """A superadmin, a host and one running PHP site per app (and a plain PHP site): (su id, {app: site id}, row ids)."""
    from panel.db.models import RemoteServer as _R334, User as _U334, Website as _W334
    from panel.core.config import encrypt_secret as _enc334
    with _p9.app_context():
        r = _R334(name="p334-host", host="127.0.0.1", port=22, username="u", auth_method="key", auth_credential="",
                  is_local=True, public_ip="198.51.100.134")
        su = _U334(username="p334-super", password_hash=os.urandom(8).hex(), is_superadmin=True, is_active=True)
        _db334.session.add_all([r, su])
        _db334.session.commit()
        sites = {}
        for app in ("phpbb", "drupal", "mybb", "smf", ""):
            w = _W334(remote_id=r.id, name="p334-" + (app or "plain"), kind="php", state="running", php_version="8.4",
                      proxy_secret=_enc334("p" * 40), **({"app_recipe": app} if app else {}))
            _db334.session.add(w)
            _db334.session.flush()
            w.account, w.port = "ws%d" % w.id, 20900 + w.id % 90
            sites[app] = w.id
        _db334.session.commit()
        return su.id, sites, r.id


def _app_drop334(su, sites, rid):
    from panel.db.models import AuditLog as _A334, RemoteServer as _R334, User as _U334, Website as _W334
    with _p9.app_context():
        _A334.query.filter(_A334.website_id.in_(list(sites.values()))).delete(synchronize_session=False)
        for model, ids in ((_W334, sites.values()), (_U334, [su]), (_R334, [rid])):
            for i in ids:
                row = _db334.session.get(model, i)
                if row is not None:
                    _db334.session.delete(row)
        _db334.session.commit()


def _app_post334(su, sid, path, body, out):
    """POST /websites/<sid>/app-admin/<path> with the host answering `out`: (status, json, host calls)."""
    _p9_arm(who="part334")     # armed for each request: a _p9_restore_all() before it disarmed the tripwire
    from panel.ops.ssh_manager import websites as _sw334
    from panel.security import action_throttle as _at334
    host = _AppHost334(out)
    _p9_patch(_sw334, "_as_site", host)
    _p9_patch(_sw334, "_ids", lambda remote, site: ((1000, 1000), {}))
    _p9_patch(_at334, "refusal", lambda *a, **k: None)
    try:
        r = _p9_client(su).post("/websites/%d/app-admin/%s" % (sid, path), json=body,
                                headers={"X-Requested-With": "XMLHttpRequest"})
        return r.status_code, (r.get_json(silent=True) or {}), host.calls
    finally:
        _p9_restore_all()


def _app_audit334(sid):
    from panel.db.models import AuditLog as _A334
    with _p9.app_context():
        return [(a.detail or "", bool(a.success)) for a in _A334.query.filter_by(
            website_id=sid, action="website_app_admin_password").order_by(_A334.id)]


def _b64_334(text):
    import base64 as _b334
    return _b334.b64encode(text.encode()).decode()


def _apps334(sites):
    """(app, site id) of the four app sites (the plain PHP site left out)."""
    return [(app, sid) for app, sid in sites.items() if app]


def _list_shell_ok334(answer):
    """Whether a list answer came from one call: the site's image running `php -r`, no log driver, no wp-cli."""
    calls = answer[2]
    sh = calls[0][1] if len(calls) == 1 else ""
    return all(w in sh for w in ("--entrypoint php ", " -r ", "--log-driver=none")) and "wpcli" not in sh


def _one_reset334(su, sid, typed):
    """One typed reset: (status, success, password sent back, typed in the shell, name in the shell, both on stdin)."""
    code, body, calls = _app_post334(su, sid, "reset", {"user": "Ädmin One", "password": typed}, "APPADMIN_DONE\n")
    sh, stdin = (calls[0][1], calls[0][2]) if calls else ("", "")
    on_stdin = all("val %s %s" % (k, _b64_334(v)) in stdin for k, v in (("ADMIN_PASSWORD", typed), ("ADMIN_USER", "Ädmin One")))
    return code, body.get("success"), body.get("password"), typed in sh, "Ädmin" in sh, on_stdin


def _audit_ok334(rows, typed):
    """Whether one reset left one done audit row naming the administrator, never the password."""
    return len(rows) == 1 and rows[0][1] and "Ädmin One" in rows[0][0] and typed not in rows[0][0]


def _app_list_checks334(su, sites):
    name = "Ädmin One"
    out = "PHP Notice: something\nAPPADMIN=%s\nAPPADMIN=%s\nAPPADMIN=zz\nAPPADMIN=%s\n" % (
        name.encode().hex(), "bob".encode().hex(), name.encode().hex())
    got = {app: _app_post334(su, sid, "users", {}, out) for app, sid in _apps334(sites)}
    check("app admin (list): phpBB, Drupal, MyBB and Simple Machines Forum each list their administrators, every name "
          "whole (hex-coded by the step: any character the app allows), once each, nothing else the container printed",
          all((v[0], v[1].get("users")) == (200, [name, "bob"]) for v in got.values()), repr(got)[:600])
    check("app admin (list's shell): one call each, a one-off container of the site's own image running `php -r`, its "
          "log driver off, no wp-cli", all(map(_list_shell_ok334, got.values())),
          repr({k: (v[2][0][1] if v[2] else "")[:200] for k, v in got.items()}))
    plain = _app_post334(su, sites[""], "users", {}, out)
    check("app admin (list, control): a PHP site with no app the panel knows is refused 409 and no host is asked",
          (plain[0], len(plain[2])) == (409, 0), repr(plain[:2]))


def _app_reset_checks334(su, sites):
    typed = "Typed-Pass-word-334-xyz"
    rows = {app: _one_reset334(su, sid, typed) for app, sid in _apps334(sites)}
    check("app admin (reset): each of the four apps sets the typed password, which is not sent back and is nowhere in "
          "the shell text (the name neither); both reach the step on stdin only",
          all(v == (200, True, "", False, False, True) for v in rows.values()), repr(rows))
    audits = {app: _app_audit334(sid)[-1:] for app, sid in _apps334(sites)}
    named = ("phpBB administrator" in audits["phpbb"][0][0], "Simple Machines Forum" in audits["smf"][0][0])
    check("app admin (audit): one row per reset naming the app and the administrator, never the password",
          all(_audit_ok334(v, typed) for v in audits.values()) and named == (True, True), repr(audits))
    gen = _app_post334(su, sites["mybb"], "reset", {"user": "bob"}, "APPADMIN_DONE\n")
    check("app admin (reset, none typed): a generated 24-character password, shown once", (gen[0], gen[1].get("generated"),
          len(gen[1].get("password") or "")) == (200, True, 24), repr(gen[:2]))


def _app_refusal_checks334(su, sites):
    long_name = "n" * 60
    cases = {"email": ("phpbb", {"user": "bob", "email": "a@example.com"}),
             "drupal 73 bytes": ("drupal", {"user": "bob", "password": "é" * 36 + "x"}),
             "smf name and password over 72": ("smf", {"user": long_name, "password": "p" * 15}),
             "control character": ("mybb", {"user": "bo\nb"})}
    got = {k: _app_post334(su, sites[app], "reset", body, "APPADMIN_DONE\n") for k, (app, body) in cases.items()}
    check("app admin (refused before any host call): an email for an app that is not WordPress, a password past what "
          "the app's bcrypt reads (Drupal's 72 bytes; SMF's with the lower-cased name before it), a name with a control "
          "character", all((v[0], v[1].get("success"), len(v[2])) == (400, False, 0) for v in got.values()),
          repr({k: (v[0], v[1].get("message"), len(v[2])) for k, v in got.items()}))
    short = _app_post334(su, sites["smf"], "reset", {"user": "m" * 50}, "APPADMIN_DONE\n")
    made = short[1].get("password") or ""
    check("app admin (SMF, none typed, a long name): the generated password is cut to fit bcrypt's 72 bytes with the "
          "name, never below 16 characters", short[0] == 200 and 16 <= len(made) <= 22, repr((short[0], len(made))))
    no = _app_post334(su, sites["drupal"], "reset", {"user": "mallory"}, "APPADMIN_NO_SUCH\nSITE_STEP_FAILED\n")
    check("app admin (not an administrator): refused with that reason, no password sent back",
          (no[1].get("success"), "password" in no[1], "not an administrator" in (no[1].get("message") or "")) ==
          (False, False, True), repr(no[:2]))
    quiet = _app_post334(su, sites["phpbb"], "reset", {"user": "bob"}, "PHP Warning: nothing\n")
    check("app admin (no done mark): not reported as done", quiet[1].get("success") is False, repr(quiet[:2]))


def _step_bound334(step):
    """Whether a reset step runs in the site's image and reads exactly the name and the password from its values folder."""
    names = ("ADMIN_USER", "admin_user", "ADMIN_PASSWORD", "admin_password")
    return (sorted(sum(step["values"].items(), ())) == sorted(names) and step["image"] == "site"
            and "/run/panel-values/" in step["argv"][-1])


def _app_step_checks334():
    from panel.services import website_app_admin as _adm334
    from panel.services import website_app_admin_php as _php334
    steps = {app: _adm334.app_reset_step(app) for app in ("phpbb", "drupal", "mybb", "smf")}
    code = {app: st["argv"][-1] for app, st in steps.items()}
    want = {
        "phpbb": ("PASSWORD_ARGON2ID", "'memory_cost' => 65536", "{$p}sessions WHERE session_user_id", "{$p}sessions_keys",
                  "g.group_name = 'ADMINISTRATORS'", "user_type = 3"),
        "drupal": ("setPassword(", "->save()", "delete('sessions')", "'is_admin' => TRUE", "(int) $u->id() === 1"),
        "mybb": ("md5(md5($salt) . md5(", "loginkey = ?", "{$p}sessions WHERE uid", "cancp = 1", "random_int("),
        "smf": ("PASSWORD_BCRYPT", "$low . $v('ADMIN_PASSWORD')", "password_salt = ?", "{$p}log_online",
                "id_group = 1", "bcrypt_hash_cost"),
    }
    missing = {app: [w for w in words if w not in code[app]] for app, words in want.items()}
    check("app admin (the steps): each app's own password scheme and session end, for an administrator only (phpBB "
          "founders and ADMINISTRATORS, Drupal user 1 and is_admin roles, MyBB Admin CP groups, SMF group 1)",
          not any(missing.values()), repr(missing))
    bound = all(_step_bound334(st) for st in steps.values())
    check("app admin (the steps): the name and the password are read from the read-only values folder, in the site's "
          "own image, and every SQL value is bound (no value in a query's text)",
          bound and all("prepare(" in _php334.STEPS[a][1] for a in ("phpbb", "mybb", "smf")), repr(steps)[:300])


def _app_admin_checks334():
    _p9_arm(who="part334")
    trips = len(_P9_TRIPPED)
    su, sites, rid = _app_sites334()
    try:
        _app_list_checks334(su, sites)
        _app_reset_checks334(su, sites)
        _app_refusal_checks334(su, sites)
    finally:
        _app_drop334(su, sites, rid)
    _app_step_checks334()
    check("app admin: nothing reached a host", len(_P9_TRIPPED) == trips, repr(_P9_TRIPPED[trips:]))


_SECTIONS334 += [_app_admin_checks334]


# ════════════════════════════════════════════════════════════════════════════════════════════════
# 16. "Jump to" on Settings and the Websites page
# ════════════════════════════════════════════════════════════════════════════════════════════════
def _jump_links334(html):
    """The "Jump to" list's link targets in page order, and which of them name no element of the page."""
    import re as _re334
    nav = _re334.search(r'<nav class="jump-to" aria-label="[^"]+">(.*?)</nav>', html, _re334.S)
    links = _re334.findall(r'<a href="#([\w-]+)">', nav.group(1)) if nav else []
    return links, [i for i in links if 'id="%s"' % i not in html]


def _jump_pages334():
    _p9_arm(who="part334")
    trips = len(_P9_TRIPPED)
    c = _p9_client(P9_ADMIN)
    got = {}
    for page in ("/settings", "/websites"):
        r = c.get(page)
        got[page] = (r.status_code,) + _jump_links334(r.get_data(as_text=True))
    check("jump to: Settings lists every section, and its Save button, in page order, each link naming an element "
          "of the page", got["/settings"] == (200, ["sec-branding", "sec-localization", "sec-outside", "sec-security",
                                                    "sec-reboots", "set-save", "sec-schedules", "sec-tls", "sec-sftp"],
                                               []), repr(got["/settings"]))
    check("jump to: the Websites page lists the list, Add a customer and the web proxy card's own sections (for a "
          "superadmin), each naming an element of the page, and nothing reached a host",
          got["/websites"] == (200, ["ws-list", "wc-box", "wp-card", "wp-mode-box", "wp-guard-box", "wp-opts-box"], [])
          and len(_P9_TRIPPED) == trips, repr((got["/websites"], _P9_TRIPPED[trips:])))


def _jump_opens_fold334():
    """fold_memory.js's in-page link handler in node: a link into a closed fold opens it and its outer fold."""
    from unit.part01 import _root
    from unit.part47 import _node47
    with open(os.path.join(_root, "panel", "static", "js", "fold_memory.js"), encoding="utf-8") as fh:
        src = fh.read()
    prog = (
        "const handlers = []; const outer = {nodeType: 1, tagName: 'DETAILS', open: false, parentNode: null};\n"
        "const inner = {nodeType: 1, tagName: 'DETAILS', open: false, parentNode: outer};\n"
        "const target = {nodeType: 1, tagName: 'DIV', parentNode: inner};\n"
        "const shut = {nodeType: 1, tagName: 'DETAILS', open: false, parentNode: null};\n"
        "global.document = {nodeType: 9, addEventListener: (t, f) => handlers.push(f), querySelectorAll: () => [],\n"
        "  getElementById: id => ({deep: target, shut: shut})[id] || null};\n"
        "outer.parentNode = global.document;\n"
        "global.window = {location: {hash: ''}, localStorage: {getItem: () => null}, setTimeout: f => f()};\n"
        + src + "\n"
        "const link = href => ({target: {closest: s => s.indexOf('summary') >= 0 ? null : {getAttribute: () => href}}});\n"
        "handlers.forEach(h => h(link('#deep')));\n"
        "const deep = [inner.open, outer.open];\n"
        "handlers.forEach(h => h(link('#nowhere')));\n"
        "console.log(JSON.stringify({deep, shut: shut.open}));\n")
    got = _node47(prog)
    if got is None:
        check("jump to: the fold opener needs node (not installed here)", False, "node missing")
        return
    check("jump to: a link to a section inside folds the viewer closed opens each of them (the jump never lands on a "
          "shut section), and a link to nothing changes nothing", got == {"deep": [True, True], "shut": False}, repr(got))


_SECTIONS334 += [_jump_pages334, _jump_opens_fold334]


# ════════════════════════════════════════════════════════════════════════════════════════════════
# 17. Moving a WordPress site into a folder, out of one, or to another domain
# ════════════════════════════════════════════════════════════════════════════════════════════════
def _wp_rows334():
    """A superadmin, a host, a WordPress site with no address, a phpBB one with none, and a site holding p334.example."""
    from panel.core.config import encrypt_secret as _enc334
    from panel.db.models import RemoteServer as _R334, User as _U334, Website as _W334, WebsiteDomain as _D334
    with _p9.app_context():
        r = _R334(name="p334-wphost", host="127.0.0.1", port=22, username="u", auth_method="key", auth_credential="",
                  is_local=True, public_ip="198.51.100.135")
        su = _U334(username="p334-wpsuper", password_hash=os.urandom(8).hex(), is_superadmin=True, is_active=True)
        _db334.session.add_all([r, su])
        _db334.session.commit()
        ids = {}
        for name, kind, app in (("wp", "wordpress", "wordpress"), ("bb", "php", "phpbb"), ("holder", "static", "")):
            w = _W334(remote_id=r.id, name="p334-move-" + name, kind=kind, state="running",
                      php_version="" if kind == "static" else "8.4", proxy_secret=_enc334("p" * 40),
                      **({"app_recipe": app} if app else {}))
            _db334.session.add(w)
            _db334.session.flush()
            w.account, w.port = "ws%d" % w.id, 20950 + w.id % 40
            ids[name] = w.id
        _db334.session.add(_D334(website_id=ids["holder"], domain="p334move.example.org", path="", is_primary=True))
        _db334.session.commit()
        return su.id, ids, r.id


def _wp_drop334(su, ids, rid):
    from panel.db.models import AuditLog as _A334, RemoteServer as _R334, User as _U334, Website as _W334
    from panel.db.models import WebsiteDomain as _D334
    with _p9.app_context():
        _A334.query.filter(_A334.website_id.in_(list(ids.values()))).delete(synchronize_session=False)
        _D334.query.filter(_D334.website_id.in_(list(ids.values()))).delete(synchronize_session=False)
        for model, keys in ((_W334, ids.values()), (_U334, [su]), (_R334, [rid])):
            for i in keys:
                row = _db334.session.get(model, i)
                if row is not None:
                    _db334.session.delete(row)
        _db334.session.commit()


def _wp_stubs334(calls, fail):
    """The move's host side recorded in `calls`; `fail` names the step that fails ("backup", "dry", "real", "server")."""
    from panel.ops.ssh_manager import websites as _sw334
    from panel.routes import _shared as _shd334, databases_sites as _ds334, websites as _w334
    from panel.routes import websites_backups as _wbk334, websites_domains as _wd334
    from panel.services import website_backup as _wb334
    _p9_patch(_wd334._dns, "check", lambda domain, remote: ("matching", ["198.51.100.135"], []))
    _p9_patch(_wd334._wa, "domain_quota_refusal", lambda site: None)     # six adds on one site within the hour
    _p9_patch(_shd334, "game_account_write_refusal", lambda *a, **k: None)
    _p9_patch(_wbk334, "make_backup", lambda site: (calls.append("backup"), (fail != "backup", "disk full", "bk-1.tar.gz"))[1])
    _p9_patch(_sw334, "wp_home", lambda remote, site, port=3306: (calls.append("home"), (True, "https://old.example"))[1])
    _p9_patch(_sw334, "wp_replace", lambda remote, site, old, new, dry, port=3306: (
        calls.append("%s %s>%s" % ("dry" if dry else "real", old, new)), (fail != ("dry" if dry else "real"), "x"))[1])

    def _install(site, *a):
        calls.append("install")
        return (fail != "server" or calls.count("install") > 1), "x"
    _p9_patch(_w334, "host_install", _install)
    _p9_patch(_wb334, "restore", lambda remote, account, name: (calls.append("restore " + name), (True, ""))[1])
    _p9_patch(_ds334, "restore_after_backup", lambda site: (calls.append("restore-db"), (True, ""))[1])


def _wp_add334(su, sid, form, fail=None):
    """POST .../domains/add for site `sid` with the move stood in for: (status, answer, calls, its addresses after)."""
    _p9_arm(who="part334")     # armed for each request: a _p9_restore_all() before it disarmed the tripwire
    from panel.db.models import WebsiteDomain as _D334
    calls = []
    _wp_stubs334(calls, fail)
    try:
        r = _p9_client(su).post("/websites/%d/domains/add" % sid, json=form, headers={"X-Requested-With": "XMLHttpRequest"})
    finally:
        _p9_restore_all()
    with _p9.app_context():
        rows = [d.address for d in _D334.query.filter_by(website_id=sid)]
        _D334.query.filter_by(website_id=sid).delete()
        _db334.session.commit()
    return r.status_code, (r.get_json(silent=True) or {}), calls, rows


def _wp_move_checks334():
    _p9_arm(who="part334")
    trips = len(_P9_TRIPPED)
    su, ids, rid = _wp_rows334()
    try:
        out = _wp_add334(su, ids["wp"], {"domain": "p334wp.example.org"})
        into = _wp_add334(su, ids["wp"], {"domain": "p334move.example.org", "folder": "blog"})
        cases = {k: _wp_add334(su, ids["wp"], {"domain": "p334wp.example.org"}, fail=k) for k in ("backup", "dry", "real", "server")}
        other = _wp_add334(su, ids["bb"], {"domain": "p334move.example.org", "folder": "forum"})
    finally:
        _wp_drop334(su, ids, rid)
    moved = ["backup", "home", "dry https://old.example>https://p334wp.example.org", "real https://old.example>https://p334wp.example.org",
             "install"]
    check("wordpress move: its first address moves it (out of a folder, to another domain): the site's backup, its "
          "current address, a dry run of the rewrite, the rewrite, then its own server; the address is kept",
          (out[0], out[2], out[3], "now lives at https://p334wp.example.org" in (out[1].get("moved_note") or "")) ==
          (200, moved, ["p334wp.example.org"], True), repr(out)[:600])
    check("wordpress move: ...and into a folder of a domain another of the user's sites holds",
          (into[0], into[2][2:4], into[3]) == (200, ["dry https://old.example>https://p334move.example.org/blog",
                                                     "real https://old.example>https://p334move.example.org/blog"],
                                               ["p334move.example.org/blog"]), repr(into)[:500])
    early = {k: (cases[k][0], cases[k][2], cases[k][3]) for k in ("backup", "dry")}
    check("wordpress move: a backup that fails, or a dry run that fails, changes nothing and the address is not added",
          early == {"backup": (502, ["backup"], []), "dry": (502, moved[:3], [])}, repr(early))
    late = {k: (cases[k][0], cases[k][2][-3:], cases[k][3]) for k in ("real", "server")}
    check("wordpress move: a rewrite that fails, or a server that cannot be set up after it, puts the backup back (its "
          "files, its databases, its server) and the address is not added",
          late == {k: (502, ["restore bk-1.tar.gz", "restore-db", "install"], []) for k in ("real", "server")}, repr(late))
    check("wordpress move: ...while another one-click app is still refused a folder after install (control), and "
          "nothing reached a host", (other[0], other[2], other[3]) == (409, [], []) and len(_P9_TRIPPED) == trips,
          repr((other[:3], _P9_TRIPPED[trips:])))


def _wp_step_checks334():
    from panel.services import website_wp_move as _mv334
    dry, real = (_mv334.replace_step(d)["argv"][-1] for d in (True, False))
    words = ("search-replace", "--all-tables-with-prefix", "--precise", "--skip-columns=guid", "/run/panel-values/OLD_URL")
    check("wordpress move (the steps): the rewrite reads both addresses from the values folder, rewrites every table of "
          "the site's prefix in PHP (serialized values kept whole), never a post's GUID; the dry run changes nothing and "
          "sets no address, the real one sets home and siteurl",
          all(w in dry and w in real for w in words) and "--dry-run" in dry and "--dry-run" not in real
          and "option update home" in real and "option update" not in dry, repr((dry, real)))
    reads = [_mv334.home_of(t) for t in ("x\nWPMOVE_FROM=https://a.example/blog/\n", "WPMOVE_FROM=javascript:x\n",
                                         "WPMOVE_FROM=https://a b\n", "")]
    check("wordpress move (the steps): WordPress's address is read from its mark only, as an http(s) address",
          reads == ["https://a.example/blog", "", "", ""], repr(reads))


_SECTIONS334 += [_wp_move_checks334, _wp_step_checks334]


# ════════════════════════════════════════════════════════════════════════════════════════════════
# 18. Website coverage: the settings forms' refusals, the backups routes' refusals, failures and rollback
# ════════════════════════════════════════════════════════════════════════════════════════════════
def _cov_rows334():
    """A superadmin, a host, a PHP site, an app site and a static site (for the backups routes)."""
    from panel.core.config import encrypt_secret as _enc334
    from panel.db.models import RemoteServer as _R334, User as _U334, Website as _W334
    with _p9.app_context():
        r = _R334(name="p334-covhost", host="127.0.0.1", port=22, username="u", auth_method="key", auth_credential="",
                  is_local=True, public_ip="198.51.100.136")
        su = _U334(username="p334-covsuper", password_hash=os.urandom(8).hex(), is_superadmin=True, is_active=True)
        _db334.session.add_all([r, su])
        _db334.session.commit()
        ids = {}
        for name, kind in (("php", "php"), ("app", "app"), ("bk", "static")):
            w = _W334(remote_id=r.id, name="p334-cov-" + name, kind=kind, state="running",
                      php_version="8.4" if kind == "php" else "", proxy_secret=_enc334("p" * 40))
            _db334.session.add(w)
            _db334.session.flush()
            w.account, w.port = "ws%d" % w.id, 20990 + w.id % 9
            ids[name] = w.id
        _db334.session.commit()
        return su.id, ids, r.id


def _cov_post334(su, path, body, method="post"):
    c = _p9_client(su)
    r = getattr(c, method)(path, **({"json": body} if method == "post" else {}), headers={"X-Requested-With": "XMLHttpRequest"})
    return r.status_code, (r.get_json(silent=True) or {}).get("message", "") if r.is_json else r.get_data()[:40]


def _cov_site334(sid):
    from panel.db.models import Website as _W334
    with _p9.app_context():
        w = _db334.session.get(_W334, sid)
        return w.php_settings or "", w.php_ini_custom or "", w.env_enc or ""


def _php_refusals334(su, sid):
    _p9_arm(who="part334")     # armed for each request: a _p9_restore_all() before it disarmed the tripwire
    from panel.ops.ssh_manager import websites as _sw334
    applied = []
    _p9_patch(_sw334, "php_apply", lambda *a: applied.append(a) or (True, ""))
    before = _cov_site334(sid)
    cases = {
        "memory past the site's": {"settings": {"memory_limit": "99999M"}},
        "time not a number": {"settings": {"max_execution_time": "soon"}},
        "zone not one": {"settings": {"date.timezone": "Mars/Olympus"}},
        "switch not On or Off": {"settings": {"display_errors": "maybe"}},
        "ini with a NUL": {"custom": "short_open_tag=Off\x00"},
        "ini too long": {"custom": "x=1\n" * 400},
    }
    try:
        got = {k: _cov_post334(su, "/websites/%d/php" % sid, body) for k, body in cases.items()}
    finally:
        _p9_restore_all()
    words = {"memory past the site's": "must be a size like 64M", "time not a number": "whole number from 1 to 3600",
             "zone not one": "time zone name", "switch not On or Off": "must be On or Off",
             "ini with a NUL": "must be text", "ini too long": "at most 300 lines"}
    bad = {k: v for k, v in got.items() if v[0] != 400 or words[k] not in v[1]}
    check("website PHP settings (POST /websites/<id>/php): a size past the site's memory, a number that is not one, a "
          "zone that is not one, a switch that is not On/Off, an Advanced php.ini with a NUL or past 300 lines are each "
          "refused 400 with their sentence; nothing is stored and php.ini is not written",
          not bad and _cov_site334(sid) == before and not applied, repr((bad, applied)))


def _env_refusals334(su, sid):
    _p9_arm(who="part334")     # armed for each request: a _p9_restore_all() before it disarmed the tripwire
    from panel.services import website_settings as _wss334
    many = {"V%d" % i: "x" for i in range(_wss334.ENV_MAX_VARS + 1)}
    big = {"BIG%d" % i: "y" * (_wss334.ENV_MAX_VALUE - 10) for i in range(_wss334.ENV_MAX_TOTAL // _wss334.ENV_MAX_VALUE + 2)}
    cases = {"name": ({"env": {"1BAD": "x"}}, "variable name"), "two lines": ({"env": {"GOOD": "a\nb"}}, "one line"),
             "too many": ({"env": many}, "At most %d environment variables" % _wss334.ENV_MAX_VARS),
             "too much": ({"env": big}, "KB in all"), "keep nothing": ({"env": {"NEVER": None}}, "no saved value to keep")}
    before = _cov_site334(sid)
    got = {k: _cov_post334(su, "/websites/%d/app" % sid, body) for k, (body, _w) in cases.items()}
    bad = {k: v for k, v in got.items() if v[0] != 400 or cases[k][1] not in v[1]}
    check("website app environment (POST /websites/<id>/app): a name that is not one, a value over one line, more "
          "variables or bytes than allowed, and keeping a value never saved are refused 400 with their sentence, and "
          "nothing is stored", not bad and _cov_site334(sid) == before, repr(bad)[:800])


def _backup_stubs334(calls, room_why="", listing=True, stat=None):
    from panel.routes import _shared as _shd334, websites_backups as _wbk334
    from panel.ops.ssh_manager import websites as _sw334
    from panel.services import website_backup as _wb334, website_files as _wf334
    _p9_patch(_shd334, "game_account_write_refusal", lambda *a, **k: calls.get("refusal"))
    _p9_patch(_wbk334, "game_account_write_refusal", lambda *a, **k: calls.get("refusal"))
    _p9_patch(_wf334, "room_bytes", lambda remote, site: (1 << 30, room_why))
    _p9_patch(_wbk334, "make_backup", lambda site: (calls.setdefault("log", []).append("backup"),
                                                    (calls.get("backup_ok", True), "disk full", "safety.tar.gz"))[1])
    _p9_patch(_wb334, "listing", lambda remote, account: [] if listing else None)
    _p9_patch(_wb334, "check_archive", lambda remote, account, name: "")
    _p9_patch(_wb334, "restore", lambda remote, account, name: (calls.setdefault("log", []).append("restore"), (True, ""))[1])
    _p9_patch(_wb334, "delete", lambda remote, account, name: (calls.setdefault("log", []).append("delete " + name), (True, ""))[1])
    _p9_patch(_sw334, "stop", lambda remote, site: (calls.setdefault("log", []).append("stop"), (True, ""))[1])
    _p9_patch(_sw334, "start", lambda remote, site: (calls.setdefault("log", []).append("start"), (True, ""))[1])
    _p9_patch(_wbk334._files, "stat_path", lambda remote, account, rel: stat)
    _p9_patch(_wbk334._files, "stream_path", lambda remote, account, rel, limit=None: iter([b"gz"]))


def _backup_route334(su, sid, path, body=None, method="post", **stubs):
    _p9_arm(who="part334")     # armed for each request: a _p9_restore_all() before it disarmed the tripwire
    calls = {k: v for k, v in stubs.items() if k in ("refusal", "backup_ok")}
    _backup_stubs334(calls, **{k: v for k, v in stubs.items() if k not in ("refusal", "backup_ok")})
    try:
        got = _cov_post334(su, "/websites/%d/backups/%s" % (sid, path), body, method)
    finally:
        _p9_restore_all()
    return got[0], got[1], calls.get("log", [])


def _backup_checks334(su, sid):
    name = "backup-20261128-010203.tar.gz"
    create = {"refused": _backup_route334(su, sid, "create", {}, refusal="not a plain account"),
              "no room": _backup_route334(su, sid, "create", {}, room_why="Not enough room for a backup.")}
    check("website backups (create): an account the host has not confirmed, or a disk with no room, is refused (409, "
          "507) before any backup is made", [(v[0], v[2]) for v in create.values()] == [(409, []), (507, [])], repr(create))
    failed = _backup_route334(su, sid, "restore", {"name": name}, backup_ok=False)
    check("website backups (restore): a safety backup that cannot be made restores nothing, and a running site is "
          "started again", (failed[2], failed[0] >= 400) == (["stop", "backup", "start"], True), repr(failed))
    listed = _backup_route334(su, sid, "list", method="get", listing=False)
    bad = {p: _backup_route334(su, sid, p, {"name": "../../etc/passwd"}) for p in ("delete", "restore")}
    gone = _backup_route334(su, sid, "download?name=" + name, method="get", stat=None)
    deleted = _backup_route334(su, sid, "delete", {"name": name})
    check("website backups: a host that does not answer the list is 502; a name that is not a backup's is refused 404 "
          "for delete and restore with nothing run; a download of a backup that is not there is 404; a delete of one "
          "that is runs it (control)",
          (listed[0], [(v[0], v[2]) for v in bad.values()], gone[0], deleted[2]) ==
          (502, [(404, []), (404, [])], 404, ["delete " + name]), repr((listed, bad, gone, deleted)))


def _coverage_checks334():
    _p9_arm(who="part334")
    trips = len(_P9_TRIPPED)
    su, ids, rid = _cov_rows334()
    try:
        _php_refusals334(su, ids["php"])
        _env_refusals334(su, ids["app"])
        _backup_checks334(su, ids["bk"])
    finally:
        _wp_drop334(su, ids, rid)
    check("website coverage: nothing reached a host", len(_P9_TRIPPED) == trips, repr(_P9_TRIPPED[trips:]))


_SECTIONS334 += [_coverage_checks334]


# ════════════════════════════════════════════════════════════════════════════════════════════════
# 19. A domain an operator showed, on a site later given to a customer: still served, and the page agrees
# ════════════════════════════════════════════════════════════════════════════════════════════════
def _owned_rows334():
    """A superadmin, a host, an operator's site given to a customer group, its domain shown by "host" and verified."""
    from panel.core.clock import utcnow as _now334
    from panel.core.config import encrypt_secret as _enc334
    from panel.db.models import Group as _G334, RemoteServer as _R334, User as _U334, Website as _W334
    from panel.db.models import WebsiteDomain as _D334
    with _p9.app_context():
        r = _R334(name="p334-ownhost", host="127.0.0.1", port=22, username="u", auth_method="key", auth_credential="",
                  is_local=True, public_ip="198.51.100.137")
        su = _U334(username="p334-ownsuper", password_hash=os.urandom(8).hex(), is_superadmin=True, is_active=True)
        g = _G334(name="customer-p334own", description="", is_default=False, is_customer=True)
        _db334.session.add_all([r, su, g])
        _db334.session.commit()
        w = _W334(remote_id=r.id, name="p334-own", kind="static", state="running", enabled=True,
                  proxy_secret=_enc334("p" * 40))
        _db334.session.add(w)
        _db334.session.flush()
        w.account, w.port = "ws%d" % w.id, 20997
        w.groups.append(g)
        _db334.session.add(_D334(website_id=w.id, domain="p334own.example.org", path="", is_primary=True,
                                 owner_proof="host", verified_at=_now334()))
        _db334.session.commit()
        return su.id, {"own": w.id}, r.id, g.id


def _own_check334(su, sid, state):
    """Check again the site's domain with DNS answering `state` and no TXT record: (proof, served, proxy applied)."""
    _p9_arm(who="part334")     # armed for each request: a _p9_restore_all() before it disarmed the tripwire
    from panel.db.models import Website as _W334
    from panel.routes import websites as _w334, websites_domains as _wd334
    from panel.services import website_txt as _txt334, websites_proxy as _wpx334
    applied = []
    _p9_patch(_wd334._dns, "check", lambda domain, remote: (state, ["198.51.100.137"], []))
    _p9_patch(_wd334._dns, "refresh_public_ip", lambda *a, **k: None)
    _p9_patch(_txt334, "lookup", lambda name: [])
    _p9_patch(_w334, "reconcile_proxy", lambda remote: (applied.append(1), (True, ""))[1])
    try:
        r = _p9_client(su).post("/websites/%d/domains/check" % sid, json={"domain": "p334own.example.org"},
                                headers={"X-Requested-With": "XMLHttpRequest"})
    finally:
        _p9_restore_all()
    with _p9.app_context():
        w = _db334.session.get(_W334, sid)
        row = w.domains[0]
        return r.status_code, row.owner_proof, row.verified_at is not None, [d.domain for d in _wpx334._served(w)], len(applied)


def _owned_checks334():
    _p9_arm(who="part334")
    trips = len(_P9_TRIPPED)
    su, ids, rid, gid = _owned_rows334()
    try:
        kept = _own_check334(su, ids["own"], "matching")
        moved = _own_check334(su, ids["own"], "cdn")
    finally:
        from panel.db.models import Group as _G334
        _wp_drop334(su, ids, rid)
        with _p9.app_context():
            g = _db334.session.get(_G334, gid)
            if g is not None:
                _db334.session.delete(g)
                _db334.session.commit()
    check("ownership: a domain an operator showed (host), on a site later given to a customer, keeps its proof and is "
          "still served while it answers this host exactly (as domains verified before records do); the page no longer "
          "asks for a record the proxy does not need", kept == (200, "host", True, ["p334own.example.org"], 0), repr(kept))
    check("ownership: ...and when its DNS moves off this host with no record, the check drops its proof AND stops "
          "serving it (verified_at cleared, the proxy applied at once): the page and the proxy agree",
          moved == (200, "", False, [], 1) and len(_P9_TRIPPED) == trips, repr((moved, _P9_TRIPPED[trips:])))


def _served_needs_proof334():
    from types import SimpleNamespace as _SN334
    from panel.services import websites_proxy as _wpx334
    rows = [_SN334(domain="a.example.org", is_primary=True, id=1, verified_at=1, owner_proof=""),
            _SN334(domain="b.example.org", is_primary=False, id=2, verified_at=1, owner_proof="txt")]
    got = [d.domain for d in _wpx334._served(_SN334(domains=rows))]
    check("ownership (the proxy): a domain with a check date but no proof is never served, in every mode",
          got == ["b.example.org"], repr(got))


_SECTIONS334 += [_owned_checks334, _served_needs_proof334]


# ════════════════════════════════════════════════════════════════════════════════════════════════
# 20. Drupal behind the panel's proxy stays on https
# ════════════════════════════════════════════════════════════════════════════════════════════════
def _drupal_https334():
    import json as _json334
    from unit.part01 import _root
    from panel.services import websites_catalog as _wc334, websites_recipes as _wr334
    with open(os.path.join(_root, "panel", "addon_images", "catalog.json"), encoding="utf-8") as fh:
        cat = _json334.load(fh)
    step = [x for x in cat["sites"]["recipes"]["drupal"]["steps"] if x["type"] == "render-config"][0]
    text = _wr334.render_template(step["template"], {"trusted_hosts": "'^p334\\.example\\.org$'"}, "php")
    want = ("$settings['reverse_proxy'] = TRUE;", "$settings['reverse_proxy_addresses'] = [$_SERVER['REMOTE_ADDR'] ?? '127.0.0.1'];",
            "$settings['trusted_host_patterns'] = ['^p334\\.example\\.org$'];")
    check("drupal recipe: settings.php trusts the panel's web proxy (reverse_proxy, the address that connects), so "
          "Drupal reads X-Forwarded-Proto and its redirect after sign-in stays https; the recipe still passes the "
          "catalog's rules", all(w in text for w in want) and not _wc334.sites_problems(cat["sites"]), text)


_SECTIONS334 += [_drupal_https334]


# ════════════════════════════════════════════════════════════════════════════════════════════════
# The run
# ════════════════════════════════════════════════════════════════════════════════════════════════
try:
    for _section334 in _SECTIONS334:
        try:
            _section334()
        except Exception:  # noqa: BLE001 - one section's crash is its failure, and the others still run
            import traceback as _tb334
            check("part334: %s ran to its end" % _section334.__name__, False, _tb334.format_exc()[-1500:])
        finally:
            _p9_restore_all()
finally:
    _p9_restore_all()
    for _cleanup334 in _CLEANUPS334:
        _cleanup334()
