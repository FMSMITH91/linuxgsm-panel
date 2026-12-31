"""Part 356 of the unit suite: a game server's life under the panel's own jobs, and work that was queued for later.

1. A restore whose answer was lost (a dropped connection, a panel restart) starts the server again when it ran before;
   a start that does not get through is tried again by the recovery pass, which alerts when it gives up.
2. That recovery: a server it gave up on, started since outside the panel, is let go of; its own start is seen by an
   uninstall and a restore; a person's Stop while it waits is honoured, and one while a job has the server down is
   refused with the reason.
3. What was queued "when empty", an announced update and "Update everything safe now" run only while the person who
   asked is active and still allowed; a queued stop survives the nightly update of its server.
4. A Rust wipe waits when the server's state cannot be read; saving an unchanged schedule keeps a wipe that is due.
5. A host is not deleted, nor the panel's host rebooted, under such a job; an uninstall whose account is still being
   removed is not called failed.
6. A listening socket's owner is the kernel's word for it, not one inside a cgroup's name.

HOW IT RUNS. On part12's app with its transport tripwire armed, through the routes and the sweeps; part350's host in
memory answers the wipes. The reboot job's own checks are part41's (reboot41_d).
"""
import subprocess as _sp356  # nosec B404 - bash and awk over this part's own text
import time as _time356

from unit.part01 import check, eq
from unit.part12 import (P9_ADMIN, P9_HOST, P9_HOST2, P9_LOCAL, _P9_TRIPPED, _p9, _p9_arm, _p9_client, _p9_delete_server,
                         _p9_json, _p9_new_server, _p9_patch, _p9_patch_sm, _p9_restore_all)
from unit.part350 import _Host350, _pass350, _pend350, _stubs350
from panel.core import config as _cfg356, panel_state as _ps356
from panel.db.models import (AuditLog as _Audit356, GameServer as _GS356, Group as _Group356, RemoteServer as _Rem356,
                             User as _User356, db as _db356, row_birth as _birth356)
from panel.ops.ssh_manager import _core as _core356, portscan as _pscan356
from panel.routes import (_shared as _sh356, game_restore as _gr356, manage_servers as _ms356, server_detail as _sd356,
                          updates as _ru356, wipe_schedule as _wr356)
from panel.security import auth as _auth356
from panel.services import (game_restore as _grs356, game_updates_run as _gur356, host_reboot as _hr356, monitoring as _mon356,
                            reboot_words as _rw356, stopped_servers as _ss356, updates as _u356, updates_auto as _ua356,
                            wipe_schedule as _ws356)

_trips356 = len(_P9_TRIPPED)
_ARCH356 = "p356-2026-12-01-000000.tar.zst"
_UNDO356 = "p356-2026-12-31-000000.tar.zst"


def _marks356(sid):
    return (_cfg356.config_value("stopped_by_job") or {}).get(str(sid))


def _last356(action, sid):
    """(success, detail) of the newest audit row of `action` on server `sid`."""
    with _p9.app_context():
        row = _Audit356.query.filter_by(action=action, game_server_id=sid).order_by(_Audit356.id.desc()).first()
        return (row.success, row.detail or "") if row is not None else (None, "")


def _recover356():
    _ss356._next.clear()
    _ss356.recover_pass(_p9)


# ── 1. a restore whose answer was lost ───────────────────────────────────────────────────────────
def _restoring356(host, got):
    """Stubs for one restore whose unpack loses its connection and whose recovery script answers `got`."""
    _stubs350(host)
    _p9_patch(_grs356, "vet_script", lambda *a, **k: "p356 vet")
    _p9_patch(_grs356, "restore_script", lambda *a, **k: "p356 restore")
    _p9_patch(_grs356, "recover_script", lambda *a, **k: "p356 recover")
    _p9_patch(_grs356, "vet_outcome", lambda out: ("ready", {"up": host.up, "t0": 1790000000, "need": 1, "members": 1}))
    _p9_patch(_grs356, "recover_outcome", lambda out: got)
    _p9_patch(_gr356, "_GRS_SETTLE_EVERY", 0)
    _p9_patch(_gr356, "list_game_backups", lambda *a, **k: [{"name": _UNDO356, "size": 5}, {"name": _ARCH356, "size": 5}])
    _p9_patch_sm("last_backup_made", lambda *a, **k: _UNDO356)

    def _shell(remote, user, sh, **k):
        if sh == "p356 restore":
            raise ConnectionError("Command failed: Socket is closed")
        return "", "", 0
    _p9_patch(_gr356, "shell_as_game_user", _shell)


def _restore356(sid, host, got):
    """One restore through its worker, then a recovery pass. -> (up, up after the pass, ok, message, alerts, mark left)."""
    _restoring356(host, got)
    try:
        with _p9.app_context():
            born = _birth356(_db356.session.get(_GS356, sid))
        _gr356._grs_worker(_p9, sid, born, P9_ADMIN, _ARCH356, [{"name": _ARCH356, "size": 5}])
        first, st = host.up, dict(_gr356._grs_status.get(sid) or {})
        _recover356()
        return first, host.up, st.get("ok"), st.get("msg", ""), host.alerts, bool(_marks356(sid))
    finally:
        _p9_restore_all()
        _gr356._grs_status.pop(sid, None)
        _ss356.clear(sid)
        _mon356._end_offline_window(sid)


def _restores356(sid):
    got = _restore356(sid, _Host350(), "done")
    eq("restore (game_restore's worker): one that completed while its answer was lost starts the server that ran before, "
       "and says so", (got[:3], "started again" in got[3], got[4:]), ((True, True, True), True, ([], False)))
    got = _restore356(sid, _Host350(), "undone")
    eq("restore: ...and one whose switch-over was undone does too", (got[:3], got[5]), ((True, True, False), False))
    got = _restore356(sid, _Host350(start=["unsent"]), "done")
    eq("restore: a start that could not be sent is made again by the recovery pass (stopped_servers.recover_pass)",
       (got[:3], got[5]), ((False, True, True), False))
    got = _restore356(sid, _Host350(up=False), "done")
    eq("restore (control): a server that was stopped before it stays stopped, with no mark",
       (got[:3], got[5]), ((False, False, True), False))
    got = _restore356(sid, _Host350(), ("failed", "/home/p356/aside"))
    eq("restore (control): one whose undo failed leaves the server stopped, and alerts",
       (got[:3], len(got[4]), got[5]), ((False, False, False), 1, False))


def _restart356(sid):
    """A panel restart during the restore: its record, settled by the recovery sweep."""
    for was_up, starts, want in ((True, [], (True, [], None)), (False, [], (False, [], None)),
                                 (True, ["failed"] * 9, (False, ["Server left stopped"], True))):
        host = _Host350(up=False, start=list(starts))
        _restoring356(host, "done")
        try:
            with _p9.app_context():
                gs = _db356.session.get(_GS356, sid)
                run = _gr356._GrsRun(_p9, gs, P9_ADMIN, _ARCH356, [])
                run.up, run.t0 = was_up, 1790000000
                run.record()
            _gr356._grs_recover_pass(_p9)
            for _n in range(4):
                _recover356()
            eq("restore a panel restart cut off (the recovery sweep): a server that %s before it %s" % (
                ("ran" if was_up else "was stopped"), "whose start keeps failing is alerted as left stopped" if starts else
                ("is started again" if was_up else "stays stopped (control)")),
               (host.up, host.alerts, (_marks356(sid) or {}).get("gave_up")), want)
        finally:
            _p9_restore_all()
            _gr356._grs_status.pop(sid, None)
            _gr356._grs_held_put(sid, None)
            _ss356.clear(sid)
            _mon356._end_offline_window(sid)


# ── 2. the recovery pass, and a person beside it ─────────────────────────────────────────────────
def _marked356(sid, **fields):
    with _p9.app_context():
        _ss356.mark(_db356.session.get(_GS356, sid), _ss356.UPDATE, "p356")
    if fields:
        _ss356._change(sid, lambda old: dict(old, **fields))


def _let_go356(sid):
    old = _time356.time() - 8 * 86400
    seen = {}
    for name, up, fields in (("gave up, running", True, {"gave_up": True}), ("gave up, stopped", False, {"gave_up": True}),
                             ("8 days old, running", True, {"at": old}), ("8 days old, stopped", False, {"at": old})):
        host = _Host350(up=up)
        _stubs350(host)
        try:
            _marked356(sid, **fields)
            _recover356()
            seen[name] = bool(_marks356(sid)), len(host.alerts), host.log
        finally:
            _p9_restore_all()
            _ss356.clear(sid)
    eq("recovery (stopped_servers.recover_pass): a server it gave up on, or whose mark is a week old, that runs again is let "
       "go of without an alert; one still stopped keeps its mark (control)", seen,
       {"gave up, running": (False, 0, []), "gave up, stopped": (True, 0, []),
        "8 days old, running": (False, 0, []), "8 days old, stopped": (True, 1, [])})


def _seen_start356(sid):
    host, seen = _Host350(up=False), {}
    _stubs350(host)

    def _start(remote, gs):
        seen["uninstall"] = _ms356._uninstall_other_work(sid, "p356") is not None
        seen["restore"] = _gr356._grs_other_work(gs) is not None
        seen["jobs"] = _ps356.r36j_route_jobs(sid)
        return host.safe_start(remote, gs)
    _p9_patch(_hr356, "safe_start", _start)
    try:
        _marked356(sid)
        _recover356()
        eq("recovery: while its start runs an uninstall and a restore of the server see it and wait; nothing is held after",
           (seen, host.up, _ps356.r36j_route_jobs(sid)), ({"uninstall": True, "restore": True, "jobs": ["action"]}, True, []))
    finally:
        _p9_restore_all()
        _ss356.clear(sid)


def _stop356(sid):
    return _p9_json(_p9_client(P9_ADMIN).post("/api/server/%d/action" % sid, json={"action": "stop"}))


def _persons356(sid):
    real = _sd356._run_action
    host, tries, said = _Host350(up=False), [], {}
    _stubs350(host)
    _p9_patch(_sd356, "_run_action", real)
    _p9_patch(_sd356, "_pck_power_refusal", lambda *a, **k: "p356: it is already stopped")
    _p9_patch(_hr356, "safe_start", lambda remote, gs: tries.append(1) or ("wait", "window"))
    _p9_patch(_ss356, "_WINDOW_WAIT", 0)

    class _Clock356:
        time, monotonic = staticmethod(_time356.time), staticmethod(_time356.monotonic)

        @staticmethod
        def sleep(_s):
            said["waiting"] = _stop356(sid).get("message")
    _p9_patch(_ss356, "time", _Clock356)
    try:
        _marked356(sid)
        _recover356()
        eq("a person's Stop (POST /api/server/<id>/action) while the recovery waits for its part of the minute: the start is "
           "not sent, and the mark is gone", (len(tries), said, _marks356(sid)),
           (1, {"waiting": "p356: it is already stopped"}, None))
        _marked356(sid)
        with _ss356._lock:
            _ss356._held[sid] = [(_time356.monotonic(), -1)]        # a job on another thread
        try:
            refused = _stop356(sid)
        finally:
            with _ss356._lock:
                _ss356._held.clear()
        eq("a person's Stop while a job has the server down: refused, saying that it is started again; the mark stays",
           (refused.get("success"), "starts it again afterwards" in refused.get("message", ""), bool(_marks356(sid))),
           (False, True, True))
        with _p9.app_context():
            gs = _db356.session.get(_GS356, sid)
            with _ss356.job(sid):
                eq("...(control) the job's own stop, from the thread that holds the server, is not", _ss356.stop_refusal(gs), None)
    finally:
        _p9_restore_all()
        _ss356.clear(sid)


# ── 3. queued work asks again ────────────────────────────────────────────────────────────────────
def _account356(perms, host):
    """A new account with `perms` on `host`: (user id, group id)."""
    with _p9.app_context():
        grp = _Group356(name="p356grp", description="", is_default=False)
        grp.set_permissions(perms)
        grp.servers.append(_db356.session.get(_Rem356, host))
        user = _User356(username="p356user", password_hash=_auth356.hash_password("p356-Long-Passphrase"),
                        display_name="p356", is_superadmin=False, is_active=True)
        user.groups.append(grp)
        _db356.session.add_all([grp, user])
        _db356.session.commit()
        return user.id, grp.id


def _change356(uid, gid, how):
    """Take the account's right away: `how` is "active", "permission" or "access" (None: nothing)."""
    with _p9.app_context():
        user, grp = _db356.session.get(_User356, uid), _db356.session.get(_Group356, gid)
        user.is_active = how != "active"
        grp.set_permissions([_auth356.VIEW_CONSOLE] if how == "permission" else _PERMS356)
        grp.servers = [_db356.session.get(_Rem356, P9_HOST2 if how == "access" else P9_HOST)]
        _db356.session.commit()


_PERMS356 = [_auth356.VIEW_CONSOLE, _auth356.STOP_SERVER, _auth356.RESTART_SERVER, _auth356.UPDATE_SERVER]


def _queue356(sid, uid, gid, what, how):
    """Queue `what` as the account, take its right away, let the sweep find the server empty. -> (ran, still queued, audit)."""
    _change356(uid, gid, None)
    url, body = {"stop": ("/api/server/%d/stop-when-empty" % sid, {}), "restart": ("/api/server/%d/restart-when-empty" % sid, {}),
                 "update": ("/api/updates/game/%d" % sid, {"when": "empty"})}[what]
    ran = []
    _p9_arm(who="part356")
    _p9_patch(_sh356, "game_account_write_refusal", lambda *a, **k: None)
    _p9_patch(_sh356, "get_server_status", lambda *a, **k: "online")
    _p9_patch(_sh356, "sm_player_count", lambda *a, **k: 0)
    _p9_patch(_sh356, "_run_queued_action", lambda app, gs: ran.append("stop" if gs.stop_pending else "restart"))
    _p9_patch(_sd356, "_run_action", lambda app, gs, remote, action, *a, **k: ran.append(action) or (True, ""))
    try:
        code = _p9_client(uid).post(url, json=body).status_code
        _change356(uid, gid, how)
        _sh356._run_due_restarts(_p9)
        with _p9.app_context():
            gs = _db356.session.get(_GS356, sid)
            left = gs.stop_pending or gs.restart_pending or gs.update_pending
            gs.stop_pending = gs.restart_pending = gs.update_pending = False
            _db356.session.commit()
        ok, detail = _last356("update_skipped" if what == "update" else "%s_server" % what, sid)
        return code, ran, bool(left), (ok, "p356user asked for it" in detail)
    finally:
        _p9_restore_all()


def _queued356(sid, uid, gid):
    for what in ("stop", "restart", "update"):
        eq("queued %s when empty (_run_due_restarts): not run, taken off the queue and audited as failed once the account "
           "that asked is deactivated, has lost the permission, or has lost the server" % what,
           {how: _queue356(sid, uid, gid, what, how) for how in ("active", "permission", "access")},
           dict.fromkeys(("active", "permission", "access"), (200, [], False, (False, True))))
        eq("queued %s when empty (control): run for an account that still may" % what,
           _queue356(sid, uid, gid, what, None)[:2], (200, [what]))


def _announced356(sid, uid, gid):
    """Update now on a server with players: announced, and the account deactivated before it starts."""
    ran = []
    for how in ("active", None):
        _change356(uid, gid, None)
        _p9_arm(who="part356")
        _p9_patch_sm("send_console_command", lambda *a, how=how, **k: _change356(uid, gid, how) or ("", "", 0))
        _p9_patch(_gur356, "WARN_SECS", 0)
        _p9_patch(_sd356, "_run_action", lambda app, gs, remote, action, *a, how=how, **k: ran.append(how) or (True, ""))
        try:
            with _p9.app_context():
                born = _birth356(_db356.session.get(_GS356, sid))
            _gur356._warn_then_update(_p9, sid, born, uid, "say")
        finally:
            _p9_restore_all()
    eq("an update announced to the players (_warn_then_update): not run for an account deactivated meanwhile; run for one that "
       "is still active (control)", ran, [None])


def _safe356(sid, other):
    """Update everything safe now over two servers' add-ons, something changing after the first."""
    refs = ["addon:%d:b3" % sid, "addon:%d:b3" % other]
    with _p9.app_context():
        boss = _User356(username="p356boss", password_hash=str(), display_name="p356", is_superadmin=True, is_active=True)
        _db356.session.add(boss)
        _db356.session.commit()
        uid = boss.id
    seen = {}
    try:
        for how in ("nothing", "players", "deactivated"):      # the last one leaves the account so
            ran, players = [], {}

            def _one(app, user, ref, how=how, box=(ran, players)):
                box[0].append(ref)
                if how == "deactivated":
                    user.is_active = False
                    _db356.session.commit()
                box[1][other] = 3 if how == "players" else 0
            _p9_arm(who="part356")
            _p9_patch(_mon356, "_cached_player_count", lambda s, players=players: players.get(s, 0))
            _p9_patch(_ru356, "_run_one", _one)
            with _u356._SEEN_LOCK:
                for s in (sid, other):
                    _u356._ADDONS_SEEN[s] = {"at": 0, "rows": {"b3": {"reason": "image", "version": "1", "new": "2"}}}
            _ru356._run_safe(_p9, uid, refs)
            seen[how] = ran, _last356("update_skipped", other)[0] if how != "nothing" else None
            _p9_restore_all()
        eq("Update everything safe now (updates._run_safe): each item asks again at its turn: skipped and audited once the "
           "account is deactivated or players joined that server; all run when nothing changed (control)", seen,
           {"nothing": (refs, None), "deactivated": (refs[:1], False), "players": (refs[:1], False)})
    finally:
        _p9_restore_all()
        with _u356._SEEN_LOCK:
            for s in (sid, other):
                _u356._ADDONS_SEEN.pop(s, None)
        with _p9.app_context():
            _db356.session.delete(_db356.session.get(_User356, uid))
            _db356.session.commit()


def _kept_stop356(sid):
    """A queued stop, and the nightly update that would start the server again."""
    _stubs350(_Host350(up=False))
    _p9_patch(_mon356, "_cached_player_count", lambda s: 0)
    try:
        with _p9.app_context():
            gs = _db356.session.get(_GS356, sid)
            free = _ua356.game_busy(gs)
            gs.stop_pending = True
            _db356.session.commit()
            busy = _ua356.game_busy(gs)
            with _ss356.job(sid):
                _sd356._after_power_action(_p9, gs, gs.remote, gs.short_name, "stop", 0)
                _sh356._settle_queued_action(_p9, gs)
                kept = gs.stop_pending
            _sh356._settle_queued_action(_p9, gs)
            eq("nightly update (updates_auto.game_busy): waits while a stop is queued; one queued during it outlives the run's own "
               "stop and a sweep that reads the server down; with no run, a stopped server clears it (control)",
               (free, "queued" in busy, kept, gs.stop_pending), ("", True, True, False))
    finally:
        _p9_restore_all()
        _mon356._end_offline_window(sid)


# ── 4. scheduled wipes ───────────────────────────────────────────────────────────────────────────
def _unread_wipe356(sid):
    host = _Host350()
    _pend350(sid, "full")
    _stubs350(host)
    _p9_patch(_hr356, "probe_server", lambda remote, gs: {"session": None})
    try:
        _pass350(lambda: _wr356.sweep(_p9))
        entry = _ws356.get(sid) or {}
        waited = "full-wipe" in host.log, bool(entry.get("pending_since")), entry.get("wait"), entry.get("sent")
        _ws356.patch(sid, tried=0)
        _p9_patch(_hr356, "probe_server", lambda remote, gs: {"session": 1 if host.up else 0})
        _pass350(lambda: _wr356.sweep(_p9))
        eq("Rust wipe (wipe_schedule.sweep): waits while whether the server runs cannot be read, and runs once it can",
           (waited, host.log.count("full-wipe"), host.up),
           ((False, True, "whether the server is running could not be read", None), 1, True))
    finally:
        _p9_restore_all()
        _ws356.put(sid, None)
        _ss356.clear(sid)
        _mon356._end_offline_window(sid)


def _resaved356(sid):
    _p9_arm(who="part356")
    client, url, got = _p9_client(P9_ADMIN), "/api/server/%d/wipe-schedule" % sid, {}
    body = {"enabled": True, "kind": "full", "preset": "custom", "cron": "0 3 * * *", "at": "", "tz": "UTC", "wait_empty": True}
    try:
        for name, change in (("same", {"wait_empty": False}), ("other time", {"cron": "0 4 * * *"})):
            client.post(url, json=body)
            _ws356.patch(sid, anchor=_time356.time() - 2 * 86400)     # due, and no sweep has reached it yet
            due = bool(_ws356.due(_ws356.get(sid))[0])
            code = client.post(url, json=dict(body, **change)).status_code
            got[name] = due, code, bool(_ws356.due(_ws356.get(sid))[0])
        eq("wipe schedule (POST wipe-schedule): saved again unchanged but for \"wait until empty\", a wipe already due stays due; "
           "a changed time starts afresh (control)", got, {"same": (True, 200, True), "other time": (True, 200, False)})
    finally:
        _p9_restore_all()
        _ws356.put(sid, None)


# ── 5. deleting a host, rebooting the panel's, a slow uninstall ──────────────────────────────────
def _hosts356(sid):
    _p9_arm(who="part356")
    client = _p9_client(P9_ADMIN)
    _p9_patch_sm("run_privileged", lambda *a, **k: ("", "", 1))
    try:
        ask = {"json": dict.fromkeys(("password",), "no such"), "headers": {"X-Requested-With": "XMLHttpRequest"}}
        with _ps356.r36j_route_job(sid, "wipe"):
            r = client.post("/remotes/%d/delete" % P9_HOST, **ask)
        said = _p9_json(r).get("message", "")
        free = client.post("/remotes/%d/delete" % P9_HOST, **ask)
        eq("delete a host (POST /remotes/<id>/delete): 409 naming the work while a wipe runs on one of its servers; without, it "
           "goes on to the password (control)",
           (r.status_code, "a scheduled wipe of p356-rust" in said, free.status_code, _p9_json(free).get("message")),
           (409, True, 403, "Incorrect password."))
        with _p9.app_context():
            local = _db356.session.get(_Rem356, P9_LOCAL)
            idle = [b["kind"] for b in _hr356._host_blockers(local)]
            with _ss356.job(sid):
                busy = _hr356._host_blockers(local)
        eq("reboot of the panel's own host (the census's blockers): refused while a wipe or an update has any server; not "
           "without one (control)", ("stopped_job" in idle, [b["kind"] for b in busy], str(_rw356.blocked_sentence(busy))),
           (False, idle + ["stopped_job"], "Not now: a wipe, reset or update of a game server is running, and a reboot would cut "
                                           "it off."))
    finally:
        _p9_restore_all()


def _uninstall356():
    got = {}
    for name, rc in (("no answer", -1), ("refused", 1), ("removed", 0)):
        sid = _p9_new_server(P9_HOST, "p356gone", "mc", 27163, name="p356-gone")
        waits = []

        def _priv(remote, verb, args, timeout=0, rc=rc, box=(waits,), **k):
            if verb == "user-delete-force":
                box[0].append(timeout)
                return "", "", rc
            return "", "", 0
        _p9_arm(who="part356")
        _p9_patch(_ms356, "privileged_accounts", lambda *a, **k: {})
        _p9_patch(_ms356, "_stop_game_processes", lambda *a, **k: None)
        _p9_patch(_ms356, "_close_game_firewall", lambda *a, **k: ([], False))
        _p9_patch_sm("run_privileged", _priv)
        try:
            resp = _p9_client(P9_ADMIN).post("/servers/%d/delete" % sid, headers={"X-Requested-With": "XMLHttpRequest"})
            with _p9.app_context():
                got[name] = (resp.status_code, "Uninstall it again" in (_p9_json(resp).get("message") or ""),
                             waits == [900], _db356.session.get(_GS356, sid) is not None)
        finally:
            _p9_restore_all()
            _p9_delete_server(sid)
    eq("uninstall (POST /servers/<id>/delete): the account's removal is given 15 minutes; no answer by then is \"not "
       "finished yet\", the row kept; a refusal and a removal are answered as before (control)", got,
       {"no answer": (409, True, True, True), "refused": (502, False, True, True), "removed": (200, False, True, False)})


# ── 6. a socket's owner ──────────────────────────────────────────────────────────────────────────
def _awk356(cmd, line):
    """`cmd`'s awk over one line of `ss -e` output."""
    prog = cmd[cmd.index("awk "):]
    return _sp356.run(["bash", "-c", prog], input=line, capture_output=True, text=True, timeout=20,  # nosec B603 B607
                      check=False).stdout.split()


def _owners356():
    row = "udp UNCONN 0 0 0.0.0.0:27015 0.0.0.0:* uid:64001 ino:5 sk:1 cgroup:/user.slice/x%s <->\n"
    fake, plain = row % " uid:64002", row % ""
    own = "awk -v u=%s '" + _core356._OWN_PORT_AWK + "'"
    asks = {"the port scan (portscan._SCAN_AWK)": lambda ln: _awk356("awk " + _pscan356._SCAN_AWK, ln),
            "the host sample (_core._HOST_SS)": lambda ln: _awk356(_core356._HOST_SS, ln),
            "a server's own ports (_core._OWN_PORT_AWK)": lambda ln: [_awk356(own % u, ln) for u in ("64001", "64002")]}
    want = {"the port scan (portscan._SCAN_AWK)": ["0.0.0.0:27015", "udp", "64001"],
            "the host sample (_core._HOST_SS)": ["PORT", "27015", "udp", "64001", "PORTS", "1"],
            "a server's own ports (_core._OWN_PORT_AWK)": [["PORT", "1"], ["PORT", "0"]]}
    for name, ask in asks.items():
        eq("a socket's owner in %s: the first uid: word, also when its cgroup's name holds another" % name,
           (ask(fake), ask(plain)), (want[name], want[name]))


def _all356():
    mc = _p9_new_server(P9_HOST, "p356mc", "mc", 27160, name="p356-mc")
    rust = _p9_new_server(P9_HOST, "p356rust", "rust", 27161, name="p356-rust")
    gmod = _p9_new_server(P9_HOST, "p356gmod", "gmod", 27162, name="p356-gmod", status="online")
    uid, gid = _account356(_PERMS356, P9_HOST)
    try:
        _restores356(mc)
        _restart356(mc)
        _let_go356(mc)
        _seen_start356(mc)
        _persons356(mc)
        _queued356(gmod, uid, gid)
        _announced356(gmod, uid, gid)
        _safe356(gmod, mc)
        _kept_stop356(mc)
        _unread_wipe356(rust)
        _resaved356(rust)
        _hosts356(rust)
        _uninstall356()
        _owners356()
    finally:
        _p9_restore_all()
        for sid in (mc, rust, gmod):
            _p9_delete_server(sid)
        with _p9.app_context():
            for model, rid in ((_User356, uid), (_Group356, gid)):
                _db356.session.delete(_db356.session.get(model, rid))
            _db356.session.commit()


_all356()
check("part 356: nothing it drove reached a real transport (part12's tripwire, armed)", _P9_TRIPPED[_trips356:] == [],
      repr(_P9_TRIPPED[_trips356:][:6]))
