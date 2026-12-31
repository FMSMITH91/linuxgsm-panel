"""Part 41's sections AI-AJ (clean host reboots): review 1008's reboot findings; part41 runs them.

Each runs the real job, restore worker and monitor sweep against the stand-in hosts, as AE-AH do.
"""
import os
import threading as _th41d

from panel.db.models import GameServer as _GS41d, User as _User41d
from unit.part10 import _Over
from unit.reboot41_fixtures import (
    HR, _CLOCK41, _NOTES41, _all41, _app41, _audit41, _core41, _events41, _fresh41, _mon41, _patch, _ps41, _rr41,
    _std_host41, check, db)
from unit.reboot41_a import _WAITER41, _bodies41, _lines41, _pass41, _trace41, _wait_entry41, _wpass41
from unit.reboot41_b import _server_pages41, _sweep41
from unit.reboot41_c import _unread_host41


# ════════════════════════════════════════════════════════════════════════════════════════════════
# AI. What a reboot's edges say: the hold on unplanned servers, the Power card's mark, an unread
#     count in the stop phase, a wait over an earlier plan's rows
# ════════════════════════════════════════════════════════════════════════════════════════════════
def _rbhold_slow_return_checks41():
    """An unreadable server (no plan row) on a host that takes 10 min to come back, then Autostart."""
    r, h, rows = _unread_host41(False)
    HR.request_reboot(r, "now", None, "web")
    h.down = True
    for _i in range(10):                       # 600 s down: past the 480 s the plan's mark held
        _CLOCK41.sleep(60)
        _pass41()
        _sweep41()
    h.reboot_now()
    h.down = False
    for i in range(10):
        _CLOCK41.sleep(60)
        _pass41()
        if i == 3:
            h.run("mcserver", True)           # LinuxGSM's */5 monitor starts it after the boot
        _sweep41()
    check("reboot hold (real sweeps): a server the plan could not read, back on Autostart a few "
          "minutes after a slow host returns, does not page 'went offline unexpectedly' -- its hold "
          "runs from the new boot, not from the plan",
          _server_pages41() == [], repr((_server_pages41(), rows["mc"].id)))


def _rbhold_bare_ok_checks41():
    """The Power card's last outcome after a reboot with no plan rows: ok said, not guessed."""
    r, h, _rows = _unread_host41(False)
    HR.request_reboot(r, "now", None, "web")
    h.reboot_now()
    _CLOCK41.sleep(30)
    _pass41()
    back = dict(HR._last_result.get(r.id) or {})
    _fresh41()
    r, h, _rows = _std_host41()
    for s_ in ("gmodserver", "mcserver", "fctrserver"):
        h.run(s_, False)
    HR.request_reboot(r, "now", None, "web")
    h.down = True
    _CLOCK41.sleep(700)
    _pass41()
    _CLOCK41.sleep(86400)
    _pass41()
    gone = dict(HR._last_result.get(r.id) or {})
    check("Power card mark: a reboot that happened is ok even when its text says an unread server "
          "'did not' get stopped; a host gone a day is not ok",
          _all41(back.get("ok") is True, "did not stop or start" in (back.get("text") or ""),
                 gone.get("ok") is False, "not come back after a day" in (gone.get("text") or "")),
          repr((back, gone)))


def _rbhold_unread_slots_stubs41(seen):
    """Empty for the census; once the stops have begun, fctr's count cannot be read."""
    real_run = _core41.run_as_game_user

    def _run(server, user, action, timeout=30, selfname=None, **kw):
        seen["stopping"] = seen["stopping"] or action == "stop"
        return real_run(server, user, action, timeout=timeout, selfname=selfname, **kw)

    def _slots(gs, allow_console=False, primary=None):
        if gs.short_name == "fctrserver" and seen["stopping"]:
            seen["n"] += 1
            return (None, None, None)
        return (0, 16, None)
    _patch(_core41, "run_as_game_user", _run)
    _patch(_mon41, "_server_slots", _slots)
    _patch(HR, "STOP_WORKERS", 1)


def _rbhold_unread_count_checks41():
    """A player count that cannot be read just before a server's stop, three times over."""
    _fresh41()
    r, _h, _rows = _std_host41()
    seen = {"n": 0, "stopping": False}
    _rbhold_unread_slots_stubs41(seen)
    HR.request_reboot(r, "when_empty", _WAITER41, "web")
    t_arm = _CLOCK41.time()
    _wpass41()
    w = _wait_entry41(r.id) or {}
    for _i in range(2):
        _CLOCK41.sleep(600 + 1)
        seen["stopping"] = False
        _wpass41()
    w3 = _wait_entry41(r.id) or {}
    said = [d for _a, _s, d in _audit41("reboot_when_empty_arm")]
    check("unread count in the stop phase: no reboot, back to waiting with the back-off, but no "
          "bounce counted, the audit row says the count could not be read (not 'a player joined'), "
          "and three of them send no 'Players keep joining' notice",
          _all41(seen["n"] >= 3, "reboot" not in _trace41(), not w.get("bounces"),
                 w.get("not_before", 0) >= t_arm + 600, not w3.get("bounces"),
                 any("a player count could not be read" in (d or "") for d in said),
                 not any("a player joined" in (d or "") for d in said),
                 not _bodies41("Host reboot still waiting")),
          repr((w, w3, said, _NOTES41)))


def _rbhold_wait_over_rows_checks41():
    """A wait whose host still has an earlier plan's rows pending does not fire over them."""
    _fresh41()
    r, _h, rows = _std_host41()
    HR.request_reboot(r, "when_empty", _WAITER41, "web")
    real = HR.plan_rows
    _patch(HR, "plan_rows", lambda rid: [rows["gmod"]] if rid == r.id else real(rid))
    _wpass41()
    held = (HR.job_of(r.id), "reboot" in _trace41(), bool(_wait_entry41(r.id)))
    _patch(HR, "plan_rows", real)
    _wpass41()
    check("wait over an earlier plan's rows: it does not fire while they are pending (request_reboot's "
          "conflict check), and fires once they are gone",
          _all41(held == (None, False, True), "reboot" in _trace41()), repr(held))


# ════════════════════════════════════════════════════════════════════════════════════════════════
# AJ. The census reads every long action on a server, not only the newest registration
# ════════════════════════════════════════════════════════════════════════════════════════════════
def _q_chain41(*runs):
    """An _action_output chain, newest first: each run (action, ended) displaces the next."""
    entry = None
    for action, ended in reversed(runs):
        entry = {"action": action, "path": "/x/.panel-%s.log" % action, "user": "gmodserver",
                 "pos": 0, "prev": entry, "ended": ended}
    return entry


def _q_census_chain_checks41():
    """An update displaced by a validate whose end read is out is still running: not 'nothing'."""
    _fresh41()
    r, h, rows = _std_host41()
    gid = rows["gmod"].id
    seen = {}
    try:
        for label, chain in (("displaced", _q_chain41(("validate", True), ("update", False))),
                             ("both", _q_chain41(("validate", False), ("update", False))),
                             ("ended", _q_chain41(("validate", True), ("update", True)))):
            _ps41._action_output[gid] = chain
            seen[label] = [(b["name"], b["detail"]) for b in HR.host_player_state(r)["blockers"]
                           if b["kind"] == "action"]
        _ps41._action_output[gid] = _q_chain41(("validate", True), ("update", False))
        code, body = HR.request_reboot(r, "now", None, "web")
    finally:
        _ps41._action_output.pop(gid, None)
    check("census: an action displaced under one whose final read is out (head ended, the update "
          "beneath still running) blocks the reboot -- the whole chain is read, not its head",
          seen.get("displaced") == [("gmodserver", "update")], repr(seen))
    check("census: two live actions on one server are one blocker naming both; a chain that has "
          "all ended blocks nothing", _all41(seen.get("both") == [("gmodserver", "validate, update")],
                                             seen.get("ended") == []), repr(seen))
    check("census: Reboot now over that displaced update is refused as blocked, and nothing was "
          "stopped or rebooted",
          _all41(code == 409, body.get("error") == "blocked",
                 not _events41(h, ("stop", "disarm", "reboot"))), repr((code, body)))


# ════════════════════════════════════════════════════════════════════════════════════════════════
# AK. A Stop during the restore, holds a refused write leaves, a reboot never sent, a wait whose
#     asker may not reboot the host any more
# ════════════════════════════════════════════════════════════════════════════════════════════════
def _elsewhere41(fn):
    """Run `fn` as another request does: on its own thread, with its own database session."""
    def _run():
        with _app41.test_request_context():
            fn()
            db.session.remove()
    t = _th41d.Thread(target=_run, daemon=True)
    t.start()
    t.join(60)


def _two_panel_rows41():
    """A host rebooted by the panel whose gmod and mc servers the panel brings back (no Autostart)."""
    _fresh41()
    r, h, rows = _std_host41()
    os.remove(os.path.join(h.state, "crontab", "gmodserver"))      # its Autostart line
    HR.request_reboot(r, "now", None, "web")
    h.reboot_now()
    _CLOCK41.sleep(200)
    return r, h, {k: rows[k].id for k in ("gmod", "mc")}


def _stop_mid_restore_checks41():
    seen = {}
    for pressed in (True, False):
        _r, h, ids = _two_panel_rows41()
        real, order = HR.safe_start, []

        def _start(remote, gs, order=order, ids=ids, pressed=pressed, real=real):
            order.append(gs.id)
            if len(order) == 1 and pressed:
                other = next(i for i in ids.values() if i != gs.id)
                _elsewhere41(lambda: HR.exclude_row(db.session.get(_GS41d, other), None, "stop"))
            return real(remote, gs)
        _patch(HR, "safe_start", _start)
        _pass41()
        _patch(HR, "safe_start", real)
        seen[pressed] = (len(order), len(_lines41(h, "start ")), [_rr41(i) for i in ids.values()],
                         len(_audit41("remote_reboot_restore")))
    check("restore: a server stopped by a person while the one before it was being started leaves the plan: it is "
          "not started, its row stays empty, and the plan still ends with its summary",
          seen[True] == (1, 1, [None, None], 1), repr(seen))
    check("restore (control): with nobody pressing Stop both are started", seen[False] == (2, 2, [None, None], 1),
          repr(seen))


def _refused_write_checks41():
    _fresh41()
    r, h, rows = _std_host41()
    real = db.session

    def _commit():
        if any(isinstance(o, _GS41d) and o.reboot_restore for o in real.dirty):
            real.rollback()
            raise RuntimeError("p41: database is locked")
        return real.commit()
    was = HR.db
    _patch(HR, "db", _Over(was, session=_Over(real, commit=_commit)))
    HR.request_reboot(r, "now", None, "web")
    _patch(HR, "db", was)
    check("a plan the database refused: nothing is stopped, and no server's 'went offline' alert stays held",
          _all41(not _events41(h, ("stop", "reboot")),
                 not [g.id for g in rows.values() if _ps41._expected_offline.get(g.id) == float("inf")]),
          repr((_events41(h), dict(_ps41._expected_offline))))
    r, h = _idle_host41()
    said = HR.log_action

    def _log(actor, action, **k):
        if action == "remote_reboot":
            raise RuntimeError("p41: database is locked")
        return said(actor, action, **k)
    _patch(HR, "log_action", _log)
    HR.request_reboot(r, "now", None, "web")
    _patch(HR, "log_action", said)
    check("a reboot of an idle host whose audit row the database refused: not sent, and the host's 'unreachable' "
          "alert is not left muted", _all41("reboot" not in _trace41(), r.id not in _ps41._reboot_awaiting),
          repr((_trace41(), dict(_ps41._reboot_awaiting))))


def _idle_host41():
    """The standard host with none of its servers running."""
    _fresh41()
    r, h, _rows = _std_host41()
    for s_ in ("gmodserver", "mcserver", "fctrserver"):
        h.run(s_, False)
    return r, h


def _not_sent_checks41():
    seen = {}
    for rc in (1, 0):
        r, h = _idle_host41()
        h.reboot_rc = rc
        HR.request_reboot(r, "now", None, "web")
        seen[rc] = ([ok for _a, ok, _d in _audit41("remote_reboot")], _bodies41("Host reboot", "host_reboot"),
                    (HR._last_result.get(r.id) or {}).get("ok"))
    check("a reboot the host refused, with no server in the plan: the history and a notice say it was not rebooted",
          _all41(seen[1][0] == [True, False], len(seen[1][1]) == 1, "was not rebooted" in "".join(seen[1][1]),
                 seen[1][2] is False), repr(seen))
    check("...(control) one that was sent says no such thing", seen[0] == ([True], [], None), repr(seen))


def _asker_checks41():
    seen = {}
    for active in (False, True):
        r, h = _idle_host41()
        user = _User41d(username="p41ask", password_hash="!", display_name="p41", is_superadmin=True, is_active=True)
        db.session.add(user)
        db.session.commit()
        HR.request_reboot(r, "when_empty", user, "web")
        user.is_active = active
        db.session.commit()
        _wpass41()
        seen[active] = ("reboot" in _events41(h), _wait_entry41(r.id) is None,
                        [ok for _a, ok, _d in _audit41("reboot_when_empty_drop")],
                        "no longer active" in "".join(_bodies41("Host reboot", "host_reboot")))
    check("wait: the account that asked is deactivated before the host empties: not rebooted, the wait dropped, "
          "audited as failed and said in a notice", seen[False] == (False, True, [False], True), repr(seen))
    check("wait (control): for an active account that still may, it fires", seen[True] == (True, True, [], False),
          repr(seen))
