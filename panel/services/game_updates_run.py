"""Running a game's update: Update now (players warned first), Update when empty, and the nightly window's.

Every update goes through the server's own action path (routes/server_detail._run_action): the same holds (an
install, a clean reboot, a wipe), the same console output, audit rows and version refresh as the server page's
Update, and LinuxGSM's own player rules (stoponlyifnoplayers postpones it). Each of these paths runs LinuxGSM as
the game account, so each asks the account's write refusal first (routes/_shared.game_account_write_refusal).

UPDATE NOW with players on: on a game whose console has a chat command (schedule_chains.say_verb: the warning
chain's own table) and where LinuxGSM does not warn them itself (lgsm_players.lgsm_warns), the panel says
WARN_TEXT in the console, waits WARN_SECS, then runs the update. Players are told once.

UPDATE WHEN EMPTY sets the server's update_pending; the due-actions sweep (routes/_shared._settle_queued_action,
every 90 seconds) runs it once the server is read online with no players, or stopped (settle_queued).

THE NIGHTLY WINDOW (services/updates_auto) runs update_game: one server at a time, only with nobody on. With the
server's "Back up first" switch on it stops a running server, backs it up, updates it and starts it again:
LinuxGSM's backup stops and starts a running server itself, and an update straight after would stop one that is
still starting.
"""
import logging
import threading
import time

from panel.core import i18n
from panel.services import queued_work as _queued, stopped_servers as _stopped

_log = logging.getLogger("panel.updates.games")

WARN_SECS = 60
WARN_TEXT = "The server restarts in 1 minute to install a game update."
STEP_TIMEOUT = {"stop": 300, "start": 300, "backup": 3 * 3600, "update": 3 * 3600}
S_WARNED = "Players were warned in the game; the update starts in 1 minute."
S_QUEUED = "Queued: {name} updates its game once no players are on."
S_UNQUEUED = "No longer queued: {name} does not wait to update."
S_STEP_LATE = "{action} did not finish within {n} minutes."


def _sd():
    from panel.routes import server_detail
    return server_detail


def _account_refusal(gs):
    from panel.routes._shared import game_account_write_refusal
    return game_account_write_refusal(gs.remote, gs.short_name)


def _warns_itself(gs):
    """Whether LinuxGSM warns this server's players before its update (its timer), so the panel says nothing."""
    from panel.services import lgsm_players as _lgp
    try:
        return _lgp.lgsm_warns(gs.remote, gs)
    except Exception:  # noqa: BLE001 - unread: the panel warns (players told at least once)
        return False


def update_now(app, gs, user):
    """Update `gs`'s game now for `user`. -> (ok, sentence). Players on are warned first where the panel can.

    One update of a server at a time (routes/_shared.update_claim): one already running or warned about refuses
    this one. An accepted Update now takes the server off Update when empty, so the queue does not run a second
    update once players leave.
    """
    from panel.db.models import row_birth
    from panel.routes._shared import update_busy_sentence, update_claim, update_running
    from panel.services import schedule_chains as _sch
    from panel.services.monitoring import _cached_player_count
    why = _account_refusal(gs)
    if why:
        return False, why
    if update_running(gs.id):
        return False, update_busy_sentence(gs.name, "update")
    verb = _sch.say_verb(gs.game_type)
    players = _cached_player_count(gs.id)
    if verb and isinstance(players, int) and players > 0 and not _warns_itself(gs):
        if not update_claim(gs.id):      # held through the warning; _warn_then_update lets go before it runs
            return False, update_busy_sentence(gs.name, "update")
        _unqueue(gs)
        threading.Thread(target=_warn_then_update, args=(app, gs.id, row_birth(gs), user.id, verb),
                         daemon=True).start()
        return True, i18n.Sentence(S_WARNED)
    ok, said = _sd()._run_action(app, gs, gs.remote, "update", user)
    if ok:
        _unqueue(gs)
    return ok, said


def _unqueue(gs):
    """Take `gs` off Update when empty: an update was just accepted for it."""
    from panel.db.models import db
    if gs.update_pending:
        gs.update_pending = False
        db.session.commit()


def _warn_then_update(app, gs_id, born, user_id, verb):
    """Say WARN_TEXT in the server's console, wait WARN_SECS, then run the update (still the same server)."""
    from panel.db.models import GameServer, User, claim_row, db
    from panel.ops.ssh_manager import send_console_command
    from panel.routes._shared import update_release
    from panel.security.auth import log_action
    try:
        with app.app_context():
            gs, user = claim_row(GameServer, gs_id, born), db.session.get(User, user_id)
            if gs is None or user is None:
                return
            try:
                send_console_command(gs.remote, gs.short_name, "%s %s" % (verb, WARN_TEXT), timeout=10,
                                     selfname=gs.lgsm_name)
            except Exception:  # noqa: BLE001 - a warning that did not go out does not stop the update asked for
                app.logger.debug("update warning not sent", exc_info=True)
            log_action(user, "update_warned", target=gs.name, server=gs, detail="%s; the update starts in %d s"
                       % (WARN_TEXT, WARN_SECS))
            name = gs.name
        time.sleep(WARN_SECS)
    finally:
        update_release(gs_id)       # update_now's hold through the warning; _run_action takes its own
    with app.app_context():
        gs, user = claim_row(GameServer, gs_id, born), db.session.get(User, user_id)
        if gs is None or user is None:
            app.logger.info("update of %s not run: the server is gone", name)
            return
        why = _queued.server_refusal(user_id, gs, "update")     # as it was when asked, before the warning
        if why:
            log_action(user, "update_skipped", target=gs.name, server=gs, success=False, detail="update %s" % why)
            return
        _sd()._run_action(app, gs, gs.remote, "update", user)


def queue_when_empty(gs, user, on):
    """Queue (or un-queue) `gs`'s update for once no players are on. -> (ok, sentence)."""
    from panel.db.models import db
    from panel.routes._shared import update_busy_sentence, update_running
    from panel.security.auth import log_action
    if on:
        why = _account_refusal(gs)
        if why:
            return False, why
        if update_running(gs.id):       # the update running now is the one this would queue
            return False, update_busy_sentence(gs.name, "update")
    gs.update_pending = bool(on)
    gs.update_pending_by = user.id if on else None      # asked again when it runs (services/queued_work)
    db.session.commit()
    log_action(user, "update_when_empty", target=gs.name, server=gs, detail="queued" if on else "no longer queued")
    return True, i18n.Sentence(S_QUEUED if on else S_UNQUEUED, name=gs.name)


def only_update_queued(gs):
    """Whether `gs`'s only queued action is its update (a queued stop or restart is settled first)."""
    return bool(gs.update_pending) and not (gs.restart_pending or gs.stop_pending)


def settle_queued(app, gs, decision):
    """Run `gs`'s queued update when the due-actions sweep read it empty or stopped (`decision` not "pending").

    Called by routes/_shared._settle_queued_action. The update starts through _run_action and the queue clears;
    a hold (a wipe, a backup, any action the panel runs on it, a clean reboot) leaves it queued for the next sweep.
    An account the panel may not run code as is never updated: the queue clears and the history says why.
    """
    from panel.core.panel_state import r36j_route_jobs
    from panel.db.models import db
    from panel.routes._shared import _backup_in_progress, _r39a_wipe_running, uninstall_running, update_running
    from panel.security.auth import log_action
    if decision == "pending":
        return False
    if update_running(gs.id):
        # An update started since it was queued (Update now, the server page's Update): it is the one queued.
        gs.update_pending = False
        db.session.commit()
        return False
    if (_r39a_wipe_running(gs.id) or _backup_in_progress(gs.id) or uninstall_running(gs.id)
            or r36j_route_jobs(gs.id)):
        return False
    if _queued.drop_refused_update(app, gs):
        return False
    why = _account_refusal(gs)
    if why:
        gs.update_pending = False
        db.session.commit()
        log_action(None, "update_skipped", target=gs.name, actor="when empty", server=gs, success=False,
                   detail="queued update not run: %s" % i18n.tr(why))
        return False
    ok, _msg = _sd()._run_action(app, gs, gs.remote, "update", None, origin="when empty")
    if ok:
        gs.update_pending = False
        db.session.commit()
    return ok


# ── the nightly window ─────────────────────────────────────────────────────────────────────────
def _run_wait(app, gs, action, origin):
    """Run `action` through _run_action and wait for its end. -> (ok, detail); ok None: LinuxGSM postponed it."""
    done, got = threading.Event(), {}

    def _on_done(ok, detail):
        got.update(ok=ok, detail=detail)
        done.set()
    ok, msg = _sd()._run_action(app, gs, gs.remote, action, None, origin=origin, on_done=_on_done)
    if not ok:
        return False, str(msg)
    if not done.wait(STEP_TIMEOUT[action]):
        return False, str(i18n.Sentence(S_STEP_LATE, action=action, n=STEP_TIMEOUT[action] // 60))
    return got.get("ok"), got.get("detail") or ""


def _steps(backup, online):
    if not backup:
        return ("update",)
    return (("stop",) if online else ()) + ("backup", "update") + (("start",) if online else ())


def update_game(app, gs, who, backup):
    """The nightly window's update of `gs`'s game, backed up first when `backup`. -> whether it updated.

    A step that fails stops the run; a server it stopped is started again: here, or by services/stopped_servers when
    that start does not get through or the panel restarts meanwhile (its mark is stored before the stop, and nothing
    is stopped when it cannot be; the panel does not restart itself while the run holds the server). The history has each step's rows
    (_run_action's own); a failure also sends the auto_update_failed alert. A server the run stopped and could not
    start again has a History row of its own saying it was left stopped, and why (_left_stopped): the steps' rows
    alone read as a backup and an update that went well.

    Each start is _run_action's start, the dashboard's and the bulk Start's path (its no-op refusal, its holds, its
    audit row); the page's port check is left out, as for every caller with no person to answer its "Start anyway":
    the server ran on that port until this run stopped it.
    """
    from panel.routes._shared import get_server_status
    why = _account_refusal(gs)
    if why:
        _skipped(gs, i18n.tr(why), who)
        return False
    online = bool(backup) and get_server_status(gs.remote, gs) == "online"
    with _stopped.job(gs.id):
        if online:
            try:
                _stopped.mark(gs, _stopped.UPDATE, who)
            except Exception:  # noqa: BLE001 - config.json refused the write: nothing was stopped yet
                _log.warning("update of server %s not run: its mark could not be stored", gs.id, exc_info=True)
                _skipped(gs, "the panel's config.json could not be written", who)
                return False
        for action in _steps(backup, online):
            ok, said = _run_wait(app, gs, action, who)
            if not ok:
                _step_failed(app, gs, who, (action, ok, said), online)
                return False
        if online:
            _stopped.clear(gs.id)       # its last step started it
    return True


def _step_failed(app, gs, who, step, online):
    """After a step of update_game that did not run (`step`: action, ok False or None for postponed, what it said).

    A server the run stopped is started again; one that does not start is left stopped, with its History row.
    """
    action, ok, said = step
    stopped = ""
    if action == "start":
        stopped = _left_stopped(gs, who, said)
    elif online and action in ("backup", "update"):
        stopped = _start_again(app, gs, who)    # it was running before the run stopped it
    if ok is None:
        _skipped(gs, "LinuxGSM postponed its %s: %s" % (action, said), who)
    if ok is False or stopped:
        _alert(gs.name, action, said if ok is False else "LinuxGSM postponed it", stopped)


def _start_again(app, gs, who):
    """Start `gs` again after a failed step of a run that stopped it. -> "" once it started, else why it did not."""
    ok, said = _run_wait(app, gs, "start", who)
    if ok:
        _stopped.clear(gs.id)
    return "" if ok else _left_stopped(gs, who, said)


def _left_stopped(gs, who, said):
    """The History row of a server the window stopped and could not start again. -> its reason.

    Its mark stays, so services/stopped_servers tries the start again; its alert has gone out by then.
    """
    from panel.security.auth import log_action
    why = (str(said or "").strip() or "its start did not answer")[:250]
    log_action(None, "update_left_stopped", target=gs.name, actor=who, server=gs, success=False,
               detail="%s: left stopped: %s" % (who, why))
    _stopped.told(gs.id)
    return why


def _skipped(gs, why, who):
    from panel.security.auth import log_action
    log_action(None, "update_skipped", target=gs.name, actor=who, server=gs,
               detail="%s: game not updated, %s; the next window tries again" % (who, why))


def _alert(name, action, said, stopped=""):
    from panel.services import notifications
    left = " It was left stopped: %s." % stopped[:200] if stopped else ""
    try:
        notifications.notify(
            "auto_update_failed", "Automatic update failed: %s" % name,
            "The automatic game update of %s failed at its %s: %s.%s See Updates in the panel."
            % (name, action, said[:200], left))
    except Exception:  # noqa: BLE001 - an alert channel that failed never stops the window
        _log.debug("auto_update_failed alert not sent", exc_info=True)
