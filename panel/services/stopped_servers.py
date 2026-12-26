"""Game servers a job of the panel stopped, remembered in config.json until they run again.

Two jobs stop a running server, work on it for minutes or hours, and start it again: a scheduled wipe or world reset
(routes/wipe_schedule) and the nightly window's game update with "Back up first" (services/game_updates_run). Kept in
the job's own memory, "I stopped it" was lost when the panel restarted or the host's connection dropped in between:
the server stayed down (LinuxGSM's stop turns its monitor off too), and the next try read it as one that had been
stopped all along. So both jobs hold to one rule:

* mark(gs, job) BEFORE the stop is sent, and nothing is stopped when it cannot be stored;
* clear(gs.id) once the server runs again, or was not stopped after all;
* a mark no job of this process holds is a job that was cut off, or one whose start did not get through:
  recover_pass (every minute) starts that server again (host_reboot.safe_start, which leaves a server alone while
  LinuxGSM runs something on it), and says so in the History. After START_TRIES starts that LinuxGSM ran and that
  failed it stops trying and alerts; the mark stays, so a later wipe does not take the server for one its operator
  had stopped. A host that does not answer is asked again for up to MAX_AGE.

A Start, Stop or Restart a person asks for (server_detail._run_action) drops the mark: from then on it is their
server's state, and nothing starts it behind their back.

job(gs_id) holds a server for a job's whole run. While one is held the panel does not restart itself
(host_reboot.panel_host_busy), at most MAX_HOLD each, so a job that hangs never keeps an update out for good: a
restart then finds the mark, and the server is started again after it.

config.json["stopped_by_job"][str(server id)]: the server's identity (services/wipe_schedule.identity: an id is
handed out again after a delete), `job`, `at`, `who` for the History, and `tries`, `told`, `gave_up`.
"""
import contextlib
import logging
import threading
import time

from panel.core import i18n, runtime_stats
from panel.core.config import config_value, update_config
from panel.core.panel_state import r36j_route_jobs, register_server_state
from panel.services import wipe_schedule as _wipe

_log = logging.getLogger("panel.stopped_servers")

_CFG_KEY = "stopped_by_job"
WIPE, UPDATE = "wipe", "update"
MAX_HOLD = 12 * 3600        # longer than any job's own time limits add up to
MAX_AGE = 7 * 86400         # an older mark (a host gone for days, a config.json put back) starts nothing
START_TRIES = 3
EVERY = 60
_FIRST = 60
RETRY = 300                 # a server whose start failed, or whose host did not answer, is tried again this often
# safe_start's "not now" answers. Asked again at the next pass: after RETRY, the period of LinuxGSM's own monitor in
# cron, a first try that met the monitor would meet it every time and the server would never be started.
_NOT_NOW = (("wait", "inflight"), ("wait", "window"))
_WINDOW_WAIT, _WINDOW_TRIES = 5, 8      # safe_start starts only in part of each minute: asked again within one pass

RESTART_REFUSED = i18n.Sentence("A scheduled wipe or a game update of a game server is running. The panel does not "
                                "restart until it has finished; try again then.")

_lock = threading.Lock()
_held = {}                              # server id -> [monotonic time a job took it, ...]
_next = register_server_state({})       # server id -> monotonic time its next start may be tried


# ── a job's hold ───────────────────────────────────────────────────────────────────────────────
@contextlib.contextmanager
def job(gs_id):
    """Hold server `gs_id` for a job that may stop it, for the whole block."""
    at = time.monotonic()
    with _lock:
        _held.setdefault(gs_id, []).append(at)
    try:
        yield
    finally:
        with _lock:
            _held[gs_id].remove(at)
            if not _held[gs_id]:
                del _held[gs_id]


def held(gs_id):
    """Whether a job of this process holds server `gs_id` now."""
    with _lock:
        return gs_id in _held


def running():
    """Whether any job began less than MAX_HOLD ago: the panel does not restart under it."""
    oldest = time.monotonic() - MAX_HOLD
    with _lock:
        return any(at > oldest for times in _held.values() for at in times)


# ── the mark ───────────────────────────────────────────────────────────────────────────────────
def _all(raw):
    return raw if isinstance(raw, dict) else {}


def _entry(gs_id):
    got = _all(config_value(_CFG_KEY)).get(str(gs_id))
    return got if isinstance(got, dict) else None


def _change(gs_id, build):
    """Store build(the stored entry or None) for `gs_id` in one write; None removes it. Raises as update_config does."""
    def _mut(cfg):
        marks = _all(cfg.get(_CFG_KEY))
        cfg[_CFG_KEY] = marks
        old = marks.get(str(gs_id))
        new = build(old if isinstance(old, dict) else None)
        if new is None:
            marks.pop(str(gs_id), None)
        else:
            marks[str(gs_id)] = new
    update_config(_mut)


def mark(gs, kind, who=""):
    """Remember that a `kind` job is about to stop `gs`, running now. Raises when it cannot be stored: do not stop it."""
    entry = dict(_wipe.identity(gs), job=kind, who=str(who)[:80], at=int(time.time()), tries=0)
    _change(gs.id, lambda _old: entry)
    _next.pop(gs.id, None)


def left(gs):
    """The mark stored for this very server (not an earlier one that had its id), or None."""
    entry = _entry(gs.id)
    return entry if entry is not None and _wipe.same_server(entry, gs) else None


def clear(gs_id):
    """Forget the mark: the server runs again, or was not stopped. Never raises (a mark left over reads as running)."""
    if _entry(gs_id) is None:
        return
    try:
        _change(gs_id, lambda _old: None)
    except Exception:  # noqa: BLE001 - the recovery pass finds the server running and clears it then
        _log.warning("could not clear the stopped mark of server %s", gs_id, exc_info=True)


def told(gs_id):
    """The job's own alert says the server was left stopped: starting it later needs no alert of its own. Never raises."""
    if _entry(gs_id) is None:
        return
    try:
        _change(gs_id, lambda old: dict(old, told=True) if old else None)
    except Exception:  # noqa: BLE001 - one alert too many, at worst
        _log.warning("could not update the stopped mark of server %s", gs_id, exc_info=True)


def person_acts(gs):
    """A person started, stopped or restarted `gs`: nothing starts it for a job any more (unless one runs now)."""
    if not held(gs.id):
        clear(gs.id)


# ── starting a server a job left stopped ───────────────────────────────────────────────────────
def recover_pass(app):
    """Every mark no job of this process holds: its server is started again (each on its own)."""
    marks = _all(config_value(_CFG_KEY))
    if not marks:
        return
    with app.app_context():
        from panel.db.models import db
        for key in list(marks):
            if not str(key).isdecimal() or held(int(key)):
                continue
            try:
                _recover_one(app, int(key))
            except Exception:  # noqa: BLE001 - one server's trouble never keeps the others stopped
                db.session.rollback()
                app.logger.warning("starting server %s again failed", key, exc_info=True)


def _recover_one(app, gs_id):
    from panel.db.models import GameServer, db
    gs = db.session.get(GameServer, gs_id)
    entry = left(gs) if gs is not None else None
    if entry is None:
        clear(gs_id)            # its server is gone, or the id is another server's now
        return
    if entry.get("gave_up") or time.monotonic() < _next.get(gs_id, 0) or _busy(gs):
        return
    if time.time() - float(entry.get("at") or 0) > MAX_AGE:
        _give_up(app, gs, entry, "it could not be started within %d days" % (MAX_AGE // 86400))
        return
    refused = _account_refused(gs)
    if refused is not None:
        if refused:
            _give_up(app, gs, entry, refused)
        return
    with job(gs_id):
        outcome, detail = _start(gs)
    _settle(app, gs, entry, outcome, detail)


def _busy(gs):
    """Whether something else holds `gs` now (a reboot of its host, a backup, any action the panel runs on it)."""
    from panel.routes import _shared
    return bool(_shared._reboot_holds(gs) or _shared._backup_in_progress(gs.id) or _shared.update_running(gs.id)
                or r36j_route_jobs(gs.id))


def _account_refused(gs):
    """None when LinuxGSM may run as the server's account, "" when that could not be asked, else why not."""
    from panel.routes._shared import game_account_write_refusal
    why = game_account_write_refusal(gs.remote, gs.short_name)
    if why is None:
        return None
    return "" if getattr(why, "template", "").startswith("Couldn't check") else str(why)


def _start(gs):
    """host_reboot.safe_start, asked again while its part of the minute is not reached: (outcome, detail)."""
    from panel.services import host_reboot as _hr
    got = "wait", ""
    for _ in range(_WINDOW_TRIES):
        got = _hr.safe_start(gs.remote, gs)
        if got != ("wait", "window"):
            break
        time.sleep(_WINDOW_WAIT)
    return got


def _settle(app, gs, entry, outcome, detail):
    """Record how the start went: running again, not yet, or given up after START_TRIES."""
    if outcome in ("started", "running"):
        clear(gs.id)
        if outcome == "started":
            _started(gs, entry)
        return
    if (outcome, detail) in _NOT_NOW:
        return
    _next[gs.id] = time.monotonic() + RETRY
    if outcome != "failed":
        return
    tries = int(entry.get("tries") or 0) + 1
    if tries >= START_TRIES:
        _give_up(app, gs, entry, detail or "LinuxGSM's start failed")
    else:
        _change(gs.id, lambda old: dict(old, tries=tries) if old else None)


def _started(gs, entry):
    """The server runs again: its History row, its pending wipe put off, an alert when nothing had said it was down."""
    from panel.security.auth import log_action
    from panel.services.monitoring import _mark_expected_offline
    _mark_expected_offline(gs.id, "start")
    log_action(None, "start_server", target=gs.name, actor="the panel", server=gs,
               detail="started again: %s had stopped it and was cut off" % _what(entry))
    if _wipe.get(gs.id) is not None:
        _wipe.patch(gs.id, tried=time.time())       # a stop now would meet a server still booting
    if entry.get("job") == UPDATE and not entry.get("told"):
        _notify("auto_update_failed", "Automatic update interrupted: %s" % gs.name,
                "The automatic game update of %s was cut off after it had stopped the server (the panel restarted, or "
                "the host's connection dropped). The server was started again. See Updates in the panel." % gs.name)


def _give_up(app, gs, entry, why):
    """The server does not start: the mark says so, and so do the History and an alert."""
    from panel.routes import _shared
    from panel.security.auth import log_action
    _change(gs.id, lambda old: dict(old, gave_up=True) if old else None)
    why = str(why).strip()[:250]
    update = entry.get("job") == UPDATE
    log_action(None, "update_left_stopped" if update else "wipe_server", target=gs.name, server=gs, success=False,
               actor=entry.get("who") or "the panel", detail="%s had stopped it: left stopped: %s" % (_what(entry), why))
    text = "%s was stopped by %s and could not be started again: %s" % (gs.name, _what(entry), why)
    if update:
        _notify("auto_update_failed", "Server left stopped: %s" % gs.name, text)
    else:
        _shared._alert_backup(app, gs, "Server left stopped", text)


def _what(entry):
    return "an automatic game update" if entry.get("job") == UPDATE else "a scheduled wipe"


def _notify(kind, title, text):
    from panel.services import notifications
    try:
        notifications.notify(kind, title, text)
    except Exception:  # noqa: BLE001 - an alert channel that failed never stops the pass
        _log.debug("%s alert not sent", kind, exc_info=True)


def loop(app):
    """Run the supervised "stopped-servers" loop: a recover_pass every EVERY seconds. Never raises."""
    runtime_stats.loop_started("stopped-servers", _FIRST)
    time.sleep(_FIRST)
    while True:
        t0 = time.time()
        try:
            recover_pass(app)
            runtime_stats.beat("stopped-servers", EVERY, time.time() - t0)
        except Exception:
            runtime_stats.bump("loopfail", "stopped-servers")
            app.logger.warning("stopped-servers pass failed", exc_info=True)
        time.sleep(EVERY)
