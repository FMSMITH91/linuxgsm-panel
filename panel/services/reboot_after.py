"""What a host reboot (host_reboot) leaves for later: the monitor's view of its servers, and waits a restart dropped.

Kept apart from host_reboot, which is the plan and the job, so that module stays within the size the code-quality
gate allows.
"""
from panel.core.panel_state import _expected_offline, _monitor_state
from panel.db.models import AuditLog, RemoteServer, db
from panel.security.auth import log_action
from panel.services import notifications


def after_plan(gs, d, rollback_, now):
    """Record a row its plan no longer holds as the summary says it is, for the monitor.

    As the summary says, whatever this process saw of it while the plan held it (a panel restart
    mid-plan records the held servers as first seen down): from here on the monitor's own port
    check holds the summary to its word.
    """
    from panel.services import host_reboot as _hr       # it imports this module
    _expected_offline[gs.id] = now + _hr.GRACE_AFTER_CLEAR
    if d.get("restore") == "failed":
        _monitor_state["servers"][gs.id] = False   # the summary said so; no "went offline" too
        # ...and since the summary announced it down, its return is news: "back online" pages.
        _monitor_state["server_unannounced"].pop(gs.id, None)
    elif d.get("result") == "stopped":
        # The summary says it stays stopped: down, and its return is no news. Not left to a sweep:
        # one that never saw it down while the plan held it (no port scan) would page "went offline
        # unexpectedly" when the window set above ends.
        _monitor_state["servers"][gs.id] = False
        _monitor_state["server_unannounced"][gs.id] = True
    else:
        # The summary says it is running again: recorded up, so a port still shut when the window
        # ends pages "went offline unexpectedly", once, and its return "back online". The window
        # (the monitor's 180 s from now) is for a game whose port opens a little after its session
        # does, and a crash inside it still pages when it ends. A rollback counts an Autostart
        # server back once its lock is in place, and LinuxGSM's monitor starts it within 5 min:
        # that one is given NOT_BACK_AFTER first.
        _monitor_state["servers"][gs.id] = True
        _monitor_state["server_unannounced"].pop(gs.id, None)
        if rollback_ and d.get("result") == "autostart":
            _expected_offline[gs.id] += _hr.NOT_BACK_AFTER


_WAIT_ACTIONS = ("reboot_when_empty_arm", "reboot_when_empty_cancel", "reboot_when_empty_fire",
                 "reboot_when_empty_drop", "reboot_when_empty_expire", "remote_reboot")


def announce_dropped_waits(app):
    """Tell the operator about every 'reboot when empty' this restart dropped.

    The wait lives in memory, so a panel restart (an update, a crash) ends it — on purpose: no
    surprise reboot survives a restart. It used to end silently. A host whose newest wait-related
    audit row is an arm had one pending; each gets a notification and a reboot_when_empty_drop row.
    """
    from datetime import timedelta
    from panel.core.clock import utcnow
    from panel.services import host_reboot as _hr       # it imports this module
    hours = _hr.wait_max_hours() or 24 * 7
    with app.test_request_context():
        since = utcnow() - timedelta(hours=hours)
        newest = {}
        for a in (AuditLog.query.filter(AuditLog.action.in_(_WAIT_ACTIONS),
                                        AuditLog.remote_id.isnot(None),
                                        AuditLog.timestamp >= since)
                  .order_by(AuditLog.id).all()):
            newest[a.remote_id] = a
        for rid, a in newest.items():
            if a.action != "reboot_when_empty_arm":
                continue
            remote = db.session.get(RemoteServer, rid)
            if remote is None:
                continue
            log_action(None, "reboot_when_empty_drop", target=remote.name,
                       detail="the panel restarted", actor=a.username or "system", remote=remote)
            notifications.notify("host_reboot", "Reboot wait cancelled",
                                 "The panel restarted, so the pending 'reboot when everyone has "
                                 "left' for %s was cancelled. Ask again from its Power card if you "
                                 "still want it." % _hr._host_label(remote))
