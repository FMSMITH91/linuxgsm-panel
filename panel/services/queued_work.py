"""Work a person queued for later asks again, when it runs, whether that person may still do it.

"Stop / Restart when empty", "Update when empty", an update announced to the players first, and "Reboot when everyone
has left" run minutes, hours or days after the request that was allowed. Meanwhile the account can be deactivated or
deleted, or lose its permission or its access to the server or host. OWASP, Multi-Tenant Security Cheat Sheet,
"Tenant-Aware Asynchronous Work": a permission that can go stale is checked again when the delayed work runs.

The account's id is kept with the queued work (GameServer.pending_by and update_pending_by, the reboot wait's
`user_id`). No id: queued before the panel kept one, or by the panel itself; that work runs as it always did.

Refused work is dropped, not kept waiting: the History says so (an audit row with success False), and so does the
server's console or, for a host, its reboot notice.
"""
from panel.db.models import User, db

DROPPED = "not run: %s asked for it, and that account is no longer active or no longer has the permission"


def _asker(user_id):
    """(the active account or None, how to name it in a record)."""
    user = db.session.get(User, user_id)
    if user is not None:
        db.session.refresh(user)        # its is_active as it is now, not as an earlier read of this pass saw it
    return (user if user is not None and user.is_active else None), (user.username if user is not None
                                                                    else "a deleted account")


def server_refusal(user_id, gs, action):
    """Why `action` ("stop", "restart", "update"), queued on `gs` by `user_id`, is not run now; None when it may run."""
    from panel.security.auth import _perm_for_action, can_access_server, has_permission
    if user_id is None:
        return None
    user, name = _asker(user_id)
    if user is not None and has_permission(user, _perm_for_action(action)) and can_access_server(user, gs.id):
        return None
    return DROPPED % name


def reboot_refusal(user_id, remote):
    """Why the reboot of `remote` that `user_id` queued is not run now (auth.get_host_remote's rule), or None."""
    from panel.security.auth import MANAGE_REMOTES, can_access_remote, has_permission
    if user_id is None:
        return None
    user, name = _asker(user_id)
    local = remote.is_local or remote.auth_method == "local"
    if user is not None and has_permission(user, MANAGE_REMOTES) and can_access_remote(user, remote.id) and (
            user.is_superadmin or not local):
        return None
    return DROPPED % name


def drop_refused_power(app, gs):
    """Whether `gs`'s queued stop or restart was dropped because the person who queued it may not do it any more."""
    if not (gs.stop_pending or gs.restart_pending):
        return False
    action = "stop" if gs.stop_pending else "restart"
    why = server_refusal(gs.pending_by, gs, action)
    if why is None:
        return False
    gs.stop_pending = gs.restart_pending = False
    db.session.commit()
    _said(app, gs, action, why)
    return True


def drop_refused_update(app, gs):
    """drop_refused_power's twin for "Update when empty"."""
    why = server_refusal(gs.update_pending_by, gs, "update") if gs.update_pending else None
    if why is None:
        return False
    gs.update_pending = False
    db.session.commit()
    _said(app, gs, "update", why)
    return True


def _said(app, gs, action, why):
    from panel.routes._shared import _console_push
    from panel.security.auth import log_action
    detail = "queued %s %s" % (action, why)
    log_action(None, "update_skipped" if action == "update" else "%s_server" % action, target=gs.name,
               actor="when empty", server=gs, success=False, detail=detail)
    _console_push(app, gs.id, "[panel] %s" % detail)
