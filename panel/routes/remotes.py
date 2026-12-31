"""Adding, editing and removing the hosts the panel manages.

Moved out of register_routes() verbatim — see panel/routes/__init__.py for why.
"""
from flask import (flash, jsonify, redirect, render_template, request, url_for)
from flask_login import (current_user, login_required)
from panel.core.clock import (utcnow)
from panel.core.config import (decrypt_secret, encrypt_secret, update_config)
from panel.db.models import (GameServer, RemoteServer, db)
from panel.ops import (tailscale_integration as ts)
from panel.ops.tailscale_integration import control_url as _ts_control_url
from panel.ops.ssh_manager import (close_connection, ssh_test_connection)
from panel.security.auth import (MANAGE_REMOTES, accessible_remote_ids, can_access_remote,
    get_host_remote, get_remote, log_action, permission_required)
from panel.security.account_guard import step_up_required
from panel.core import i18n
from panel.core.http import (_form_err, _form_ok, _json_body, _wants_json)
from panel.core.validation import (EDITABLE_AUTH_METHODS, HOST_RE, canonical_host, LINUX_USER_RE, MAX_PORT,
    MIN_PORT, SAFE_LABEL_RE, _port_or, host_key_fingerprint_arg, host_key_sha256, ip_address_or_none,
    key_text_problem)
from panel.core.panel_state import (forget_rows)
from app import (_apply_whitelist_to_remotes, _security_whitelist)
from panel.routes import databases as _dbr
from panel.routes._shared import (REAUTH_BLOCKED_MSG, _begin_bootstrap, reauth_password)
from contextlib import contextmanager
import ipaddress
import logging
import re
import socket
import threading

_log = logging.getLogger("panel.routes.remotes")


def _forget_deleted_remote_state(remote_id, game_server_ids):
    """Drop the in-memory job entries for a host and the game servers that went with it.

    The panel_state registry already covers these — but it is swept by the monitor, so it clears
    them on the NEXT pass rather than now. Demonstrated end to end: delete a host whose server had
    a failed install, add a new server that takes the freed row id, and /install-status answers
    with the DELETED server's failure ("SteamCMD could not log in") until the sweep catches up.

    An after_delete listener is not an option here and that is worth writing down: delete_remote
    removes this host's game servers with a BULK query, which bypasses the ORM entirely, so no
    per-row event ever fires for them. That is the same reason _forget_deleted_rows is driven off
    the live id sets instead of the delete routes. So the route clears what it knows it just
    deleted, and the sweep stays the backstop for everything that does not come through here.

    EVERY registered map, not only the two job registries it used to name: a host's cached update
    list and its servers' console backlogs are keyed the same way, and were served to whoever could
    see the next host or server to take the id (the INSERT forgets them too; see models.py).
    """
    forget_rows(remote_ids=(remote_id,), server_ids=tuple(game_server_ids))


def _forget_deleted_remote_config(remote_id, game_server_ids):
    """Drop everything a deleted host left in config.json.

    That is its auto-block opt-in, and a backup schedule for each game server that went with it.

    These are the PERSISTED half of the same problem panel_state solves for in-memory maps: a
    deleted row's id can be handed straight to the next INSERT (a table panel/db/id_sequence.py
    could not rebuild), and unlike a cache these survive a
    restart. uninstall_server already calls remove_game_schedule for exactly this reason ("can't
    be inherited if SQLite later reuses the row id") — but deleting a HOST bulk-deletes its game
    servers without that route ever running, so their schedules were left behind.

    `autoblock_hosts` is the one that matters most. It is a list of remote ids, and the hourly
    sweep looks each one up: once the id is live again it resolves to the NEW host and starts
    adding `ufw deny` rules to a machine whose operator never turned auto-blocking on.

    Best-effort and never fatal: the rows are already gone, and a config write that fails must not
    turn a completed delete into an error.
    """
    try:
        def _mut(cfg):
            hosts = [h for h in (cfg.get("autoblock_hosts") or []) if h != remote_id]
            if hosts != (cfg.get("autoblock_hosts") or []):
                cfg["autoblock_hosts"] = hosts
            sched = cfg.get("game_schedules")
            if isinstance(sched, dict):
                for gid in game_server_ids:
                    sched.pop(str(gid), None)
        update_config(_mut)
    except Exception:
        _log.debug("could not clear config state for deleted remote %s", remote_id, exc_info=True)


def _forget_deleted_from_ui_prefs(remote_id, game_server_ids):
    """Drop a deleted host/server from every user's saved layout.

    ui_prefs stores host_order (a list of remote ids) and server_order ({remote_id: [server id]}),
    and nothing cleared them — so when SQLite handed a deleted row's id to the next new row (as it did
    before panel/db/id_sequence.py, and still can on a table that could not be rebuilt) a brand-new
    host or server silently inherited the deleted one's saved position in every user's dashboard, for every user
    who had ever reordered. _apply_user_order degrades gracefully, so the effect is ordering only;
    it is the same class as the other three things cleared beside it here and it belongs with them.
    """
    from panel.db.models import User
    gone = set(game_server_ids or ())
    try:
        for u in User.query.all():
            prefs = u.get_ui_prefs() or {}
            hosts = _host_order_without(prefs, remote_id)
            servers = _server_order_without(prefs, remote_id, gone)
            if hosts is not None:
                u.set_ui_pref("host_order", hosts)
            if servers is not None:
                u.set_ui_pref("server_order", servers)
        db.session.commit()
    except Exception:
        db.session.rollback()
        _log.debug("could not clear ui_prefs for deleted remote %s", remote_id, exc_info=True)


# Both skip a saved value that is not the shape the panel writes (a hand-edited panel.db), as
# prefs._apply_user_order does: iterating `{"3": 7}` raised TypeError inside the caller's one try,
# and its rollback then dropped every OTHER user's clean-up for that host delete too.
def _host_order_without(prefs, remote_id):
    """A saved host_order with the deleted host dropped, or None when it did not hold it."""
    order = prefs.get("host_order")
    if not isinstance(order, list):
        return None
    hosts = [h for h in order if h != remote_id]
    return hosts if hosts != order else None


def _server_order_without(prefs, remote_id, gone):
    """A saved server_order without the deleted host and its servers, or None when it held neither."""
    order = prefs.get("server_order")
    if not isinstance(order, dict):
        return None
    servers = {k: ([s for s in v if s not in gone] if isinstance(v, list) else v)
               for k, v in order.items() if str(k) != str(remote_id)}
    return servers if servers != order else None


# The ways of signing in to a host that prove the REQUESTER controls it. Only a password does:
# ssh_test_connection and _core.get_connection offer it with allow_agent=False and
# look_for_keys=False, so a login that succeeds used the requester's credential and nothing else.
# "key" is not key material — the credential field is a PATH ON THE PANEL HOST: whichever of the
# panel account's own keys it names signs in, and a blank one means the panel account's own
# ~/.ssh keys (_core.key_login_kwargs, used by hosts.ssh_test_connection and _core.get_connection).
# A NAMED path is the only key offered now — paramiko's agent and ~/.ssh/id_* fallbacks are off, so
# a bogus path no longer signs in with some other key — but the key is still the PANEL's, picked
# by path, not something the requester holds. "tailscale" is the panel node's own tailnet
# identity. A login that succeeds with either proves the PANEL can reach the host, not that the
# person asking may.
_REQUESTER_HELD_AUTH = frozenset({"password"})


def _delegated_add_refusal(is_local, auth_method):
    """Why the signed-in user may not add this host, or None when they may.

    add_remote grants a new host to the creator's MANAGE_REMOTES groups (see below), and it
    decides that the host is theirs to have by logging in to it. That was sound only for a
    credential the creator supplied. With the panel's own key or tailnet identity, a delegated
    admin could name ANY address the superadmin manages that way — leaving the form's
    pre-filled ~/.ssh/id_rsa in place — pass the test on the panel's credentials, and be granted
    root-level MANAGE_REMOTES (firewall, reboot, OS updates, a bootstrap that rewrites sshd and
    reboots) on a host nobody gave them.

    The panel's own host is superadmin-only on every other path that creates or manages it
    (host_local.server_management); from here a delegated admin got a row outside all of their
    groups and a message promising they could install on it.
    """
    if current_user.is_superadmin:
        return None
    if is_local:
        return ("Only a superadmin can register the panel's own machine as a host.")
    if auth_method not in _REQUESTER_HELD_AUTH:
        return ("Only a superadmin can add a host that signs in with the panel's own SSH key or "
                "Tailscale identity — a successful login with those proves the panel can reach "
                "the host, not that you can. Use password authentication with the host's own "
                "credentials, or ask a superadmin to add it.")
    return None


# Where a delegated admin's host may not be: the panel host's loopback, its LANs (RFC 1918), link-local,
# the CGNAT block Tailscale addresses come from, IPv6's unique-local block (Tailscale's
# fd7a:115c:a1e0::/48 in it), unspecified and multicast. The connection test runs FROM the panel host,
# so naming one of these probed the network behind it, one address and port at a time, which is why
# api_tailscale_check_peer is superadmin-only (OWASP SSRF Prevention Cheat Sheet, "Case 2").
_INTERNAL_NETS = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.168.0.0/16", "224.0.0.0/3", "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"))
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
INTERNAL_TARGET_REFUSAL = ("Only a superadmin can add or point a host at a loopback, private, link-local or "
                           "tailnet address: the connection test runs from the panel's own machine. Use "
                           "the host's public address, or ask a superadmin.")


def _resolve_host(host):
    """Every address `host` resolves to now (all A and AAAA records); [] when it does not resolve."""
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (OSError, UnicodeError, ValueError):
        return []
    return [ip_address_or_none(str(info[4][0]).split("%")[0]) for info in infos]


def _internal_address(addr):
    """Whether `addr` (an ip_address) is in _INTERNAL_NETS, read in its IPv4 form when it embeds one."""
    if addr.version == 6:
        if addr in _NAT64:
            addr = ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
        else:
            addr = addr.ipv4_mapped or addr.sixtofour or addr
    return any(addr in net for net in _INTERNAL_NETS if net.version == addr.version)


def delegated_target_refusal(host):
    """(why, address to dial) for a connection test a non-superadmin asks for; why is None when allowed.

    Resolved first, every record checked, and the test then dials the address that was checked, never
    the name again: a second lookup between the check and the connection is the DNS rebinding gap the
    SSRF Prevention Cheat Sheet names. A superadmin's test dials `host` as given.
    """
    if current_user.is_superadmin:
        return None, host
    literal = ip_address_or_none(host) or _r36j_inet_aton(host)
    addrs = [a for a in ([literal] if literal is not None else _resolve_host(host)) if a is not None]
    if not addrs:
        return i18n.tr("{host} did not resolve to an address.", host=host), None
    if any(_internal_address(a) for a in addrs):
        return i18n.tr(INTERNAL_TARGET_REFUSAL), None
    return None, str(addrs[0])


def _row_test_target(remote):
    """(why, address to dial) for a connection test of a stored row; why is None when allowed.

    The row keeps the name, and a name may answer with another address by now: a delegated admin's test of a
    host they could have added themselves (_REQUESTER_HELD_AUTH) is checked again, as the add form's is, and
    dials what was checked. A host stored by address cannot move, and one that signs in with the panel's own
    key or tailnet identity was a superadmin's to add, wherever it is.
    """
    if remote.auth_method not in _REQUESTER_HELD_AUTH or ip_address_or_none(remote.host) is not None:
        return None, remote.host
    return delegated_target_refusal(remote.host)


def _r290_add_refusal(is_local, host, auth_method):
    """(why, address to dial) for the add form: _delegated_add_refusal, then delegated_target_refusal."""
    why = _delegated_add_refusal(is_local, auth_method)
    if why or is_local:
        return why, host
    return delegated_target_refusal(host)


def _delegated_retarget_refusal(remote, new_host, new_port, new_user, new_auth, new_cred):
    """Why the signed-in user may not repoint `remote` this way, or None when they may.

    get_remote() scopes a delegated admin to the ROW, but the row's credential can be the
    panel's own (see _REQUESTER_HELD_AUTH). So editing the address of a host they were granted
    moved that grant, and the panel's key or tailnet identity with it, onto any machine they
    typed in — the next command for "their" host ran as root on one they were never given.
    Changing the SSH user on the panel's key is the same move on the same machine: from a
    limited account to whichever one the key also opens.

    So for anyone but a superadmin, a change to where or as whom the panel signs in has to come
    with a credential they supply in the same request: password authentication, and a new
    password. A new key PATH is the same move without touching the address — it picks which of
    the panel's own keys signs in — so it needs the same. Everything else on the form — the name,
    sudo, rotating the password in place — is unaffected. The panel's own row never leaves the
    local transport whatever its host says (is_local_server), so it is not a retarget.
    """
    if current_user.is_superadmin or remote.is_local:
        return None
    moved = (new_host, new_port, new_user, new_auth) != (remote.host, remote.port,
                                                         remote.username, remote.auth_method)
    new_key_path = bool(new_cred) and new_auth not in _REQUESTER_HELD_AUTH
    if not moved and not new_key_path:
        return None
    if new_auth in _REQUESTER_HELD_AUTH and new_cred:
        return None
    return ("Only a superadmin can change a host's address, SSH port, SSH user, sign-in method "
            "or key without a new password. Choose password authentication and enter the host's "
            "password to repoint it yourself, or ask a superadmin.")


def register(app):
    _register_remote_list(app)
    _register_remote_edit(app)
    _register_remote_delete_and_test(app)


def _register_remote_list(app):
    """The hosts page, and adding a host."""
    @app.route("/remotes")
    @login_required
    @permission_required(MANAGE_REMOTES)
    def manage_remotes():
        # Only actual remote VPSes — the panel's own host is managed under
        # System → Panel Server, not here. Non-superadmins only see remotes their
        # groups grant (consistent with the per-host access enforced in get_remote).
        remotes = RemoteServer.query.filter_by(is_local=False).order_by(RemoteServer.name).all()
        if not current_user.is_superadmin:
            allowed = accessible_remote_ids(current_user)
            remotes = [r for r in remotes if r.id in allowed]
        info = ts.get_tailscale_info()
        # ts_self_hosted: the join dialog's auth-key help names the self-hosted control server
        # instead of linking to Tailscale's admin console. From the same cached reading, no command.
        return render_template("manage_remotes.html", remotes=remotes,
                               tailscale_installed=info.installed,
                               ts_self_hosted=_ts_control_url(info=info) != "-")

    @app.route("/remotes/add", methods=["POST"])
    @login_required
    @permission_required(MANAGE_REMOTES)
    @step_up_required
    def add_remote():
        name = request.form.get("name", "").strip()
        host = canonical_host(request.form.get("host", "").strip())
        ssh_user = request.form.get("ssh_user", "root").strip()
        ssh_port = _port_or(request.form.get("ssh_port"), None)
        auth_method = request.form.get("auth_method", "key")
        credential = request.form.get("credential", "").strip()
        sudo_enabled = request.form.get("sudo_enabled") == "on"
        lgsm_user = request.form.get("lgsm_user", "").strip()
        is_local = request.form.get("is_local") == "1"

        _bad = (_add_remote_field_error(name, ssh_port, lgsm_user, ssh_user)
                or _add_remote_target_error(is_local, host, auth_method, credential))
        if _bad:
            return _form_err(_bad, "manage_remotes")
        _refused, _dial = _r290_add_refusal(is_local, host, auth_method)
        if _refused:
            return _form_err(_refused, "manage_remotes", code=403)

        if is_local:
            return _add_local_remote(name, lgsm_user)
        fingerprint = host_key_fingerprint_arg(request.form.get("host_key_fingerprint"))
        _bad = _fingerprint_field_error(fingerprint, auth_method)
        if _bad:
            return _form_err(_bad, "manage_remotes")

        # (host presence + charset already validated above for non-local remotes)
        # ...and not another row's host (the same address AND SSH port): asked before anything
        # connects, claimed across the connection test, and asked again as the row is stored.
        with r36j_host_claim(host, ssh_port) as (_same, _claim):
            if _same:
                return _form_err(_same, "manage_remotes")
            # The host key this test sees is PINNED with the row, in the same commit. Left to the next
            # connection, the pin would come from whichever one that is, not from this login.
            _seen_key = []
            # With a fingerprint, that first key must match it or nothing is sent (RFC 4251 4.1).
            success, msg = ssh_test_connection(_dial, ssh_port, ssh_user, auth_method, credential,
                                               captured=_seen_key, fingerprint=fingerprint)
            if not success:
                return _form_err(i18n.tr("Connection test failed: {why}", why=msg), "manage_remotes")

            remote = RemoteServer(
                name=name, host=host, port=ssh_port,
                username=ssh_user, auth_method=auth_method,
                auth_credential=encrypt_secret(credential),
                sudo_enabled=sudo_enabled, linuxgsm_user=lgsm_user,
                is_online=True, last_seen=utcnow(),
                host_key=_seen_key[0] if _seen_key else "",
            )
            _same = r36j_commit(host, ssh_port, token=_claim, row=remote)
            if _same:
                return _form_err(_same, "manage_remotes")
        log_action(current_user, "add_remote", target=name, detail=f"{ssh_user}@{host}",
                   remote=remote)

        # ── the creator has to be able to reach what they just created ──────────────────────
        # Per-host access is purely group-derived — can_access_remote / accessible_remote_ids walk
        # group.servers — and nothing attached the new row to any group. So for a non-superadmin
        # the host was invisible and untouchable from the moment it committed: no card on
        # /remotes, and get_remote() -> 403 from its manage page, its edit and its delete. Mean-
        # while the panel held the host's SSH credential, the monitor sweep polled it, and on the
        # "fresh" path a root bootstrap that apt full-upgrades, rewrites sshd_config and reboots
        # the machine was already running, with no way for the person who started it to watch or
        # stop it. Both exits below also stated something false about that: a card that will never
        # appear, and a redirect to a page that answers 403.
        #
        # Granted to the creator's groups that carry MANAGE_REMOTES, not to every group they are
        # in: those are the groups whose members are already allowed to add and manage hosts, so
        # this widens nothing that was not already theirs to widen — the same "a new grant must
        # not exceed its creator's reach" rule add_group applies through grantable_object_ids.
        # The route's own decorator guarantees a non-superadmin has at least one such group.
        _grant_to_creator_groups(remote)
        # Belt and braces: if nothing granted it after all, say so rather than sending them to a
        # page that 403s and promising a card they cannot see.
        reachable = can_access_remote(current_user, remote.id)

        return _after_add_remote(app, remote, name, lgsm_user, reachable)


def _register_remote_edit(app):
    """Editing a host's name, address and sign-in."""
    @app.route("/remotes/<int:remote_id>/edit", methods=["POST"])
    @login_required
    @permission_required(MANAGE_REMOTES)
    @step_up_required
    def edit_remote(remote_id):
        # get_host_remote, not get_remote: the panel's own row is superadmin-only, as every other
        # host-level action on it is (see get_host_remote). A whole-host grant that includes the
        # panel host is an ordinary delegable grant, and through it a delegated admin could rename
        # the row, change its SSH user or turn its sudo off — the row every panel-host action and
        # every game server on this machine runs through.
        remote = get_host_remote(remote_id)
        # A BLANK field is not an edit. `.get(key, default)` only falls back when the key is
        # ABSENT, and the edit form posts all three of these every time — without `required`,
        # unlike the add form above it (panel/templates/manage_remotes.html:25/29 have it, :193/:197 do
        # not). So clearing the box and saving used to store "" over the real name, host or SSH
        # user, and the guards below are all `if new_x and …`, which an empty string skips. A
        # remote with host "" is unreachable and its game servers unmanageable.
        new_user = _edited("ssh_user", remote.username)
        _bad = _edit_user_or_key_refusal(remote, new_user)
        if _bad:
            return _edit_refused(_bad, "manage_remotes")
        new_name = _edited("name", remote.name)
        if not SAFE_LABEL_RE.match(new_name):
            return _edit_refused("Name cannot contain < > \" ' ` or backslashes.", "manage_remotes")
        # Canonical before it is judged or compared: `[2001:db8::5]` is that address, and the
        # stored host is in this form (models.RemoteServer._canonical_host).
        new_host = canonical_host(_edited("host", remote.host))
        if not remote.is_local and not HOST_RE.match(new_host):
            return _edit_refused("Host must be a valid hostname or IP address.", "manage_remotes")
        new_port = _port_or(request.form.get("ssh_port"), None)
        if new_port is None:
            return _edit_refused(i18n.tr("SSH port must be a number between {lo} and {hi}.", lo=MIN_PORT,
                                         hi=MAX_PORT), "manage_remotes")
        # Before anything on the row changes: a delegated admin may not move where, or as whom,
        # the panel signs in on its own credentials. See _delegated_retarget_refusal.
        # ...nor onto another row's host (409).
        _refused, _code = _r36c_retarget_refusal(remote, new_host, new_port, new_user)
        if _refused:
            return _edit_refused(_refused, "manage_remotes", code=_code)
        remote.name = new_name
        # Repointing to a different host/port means the pinned key no longer applies —
        # clear it so the new target is re-pinned (TOFU) instead of failing as a mismatch.
        if (new_host, new_port) != (remote.host, remote.port):
            remote.host_key = ""
        _moved = _r36c_host_identity(new_host, new_port) != _r36c_host_identity(remote.host, remote.port)
        remote.host = new_host
        remote.port = new_port
        remote.username = new_user
        # Nothing flushed until r36j_commit: a query that flushed the edited row opened SQLite's write
        # transaction, held across the fingerprint check's SSH sign-in, and every other writer (and,
        # through the blocking busy handler, the whole hub) waited on it.
        with db.session.no_autoflush:
            _bad_auth = _apply_edited_auth(remote)
        if _bad_auth:
            return _edit_refused(_bad_auth, "manage_remotes")
        remote.sudo_enabled = request.form.get("sudo_enabled") == "on"
        # A changed address or port is asked again as it is stored (r36j_commit): an add or a
        # migration may have taken it since _r36c_retarget_refusal asked.
        _same = r36j_commit(new_host, new_port, own_id=remote.id, ask=_moved)
        if _same:
            return _edit_refused(_same, "manage_remotes", code=409)
        log_action(current_user, "edit_remote", target=remote.name, remote=remote)
        return _form_ok(i18n.tr("Remote '{name}' updated.", name=remote.name), "manage_remotes")


def _edit_refused(message, endpoint, **kw):
    """_form_err for edit_remote, with the row's unsaved edits dropped first.

    A refusal after some fields were set (the name, the address) left them dirty in the session,
    and the audit row of a 403 (account_security's access-denied hook) committed them: the page
    said the edit was refused while the host list showed the new name.
    """
    db.session.rollback()
    return _form_err(message, endpoint, **kw)


def _edit_user_or_key_refusal(remote, new_user):
    """Why edit_remote refuses its SSH user or its credential before any field changes, or None.

    Key text in the key PATH field is refused first, whatever else the form holds, and never repeated
    (validation.key_text_problem). SECURITY: the username reaches `sudo -u <user>` and SSH commands,
    so it is held to LINUX_USER_RE.
    """
    why = key_text_problem(_edited("auth_method", remote.auth_method), request.form.get("credential", "").strip())
    if why:
        return i18n.tr(why)
    return None if LINUX_USER_RE.match(new_user) else "SSH user must be a valid Linux username."


def _r36c_delete_refused(remote):
    """The answer refusing to delete `remote` while the panel reboots it cleanly or works on its servers, else None."""
    # As an uninstall is refused (manage_servers._r35b_reboot_refusal): the bulk delete took every
    # row the plan holds, the job went on and sent the reboot, and its restore found no rows, so
    # every server the panel was to bring back stayed stopped.
    from panel.services import host_reboot as _hr
    if _hr.reboot_busy(remote.id):
        _busy = _hr.busy_message(remote.display_name)
    else:
        # Nor while something works on one of its servers: a wipe, a restore or a nightly update starts the server
        # again at its end by reading its row, so with the row gone it stayed stopped, on a host nobody watches.
        work = _hr._row_blockers(GameServer.query.filter_by(remote_id=remote.id).all())
        if not work:
            return None
        _busy = _hr._rw.delete_blocked_sentence(work)
    name = remote.name
    # No remote=, as delete_remote's other rows: the action is not a host action (models.AUDIT_HOST_ACTIONS).
    log_action(current_user, "delete_remote", target=name, success=False, detail="refused: %s" % _busy)
    if _wants_json():
        return jsonify({"success": False, "message": i18n.tr(_busy)}), 409
    flash(i18n.tr(_busy), "warning")
    return redirect(url_for("manage_remotes"))


def _register_remote_delete_and_test(app):
    """Deleting a host, and testing its connection."""
    @app.route("/remotes/<int:remote_id>/delete", methods=["POST"])
    @login_required
    @permission_required(MANAGE_REMOTES)
    def delete_remote(remote_id):
        # get_host_remote for the reason edit_remote gives, and a sharper one: deleting the panel's
        # own row bulk-deletes EVERY game server on this machine from the panel (below), and only a
        # superadmin can put the row back (_delegated_add_refusal refuses is_local to anyone else).
        remote = get_host_remote(remote_id)
        name = remote.name
        # The id off the ROW, not off the URL — the same number either way, but only one of them
        # is request text. api_server_version already does this and says why: `<int:remote_id>`
        # makes a CR/LF impossible, so nothing can really be injected, but CodeQL's
        # py/log-injection does not model Werkzeug's converters and the cleanup helper below logs
        # this value. Breaking the flow beats dismissing the alert — a gate that cries wolf is how
        # a real alert gets waved through.
        row_id = remote.id
        # Before the password, so a refusal spends no re-authentication attempt.
        _busy = _r36c_delete_refused(remote)
        if _busy is not None:
            return _busy
        # Re-authenticate: deleting a remote (and ALL its game servers) is destructive, so require
        # the operator to re-enter their own account password — a guard against an accidental or
        # hijacked click. Verified constant-time by check_password.
        #
        # Under the per-account re-authentication throttle, like the account page's checks: this
        # is one more place a borrowed session could guess the password at bcrypt speed. And the
        # value is type-checked there — `{"password": 5}` reached check_password's prehash, which
        # raised, and the route answered 500.
        _pw = reauth_password(current_user._get_current_object(), _json_body().get("password", ""))
        if _pw != "ok":
            _msg = REAUTH_BLOCKED_MSG if _pw == "throttled" else "Incorrect password."
            log_action(current_user, "delete_remote", target=name, success=False,
                       detail="refused: " + ("too many wrong passwords" if _pw == "throttled"
                                             else "wrong password"))
            if _wants_json():
                return jsonify({"success": False, "message": _msg}), 403
            flash(_msg, "danger")
            return redirect(url_for("manage_remotes"))
        # Delete associated game servers. This is a BULK delete, which bypasses the ORM entirely —
        # so every association row keyed on those game_server ids has to go by hand. This app never
        # sets PRAGMA foreign_keys, so nothing removes them for us, and SQLite reused rowids (still
        # does on a table id_sequence.py could not rebuild): an orphan here was later inherited by a
        # completely unrelated server.
        _doomed_ids = [gid for (gid,) in db.session.query(GameServer.id)
                       .filter_by(remote_id=remote_id).all()]
        GameServer.query.filter_by(remote_id=remote_id).delete()
        if _doomed_ids:
            from panel.db.models import game_server_tags
            db.session.execute(game_server_tags.delete()
                               .where(game_server_tags.c.game_server_id.in_(_doomed_ids)))
            # Same shape of orphan, pre-existing: per-server group grants are keyed the same way.
            _ggs = db.Table("group_game_servers", db.metadata, autoload_with=db.engine)
            db.session.execute(_ggs.delete().where(_ggs.c.game_server_id.in_(_doomed_ids)))
            # ...and their metric history, for the same reason and here rather than in models.py.
            # _prune_host_game_samples listens on RemoteServer's after_delete and finds the rows to
            # delete with `server_id IN (SELECT id FROM game_server WHERE remote_id = ...)` — but
            # the bulk delete above has already removed those game_server rows, so by the time it
            # fires the subquery matches nothing and it deletes nothing. The listener was written
            # BECAUSE the bulk delete bypasses the per-server one; it just could not see past it.
            # Reproduced in a throwaway SQLite DB: the samples survive, both rowids are recycled,
            # and the next server created serves the deleted one's CPU/RAM/player history on
            # /api/server/<id>/history for the whole 14-day prune window.
            # The hourly rollups (MetricHourly) hold the same history for a year: they go too.
            from panel.db.models import MetricHourly, MetricSample
            for _hist in (MetricSample, MetricHourly):
                db.session.execute(_hist.__table__.delete().where(_hist.server_id.in_(_doomed_ids)))
        # ...and its databases' rows (the databases themselves stay on that machine).
        _dbr.forget_remote(remote_id)
        # Delete group associations
        group_servers_table = db.Table(
            "group_servers", db.metadata, autoload_with=db.engine
        )
        db.session.execute(
            group_servers_table.delete().where(
                group_servers_table.c.server_id == remote_id
            )
        )
        db.session.delete(remote)
        db.session.commit()
        close_connection(remote)
        _forget_deleted_remote_config(row_id, _doomed_ids)
        _forget_deleted_remote_state(row_id, _doomed_ids)
        _forget_deleted_from_ui_prefs(row_id, _doomed_ids)
        log_action(current_user, "delete_remote", target=name)
        _m = i18n.tr("Remote '{name}' deleted.", name=name)
        if _wants_json():
            return jsonify({"success": True, "message": _m})
        flash(_m, "success")
        return redirect(url_for("manage_remotes"))

    @app.route("/remotes/<int:remote_id>/test", methods=["POST"])
    @login_required
    @permission_required(MANAGE_REMOTES)
    def test_remote(remote_id):
        remote = get_remote(remote_id)
        # The panel's own host is not reached over SSH (auth "local", user "local"): a login test
        # always failed, and wrote is_online=False onto it until the monitor's next pass. The page
        # never offers it; a forged POST could.
        if remote.is_local or remote.auth_method == "local":
            return _form_err("The panel's own host is not tested over SSH.", "manage_remotes")
        why, dial = _row_test_target(remote)
        if why:
            return _form_err(why, "manage_remotes")
        # The row's own host_key, not `or ""`: that turns an UNREADABLE pin into "no pin", i.e.
        # first contact, and the stored credential was offered to whoever answered.
        _seen_key = []
        tested = (remote.host, remote.port, remote.username, remote.auth_method)
        success, msg = ssh_test_connection(
            dial, remote.port, remote.username,
            remote.auth_method, decrypt_secret(remote.auth_credential),
            host_key=remote.host_key, captured=_seen_key,
        )
        # The test takes seconds, and the row may have been edited meanwhile: what this login learned (its key,
        # whether it answered) belongs to the address that was tested, not to the one the row names now.
        db.session.refresh(remote)
        if (remote.host, remote.port, remote.username, remote.auth_method) != tested:
            return _form_err("This host was changed while it was being tested. Test it again.", "manage_remotes")
        # A host with no pin yet (added before enrolment stored one, or just re-trusted) is pinned
        # by this login, exactly as its next connection would pin it.
        if (success and _seen_key and not remote.host_key
                and remote.auth_method in ("key", "password")):
            remote.host_key = _seen_key[0]
        remote.is_online = bool(success)
        remote.last_seen = utcnow()
        db.session.commit()
        if success:
            return _form_ok(i18n.tr("Connection to {name} successful!", name=remote.name), "manage_remotes")
        return _form_err(i18n.tr("Connection failed: {why}", why=msg), "manage_remotes")


def _add_remote_field_error(name, ssh_port, lgsm_user, ssh_user):
    """Why the add form's name, SSH port or account names are refused, or None."""
    if not name or not SAFE_LABEL_RE.match(name):
        return "Name is required and cannot contain < > \" ' ` or backslashes."
    if ssh_port is None:
        return i18n.tr("SSH port must be a number between {lo} and {hi}.", lo=MIN_PORT, hi=MAX_PORT)

    # SECURITY: these reach `sudo -u <user>` / SSH command construction — validate
    # to a safe Linux-username charset so they can't inject shell commands.
    if lgsm_user and not LINUX_USER_RE.match(lgsm_user):
        return "LinuxGSM user must be a valid Linux username (lowercase letters, numbers, - or _)."
    if ssh_user and not LINUX_USER_RE.match(ssh_user):
        return "SSH user must be a valid Linux username."
    return None


# A host HOST_RE accepts that the C resolver reads as an IPv4 address in inet_aton's forms: a decimal
# integer (3221225985), a short dotted form (192.0.2 is 192.0.0.2), octal or hex parts (0300.0.2.1).
_R36J_NUMERIC_V4 = re.compile(r"^[0-9][0-9a-fx.]*\Z")


def _r36j_inet_aton(text):
    """`text` as the IPv4 address the C resolver dials for it, or None when it is not one of its forms."""
    if not _R36J_NUMERIC_V4.match(text):
        return None
    try:
        return ip_address_or_none(socket.inet_ntoa(socket.inet_aton(text)))
    except (OSError, ValueError):
        return None


def _r36c_host_identity(host, port):
    """(address, SSH port) in the form two rows naming one machine compare equal in.

    Trimmed, lowercased, without the brackets around an IPv6 literal or the root's trailing dot on a
    name (`host.example.` is `host.example`), and an IP by value: every spelling of one address the
    same, an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) as the IPv4 address it reaches, and the
    integer, short, octal and hex IPv4 forms HOST_RE lets through as the address the resolver
    (inet_aton) makes of them, since that is the one paramiko dials.

    NOT matched, and it cannot be without resolving names: a host NAME and an IP address it resolves
    to (a MagicDNS name stored by the Tailscale migration and the node's 100.x address on another row
    are one machine and compare unequal), or two names for one machine. The rule catches the same
    address written twice, not every way to reach one host.
    """
    text = (host or "").strip().lower() if isinstance(host, str) else ""
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    text = _r36j_address_text(text)
    try:
        return text, int(port)
    except (TypeError, ValueError):
        return text, None


def _r36j_address_text(text):
    """A host's lowercased, unbracketed text as _r36c_host_identity compares it (see there)."""
    addr = ip_address_or_none(text)
    if addr is None:
        text = text[:-1] if text.endswith(".") else text
        addr = _r36j_inet_aton(text)
    if addr is not None and getattr(addr, "ipv4_mapped", None) is not None:
        addr = addr.ipv4_mapped
    return str(addr) if addr is not None else text


def r36c_same_host_refusal(host, port, own_id=None):
    """Why `host`:`port` may not be stored on a row (translated), or None: another row is that host.

    Every per-host lock (a reboot, an SSH port move, a bootstrap, a content job) keys on the row's
    id, so two rows naming one machine took different locks and two such actions ran on it at once.
    The rule: the SAME address and SSH port are one host; the same address on another port
    may be another VM behind one IP, and is allowed. `own_id` is the row being edited. Every place
    a row's address or port is set asks this: add (the Hosts page and the setup wizard), edit, the
    Tailscale migration and an SSH port move.
    """
    want = _r36c_host_identity(host, port)
    if not want[0]:
        return None
    for other in RemoteServer.query.all():
        if other.id != own_id and _r36c_host_identity(other.host, other.port) == want:
            if _r36j_may_name(other):
                return i18n.tr("{name} already uses this address and SSH port. Two hosts there would be one "
                               "machine under two names, and their actions would not wait for each other.",
                               name=other.display_name)
            # Refused all the same (one machine, one lock key), but not named: see _r36j_may_name.
            return i18n.tr("Another host already uses this address and SSH port. Two hosts there would be one "
                           "machine under two names, and their actions would not wait for each other.")
    return None


def _r36j_may_name(other):
    """Whether the signed-in user may be told the host row `other` is there, by name.

    A superadmin, or a row in their groups (can_access_remote, as /remotes lists them). The refusal
    named whichever row it matched, so a delegated MANAGE_REMOTES admin could type any address and
    port and read the name of a host outside their groups. Nobody signed in (the first-run wizard
    before its admin signs in) is told no name either.
    """
    user = current_user
    if not getattr(user, "is_authenticated", False):
        return False
    return bool(user.is_superadmin or can_access_remote(user, other.id))


# ── One store per address at a time ─────────────────────────────────────────────────────────────
# The same-host rule was check-then-act: add and the wizard asked it, then ran the SSH connection test
# (which yields), then inserted; the Tailscale migration asked it, then tested Tailscale SSH and
# deleted the public port 22 rule, then stored. Two adds of one address and port, or an add racing a
# migration onto that name, both passed and made two rows for one machine. Now a request CLAIMS the
# address and port when it asks (another request's claim refuses it, as a row would), holds the claim
# across its SSH round trips without holding the lock, and stores under the lock after asking again.
_r36j_lock = threading.Lock()
_r36j_claims = {}       # (address, port) identity -> the claim token of the request holding it

_R36J_CLAIMED = ("Another request is adding or moving a host to this address and SSH port right now. Two "
                 "hosts there would be one machine under two names; try again once it has finished.")


def _r36j_refusal(host, port, own_id, token):
    """Under _r36j_lock: the same-host refusal from the rows, or from another request's claim; or None."""
    why = r36c_same_host_refusal(host, port, own_id=own_id)
    if why:
        return why
    held = _r36j_claims.get(_r36c_host_identity(host, port))
    if held is not None and held is not token:
        return i18n.tr(_R36J_CLAIMED)
    return None


@contextmanager
def r36j_host_claim(host, port, own_id=None):
    """Ask the same-host rule for `host`:`port` and hold it for this request: yields (why, token).

    `why` is the refusal (translated), or None and the address is claimed until the block ends, on
    every exit path. `token` goes to r36j_commit, which asks again just before the row is stored.
    """
    ident = _r36c_host_identity(host, port)
    token = object()
    with _r36j_lock:
        why = _r36j_refusal(host, port, own_id, token)
        if why is None and ident[0]:
            _r36j_claims[ident] = token
    try:
        yield why, token
    finally:
        with _r36j_lock:
            if _r36j_claims.get(ident) is token:
                del _r36j_claims[ident]


def r36j_commit(host, port, own_id=None, token=None, row=None, ask=True):
    """Commit the session (adding `row` if given) unless `host`:`port` is another row's now: why, or None.

    Asked again under the lock, with nothing that yields between the answer and the commit; refused,
    the session is rolled back. `token` is the request's own claim (r36j_host_claim), None for none.
    ask=False commits without asking (an edit that keeps the row's address and port).
    """
    with _r36j_lock:
        why = _r36j_refusal(host, port, own_id, token) if ask else None
        if why:
            db.session.rollback()
            return why
        if row is not None:
            db.session.add(row)
        db.session.commit()
    return None


def _r36c_retarget_refusal(remote, new_host, new_port, new_user):
    """(why, status) refusing edit_remote's new target, or (None, None).

    A delegated admin moving where or as whom the panel signs in (403, _delegated_retarget_refusal),
    or a CHANGED address or port that another row already is (409). Only a change is asked: a row
    saved with its own values is accepted, even beside a duplicate made before the rule (nothing
    deletes or merges one).
    """
    why = _delegated_retarget_refusal(remote, new_host, new_port, new_user,
                                      _edited("auth_method", remote.auth_method),
                                      request.form.get("credential", "").strip())
    if why:
        return why, 403
    if _r36c_host_identity(new_host, new_port) == _r36c_host_identity(remote.host, remote.port):
        return None, None
    # A delegated admin repointing a host (a new address or SSH port) is held to the add form's address
    # rule: the row's next connection test, from the panel host, goes there.
    why = None if remote.is_local else delegated_target_refusal(new_host)[0]
    if why:
        return why, 403
    why = r36c_same_host_refusal(new_host, new_port, own_id=remote.id)
    return (why, 409) if why else (None, None)


def _add_remote_target_error(is_local, host, auth_method, credential=""):
    """Why the add form's host, sign-in method or key path is refused, or None; the local branch sets its own.

    Key text pasted into the key PATH field is refused before anything opens it or logs it, and the
    refusal never repeats it (validation.key_text_problem).

    Whether another row already is that host is asked by the caller under a claim (r36j_host_claim),
    after the delegated-admin refusal: asked here, before it, a refused request still learned it.
    """
    if not is_local and (not host or not HOST_RE.match(host)):
        return "Host must be a valid hostname or IP address."
    # The same allowlist edit_remote uses, and for the same reason: `auth_method` picks the
    # TRANSPORT, and "local" means "this record is the panel host" to is_local_server(). The
    # is_local branch below sets that itself, from a deliberate checkbox; reaching it through
    # the credential dropdown instead would store a host that is remote by every other field
    # and local by the only one that decides where commands run. Only checked off the
    # non-local path — the branch below hardcodes auth_method="local" on purpose.
    if not is_local and auth_method not in EDITABLE_AUTH_METHODS:
        return "Unknown authentication method."
    why = key_text_problem(auth_method, credential)
    return i18n.tr(why) if why else None


def _add_local_remote(name, lgsm_user):
    """Add the panel's own machine as a host; nothing to connect to or test."""
    # Only once. Every panel-host lookup is filter_by(is_local=True).first(), so a second row
    # would be a host no page reaches, and which of the two "the panel host" means would rest on
    # row order. The page never offers the box once the host exists; a hand-made POST could.
    existing = RemoteServer.query.filter_by(is_local=True).first()
    if existing is not None:
        return _form_err(i18n.tr("The panel's own machine is already a host ('{name}'); it can be "
                                 "added only once.", name=existing.name), "manage_remotes", code=409)
    remote = RemoteServer(
        name=name, host="127.0.0.1", port=22,
        username="local", auth_method="local",
        auth_credential="", sudo_enabled=True,
        linuxgsm_user=lgsm_user,
        is_local=True, is_online=True,
        last_seen=utcnow(),
    )
    db.session.add(remote)
    db.session.commit()
    log_action(current_user, "add_local_remote", target=name, remote=remote)
    return _form_ok(i18n.tr("Local server '{name}' added! You can now install game servers on this "
                            "machine.", name=name), "manage_remotes")


def _grant_to_creator_groups(remote):
    """Grant a non-superadmin's new host to their groups that carry MANAGE_REMOTES."""
    if not current_user.is_superadmin:
        for _g in (current_user.groups or []):
            if _g.has_permission(MANAGE_REMOTES) and remote not in (_g.servers or []):
                _g.servers.append(remote)
        db.session.commit()


def _r1231_send_whitelist(app, remote_id):
    """A host added as it is: its fail2ban learns the panel's whitelist now, not at the panel's next start.

    One that is prepared gets it from Prepare & Secure.
    """
    if _security_whitelist():
        threading.Thread(target=_apply_whitelist_to_remotes, args=(app,), kwargs={"only": remote_id}, daemon=True).start()


def _after_add_remote(app, remote, name, lgsm_user, reachable):
    """Scan the new host or start preparing it, as the form asked, and say what happened."""
    # Setup type. "fresh" runs the full Prepare & Secure bootstrap (updates, UFW, SSH hardening,
    # fail2ban, deps, then reboot) for a brand-new VPS. "existing" leaves the host untouched and
    # jumps straight to scanning it for LinuxGSM servers already installed. (The old auto_bootstrap
    # checkbox is honoured as a fallback so older/cached forms still work.)
    setup_type = request.form.get("setup_type", "").strip().lower()
    if setup_type not in ("fresh", "existing"):
        setup_type = "fresh" if request.form.get("auto_bootstrap", "on") == "on" else "existing"
    if setup_type == "existing":
        _r1231_send_whitelist(app, remote.id)
        if not reachable:
            return _form_ok(i18n.tr("Remote '{name}' added, but your groups don't grant access to it — "
                                    "an administrator has to grant it before you can manage or scan "
                                    "it.", name=name), "manage_remotes")
        flash(i18n.tr("Remote '{name}' added — scanning it for existing LinuxGSM servers…", name=name),
              "success")
        scan_url = url_for("remote_manage", remote_id=remote.id) + "?scan=1"
        # The Add form is an ajax-form, and fetch FOLLOWS a redirect: the page took the followed
        # 302 for a refusal ("Not permitted, or your session expired."), never went to the scan,
        # and an admin who pressed Add again got a second row for the same host. A fetch is told
        # where to go; the flash above is shown on that page.
        if _wants_json():
            return jsonify({"success": True, "go": scan_url})
        return redirect(scan_url)

    opts = {
        "set_timezone": request.form.get("timezone", "UTC") or "UTC",
        "enable_ufw": True, "install_lgsm_deps": True,
        "username": lgsm_user, "install_fail2ban": True, "do_reboot": True,
    }
    started, _ = _begin_bootstrap(app, remote.id, opts, current_user.id)
    # "watch the progress on its card" is a statement about a card. Only say it to someone who
    # will be shown one — /remotes filters to accessible_remote_ids, and the bootstrap-status
    # endpoint behind the card answers 403 to anyone else.
    if started and reachable:
        _m = i18n.tr("Remote '{name}' added. Preparing & securing it now — watch the progress on its "
                     "card.", name=name)
    elif started:
        _m = i18n.tr("Remote '{name}' added and is being prepared & secured now, but your groups don't "
                     "grant access to it — an administrator has to grant it before you can see or "
                     "manage the host.", name=name)
    else:
        _m = i18n.tr("Remote '{name}' added.", name=name)
    return _form_ok(_m, "manage_remotes")


def _edited(field, current):
    """The edit form's `field`, stripped, or `current` when the box was left blank."""
    return (request.form.get(field) or "").strip() or current


def _apply_edited_auth(remote):
    """Set the edited host's sign-in method and credential, then check its fingerprint; the refusal, or None."""
    # SECURITY: the one field on this form that was taken raw, while the four above it were
    # each validated. `auth_method` is not a label — it SELECTS THE TRANSPORT, and
    # `_core.is_local_server()` returns True for `auth_method == "local"` (panel/ops/
    # ssh_manager/_core.py:423-424, `or getattr(server, "auth_method", None) == "local"`).
    # So posting auth_method=local for an ordinary remote moved every command the panel runs
    # "on that host" — console input, file writes, privileged verbs, firewall changes — onto
    # the PANEL HOST instead, the machine holding the database, the credential key and the
    # panel's own sudoers grant. The form never offers it: the select at
    # panel/templates/manage_remotes.html:210-212 lists exactly key/password/tailscale, so any other
    # value arrived from a forged request. An unknown value was no better — it falls through
    # `enforce_pin = auth_method not in ("tailscale", "local")` (_core.py:569) into the key
    # path with a method nothing recognises.
    new_auth = _edited("auth_method", remote.auth_method)
    if remote.is_local:
        # The panel's own row is created by host_local.py with auth_method="local" and is not
        # repointable from this form; keep whatever it has.
        new_auth = remote.auth_method
    elif new_auth not in EDITABLE_AUTH_METHODS:
        return "Unknown authentication method."
    remote.auth_method = new_auth
    # Credential: the edit form leaves it blank to keep the current one; a new
    # value is (re)encrypted before storage.
    new_cred = request.form.get("credential", "").strip()
    if new_cred:
        remote.auth_credential = encrypt_secret(new_cred)
    # With the sign-in settled, the optional host key fingerprint is checked against the host.
    return _edited_fingerprint_refusal(remote)


_FP_FORMAT = "Host key fingerprint must be SHA256:… as ssh-keygen -lf prints it."
_FP_AUTH = "A host key fingerprint applies to SSH key or password sign-in only."


def _fingerprint_field_error(fingerprint, auth_method):
    """Why the Add or Edit form's host key fingerprint cannot be used, or None (also for a blank one)."""
    if fingerprint is None:
        return _FP_FORMAT
    if fingerprint and auth_method not in ("key", "password"):
        return _FP_AUTH
    return None


def _edited_fingerprint_refusal(remote):
    """The edit form's host key fingerprint check (_edited_fingerprint_check); a refusal keeps nothing.

    Rolled back on a refusal, so no other field of the refused edit can reach a later commit.
    """
    refusal = _edited_fingerprint_check(remote)
    if refusal:
        db.session.rollback()
    return refusal


def _edited_fingerprint_check(remote):
    """Check the edit form's host key fingerprint against the host; the refusal, or None.

    Blank: nothing to check. With a pin, the pin itself must have that fingerprint (a host that was
    reinstalled is re-trusted from its page first). With no pin (a new address or port clears it,
    or none was ever stored), the host is asked now: its key must match before anything is sent,
    and the key it presents becomes the pin.
    """
    fingerprint = host_key_fingerprint_arg(request.form.get("host_key_fingerprint"))
    _bad = None if remote.is_local else _fingerprint_field_error(fingerprint, remote.auth_method)
    if _bad or not fingerprint or remote.is_local:
        return _bad
    from panel.db.models import UnreadableSecret
    if isinstance(remote.host_key, UnreadableSecret):
        return ("The stored host key cannot be decrypted on this host, so it cannot be compared. Use "
                "\"Re-trust host key\" on the server page first.")
    if not remote.host_key:
        return _pin_by_fingerprint(remote, fingerprint)
    if host_key_sha256(remote.host_key) == fingerprint:
        return None
    return i18n.tr("The pinned host key is {pin}, not {entered}. If the server was reinstalled, use "
                   "\"Re-trust host key\" on its page, then enter the fingerprint again.",
                   pin=host_key_sha256(remote.host_key), entered=fingerprint)


def _pin_by_fingerprint(remote, fingerprint):
    """Ask the host for its key: pinned when it has `fingerprint`; the refusal, or None."""
    why, dial = _row_test_target(remote)
    if why:
        return why
    seen = []
    success, msg = ssh_test_connection(dial, remote.port, remote.username, remote.auth_method,
                                       decrypt_secret(remote.auth_credential), captured=seen,
                                       fingerprint=fingerprint)
    if not success:
        return i18n.tr("Connection test failed: {why}", why=msg)
    remote.host_key = next(iter(seen), remote.host_key)     # what the dial captured: the key with this fingerprint
    return None
