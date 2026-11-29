"""The panel host's own service, firewall and OS management.

Moved out of register_routes() verbatim — see panel/routes/__init__.py for why.
"""
import time
from flask import (jsonify, render_template, request)
from flask_login import (current_user, login_required)
from panel.core.clock import (utcnow)
from panel.core.config import (DB_PATH, load_config)
from panel.db.models import (LOCAL_HOST_LABEL, RemoteServer, db)
from panel.ops import (system_ops as so, tailscale_integration as ts)
from panel.security import banlist as _banlist
from panel.ops.ssh_manager import (fwa_block_target, host_specs, tailnet_exempt_ips)
from panel.security.auth import (log_action, superadmin_required)
from panel.security.account_guard import step_up_required
from panel.services.monitoring import (_autoblock_threshold, _whitelisted, host_has_history)
from types import (SimpleNamespace)
from panel.core import i18n
from panel.core.http import (_json_body, _json_str, _log_and_generic, _r13b_json_flag)
from panel.core.validation import (NOT_AN_IP, canonical_ip)
from app import (_autoblock_hosts, _local_remote_id, _maybe_set_threshold,
    _run_autoblock_now, _security_whitelist, _set_autoblock_host)
from panel.routes._shared import (_r23a_not_while_panel_host_reboots, _whitelist_mutate)

# A token unique to THIS panel process — it changes only when the panel actually restarts.
# The self-update UI polls for this to flip, rather than the git SHA: install.sh moves HEAD
# the instant it resets, before the new process is serving, so a SHA change doesn't mean the
# update is live — a boot-id change does.
_BOOT_ID = "%.6f" % time.time()


def register(app):
    _register_server_management(app)
    _register_host_tailscale(app)
    _register_panel_update(app)
    _register_panel_repair(app)
    _register_panel_db_upkeep(app)
    _register_panel_db_repair(app)
    _register_panel_encryption(app)
    _register_panel_ban_lists(app)
    _register_panel_blocking(app)
    _register_panel_security_misc(app)


def _register_server_management(app):
    """The panel host's management page and its specs and live figures."""
    @app.route("/server-management")
    @login_required
    @superadmin_required
    def server_management():
        """Panel host management.

        The panel host is just the local remote, so it uses the SAME template (and endpoints) as a
        remote server — only the panel-specific extras (self-update, its own Tailscale SSH controls)
        differ, keyed on is_local.
        """
        local = RemoteServer.query.filter_by(is_local=True).first()
        if local is None:
            # Fresh install that never added the panel host as a manageable server —
            # create it so the panel can manage itself with the unified UI.
            local = RemoteServer(
                name="Panel Server", host="127.0.0.1", port=22, username="local",
                auth_method="local", auth_credential="", sudo_enabled=True,
                linuxgsm_user="", is_local=True, is_online=True,
                last_seen=utcnow(),
            )
            db.session.add(local)
            db.session.commit()
        # No apt on this path: the OS Updates card fills from updates-cached, which the update
        # check writes (system_ops.get_server_status).
        status = so.get_server_status()
        cfg = load_config()
        # panel_bound_port: what the "Public panel access" label names (remote_vps.remote_manage).
        return render_template("remote_manage.html", remote=local, status=status, config=cfg,
                               funnel_facts=ts.panel_funnel_facts(cfg),
                               panel_bound_port=ts._r13b_bound_port(cfg),
                               hh_has_history=host_has_history(local.id),
                               wide_sudo=so.narrow_grant_command() if so.wide_sudo_grant() else "")

    @app.route("/api/server-management")
    @login_required
    @superadmin_required
    def api_server_management():
        """JSON status for server management dashboard."""
        return jsonify(so.get_server_status())

    @app.route("/api/server-management/specs")
    @login_required
    @superadmin_required
    def api_server_management_specs():
        """Static hardware/OS specs for the panel host."""
        local = RemoteServer.query.filter_by(is_local=True).first()
        if local is None:
            # Panel host wasn't added as a manageable remote — gather specs anyway
            # via a lightweight local-only stand-in.
            local = SimpleNamespace(is_local=True, auth_method="local",
                                    sudo_enabled=False, linuxgsm_user="")
        return jsonify(host_specs(local))

    @app.route("/api/server-management/live")
    @login_required
    @superadmin_required
    def api_server_management_live():
        """Realtime per-core + overall CPU and RAM/swap for the live bar graphs."""
        return jsonify(so.live_metrics())


def _register_host_tailscale(app):
    """Letting tailnet traffic through the firewall, and Tailscale SSH on and off."""
    @app.route("/api/server-management/ufw-allow-tailscale", methods=["POST"])
    @login_required
    @superadmin_required
    @step_up_required
    def api_ufw_allow_tailscale():
        """Allow traffic on the Tailscale interface via UFW."""
        success, msg = so.ufw_allow_tailscale()
        if success:
            so.invalidate_server_status()   # firewall changed → next page load re-probes
            log_action(current_user, "ufw_allow_tailscale", target=LOCAL_HOST_LABEL, detail=msg)
            return jsonify({"success": True, "message": i18n.tr(msg)})
        # 502: the host's command failed (or found no Tailscale interface), not the panel. The same
        # JSON message; a 500 is kept for the panel's own faults (OWASP REST Security Cheat Sheet,
        # "HTTP Return Codes").
        return jsonify({"success": False, "message": i18n.tr(msg)}), 502

    @app.route("/api/server-management/ts-ssh-enable", methods=["POST"])
    @login_required
    @superadmin_required
    @step_up_required
    def api_ts_ssh_enable():
        """Enable Tailscale SSH."""
        success, msg = so.tailscale_ssh_enable()
        if success:
            so.invalidate_server_status()   # tailscale-ssh state changed → next load re-probes
            log_action(current_user, "tailscale_ssh_enable", target=LOCAL_HOST_LABEL, detail=msg)
            return jsonify({"success": True, "message": msg})
        if msg is so.TS_SSH_NOT_CHOSEN or msg is so.TS_SSH_NOT_RECORDED:
            # The operator's install-time choice, not a failure: a stable code beside the sentence.
            return jsonify({"success": False, "code": "tailscale_ssh_not_chosen",
                            "message": i18n.tr(msg)}), 403
        return jsonify({"success": False, "message": msg}), 502

    @app.route("/api/server-management/ts-ssh-disable", methods=["POST"])
    @login_required
    @superadmin_required
    @step_up_required
    def api_ts_ssh_disable():
        """Disable Tailscale SSH."""
        success, msg = so.tailscale_ssh_disable()
        if success:
            so.invalidate_server_status()   # tailscale-ssh state changed → next load re-probes
            log_action(current_user, "tailscale_ssh_disable", target=LOCAL_HOST_LABEL, detail=msg)
            return jsonify({"success": True, "message": msg})
        return jsonify({"success": False, "message": msg}), 502


def _register_panel_update(app):
    """Panel self-update: its status, running it, its log, and the branch it tracks."""
    @app.route("/api/panel/update-status")
    @login_required
    @superadmin_required
    def api_panel_update_status():
        """Whether the LinuxGSM Panel itself is behind its GitHub repo (a git-based check)."""
        force = request.args.get("force") in ("1", "true", "yes")
        try:
            data = dict(so.panel_update_status(force=force))
            data["boot_id"] = _BOOT_ID   # flips only when the panel process restarts
            return jsonify(data)
        except Exception:
            # check_failed: the card shows one of its two states only, and this
            # is not the not-a-git-checkout line — read as that, "Internal server error" was printed
            # as a third state and the Update button hidden. It reads as "You're up to date", as an
            # unreachable update source does; the reason stays here, in the API.
            return jsonify({"git": False, "check_failed": True, "update_available": False, "boot_id": _BOOT_ID,
                            "current_version": so.panel_version(),
                            # The card shows the version beside its commit (a date alone names a
                            # whole day of commits), so a failed check keeps the commit too.
                            "current_sha": so.panel_commit().rstrip("+"),
                            "message": _log_and_generic("panel update-status failed")})

    @app.route("/api/panel/update", methods=["POST"])
    @login_required
    @superadmin_required
    @step_up_required
    def api_panel_update():
        """Pull the latest panel code and restart (one-click self-update)."""
        # Not while the panel is rebooting its own host: the restart would cut the plan in two.
        from panel.services import host_reboot as _hr
        _busy = _hr.panel_host_busy()
        if _busy:
            return jsonify({"success": False, "message": i18n.tr(_busy)}), 409
        success, msg = so.panel_self_update()
        log_action(current_user, "panel_self_update", target=LOCAL_HOST_LABEL, detail=msg, success=success)
        # Translated: the Update button prints it, and its refusals are Sentences or catalog keys. up_to_date: there
        # was nothing to install (a second click, a stale tab), which the card shows as its up-to-date state.
        return jsonify({"success": success, "message": i18n.tr(msg),
                        "up_to_date": not success and msg == so.PANEL_UP_TO_DATE})

    @app.route("/api/panel/update-log")
    @login_required
    @superadmin_required
    def api_panel_update_log():
        """Live progress of an in-flight self-update (the [1/6]…[6/6] steps + result).

        boot_id says WHICH process answered. The card finishes on a finished log only while that
        is still the process that started the update: then the installer ended without ever
        restarting the panel (it stopped early, or held), and nothing else will tell it so.
        """
        try:
            data = dict(so.panel_update_log())
            data["boot_id"] = _BOOT_ID
            return jsonify(data)
        except Exception:
            return jsonify({"exists": False, "lines": [], "boot_id": _BOOT_ID,
                            "error": _log_and_generic("panel update-log failed")})

    @app.route("/api/panel/branches")
    @login_required
    @superadmin_required
    def api_panel_branches():
        """Remote branches the panel can switch to, plus the one it currently tracks."""
        try:
            branches, current = so.list_panel_branches()
            return jsonify({"branches": branches, "current": current})
        except Exception:
            return jsonify({"branches": [], "current": "main",
                            "error": _log_and_generic("listing branches failed")})

    @app.route("/api/panel/switch-branch", methods=["POST"])
    @login_required
    @superadmin_required
    @_r23a_not_while_panel_host_reboots
    @step_up_required
    def api_panel_switch_branch():
        """Switch the panel to another branch and pull it (same rollback-safe path as an update)."""
        branch = _json_str(_json_body(), "branch")
        success, msg = so.panel_switch_branch(branch)
        log_action(current_user, "panel_switch_branch", target=branch, detail=msg, success=success)
        return jsonify({"success": success, "message": i18n.tr(msg)})


def _register_panel_repair(app):
    """Panel diagnostics, the file integrity check and the repair."""
    @app.route("/api/panel/diagnostics")
    @login_required
    @superadmin_required
    def api_panel_diagnostics():
        """Fast local self-check of the panel's own health.

        It covers integrity, DB, keys, disk, cert and service. No SSH/network.
        """
        try:
            return jsonify(so.panel_diagnostics())
        except Exception:
            return jsonify({"checks": [], "summary": "fail", "ok": 0, "warn": 0, "fail": 1,
                            "error": _log_and_generic("panel diagnostics failed")})

    @app.route("/api/panel/integrity")
    @login_required
    @superadmin_required
    def api_panel_integrity():
        """Which of the panel's own git-tracked files have been modified/deleted."""
        try:
            return jsonify(so.panel_integrity())
        except Exception:
            return jsonify({"git": False, "clean": True, "modified": [], "count": 0,
                            "current_sha": "",
                            "error": _log_and_generic("panel integrity check failed")})

    @app.route("/api/panel/repair", methods=["POST"])
    @login_required
    @superadmin_required
    def api_panel_repair():
        """Restore tampered panel files from git.

        Body: {"paths": [...]} to restore specific reported files, or {} / omitted to restore all of
        them.
        """
        data = _json_body()
        paths = data.get("paths")
        # A paths value that is not a list is refused, not read as "restore all": a malformed
        # request for one file must not become the widest restore there is.
        # ...and each entry is a path, text: an object in the list raised TypeError out of
        # panel_repair's set(paths) and came back as a 500.
        if paths is not None and not (isinstance(paths, list) and all(isinstance(p, str) for p in paths)):
            return jsonify({"success": False, "message": "paths must be a list of files."}), 400
        try:
            # `paths`, not `paths or None`: an empty list is a request to restore NOTHING, and
            # collapsing it to None turned that into "restore every modified file". The UI sends
            # {} for restore-all, which is still None here.
            ok, msg, restored = so.panel_repair(paths)
            if ok and restored:
                log_action(current_user, "panel_repair", target="panel",
                           detail=", ".join(restored)[:500], success=True)
            return jsonify({"success": ok, "message": i18n.tr(msg), "restored": restored})
        except Exception:
            return jsonify({"success": False,
                            "message": _log_and_generic("panel repair failed")}), 500


def _register_panel_db_upkeep(app):
    """The panel database's size, and optimising it."""
    @app.route("/api/panel/db-stats")
    @login_required
    @superadmin_required
    def api_panel_db_stats():
        """DB + WAL size and audit-log row count (so growth is visible)."""
        try:
            from panel.db.models import database_stats
            return jsonify(database_stats())
        except Exception:
            return jsonify({"error": _log_and_generic("db-stats failed")}), 500

    @app.route("/api/panel/optimize-db", methods=["POST"])
    @login_required
    @superadmin_required
    def api_panel_optimize_db():
        """VACUUM + ANALYZE + WAL checkpoint — reclaim space, refresh stats."""
        try:
            from panel.db.models import optimize_database
            ok, msg, info = optimize_database()
            if ok:
                try:
                    log_action(current_user, "panel_db_optimize", target=LOCAL_HOST_LABEL,
                               detail="freed %d bytes" % info.get("freed", 0), success=True)
                except Exception:
                    app.logger.warning("optimize: audit-log write failed", exc_info=True)
            return jsonify({"success": ok, "message": i18n.tr(msg), **(info or {})})
        except Exception:
            return jsonify({"success": False,
                            "message": _log_and_generic("db optimize failed")}), 500


def _register_panel_db_repair(app):
    """The panel database's health check and its repair."""
    @app.route("/api/panel/db-health")
    @login_required
    @superadmin_required
    def api_panel_db_health():
        """On-demand, read-only database integrity check.

        It runs PRAGMA integrity_check, which is deeper than the fast quick_check the panel runs at
        startup. Reports healthy/flagged; an actual repair is never done to the live file, it runs
        safely offline during an update (or a restart), so this endpoint has no destructive side
        effects.
        """
        try:
            import db_maintenance
            ok, detail = db_maintenance.integrity_check(str(DB_PATH))
            return jsonify({"healthy": bool(ok), "detail": detail})
        except Exception:
            return jsonify({"healthy": None, "detail": _log_and_generic("db health check failed")}), 200

    @app.route("/api/panel/repair-db", methods=["POST"])
    @login_required
    @superadmin_required
    @_r23a_not_while_panel_host_reboots
    def api_panel_repair_db():
        """Repair a flagged database on-demand.

        A detached job stops the panel, rebuilds/restores the DB offline (original copied aside
        first), and restarts. For when the health check fails.
        """
        try:
            ok, msg = so.panel_repair_database()
            log_action(current_user, "panel_repair_db", target="database", detail=msg, success=ok)
            return jsonify({"success": ok, "message": i18n.tr(msg)})
        except Exception:
            return jsonify({"success": False, "message": _log_and_generic("db repair failed")}), 500


def _register_panel_encryption(app):
    """The key ring that encrypts stored secrets: its status, and rotating to a new key."""
    @app.route("/api/panel/encryption")
    @login_required
    @superadmin_required
    def api_panel_encryption():
        """Key ids, dates and the last re-encryption pass; never key material."""
        try:
            from panel.db.at_rest import key_status
            return jsonify(key_status())
        except Exception:
            return jsonify({"error": _log_and_generic("encryption status failed")}), 500

    @app.route("/api/panel/encryption/rotate", methods=["POST"])
    @login_required
    @superadmin_required
    @step_up_required
    def api_panel_encryption_rotate():
        """Make a new key current, then re-encrypt every stored secret under it in the background.

        OWASP Cryptographic Storage Cheat Sheet, "Key Lifetimes and Rotation". The old key stays
        in the ring, so everything keeps reading while the pass runs.
        """
        from panel.core.config import rotate_cred_key
        from panel.db.at_rest import start_reencrypt
        try:
            ring = rotate_cred_key()
        except Exception:
            log_action(current_user, "panel_cred_key_rotate", target=LOCAL_HOST_LABEL, success=False)
            return jsonify({"success": False,
                            "message": _log_and_generic("encryption key rotation failed")}), 500
        log_action(current_user, "panel_cred_key_rotate", target=LOCAL_HOST_LABEL,
                   detail="new key %s" % ring.current, success=True)
        start_reencrypt(app, rotated=True)
        return jsonify({"success": True, "current": ring.current,
                        "message": i18n.tr("New encryption key in use. Stored secrets are being "
                                           "re-encrypted under it in the background.")})


def _register_panel_ban_lists(app):
    """The panel host's fail2ban bans and top offending addresses."""
    @app.route("/api/panel/security/bans")
    @login_required
    @superadmin_required
    def api_panel_security_bans():
        """Every fail2ban jail on the panel host with its current bans (panel-login + sshd + …)."""
        try:
            return jsonify(so.fail2ban_overview())
        except Exception:
            return jsonify({"installed": False, "jails": [], "error": _log_and_generic("ban list failed")}), 200

    @app.route("/api/panel/security/top-ips")
    @login_required
    @superadmin_required
    def api_panel_security_top_ips():
        """Top offending IPs on the panel host (last 7 days), aggregated from the fail2ban log."""
        # The auto-block SETTINGS come from config.json, not from the host, so a host read that
        # fails must not take them down with it. They were inside this try: an exception building
        # the IP list answered {"ips": [], "error": ...} with no `autoblock` key at all, and the
        # card repainted its toggle from the missing value — `tog.checked = !!(d && d.autoblock)`
        # — showing OFF. saveThreshold then reads that toggle back, under a comment saying
        # "preserve the on/off state", so one failed read followed by one Save silently disabled
        # auto-blocking on a host that had it on.
        # Its own guard, though: a read of them that RAISED (the database busy, config.json
        # unreadable) escaped the route as an HTML 500, which the card can only call "Could not
        # load". Answered as JSON without those keys, the card repaints none of its controls
        # (paintControls paints only what an answer carries) and says the read failed.
        try:
            _settings = {"autoblock": _local_remote_id() in _autoblock_hosts(),
                         "threshold": _autoblock_threshold(),
                         "whitelist": _security_whitelist()}
        except Exception:
            return jsonify({"ips": [], "error": _log_and_generic("top-ips settings failed")}), 200
        try:
            # `or []`: the reader answers None when the read failed, which the card renders as
            # "no offenders" either way — but the DIFFERENCE now matters to _autoblock_reconcile.
            _ips = so.fail2ban_top_ips(100, days=7)
        except Exception:
            return jsonify(dict(_settings, ips=[], error=_log_and_generic("top-ips failed"))), 200
        if _ips is None:
            return jsonify(dict(_settings, ips=[], unreadable=True)), 200
        return jsonify(dict(_settings, ips=_ips))


def _r13c_block_refusal(ip):
    """Why `ip` may not be blocked on the panel host (a JSON answer), or None."""
    lr = RemoteServer.query.filter_by(is_local=True).first()
    if lr and tailnet_exempt_ips(lr, {ip}):
        return jsonify({"success": False, "message":
                        i18n.tr("{ip} is a Tailscale address — "
                                "blocking it would cut off tailnet access.", ip=ip)})
    if _whitelisted(ip):
        return jsonify({"success": False, "message":
                        i18n.tr("{ip} is on the security whitelist — "
                                "remove it there first to block it.", ip=ip)})
    return _r37a_lockout_refusal(lr, ip)


def _r37a_lockout_refusal(lr, ip):
    """The panel host's Block held to the remote route's lock-out checks (a JSON answer), or None.

    This card and the panel host's own row (the Network tab's card, through remote_security) block the
    same host, and only that route refused the viewer's own address: a superadmin whose address shows
    among the top offenders (their own mistyped logins count) pressed Block here and cut themselves
    off the panel's port. So the row's checks run here too, on the address the deny is written for
    (fwa_block_target): the viewer's own address, and the panel's own connections read as ufw meets
    them with the deny on top (a proxy on another machine, the viewer's address unknown). Called
    under the panel host's ufw lock, which the deny takes again.
    """
    target = fwa_block_target(ip)
    if target is None:
        return None                  # not an address: the deny answers "Invalid IP address."
    from panel.routes.remote_security import _fwa_block_refusal
    why = _fwa_block_refusal(lr if lr is not None else _R37A_LOCAL_ROW, target)
    return jsonify({"success": False, "message": i18n.tr(why)}) if why else None


# The panel host when it has no row of its own (as the specs route stands one in).
_R37A_LOCAL_ROW = SimpleNamespace(is_local=True, auth_method="local", sudo_enabled=False, linuxgsm_user="",
                                  id=None, name=LOCAL_HOST_LABEL, host="127.0.0.1", port=22)  # NOSONAR(S1313)


def _register_panel_blocking(app):
    """Blocking an address on the panel host, and its auto-block switch."""
    @app.route("/api/panel/security/block", methods=["POST"])
    @login_required
    @superadmin_required
    @step_up_required
    def api_panel_security_block():
        """UFW-block (all ports, permanent) an IP on the panel host."""
        ip = _json_str(_json_body(), "ip")
        # JSON booleans or a 400, here and in the auto-block switch: bool("false") is True, so
        # `{"unblock": "false"}` unblocked the address it asked to block.
        unblock = _r13b_json_flag(_json_body(), "unblock", False)
        # The refusal is decided, and the deny written, under one hold of the host's ufw lock (an
        # RLock: ufw_deny_ip takes it again for its own read and write), as the remote route does.
        try:
            with so._r23a_local_ufw_lock():
                refused = None if unblock else _r13c_block_refusal(ip)
                if refused:
                    return refused
                ok, msg = (so.ufw_undeny_ip(ip) if unblock else so.ufw_deny_ip(ip))
            # The address, never the request's text: the row records what was acted on.
            log_action(current_user, "ufw_unblock" if unblock else "ufw_block",
                       target=canonical_ip(ip) or NOT_AN_IP, success=ok)
            if ok:
                _banlist.refresh_soon(0)   # the panel's own gate, for traffic UFW cannot see
            return jsonify({"success": ok, "message": i18n.tr(msg)})
        except Exception:
            return jsonify({"success": False, "message": _log_and_generic("block failed")}), 500

    @app.route("/api/panel/security/autoblock", methods=["POST"])
    @login_required
    @superadmin_required
    @step_up_required
    def api_panel_security_autoblock():
        """Turn the panel host's rolling auto-block on/off, optionally updating the threshold.

        The auto-block acts on attempts >= threshold over 7 days, and the threshold is the shared
        one.
        """
        enabled = _r13b_json_flag(_json_body(), "enabled", False)
        rid = _local_remote_id()
        if rid is None:
            return jsonify({"success": False, "message": "No local host record."}), 200
        _maybe_set_threshold(_json_body())
        _set_autoblock_host(rid, enabled)
        log_action(current_user, "autoblock_toggle", target="panel host", detail="on" if enabled else "off")
        if enabled:
            _run_autoblock_now(app, rid)
        return jsonify({"success": True, "enabled": enabled, "threshold": _autoblock_threshold()})


def _register_panel_security_misc(app):
    """The whitelist, unbanning, and the panel host's security events and log."""
    @app.route("/api/panel/security/whitelist", methods=["POST"])
    @login_required
    @superadmin_required
    @step_up_required
    def api_panel_security_whitelist():
        """Add or remove a global security-whitelist entry (IP or CIDR).

        Whitelisted addresses are never fail2ban-banned (jail ignoreip) or UFW auto-blocked, and
        adding one lifts any ban/block it already has.
        """
        return _whitelist_mutate(app, _json_body())

    @app.route("/api/panel/security/unban", methods=["POST"])
    @login_required
    @superadmin_required
    @step_up_required
    def api_panel_security_unban():
        """Lift a fail2ban ban (jail + IP validated server-side)."""
        d = _json_body()
        jail, banned_ip = _json_str(d, "jail"), _json_str(d, "ip")
        try:
            ok, msg = so.fail2ban_unban(jail, banned_ip)
            if ok:
                _banlist.refresh_soon(0)
            log_action(current_user, "fail2ban_unban", target=canonical_ip(banned_ip) or NOT_AN_IP,
                       detail="%s — %s" % (jail, msg), success=ok)
            return jsonify({"success": ok, "message": i18n.tr(msg)})
        except Exception:
            return jsonify({"success": False, "message": _log_and_generic("unban failed")}), 500

    @app.route("/api/panel/security/events")
    @login_required
    @superadmin_required
    def api_panel_security_events():
        """Recent security-relevant audit entries (failed/blocked logins, fail2ban bans)."""
        try:
            from panel.db.models import AuditLog
            acts = ["login_failed", "login_blocked", "api_token_blocked", "fail2ban_ban",
                    "fail2ban_unban"]
            rows = (AuditLog.query.filter(AuditLog.action.in_(acts))
                    .order_by(AuditLog.id.desc()).limit(50).all())
            # "Z": AuditLog.timestamp is naive UTC (clock.utcnow), and the Security tab renders this
            # with `new Date(e.time)` — which reads an ISO date-time with no offset as LOCAL time.
            # Every event was shown shifted by the viewer's UTC offset (a ban at 14:00 UTC read
            # 14:00 in New York, four hours before it happened), on the card an admin lines up
            # against fail2ban's and sshd's own logs. Every other feed here says UTC the same way
            # (the history charts, the sessions list, the |datetime filter).
            return jsonify({"events": [
                {"time": (r.timestamp.isoformat() + "Z" if r.timestamp else ""), "action": r.action,
                 "user": r.username, "target": r.target, "detail": r.detail, "ip": r.ip_address}
                for r in rows]})
        except Exception:
            return jsonify({"events": [], "error": _log_and_generic("security events failed")}), 200

    @app.route("/api/panel/security/log")
    @login_required
    @superadmin_required
    def api_panel_security_log():
        """Tail of a whitelisted security log: panel (data/auth.log), fail2ban, or ssh."""
        which = request.args.get("which", "panel")
        if which not in ("panel", "fail2ban", "ssh"):
            return jsonify({"text": "", "error": "unknown log"}), 400
        jail = (request.args.get("jail") or "").strip() or None   # only meaningful for which=fail2ban
        try:
            text = so.security_log_tail(which, 300, jail=jail)
        except Exception:
            return jsonify({"text": "", "error": _log_and_generic("log read failed")}), 200
        if text is None:
            # No helper read answered: an unknown, which the viewer must not print as "(log is
            # empty)" — the remote twin (remote_security.api_remote_security_log) answers the same.
            return jsonify({"text": "", "error": "The host did not answer the log read."}), 200
        return jsonify({"text": text})
