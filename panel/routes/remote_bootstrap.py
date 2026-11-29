"""Full remote-host bootstrap, with live progress.

Moved out of register_routes() verbatim — see panel/routes/__init__.py for why.
"""
from flask import (jsonify)
from flask_login import (current_user, login_required)
from panel.security.auth import (log_action, MANAGE_REMOTES, get_remote, permission_required)
from panel.security.account_guard import step_up_required
import time
from panel.core import i18n
from panel.core.http import (_json_body, _r12c_json_flag)
from app import (_refuse_on_panel_host)
from panel.routes._shared import (_bootstrap_jobs, _bootstrap_lock)
from panel.routes._shared import (_begin_bootstrap)
from panel.ops import ssh_manager as _sm


def _r6g_public_ssh(opts):
    """Fold the request's public_ssh into enable_ufw ("public", recorded so in the audit row).

    remote_bootstrap_vps takes no other key for it; UFW not asked for stays off whatever public_ssh says.
    """
    if opts.pop("public_ssh") and opts["enable_ufw"]:
        opts["enable_ufw"] = "public"


def register(app):
    @app.route("/api/remote/<int:remote_id>/bootstrap", methods=["POST"])
    @login_required
    @permission_required(MANAGE_REMOTES)
    @step_up_required
    def api_remote_bootstrap(remote_id):
        """Kick off a fresh-VPS bootstrap in the background.

        It runs updates, essential packages, UFW, SSH hardening, swap, fail2ban, LinuxGSM user, then
        reboot. Returns immediately; poll /bootstrap-status for live progress.
        """
        remote = get_remote(remote_id)
        refused = _refuse_on_panel_host(remote, i18n.Sentence("VPS bootstrap"))
        if refused:
            return refused
        from panel.services import host_reboot as _hr
        if _hr.reboot_busy(remote.id):
            return jsonify({"success": False,
                            "message": i18n.tr(_hr.busy_message(remote.display_name))}), 409
        data = _json_body()
        opts = {
            "set_timezone": data.get("timezone", "UTC"),
            "enable_ufw": _r12c_json_flag(data, "enable_ufw", True),
            "install_lgsm_deps": _r12c_json_flag(data, "install_lgsm_deps", True),
            "username": data.get("lgsm_user", ""),
            "install_fail2ban": _r12c_json_flag(data, "install_fail2ban", True),
            "do_reboot": _r12c_json_flag(data, "reboot", True),
            # Off unless the operator ticks it: never SSH from anywhere unasked (OWASP Top 10:2025 A02).
            "public_ssh": _r12c_json_flag(data, "public_ssh", False),
        }
        # Each switch is a JSON boolean or a 400: read by truthiness, {"reboot": "false"} rebooted
        # the host and {"enable_ufw": "no"} turned its firewall on.
        _r12c_bad = [k for k in ("enable_ufw", "install_lgsm_deps", "install_fail2ban", "do_reboot", "public_ssh")
                     if opts[k] is None]
        if _r12c_bad:
            # Named as the request names them: `do_reboot` is the panel's key, read from "reboot".
            _sent = [{"do_reboot": "reboot"}.get(k, k) for k in _r12c_bad]
            return jsonify({"success": False,
                            "message": i18n.tr("These options must be true or false: {names}.",
                                               names=", ".join(_sent))}), 400
        _r6g_public_ssh(opts)
        # Refused HERE as well as in the worker: the worker's refusal came after the kick-off
        # audit row below, which then recorded whatever timezone and account text was posted.
        bad = _sm._bsval_refusal(opts["set_timezone"], opts["username"])
        if bad:
            return jsonify({"success": False, "message": i18n.tr(bad)}), 400
        started, msg = _begin_bootstrap(app, remote_id, opts, current_user.id)
        if not started:
            return jsonify({"success": False, "message": i18n.tr(msg)}), 409
        # Audited at KICK-OFF, like remote_os_update: the work runs in the background and the
        # response returns immediately, so waiting for completion would mean a host could be
        # hardened, given a new user and rebooted with nothing in the log until it finished — or
        # nothing at all if it died partway. This is the most invasive thing the panel does to a
        # machine (SSH hardening, UFW, fail2ban, a new user, a reboot) and it was not audited at
        # all; the options are recorded because they decide what actually changed.
        log_action(current_user, "remote_bootstrap", target=remote.name,
                   detail="started — " + ", ".join("%s=%s" % (k, v) for k, v in sorted(opts.items())),
                   remote=remote)
        return jsonify({"success": True, "started": True})

    @app.route("/api/remote/<int:remote_id>/bootstrap-status")
    @login_required
    @permission_required(MANAGE_REMOTES)
    def api_remote_bootstrap_status(remote_id):
        """Live status of an in-progress (or just-finished) bootstrap job."""
        get_remote(remote_id)   # enforce access, like the route that starts the job
        with _bootstrap_lock:
            job = _bootstrap_jobs.get(remote_id)
            if not job:
                return jsonify({"status": "none"})
            # Auto-expire a finished job after a while so the completed/failed card
            # doesn't linger (or re-trigger) forever across page visits.
            if job["status"] in ("done", "failed") and (time.time() - job.get("updated", job["started"])) > 900:
                _bootstrap_jobs.pop(remote_id, None)
                return jsonify({"status": "none"})
            pct = int(job["step"] / job["total"] * 100) if job.get("total") else 0
            return jsonify({
                "status": job["status"],
                "step": job["step"],
                "total": job["total"],
                "percent": pct,
                # Written on the bootstrap's worker thread, with no viewer: kept as i18n.Sentences
                # and translated here, for whoever is asking.
                "step_name": i18n.tr(job["step_name"]),
                "message": i18n.tr(job.get("message", "")),
                "log": job["log"][-200:],
                "elapsed": int(time.time() - job["started"]),
            })

    @app.route("/api/remote/<int:remote_id>/bootstrap-dismiss", methods=["POST"])
    @login_required
    @permission_required(MANAGE_REMOTES)
    def api_remote_bootstrap_dismiss(remote_id):
        """Clear a finished (done/failed) bootstrap job so its card goes away."""
        get_remote(remote_id)   # enforce access, like the route that starts the job
        with _bootstrap_lock:
            job = _bootstrap_jobs.get(remote_id)
            if job and job["status"] in ("done", "failed"):
                _bootstrap_jobs.pop(remote_id, None)
        return jsonify({"success": True})


