"""Bringing a remote host onto the tailnet.

Moved out of register_routes() verbatim — see panel/routes/__init__.py for why.
"""
from flask import (jsonify)
from flask_login import (current_user, login_required)
from panel.ops.ssh_manager import (auth_key_hint, close_connection, remote_bootstrap_tailscale,
    remote_check_tailscale, remote_install_tailscale, remote_migrate_to_tailscale,
    remote_tailscale_finalize, remote_tailscale_up_url, r1231_migrated_public_ssh, tailscale_routes_problem)
from panel.ops import tailscale_integration as ts
from panel.security.auth import (MANAGE_REMOTES, get_host_remote, get_remote, log_action,
    permission_required)
from panel.security import privileged as _priv
from panel.security.account_guard import step_up_required
from panel.core import i18n
from panel.core.http import (_json_body, _json_str, _log_and_generic, _r12c_json_flag, _unreachable)
from panel.core.validation import HOST_RE
from app import (_refuse_on_panel_host)
from panel.routes._shared import (_r20b_audit_on_raise)
from panel.routes.remotes import (r36j_commit, r36j_host_claim)
from contextlib import ExitStack

# Why migrate and finalize refuse the panel host. Not the generic "it would reboot the panel": they
# reboot nothing. They are the steps after a REMOTE joins the tailnet, and they rewrite that host's
# record and firewall (migrate deletes its public 22/tcp rule).
_NOT_A_REMOTE_JOIN = i18n.Sentence(
    "{what} prepares a REMOTE VPS and can't target the panel's own host — it rewrites a joined "
    "remote's host record and firewall, and the panel's own host joins the tailnet from its own "
    "Tailscale page. Use the panel's own pages for updates, firewall and Tailscale.")


def register(app):
    _register_status_and_link_join(app)
    _register_finalize_and_install(app)
    _register_key_join_and_migrate(app)


def _register_status_and_link_join(app):
    """Tailscale on a remote: its status, and the login-link join."""
    @app.route("/api/remote/<int:remote_id>/tailscale-check")
    @login_required
    @permission_required(MANAGE_REMOTES)
    def api_remote_tailscale_check(remote_id):
        """Check if Tailscale is installed/running on the remote VPS."""
        # get_host_remote: on the panel's own host this is superadmin-only — it hands back the host's
        # tailnet IP and MagicDNS name, which tailscale.py's _sees_panel_host_tailnet hides from others.
        remote = get_host_remote(remote_id)
        try:
            status = remote_check_tailscale(remote)
            return jsonify({"success": True, **status})
        except ConnectionError:
            return _unreachable("remote tailscale-check")
        except Exception:
            return jsonify({"success": False, "error": _log_and_generic("request failed")}), 500

    @app.route("/api/remote/<int:remote_id>/tailscale-up", methods=["POST"])
    @login_required
    @permission_required(MANAGE_REMOTES)
    @step_up_required
    def api_remote_tailscale_up(remote_id):
        """Start `tailscale up` and return a browser login URL (no auth key needed)."""
        remote = get_remote(remote_id)
        # The same guard tailscale-install and tailscale-bootstrap carry, and for the reason
        # _refuse_on_panel_host states: these three "can change the tailnet identity of the very
        # machine the operator is reaching it through". This route IS the Tailscale join — the UI
        # offers it and tailscale-bootstrap as the two buttons in one dialog ("Get login link" vs
        # "Connect with key") — and it was the one of the pair that never got the server-side half.
        # manage_remotes.html hides the button for the local host, and a UI-only restriction on a
        # privileged action is not a restriction: the route still accepted the local host's id,
        # ran `tailscale up --ssh` on the panel's own machine and handed back the login URL, so
        # whoever called it chose which tailnet the panel host joined, with Tailscale SSH on.
        refused = _refuse_on_panel_host(remote, i18n.Sentence("Tailscale join"))
        if refused:
            return refused
        data = _json_body()
        # A JSON boolean or a 400: by truthiness the string "false" turned Tailscale SSH ON.
        enable_ssh = _r12c_json_flag(data, "enable_ssh", True)
        if enable_ssh is None:
            return jsonify({"success": False, "message": "enable_ssh must be true or false."}), 400
        bad_routes = tailscale_routes_problem(_json_str(data, "advertise_routes"))
        if bad_routes:
            return jsonify({"success": False, "message": i18n.tr(bad_routes)}), 400
        try:
            with _r20b_audit_on_raise("remote_tailscale_up", target=remote.name, remote=remote):
                ok, result = remote_tailscale_up_url(
                    remote,
                    enable_ssh=enable_ssh,
                    advertise_routes=_json_str(data, "advertise_routes"),
                )
            log_action(current_user, "remote_tailscale_up", target=remote.name, success=ok,
                       remote=remote)
            if not ok:
                # The host's `tailscale up` failed: an upstream failure (502), not the panel's (500).
                return jsonify({"success": False, "message": i18n.tr(result)}), 502
            if result == "ALREADY_CONNECTED":
                return jsonify({"success": True, "connected": True})
            return jsonify({"success": True, "connected": False, "url": result})
        except ConnectionError:
            return _unreachable("tailscale on a remote host")
        except Exception:
            return jsonify({"success": False, "message": _log_and_generic("request failed")}), 500


def _register_finalize_and_install(app):
    """Tailscale on a remote: post-join UFW finalize, and installing it."""
    @app.route("/api/remote/<int:remote_id>/tailscale-finalize", methods=["POST"])
    @login_required
    @permission_required(MANAGE_REMOTES)
    @step_up_required       # a firewall change: allows tailscale0 in the host's UFW
    def api_remote_tailscale_finalize(remote_id):
        """After a node joins the tailnet, allow tailscale0 in UFW and report status."""
        remote = get_remote(remote_id)
        # The host-kind check the other Tailscale routes here carry. This one changes a firewall,
        # and the panel host's own tailscale0 rule belongs to its own Tailscale page
        # (allow_tailscale_ufw), not to a remote's post-join step.
        refused = _refuse_on_panel_host(remote, i18n.Sentence("Tailscale finalize"), _NOT_A_REMOTE_JOIN)
        if refused:
            return refused
        try:
            with _r20b_audit_on_raise("remote_tailscale_finalize", target=remote.name, remote=remote):
                status, log = remote_tailscale_finalize(remote)
            # Opens tailscale0 in the remote's UFW — a firewall change, and the only one of this
            # file's five Tailscale actions that was not audited.
            #
            # `log` is non-empty only when the host's UFW read came back ACTIVE and the allow was
            # issued; remote_tailscale_finalize skips the allow otherwise and returns "". The audit
            # row used to key off status["running"], which is tailscaled's BackendState and says
            # nothing about the firewall — so a `ufw-status` that answered rc 127 (ufw absent) or
            # ("", "…timed out", -1) (the tailscale transport, which never raises) recorded a
            # successful firewall change that was never attempted. An audit row for an action that
            # did not happen is worse than no row — same reasoning as remote_vps.py:338-346.
            ufw_allowed = bool(log)
            log_action(current_user, "remote_tailscale_finalize", target=remote.name,
                       success=ufw_allowed,
                       detail=("tailscale0 allowed in UFW" if ufw_allowed
                               else "UFW rule NOT applied (inactive, absent, unreadable, or refused)"),
                       remote=remote)
            return jsonify({
                "success": True, "running": status.get("running", False),
                # So the caller can say the UFW sentence only when it is true, rather than
                # printing it on every finalize.
                "ufw_allowed": ufw_allowed,
                "tailscale_ip": status.get("tailscale_ip", ""),
                "dns_name": status.get("dns_name", ""), "log": log,
            })
        except ConnectionError:
            return _unreachable("tailscale on a remote host")
        except Exception:
            return jsonify({"success": False, "message": _log_and_generic("request failed")}), 500

    @app.route("/api/remote/<int:remote_id>/tailscale-install", methods=["POST"])
    @login_required
    @permission_required(MANAGE_REMOTES)
    @step_up_required
    def api_remote_tailscale_install(remote_id):
        """Install Tailscale on the remote VPS."""
        remote = get_remote(remote_id)
        refused = _refuse_on_panel_host(remote, i18n.Sentence("Tailscale install"))
        if refused:
            return refused
        try:
            with _r20b_audit_on_raise("remote_tailscale_install", target=remote.name, remote=remote):
                success, msg, log = remote_install_tailscale(remote)
            log_action(current_user, "remote_tailscale_install", target=remote.name, detail=msg, success=success,
                       remote=remote)
            return jsonify({"success": success, "message": msg, "log": log})
        except ConnectionError:
            return _unreachable("tailscale on a remote host")
        except Exception:
            return jsonify({"success": False, "message": _log_and_generic("request failed"), "log": ""}), 500


def _tsmigrate_refusal(remote):
    """api_remote_tailscale_migrate's refusals before it touches the host; None when it may run."""
    # Moves the host record onto Tailscale SSH and then deletes the host's public 22/tcp rule.
    # For the panel host that is its own firewall, and the record does not decide where its
    # commands run (is_local does) — nothing about it is a remote's migration.
    refused = _refuse_on_panel_host(remote, i18n.Sentence("Tailscale migration"), _NOT_A_REMOTE_JOIN)
    if refused:
        return refused
    # Superadmin only, for the reason remotes._delegated_retarget_refusal gives on the edit
    # form: this REPOINTS the row (its new address is whatever the host's own `tailscale
    # status` names) and moves it onto the panel's own tailnet identity. A delegated admin who
    # is root on a host they added with a password could make it report any node of the
    # panel's tailnet, and the login test would pass — it proves the PANEL can reach that
    # node, not that the requester may — after which every MANAGE_REMOTES action on "their"
    # row ran as root on a machine they were never granted.
    if current_user.is_superadmin:
        return None
    log_action(current_user, "remote_tailscale_migrate", target=remote.name,
               detail="refused: only a superadmin can migrate a host", success=False,
               remote=remote)
    return jsonify({"success": False, "message": i18n.tr(
        "Only a superadmin can move a host onto the panel's Tailscale identity — a "
        "successful Tailscale login proves the panel can reach the host, not that you "
        "can. Ask a superadmin to migrate it.")}), 403


def _r36j_claim(claims, claim, host, own_id):
    """The migration's refuse hook: the same-host refusal for `host`:22, or None with the address claimed.

    The claim lives on the route's ExitStack `claims` (released when the route returns, on every path);
    its token is appended to `claim` for the store's re-check.
    """
    why, token = claims.enter_context(r36j_host_claim(host, 22, own_id=own_id))
    claim.append(token)
    return why


def _r36j_store_migration(remote, new_host, claim):
    """Point `remote` at Tailscale SSH on `new_host` and commit: None, or the 409 when that is another row now."""
    remote.host = new_host
    remote.auth_method = "tailscale"
    remote.auth_credential = ""
    remote.port = 22
    same = r36j_commit(new_host, 22, own_id=remote.id, token=claim[0] if claim else None)
    return (jsonify({"success": False, "message": same}), 409) if same else None


def _tsmigrate_unusable(new_host, status):
    """The 400 for a migration that named no usable address; None when `new_host` may be stored."""
    if not new_host:
        # `status` is the REASON when the migration refused, and it was being thrown away
        # for one hardcoded sentence. The reasons are actionable and different from each
        # other — tailscaled down, SSH server not enabled, ACL refusing this node/user —
        # and the operator can only act on the one they actually hit.
        # i18n.tr: the reason is a fixed sentence, or a Sentence carrying the login test's own
        # words (remote_migrate_to_tailscale), shown whole in the viewer's language.
        return jsonify({"success": False, "message": i18n.tr(
            status if isinstance(status, str) and status
            else "Tailscale is not running on the remote")}), 400
    if not (isinstance(new_host, str) and HOST_RE.match(new_host)):
        # The name came from the host's own stdout; it becomes the stored address, which
        # every later command is built from. Store only what the add form would accept.
        return jsonify({"success": False, "message": i18n.tr(
            "The host reported a Tailscale address the panel can't use, so nothing was "
            "changed.")}), 400
    return None


def _register_key_join_and_migrate(app):
    """Tailscale on a remote: pre-auth-key join, and moving the host record to Tailscale SSH."""
    @app.route("/api/remote/<int:remote_id>/tailscale-bootstrap", methods=["POST"])
    @login_required
    @permission_required(MANAGE_REMOTES)
    @step_up_required
    def api_remote_tailscale_bootstrap(remote_id):
        """Authenticate and configure Tailscale on the remote VPS.

        Requires a Tailscale pre-auth key.
        """
        remote = get_remote(remote_id)
        refused = _refuse_on_panel_host(remote, i18n.Sentence("Tailscale join"))
        if refused:
            return refused
        data = _json_body()
        auth_key = _json_str(data, "auth_key")
        # A JSON boolean or a 400: by truthiness the string "false" turned Tailscale SSH ON.
        enable_ssh = _r12c_json_flag(data, "enable_ssh", True)
        if enable_ssh is None:
            return jsonify({"success": False, "message": "enable_ssh must be true or false."}), 400
        advertise_routes = _json_str(data, "advertise_routes")

        if not auth_key:
            return jsonify({"success": False, "message": i18n.tr(auth_key_hint(ts.control_url()))}), 400
        bad_routes = tailscale_routes_problem(advertise_routes)
        if bad_routes:
            return jsonify({"success": False, "message": i18n.tr(bad_routes)}), 400

        try:
            # The key is never in the row: a VerbError's text is the boundary's fixed refusal.
            with _r20b_audit_on_raise("remote_tailscale_bootstrap", target=remote.name, remote=remote):
                success, msg, log = remote_bootstrap_tailscale(
                    remote, auth_key=auth_key,
                    enable_ssh=enable_ssh,
                    advertise_routes=advertise_routes,
                )
            log_action(current_user, "remote_tailscale_bootstrap", target=remote.name, detail=msg, success=success,
                       remote=remote)
            return jsonify({"success": success, "message": i18n.tr(msg), "log": log})
        except ConnectionError:
            return _unreachable("tailscale on a remote host")
        # A VerbError is the privilege boundary REFUSING the value — "not an auth key" — which is
        # a bad request, not a panel fault. api_tailscale_serve already answers 400 for its own
        # mount-point refusal and says why: the branches below report every host failure as a 502,
        # right for "the host refused the command", wrong for "you pasted something that isn't a
        # key", and the two are not distinguishable from the message.
        except _priv.VerbError:
            # A FIXED message. Interpolating the VerbError put exception text in the response —
            # ours today ("not an auth key"), but the boundary raises it from several places and
            # "what the validator said" is not a contract this endpoint should re-export to the
            # browser. The 400 already tells the form which field to blame.
            return jsonify({"success": False,
                            "message": "That isn't a usable Tailscale auth key."}), 400
        except Exception:
            return jsonify({"success": False, "message": _log_and_generic("request failed"), "log": ""}), 500

    @app.route("/api/remote/<int:remote_id>/tailscale-migrate", methods=["POST"])
    @login_required
    @permission_required(MANAGE_REMOTES)
    @step_up_required
    def api_remote_tailscale_migrate(remote_id):
        """After bootstrapping, migrate the RemoteServer record to use Tailscale SSH."""
        remote = get_remote(remote_id)
        refused = _tsmigrate_refusal(remote)
        if refused:
            return refused
        try:
            with ExitStack() as claims:
                # Tailscale SSH is port 22 on the tailnet address: refused when another row is that
                # host, and the address claimed from that answer, across the Tailscale SSH test and
                # the store, to the port 22 deletes (remotes.r36j_host_claim).
                claim, old_host = [], remote.host
                new_host, status = remote_migrate_to_tailscale(
                    remote, refuse=lambda host: _r36j_claim(claims, claim, host, remote.id))
                refused = _tsmigrate_unusable(new_host, status) or _r36j_store_migration(remote, new_host, claim)
                if refused:
                    return refused
                close_connection(remote)
                # Stored first: a store that failed after the close left the row on an address nobody could
                # reach. Then closed, and read back.
                closed, said = r1231_migrated_public_ssh(remote)

            log_action(current_user, "remote_tailscale_migrate",
                       target=remote.name,
                       detail=f"{old_host} -> {new_host} (Tailscale SSH); public SSH "
                              + ("closed" if closed else "NOT confirmed closed"), remote=remote)
            return jsonify({
                "success": True,
                "message": i18n.tr(i18n.Sentences(
                    i18n.Sentence("Migrated to Tailscale SSH: {host}.", host=new_host), said)),
                "public_ssh_closed": closed,
                "old_host": old_host,
                "new_host": new_host,
                "tailscale_ip": status.get("tailscale_ip", ""),
                "dns_name": status.get("dns_name", ""),
            })
        except ConnectionError:
            return _unreachable("tailscale on a remote host")
        except Exception:
            return jsonify({"success": False, "message": _log_and_generic("request failed")}), 500
