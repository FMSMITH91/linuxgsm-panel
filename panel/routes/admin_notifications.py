"""Admin notification channels: Telegram and Discord setup and test.

Moved out of register_routes() verbatim — see panel/routes/__init__.py for why.
"""
from flask import (flash, jsonify, redirect, render_template, request, session, url_for)
from flask_login import (current_user, login_required)
from panel.core import (i18n)
from panel.core.config import (encrypt_secret, load_config, update_config)
from panel.core.clock import utcnow
from panel.db.models import (Group, Invite, User, db)
from panel.security.auth import (MANAGE_USERS, _group_within_reach, _my_group_reach, can_administer_user,
                                 grantable_groups, hash_password, log_action,
    permission_required, superadmin_required)
from panel.services import (notifications)
from panel.security.account_guard import step_up_required
from panel.security import owner as _owner
from panel.services.monitoring import _autoblock_threshold
from panel.services import host_reboot as _hr
from panel.services import upstream_versions as _upstream
from sqlalchemy.exc import IntegrityError
from panel.core.http import (_form_credential, _form_err, _form_ok, _json_body, _json_str)
from panel.core.validation import (_int_or, _valid_hex_color, generate_password,
                                   password_problem, username_problem)
from app import (_new_user_language)
from panel.core import outside_services, session_policy
from panel.routes.groups import _posted_ids
from panel.routes import tls_cert as _tls_cert
from panel.routes import root_cron as _root_cron
from panel.routes import sftp_settings as _sftp_settings
from panel.routes import schedules as _schedules
from panel.services import tls_own as _tls_own


def register(app):
    _register_panel_settings(app)
    _register_notifications(app)
    _register_user_edits(app)
    _register_invites(app)
    _register_user_delete(app)
    _tls_cert.register(app)   # the HTTPS certificate card on the Settings page
    _schedules.register(app)  # the Schedules card on the Settings page
    _root_cron.register(app)  # the panel owner's root cron page, switched on from that card
    _sftp_settings.register(app)  # the SFTP card on the Settings page and the Account page's SFTP keys


def _register_panel_settings(app):
    """The panel settings page and its save."""
    @app.route("/settings")
    @login_required
    @superadmin_required
    def panel_settings():
        cfg = load_config()
        # The values in force, read as the boot reads them (session_policy: coerced and held to
        # the form's ranges). A bare int() here raised on a hand-edited `Infinity` or "abc", and the
        # Settings page answered 500.
        return render_template("settings.html", languages=i18n.LANGUAGES, tls=_tls_own.settings_view(cfg, app.config),
                               settings=dict(
            session_policy.form_values(cfg), **{
            "site_title": cfg.get("site_title", "LinuxGSM Panel"),
            "site_domain": cfg.get("site_domain", ""),
            "login_tagline": cfg.get("login_tagline", ""),
            "accent_color": _valid_hex_color(cfg.get("accent_color")),
            # Always concrete — an older install may still hold "" from the removed
            # "creator's language" option, which means English.
            "default_language": (cfg.get("default_language") or "en"),
            "session_protection": cfg.get("session_protection", "strong"),
            "autoblock_threshold": _autoblock_threshold(),
            "reboot_wait_max_hours": _hr.wait_max_hours(),
            "reboot_restore_no_autostart": _hr.restore_no_autostart(),
            "require_2fa": bool(cfg.get("require_2fa")),
            "upstream_min_age_days": _upstream.age_days(cfg.get(_upstream.AGE_KEY, _upstream.DEFAULT_AGE_DAYS)),
            "upstream_age_short": _upstream.age_days(cfg.get(_upstream.AGE_KEY, _upstream.DEFAULT_AGE_DAYS))
            < _upstream.DEFAULT_AGE_DAYS,
        }),
            outside=outside_services.form_rows(cfg))

    @app.route("/settings/save", methods=["POST"])
    @login_required
    @superadmin_required
    @step_up_required       # it can switch step-up, 2FA and session binding off, or redirect alerts
    def panel_settings_save():
        f = request.form
        title = _json_str(f, "site_title")[:80] or "LinuxGSM Panel"
        domain = _json_str(f, "site_domain")[:255]
        tagline = _json_str(f, "login_tagline")[:200]
        accent = _valid_hex_color(f.get("accent_color"))          # "" if blank/invalid -> built-in
        lang = _json_str(f, "default_language")
        lang = lang if lang in i18n.LANGUAGES else "en"           # always store a real language
        protection = f.get("session_protection") if f.get("session_protection") in ("strong", "basic") else "strong"
        # Idle minutes, absolute hours and remember-me days; refused only when the idle timeout
        # would outlast the absolute limit (a value past OWASP's range is noted, never refused).
        lifetimes, _why = session_policy.parse_form(f)
        if _why:
            flash(_why, "danger")
            return redirect(url_for("panel_settings"))
        # No autoblock_threshold here: it is set on a host page's Security tab (the one editor, beside
        # the switch it governs), and this form no longer carries it. Read with a default, as it was,
        # a save of this page would have put every install back to 20.
        reboot_wait = max(0, min(_int_or(f.get("reboot_wait_max_hours"),
                                         _hr.DEFAULT_WAIT_HOURS), 720))
        reboot_restore = bool(f.get("reboot_restore_no_autostart"))
        outside = outside_services.parse_form(f)      # {} when the post has no switches block
        # The minimum release age rides the switches' block: a post without it keeps the stored value.
        if outside:
            outside[_upstream.AGE_KEY] = _upstream.age_days(f.get(_upstream.AGE_KEY))
        update_check_was = outside_services.enabled(outside_services.UPDATE_CHECK)
        changed = []

        def _mut(cfg):
            changed[:] = [session_policy.change_note(cfg, lifetimes),   # once, however often it runs
                          session_policy.switch_note(cfg, f.get("require_2fa"), protection),
                          outside_services.change_note(cfg, outside),
                          _age_note(cfg, outside)]
            cfg.update(outside)
            cfg.update({
                "site_title": title, "site_domain": domain, "login_tagline": tagline,
                "accent_color": accent, "default_language": lang, "session_protection": protection,
                "require_2fa": bool(f.get("require_2fa")),
                "reboot_wait_max_hours": reboot_wait,
                "reboot_restore_no_autostart": reboot_restore,
            }, **lifetimes)
            cfg.pop("session_lifetime_hours", None)   # replaced by session_idle_minutes
        update_config(_mut)
        # Session/security keys are read from app.config per request, so apply them live —
        # no panel restart needed for the change to take effect.
        session_policy.apply(app, lifetimes)
        app.config["SESSION_PROTECTION"] = protection
        app.config["REQUIRE_2FA"] = bool(f.get("require_2fa"))
        log_action(current_user, "settings_update", target="panel", detail="; ".join(c for c in changed if c))
        if outside.get(outside_services.UPDATE_CHECK, update_check_was) != update_check_was:
            _forget_update_status()
        flash("Settings saved.", "success")
        return redirect(url_for("panel_settings"))


def _age_note(cfg, outside):
    """The audit detail for a changed minimum release age ("" when unchanged or not posted)."""
    new = outside.get(_upstream.AGE_KEY)
    if new is None or _upstream.age_days(cfg.get(_upstream.AGE_KEY, _upstream.DEFAULT_AGE_DAYS)) == new:
        return ""
    return "Minimum release age: %d days" % new


def _forget_update_status():
    """Drop the cached update status, so a bot's !update reads the update check's new setting at once."""
    from panel.ops import system_ops as _so
    _so._update_cache.update(ts=0.0, data=None)


def _register_notifications(app):
    """Admin notification channels: the page, saving them and a test send."""
    @app.route("/notifications")
    @login_required
    @superadmin_required
    def notifications_settings():
        return render_template("notifications.html",
                               settings=notifications.settings_for_form(),
                               events=notifications.EVENTS)

    @app.route("/notifications/save", methods=["POST"])
    @login_required
    @superadmin_required
    @step_up_required       # it can switch step-up, 2FA and session binding off, or redirect alerts
    def notifications_save():
        f = request.form
        # A blank secret field means "keep the stored one" (None), so the real token/webhook is
        # never required to round-trip through the browser just to change a toggle.
        tg_token = _json_str(f, "telegram_token")
        dc_webhook = _json_str(f, "discord_webhook")
        dc_bot_token = _json_str(f, "discord_bot_token")
        nt_token = _json_str(f, "ntfy_token")
        # Who may run the bots' state-changing commands. save_settings validates these itself (it
        # is the sink); parsing here as well is only so an entry that is not an id is SHOWN, not
        # silently dropped — a typo would otherwise be the unexplained reason someone can't /stop.
        tg_users = f.get("telegram_command_users", "")
        dc_users = f.get("discord_command_users", "")
        rejected = (notifications.parse_command_users(tg_users)[1]
                    + notifications.parse_command_users(dc_users)[1])
        notifications.save_settings(
            telegram={"enabled": bool(f.get("telegram_enabled")),
                      "chat_id": f.get("telegram_chat_id", ""),
                      "accept_commands": bool(f.get("telegram_accept_commands")),
                      "command_users": tg_users,
                      "token": (tg_token or None)},
            discord={"enabled": bool(f.get("discord_enabled")),
                     "webhook": (dc_webhook or None),
                     "bot_token": (dc_bot_token or None),
                     "channel_id": f.get("discord_channel_id", ""),
                     "accept_commands": bool(f.get("discord_accept_commands")),
                     "command_users": dc_users},
            ntfy={"enabled": bool(f.get("ntfy_enabled")),
                  "server": f.get("ntfy_server", ""),
                  "topic": f.get("ntfy_topic", ""),
                  "private_network": bool(f.get("ntfy_private_network")),
                  "token": (nt_token or None)},
            events={k: bool(f.get("event_" + k)) for k in notifications.EVENTS},
            thresholds={"disk_pct": f.get("threshold_disk"), "load_pct": f.get("threshold_load"),
                        "mem_pct": f.get("threshold_mem"), "load_mins": f.get("threshold_mins")},
            include_details=bool(f.get("include_details")),
        )
        log_action(current_user, "notifications_update", target="panel")
        flash("Notification settings saved.", "success")
        if rejected:
            flash(i18n.tr("These weren't saved as allowed users, because a user ID is digits only: "
                          "{ids}", ids=", ".join(rejected[:10])), "warning")
        return redirect(url_for("notifications_settings"))

    @app.route("/api/notifications/test", methods=["POST"])
    @login_required
    @superadmin_required
    @step_up_required       # sends to whatever endpoint and token are typed, the stored ones as fallback
    def notifications_test():
        b = _json_body()
        # Test the values typed into the form (so you don't have to Save first); blank fields fall
        # back to whatever's already saved.
        ok, msg = notifications.test_send(
            _json_str(b, "channel"),
            token=_json_str(b, "token") or None,
            chat_id=_json_str(b, "chat_id") or None,
            webhook=_json_str(b, "webhook") or None,
            server=_json_str(b, "server") or None,
            topic=_json_str(b, "topic") or None,
            # The form's switch when it sent one (a JSON boolean), else the saved setting.
            private_network=b.get("private_network") if isinstance(b.get("private_network"), bool) else None,
        )
        # Translated: the failure is a Sentence ("{service} error: {detail}"), the rest catalog keys.
        return jsonify({"success": ok, "message": i18n.tr(msg)})


def _register_user_edits(app):
    """Adding and editing user accounts."""
    @app.route("/users/add", methods=["POST"])
    @login_required
    @permission_required(MANAGE_USERS)
    @step_up_required
    def add_user():
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        display_name = request.form.get("display_name", username).strip()
        is_superadmin = request.form.get("is_superadmin") == "on"

        # Only a superadmin may grant superadmin — otherwise a user with just MANAGE_USERS
        # could create a superadmin account and log in as it (privilege escalation).
        if is_superadmin and not current_user.is_superadmin:
            return _form_err("Only a superadmin can grant superadmin.", "manage_users")

        _uerr = username_problem(username)
        if _uerr:
            return _form_err(_uerr, "manage_users")

        existing = User.query.filter_by(username=username).first()
        if existing:
            return _form_err("Username already exists.", "manage_users")

        # New users start in the configured default UI language (Settings → Localization);
        # each user can change their own afterwards.
        new_lang = _new_user_language(load_config(), i18n.LANGUAGES)
        # The panel picks the password, not the admin. A password one person invents for another is
        # the one they will reuse for the next account, or a house pattern with the username in it;
        # and it has to be relayed anyway, so it is a handover credential from the moment it exists.
        # Generating it makes it random, and must_change_password makes it temporary.
        password = generate_password()
        user = User(
            username=username,
            password_hash=hash_password(password),
            email=encrypt_secret(email) if email else None,
            display_name=display_name,
            is_superadmin=is_superadmin,
            language=new_lang,   # already validated against i18n.LANGUAGES by _new_user_language
            must_change_password=True,
        )
        # Add to selected groups — same rule as edit_user. Creating an account in a group you
        # could not join yourself is the same escalation with an extra step (the generated
        # password is handed straight back, so the attacker just logs in as it).
        user.groups = grantable_groups(_posted_ids("groups"))

        db.session.add(user)
        db.session.commit()
        log_action(current_user, "add_user", target=username)
        notifications.notify("account_change", "New user created",
                             "%s created the user '%s'%s."
                             % (current_user.username, username, " (SUPER ADMIN)" if is_superadmin else ""))
        return _form_credential(i18n.tr("User '{name}' created.", name=username), "manage_users",
                                username=username, password=password)

    @app.route("/users/<int:user_id>/edit", methods=["POST"])
    @login_required
    @permission_required(MANAGE_USERS)
    @step_up_required
    def edit_user(user_id):
        # Hashed before anything is read or written: the hash yields the hub, and the flush below takes
        # SQLite's write lock, under which every other writer in the panel waited (_apply_resets).
        fresh = _fresh_password() if _reset_asked() else None
        user = User.query.get_or_404(user_id)
        form = _edit_form(user)
        want_superadmin = form["is_superadmin"] == "on"
        # A user with only MANAGE_USERS must not be able to touch a superadmin account, nor
        # grant/revoke superadmin — either would be a privilege escalation (e.g. resetting a
        # superadmin's password and logging in as them, or promoting themselves).
        _refused = _edit_user_refusal(user, want_superadmin) or _self_reset_refusal(user)
        if _refused:
            return _form_err(_refused, "manage_users")
        # The owner's account (panel/security/owner.py): nobody else may change it, and the owner
        # may not deactivate, demote or rename it. Every account is refused deactivating itself.
        _refused = _owner.owner_edit_refusal(current_user, user, form)
        if _refused:
            return _owner.refuse(current_user, user, _owner_edit_what(user), _refused, "manage_users")

        # Renaming. Admins could change everything about an account EXCEPT the name it signs in
        # with, so a typo at creation (or a person changing theirs) meant deleting the account and
        # making a new one — losing its groups, its 2FA and its audit history. The field is
        # optional: a form that omits it leaves the name alone.
        _old_username = user.username
        _rename_err = _apply_rename(user)
        if _rename_err:
            return _form_err(_rename_err, "manage_users")

        _apply_profile_fields(user, form["is_active"] == "on")
        user.is_superadmin = want_superadmin

        # THE LOCKOUT GUARD RUNS HERE, before anything below can commit. It used to sit at the very
        # end, after the password-reset and 2FA branches — and each of those calls log_action(),
        # which ends in db.session.commit(). So on the one edit that matters most (the sole
        # superadmin unticking "Super admin" while also ticking "Reset password", both controls in
        # the SAME form in manage_users.html) the demotion was already committed by the time the
        # guard looked. Its db.session.rollback() then had nothing to undo, and the route answered
        # "That change would leave no active superadmin — aborted." with zero superadmins left and
        # the web UI locked for everyone, recoverable only through manage.py.
        #
        # Driven end to end before this moved: superadmins before 1, route answered 400 with the
        # abort message, superadmins after 0.
        #
        # Nothing between here and the commit changes is_superadmin or is_active, so checking at
        # this point is the same question asked while the answer can still be acted on.
        db.session.flush()
        if User.query.filter_by(is_superadmin=True, is_active=True).count() == 0:
            db.session.rollback()
            return _form_err("That change would leave no active superadmin — aborted.", "manage_users")

        _pending_audit = []      # (action, target, detail) — written after the commit below
        new_password = _apply_resets(user, _pending_audit, fresh)

        # Update groups. Through grantable_groups, not straight from the form: a delegated
        # MANAGE_USERS admin could otherwise edit their OWN account and tick a privileged group,
        # picking up its permissions on the next request — the exact escalation _grantable_perms
        # exists to stop, reached from the membership side instead of the permission side.
        # groups._posted_ids, like add_user and create_invite. This one was bare int(), so
        # `groups=abc` raised straight out of the handler — a 500, and worse in combination: the
        # password-reset branch above used to have committed by now, so the account was left with
        # a reset password and revoked sessions that nobody ever saw. The isdecimal() that
        # replaced it was not "an id" either: 5,000 ASCII digits passed it and int() raised (the
        # same 500), 2**64 overflowed the SQLite driver, and '١٢' was read as group 12.
        if form["groups"]:
            group_ids = _posted_ids("groups")
            user.groups = grantable_groups(group_ids, existing=list(user.groups or []))

        db.session.commit()
        _audit_user_edit(user, _old_username, _pending_audit)
        if new_password:
            notifications.notify("account_change", "Password reset",
                                 "%s reset the password for '%s'."
                                 % (current_user.username, user.username))
            return _form_credential(i18n.tr("User '{name}' updated.", name=user.username), "manage_users",
                                    username=user.username, password=new_password)
        return _form_ok(i18n.tr("User '{name}' updated.", name=user.username), "manage_users")


def _register_invites(app):
    """Invite links: minting, revoking and redeeming them."""
    @app.route("/users/invite", methods=["POST"])
    @login_required
    @superadmin_required
    @step_up_required
    def create_invite():
        """Mint a one-time link that lets someone create their OWN account.

        Superadmin only, because an invite decides what the resulting account can do. The
        alternative it replaces is an admin inventing a username and relaying a generated password
        over chat — a working credential sitting in a third place from the moment it exists. This
        carries no credential: the person opens it once, picks their own name and password, and the
        link dies.
        """
        hours = _int_or(request.form.get("hours"), Invite.INVITE_TTL_HOURS)
        hours = max(1, min(int(hours), 24 * 30))        # an hour to a month
        want_super = request.form.get("is_superadmin") == "on"
        group_ids = _posted_ids("groups")
        # Through grantable_groups, exactly like add_user: a superadmin minting an invite still
        # cannot hand out a group the escalation guard would refuse them directly.
        groups = grantable_groups(group_ids)
        # Bounded, so the list that holds every live invite's Revoke button stays a page.
        _live = Invite.query.filter(Invite.used_at.is_(None), Invite.revoked_at.is_(None),
                                    Invite.expires_at > utcnow()).count()
        if _live >= Invite.MAX_LIVE:
            return _form_err(i18n.tr("There are already {n} invite links that still work. Revoke the "
                                     "ones you no longer need, or let them expire, before making "
                                     "another.", n=_live), "manage_users", code=409)
        inv, token = Invite.mint(current_user, hours=hours, superadmin=want_super,
                                 group_ids=[g.id for g in groups],
                                 note=request.form.get("note", ""))
        code = _invite_code_for(inv, want_super)
        db.session.add(inv)
        db.session.commit()
        log_action(current_user, "invite_created", target=inv.note or "(no note)",
                   detail="expires in %dh%s%s" % (hours, " — GRANTS SUPERADMIN" if want_super else "",
                                                 _NO_CODE.get(code is None, "")))
        # Shown once, like a generated password: only the hash is stored, so if this is missed the
        # link is gone and a new invite has to be minted. The code likewise.
        return _form_credential("Invite link created — send it to them. It works once.",
                                "manage_users", username="Invite link", kind="invite", code=code,
                                # Shown only to the superadmin who minted it, on the host they
                                # reached the panel by.
                                # nosemgrep: python.flask.security.audit.flask-url-for-external-true.flask-url-for-external-true
                                password=url_for("redeem_invite", token=token, _external=True))

    @app.route("/users/invite/<int:invite_id>/revoke", methods=["POST"])
    @login_required
    @superadmin_required
    @step_up_required
    def revoke_invite(invite_id):
        """Take back an invite that has not been redeemed.

        Without this, a link sent to the wrong address could only be waited out — and the TTL goes
        up to 30 days. Redeemed invites are left alone: the account already exists, so there is
        nothing to take back and the row is the only record of where it came from.
        """
        inv = db.session.get(Invite, invite_id)
        if inv is None:
            return _form_err("That invite no longer exists.", "manage_users", code=404)
        _note, _by = inv.note, inv.created_by_id   # read before the UPDATE expires the row
        # Claimed the same way redemption claims it: one UPDATE ... WHERE used_at IS NULL, not a
        # read followed by a write. Redemption's own comment says it — "checking is_usable above
        # and trusting it would be a race" — and this side was the read-then-write half of that
        # same race: a link redeemed between the check and the commit produced a row stamped BOTH
        # used and revoked, and a flash saying the link no longer works to an admin whose invitee
        # had just created their account.
        _claimed = (Invite.query
                    .filter(Invite.id == invite_id, Invite.used_at.is_(None),
                            Invite.revoked_at.is_(None))
                    .update({"revoked_at": utcnow()}, synchronize_session=False))
        db.session.commit()
        if _claimed:
            log_action(current_user, "invite_revoked", target=_note or "(no note)",
                       detail="created by user id %s" % (_by,))
            return _form_ok("Invite revoked — the link no longer works.", "manage_users")
        # Nothing claimed: re-read to say WHICH, rather than reporting a revocation that did not
        # happen. Already-revoked stays a success — the caller wanted it gone and it is.
        inv = db.session.get(Invite, invite_id)
        if inv is not None and inv.used_at is not None:
            return _form_err("That invite was already redeemed — revoking it would change nothing.",
                             "manage_users")
        if inv is None:
            return _form_err("That invite no longer exists.", "manage_users", code=404)
        return _form_ok("Invite revoked — the link no longer works.", "manage_users")

    @app.route("/invite/<token>", methods=["GET", "POST"])
    def redeem_invite(token):
        """Create your own account from a one-time link. NO login required — that is the point.

        The invite decides what the account gets (groups, superadmin); the person decides only
        their username and password. Anything else would be a privilege they awarded themselves.
        """
        inv = Invite.by_token(token)
        # An invite is a delegation, and it must not outlive the authority behind it: an admin who
        # is offboarded — demoted, deactivated, deleted — would otherwise leave live invites behind
        # for up to 30 days, still handing out whatever they promised, superadmin included.
        # Checked on GET as well as POST, so a dead invite never even shows the form.
        _creator = _invite_creator(inv)
        if inv is None or not inv.is_usable or not inv.authority_intact(_creator):
            # One message for missing, used and expired alike: a link that says "already used"
            # confirms it was real, which is information a stranger holding a guessed token has
            # not earned. There is nothing the person can do differently either way.
            return render_template("invite.html", invalid=True), 404
        if not _invite_code_passed(inv):
            return _invite_code_step(inv, token)
        if request.method == "GET":
            return render_template("invite.html", invalid=False, token=token, invite=inv)

        username, password, _ferr = _invite_form()
        if _ferr:
            return render_template("invite.html", invalid=False, token=token, invite=inv,
                                   error=_ferr), 400

        # Hashed BEFORE the claim: the claim takes SQLite's write lock, and bcrypt under it held
        # every other writer in the panel for the length of the hash.
        _pw_hash = hash_password(password)
        claimed, _creator = _claim_invite(inv)
        if not claimed:
            return render_template("invite.html", invalid=True), 404

        user = User(username=username, password_hash=_pw_hash,
                    display_name=username, is_superadmin=bool(inv.grants_superadmin),
                    is_active=True, language=_new_user_language(load_config(), i18n.LANGUAGES))
        # must_change_password stays False: they chose this password themselves, nobody handed it
        # to them, so there is nothing to rotate away from.
        # The GROUPS must still be within the creator's authority, not just the superadmin flag.
        #
        # authority_intact() covers the flag, and deliberately stays a pure predicate — it takes a
        # creator and touches no session. Groups need the database, so the re-validation belongs
        # here. Without it the delegation outlives the authority on the other axis: minting is
        # superadmin-only and the groups were checked against the minter AT MINT TIME (for a
        # superadmin, everything), so a superadmin who minted an invite into a privileged group
        # and was then DEMOTED — while staying active, so the flag check passes — left a live link
        # that still created an account holding the permissions they had just lost. Whoever kept
        # the link, including them, could redeem it.
        #
        # Same rule grantable_groups applies everywhere else: a superadmin may grant anything,
        # anyone else only a group whose permissions are a SUBSET of their own. Fail CLOSED on the
        # whole invite rather than quietly granting less than it promised — the person redeeming
        # it would otherwise get an account that silently lacks what they were told they'd have.
        #
        # ALL of that rule, though, and this copy applied a third of it. grantable_groups'
        # _within_my_reach (panel/security/auth.py) asks three questions — permissions, whole-host
        # grants (Group.servers) and per-server grants (Group.game_servers) — because a group's
        # permission set is not the only thing membership hands you. The test here was the
        # permissions subset alone, so a group whose permissions the demoted minter still held —
        # or, worse, one carrying NO permissions at all, where `set() <= _mine` is trivially true —
        # sailed through with its host and server grants intact, and the new account could reach
        # every server on a host the minter had just lost. /users (grantable_groups) and /groups
        # (grantable_object_ids) both refuse that same grant to that same person; the invite was
        # the one door left open. Both helpers take an explicit user, so ask it about the creator.
        refused = _r32a_add_redeemed_user(user, inv, _creator, token)
        if refused is not None:
            return refused
        inv.used_by_id = user.id
        db.session.commit()
        session.pop(_CODE_OK, None)
        log_action(user, "invite_redeemed", target=username,
                   detail="from an invite created by user id %s" % (inv.created_by_id,))
        notifications.notify("account_change", "Account created from invite",
                             "'%s' created their account from an invite%s."
                             % (username, " (SUPER ADMIN)" if inv.grants_superadmin else ""))
        flash("Account created — sign in with your new username and password.", "success")
        return redirect(url_for("login"))


_NO_CODE = {True: " — no second code"}


def _invite_code_for(inv, want_super):
    """Give `inv` its second code when it gets one; the code as shown once, or None.

    Always for a superadmin invite, which no switch can turn off; on by default for the rest (the
    form's switch starts on, and a post without it means off).
    """
    if not (want_super or request.form.get("require_code") == "on"):
        return None
    code, inv.code_hash = Invite.new_code()
    return code


# The session key that says which invite's second code this browser has entered. Bound to the invite's
# id: the code admits that one invite and no other, and the invite itself works once.
_CODE_OK = "invite_code_ok"


def _invite_code_passed(inv):
    """True when `inv` needs no second code, or this browser has already entered it."""
    return not inv.code_hash or session.get(_CODE_OK) == inv.id


def _invite_code_step(inv, token):
    """The step before the account form: ask for the second code, check it, count a wrong one.

    OWASP Authentication Cheat Sheet, "Account Lockout": the counter belongs to the invite, not to
    an address, and the CODE_MAX_TRIES-th wrong code revokes the invite for good (logged, and the
    administrators alerted). The try is counted BEFORE the code is checked, with one conditional
    UPDATE that takes a try only while one is left, and given back when the code is right. Counted
    after, every request that arrived before the fifth wrong code was written had its guess checked:
    a burst of 40 had 18 checked against a limit of 5. The login and password-confirm throttles
    reserve their slot first in the same way.
    """
    if request.method == "GET" or "invite_code" not in request.form:
        return render_template("invite.html", invalid=False, token=token, invite=inv, ask_code=True)
    if not _reserve_code_try(inv):
        return _no_code_try_left(inv, token)
    if inv.code_matches(request.form.get("invite_code")):
        _give_back_code_try(inv)
        session[_CODE_OK] = inv.id
        log_action(None, "invite_code_ok", actor="(invite)", target=inv.note or "(no note)",
                   detail="invite id %s" % inv.id)
        return render_template("invite.html", invalid=False, token=token, invite=inv)
    left = _count_wrong_code(inv)
    if left <= 0:
        return render_template("invite.html", invalid=True, burned=True), 404
    return render_template("invite.html", invalid=False, token=token, invite=inv, ask_code=True,
                           error=i18n.tr("That code is not right. Tries left: {n}.", n=left)), 400


def _reserve_code_try(inv):
    """Count one try against `inv` before its code is checked: True, or False when none is left.

    A try still being checked counts, so at most CODE_MAX_TRIES codes are ever checked, however
    many arrive at once.
    """
    from sqlalchemy import func, update
    tried = func.coalesce(Invite.code_failures, 0)
    took = db.session.execute(update(Invite).where(
        Invite.id == inv.id, Invite.used_at.is_(None), Invite.revoked_at.is_(None),
        tried < Invite.CODE_MAX_TRIES).values(code_failures=tried + 1)).rowcount
    db.session.commit()
    return bool(took)


def _give_back_code_try(inv):
    """A right code: the try _reserve_code_try counted is not a wrong one, so it is taken back off."""
    from sqlalchemy import update
    db.session.execute(update(Invite).where(Invite.id == inv.id, Invite.code_failures > 0)
                       .values(code_failures=Invite.code_failures - 1))
    db.session.commit()


def _no_code_try_left(inv, token):
    """The answer when no try was left to take: the invite is burned, or its last tries are being checked."""
    db.session.refresh(inv)
    if not inv.is_usable:
        return render_template("invite.html", invalid=True, burned=True), 404
    return render_template("invite.html", invalid=False, token=token, invite=inv, ask_code=True,
                           error=i18n.tr("The last tries for this code are being checked. Try again in a moment.")), 429


def _count_wrong_code(inv):
    """Record one wrong code for `inv` (its try already counted); how many are left (0: now revoked)."""
    from sqlalchemy import update
    failures = db.session.query(Invite.code_failures).filter(Invite.id == inv.id).scalar() or 0
    burned = (failures >= Invite.CODE_MAX_TRIES and db.session.execute(
        update(Invite).where(Invite.id == inv.id, Invite.revoked_at.is_(None), Invite.used_at.is_(None))
        .values(revoked_at=utcnow())).rowcount)
    db.session.commit()
    log_action(None, "invite_code_wrong", actor="(invite)", target=inv.note or "(no note)",
               detail="invite id %s, wrong code %d of %d" % (inv.id, failures, Invite.CODE_MAX_TRIES),
               success=False)
    if burned:
        log_action(None, "invite_burned", actor="(invite)", target=inv.note or "(no note)",
                   detail="invite id %s revoked after %d wrong codes" % (inv.id, failures), success=False)
        notifications.notify("account_change", "Invite revoked after wrong codes",
                             "An invite link (%s) was revoked after %d wrong codes were entered for it."
                             % (inv.note or "no note", failures))
    return max(0, Invite.CODE_MAX_TRIES - failures)


def _register_user_delete(app):
    """Deleting a user account."""
    @app.route("/users/<int:user_id>/delete", methods=["POST"])
    @login_required
    @permission_required(MANAGE_USERS)
    @step_up_required
    def delete_user(user_id):
        user = User.query.get_or_404(user_id)
        # Only a superadmin may delete a superadmin (else a MANAGE_USERS user could remove
        # other admins), and never the last one.
        if user.is_superadmin and not current_user.is_superadmin:
            return _form_err("Only a superadmin can delete a superadmin account.", "manage_users")
        if not can_administer_user(current_user, user):
            return _form_err("That account holds permissions you don't have — "
                             "only a superadmin can delete it.", "manage_users")
        if user.is_superadmin and User.query.filter_by(is_superadmin=True).count() <= 1:
            return _form_err("Cannot delete the last superadmin.", "manage_users")
        if user.id == current_user.id:
            return _form_err("You can't delete your own account.", "manage_users")
        _refused = _owner.owner_delete_refusal(user)
        if _refused:
            return _owner.refuse(current_user, user, "deletion of the panel owner's account", _refused,
                                 "manage_users")
        username = user.username
        db.session.delete(user)
        db.session.commit()
        log_action(current_user, "delete_user", target=username)
        return _form_ok(i18n.tr("User '{name}' deleted.", name=username), "manage_users")


def _edit_user_refusal(user, want_superadmin):
    """Why the signed-in admin may not make this edit to `user`, or None when they may."""
    if not current_user.is_superadmin:
        if user.is_superadmin:
            return "Only a superadmin can modify a superadmin account."
        if want_superadmin != user.is_superadmin:
            return "Only a superadmin can change superadmin status."
        # ...and not an account that holds permissions this admin does not. The superadmin
        # flag was the ONLY actor-vs-target test, so MANAGE_USERS alone reached every other
        # account — and the branches below reset the password (handing the plaintext back)
        # and clear 2FA. See can_administer_user.
        if not can_administer_user(current_user, user):
            return ("That account holds permissions you don't have — "
                    "only a superadmin can edit it.")
    return None


def _owner_edit_what(user):
    """The audit row's words for a refused edit: of the owner's account, or of the actor's own."""
    if _owner.is_owner(user):
        return "an edit of the panel owner's account"
    return "deactivating their own account"


def _self_reset_refusal(user):
    """Why the signed-in admin may not reset their OWN password or 2FA here, or None.

    /account/password and /account/2fa/disable ask for the current password (and the second
    factor) before changing either. This form asks for neither, and can_administer_user(me, me)
    is always true — so a borrowed or stolen session of any MANAGE_USERS holder could tick both
    boxes on its own row, be handed a fresh password, clear 2FA, and sign the real owner out
    everywhere: a permanent takeover through the one door the re-auth did not guard. Resets on
    this page are for OTHER accounts; your own goes through the Account page.
    """
    if user.id != current_user.id:
        return None
    if request.form.get("reset_password") == "on" or request.form.get("reset_2fa") == "on":
        return ("To change your own password or two-factor settings, use your Account page — "
                "it asks for your current password first.")
    return None


def _apply_rename(user):
    """Rename `user` when the edit form asks to; returns the refusal, or None."""
    _new_username = (request.form.get("username") or "").strip()
    if _new_username and _new_username != user.username:
        _uerr = username_problem(_new_username)
        if _uerr:
            return _uerr
        if User.query.filter(User.username == _new_username, User.id != user.id).first():
            return "Username already exists."
        user.username = _new_username
    return None


# The edit form's switches and checkbox lists. An unticked checkbox posts nothing, so the form names each one it
# carries in a hidden `fields` input; one it does not carry (a scripted POST, a form without it) keeps the value.
_EDIT_SWITCHES = ("is_superadmin", "is_active")


def _edit_form(user):
    """The edit the form asks for: {"is_superadmin", "is_active": "on" or "", "username", "groups": carried}.

    A switch the request neither names in `fields` nor sends keeps the account's value. Read whole from the
    form, an edit that left out is_active deactivated the account (and signed it out everywhere), one that
    left out is_superadmin demoted it, and one with no groups emptied them.
    """
    shown = set(request.form.getlist("fields"))
    got = {"username": request.form.get("username", ""), "groups": "groups" in shown or "groups" in request.form}
    for name in _EDIT_SWITCHES:
        carried = name in shown or name in request.form
        got[name] = "on" if (request.form.get(name) == "on" if carried else getattr(user, name)) else ""
    return got


def _apply_profile_fields(user, active=None):
    """Set the display name, e-mail and active flag from the edit form; deactivating signs the account out.

    `active` is _edit_form's answer (None: the form's is_active as sent). An e-mail field the request does
    not send leaves the address as it is.
    """
    if active is None:
        active = request.form.get("is_active") == "on"
    user.display_name = (request.form.get("display_name") or user.display_name or "").strip()
    if "email" in request.form:
        _new_email = request.form.get("email", "").strip()
        user.email = encrypt_secret(_new_email) if _new_email else None
    _was_active = bool(user.is_active)
    user.is_active = active is True
    if _was_active and not user.is_active:
        # load_user() refuses an inactive account, so the sessions are already dead the moment
        # this commits. Clear the registry rows and bump the epoch anyway: an offboarded
        # account should not go on listing "active sessions" on its account page, and the
        # epoch is what invalidates a legacy cookie that carries no sid to delete.
        from panel.db.models import UserSession
        UserSession.query.filter_by(user_id=user.id).delete(synchronize_session=False)
        user.auth_epoch = (user.auth_epoch or 0) + 1
        user.revoke_outliving_credentials()   # the API token and the SFTP keys
        # Its alert devices too: an offboarded account's phone gets no more alerts (push_alerts also
        # checks is_active when it sends, for any other way an account is switched off).
        from panel.services.push_alerts import drop_user
        drop_user(user.id)


def _reset_asked():
    """Whether the edit form asks for a password or a 2FA reset."""
    return request.form.get("reset_password") == "on" or request.form.get("reset_2fa") == "on"


def _fresh_password():
    """(a generated password, its hash) for an account reset; the hash yields the hub (run_off_hub)."""
    password = generate_password()
    return password, hash_password(password)


def _apply_resets(user, _pending_audit, fresh=None):
    """The edit form's password and 2FA resets on ANOTHER account; returns the new password or None.

    `fresh` is _fresh_password's pair, made by the caller before it wrote anything: by now the edit's flush
    holds SQLite's write lock, and hashing here kept every other writer in the busy handler, which blocks the
    hub, so the whole panel stalled for the busy timeout (OWASP Denial of Service Cheat Sheet, "Software
    Design Concepts").

    Never the signed-in admin's own account — _self_reset_refusal turned that away before this
    runs — so the user whose password this generates is always someone who must then change it.
    """
    # Reset the password on request. Generated, never typed by the admin — same reasoning as
    # add_user. Resetting is an explicit tick, not a blank field that means "keep": an edit that
    # only renames someone must not quietly invalidate their login.
    new_password = None
    # A 2FA reset issues a new password too: the account's password may be one of 8 to 14
    # characters, allowed only while 2FA was on. The forced change that follows asks for 15 (OWASP
    # Authentication Cheat Sheet, "Implement Proper Password Strength Controls").
    _reset_2fa = request.form.get("reset_2fa") == "on" and user.totp_enabled
    if request.form.get("reset_password") == "on" or _reset_2fa:
        new_password, new_hash = fresh or _fresh_password()
        # set_password, not a bare assignment: the outgoing password joins the history, so a
        # user handed a reset cannot answer the forced change by typing back the password the
        # reset just took away from them.
        # nosemgrep: python.django.security.audit.unvalidated-password.unvalidated-password -- a generated password, not a typed one
        user.set_password(new_hash)
        user.auth_epoch = (user.auth_epoch or 0) + 1   # revoke existing sessions
        # ...and clear their registry rows, as the deactivate branch above does: the bump stops
        # them working, but they went on LISTING as live sessions on the account's page until
        # they idled out, the revoked devices among them.
        from panel.db.models import UserSession
        UserSession.query.filter_by(user_id=user.id).delete(synchronize_session=False)
        # The API token too. It is a SECOND credential for the same account, and it did not
        # answer to any of the controls that exist to take an account back: it carries no
        # auth_epoch, so a password change did not touch it, and "sign out everywhere" deleted
        # every UserSession row and left it working. app.py's note that "cookie theft is also
        # recoverable via sign out everywhere" was not true while one existed. Minting one
        # needs only a live session (no password, no 2FA), so an attacker with a stolen cookie
        # could leave themselves a key that survived the victim's whole recovery. An SFTP key is the
        # same kind of credential (no epoch, no session), so the account's keys go with it.
        user.revoke_outliving_credentials()
        # The password now belongs to two people: the admin who saw it, and its owner.
        user.must_change_password = True
        # DEFERRED, not written here. log_action commits, and a commit in the middle of a
        # handler makes every later guard unable to undo what came before it — see the lockout
        # note above, and the group-id parse below, which could 500 after this branch had
        # already committed a password reset that nobody ever saw.
        _pending_audit.append(("reset_user_password", user.username, ""))

    # Admin reset of a user's 2FA (for when they lose their authenticator).
    if _reset_2fa:
        user.totp_enabled = False
        user.totp_secret = None
        user.backup_codes = ""
        _pending_audit.append(("2fa_reset", user.username, ""))   # deferred — see above
    return new_password


def _audit_user_edit(user, _old_username, _pending_audit):
    """Write the edit's audit rows once it has committed: the deferred resets, a rename, the edit."""
    for _act, _tgt, _detail in _pending_audit:
        log_action(current_user, _act, target=_tgt, detail=_detail)
    if user.username != _old_username:
        # Its own entry, and keyed on the OLD name: every earlier row for this account is filed
        # under that, so this is the only line that connects the two.
        log_action(current_user, "rename_user", target=_old_username,
                   detail="renamed to '%s'" % user.username)
    log_action(current_user, "edit_user", target=user.username)


def _r32a_add_redeemed_user(user, inv, creator, token):
    """Give the new account the invite's groups and insert it: None, or the refusal to answer.

    The groups are re-validated against the creator's reach (see redeem_invite). The insert can
    still meet the same username, redeemed from another invite between _invite_form's "taken"
    check and here: the unique constraint answered a bare 500. The claim rolls back with it, so
    this invite stays usable for another name.
    """
    groups = _invited_groups(inv)
    if groups is not None:
        if _beyond_creator_reach(creator, groups):
            db.session.rollback()
            return render_template("invite.html", invalid=True), 404
        user.groups = groups
    db.session.add(user)
    try:
        db.session.flush()
    except IntegrityError:
        db.session.rollback()
        return render_template("invite.html", invalid=False, token=token, invite=inv,
                               error="That username is taken."), 400
    return None


def _claim_invite(inv):
    """Claim `inv` for this redemption: (True, its creator re-read) or, rolled back, (False, None)."""
    # Claim the invite FIRST, conditionally on it still being unused, so two submissions of the
    # same link cannot both make an account. The UPDATE ... WHERE used_at IS NULL is what makes
    # that atomic; checking is_usable in the route and trusting it would be a race.
    #
    # revoked_at is in the WHERE for the same reason, and it was not. is_usable asks three
    # questions (used, revoked, expired) and the claim asked one — so the race this comment
    # names was still open for the revoke half: an admin clicking Revoke between the is_usable
    # check and this UPDATE did not stop the redemption. The account was created anyway, the row
    # ended up stamped BOTH revoked and used, and the admin was told "Invite revoked — the link no
    # longer works" about a link that had just worked. revoke_invite already claims its side with
    # exactly this pair; this is the same shape from the other end.
    #
    # ...and expires_at, the third of is_usable's questions, for the same reason. The route's
    # checks ran before the form was read, and a request that skips csrf.protect() (a Bearer
    # header and no cookie) first reads its body in _invite_form() — a green socket read that a
    # client can hold open for as long as it likes. An invite that expired while it waited was
    # redeemed anyway (Aikido 745379189).
    claimed = (db.session.query(Invite)
               .filter(Invite.id == inv.id, Invite.used_at.is_(None),
                       Invite.revoked_at.is_(None), Invite.expires_at > utcnow())
               .update({"used_at": utcnow()}, synchronize_session=False))
    if not claimed:
        db.session.rollback()
        return False, None
    # The minter's authority, re-read UNDER that write lock. authority_intact in the route answered
    # for whoever the session loaded before the body arrived; a demotion or deactivation that
    # committed while it was held left the redemption deciding on a stale row, and an ACTIVE
    # SUPERADMIN account appeared after its minter's offboarding. Nothing can commit a demotion
    # now until this transaction ends, so the answer holds for the account the route creates — and
    # _beyond_creator_reach reads the same fresh row.
    creator = _invite_creator(inv, fresh=True)
    if not inv.authority_intact(creator):
        db.session.rollback()
        return False, None
    return True, creator


def _invite_creator(inv, fresh=False):
    """The account that minted `inv`: None for no invite, no recorded creator, or a deleted one.

    `fresh`: re-read the row rather than trust the session's copy — its flags and its groups —
    which may predate a demotion committed on another connection.
    """
    if not (inv and inv.created_by_id):
        return None
    if fresh:
        _loaded = db.session.get(User, inv.created_by_id)
        if _loaded is not None:
            db.session.expire(_loaded)
    return db.session.get(User, inv.created_by_id)


def _invite_form():
    """The redeem form's username and password, and why they are refused (falsy when they are not)."""
    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""
    confirm = request.form.get("confirm_password") or ""
    uerr = username_problem(username)
    if uerr:
        return username, password, uerr
    if User.query.filter_by(username=username).first():
        return username, password, "That username is taken."
    if password != confirm:
        return username, password, "The two passwords do not match."
    return username, password, password_problem(password, avoid=(username,))


def _invited_groups(inv):
    """The groups an invite promises, or None when it promises none."""
    wanted = set(inv.groups_wanted)
    if not wanted:
        return None
    return Group.query.filter(Group.id.in_(wanted)).all()


def _beyond_creator_reach(_creator, _groups):
    """Whether any of an invite's groups grants more than its (non-superadmin) creator still may.

    grantable_groups' own rule, asked about the creator, not a copy of it: the copy here had the permissions,
    hosts, commands and servers but not the websites, so an invite into a customer's group still gave the
    site away after its creator had lost it.
    """
    if _creator is None or _creator.is_superadmin:
        return False
    reach = _my_group_reach(_creator)
    return any(not _group_within_reach(g, reach) for g in _groups)
