"""Reset a site app's administrator password (and, for WordPress, its email) from the site's Overview.

WordPress, phpBB, Drupal, MyBB and Simple Machines Forum (services.website_app_admin: each app's own way).

Whoever runs the site (MANAGE_WEBSITE on it, or an administrator: site_for, 404 otherwise) may do it, after
the password check (step-up: OWASP Authentication Cheat Sheet, "Require Re-authentication for Sensitive
Features"). The panel lists the site's administrators (services.website_app_admin), one is chosen, and the new password is generated
with the CSPRNG at the install's length (24 characters) or typed, ADMIN_PW_MIN to 128 characters as at install
(OWASP Authentication Cheat Sheet, "Implement Proper Password Strength Controls": at least 15 characters without
MFA, at least 64 allowed). A generated password is in the no-store answer once and is never stored or logged; a
typed one is never sent back. The optional email is checked here and by WordPress. One audit row says who changed
which administrator of which site, and whether the email changed; never the password or the address (OWASP
Logging Cheat Sheet, "Data to exclude"). The administrator is signed out of WordPress everywhere and is not
signed in by the reset (OWASP Forgot Password Cheat Sheet, "User Resets Password").
"""
import secrets

from flask import jsonify
from flask_login import current_user, login_required

from panel.core import i18n
from panel.ops.ssh_manager import websites as _sw
from panel.routes import websites as _w
from panel.routes import websites_apps as _apps
from panel.security import action_throttle
from panel.security.account_guard import step_up_needed, step_up_refusal
from panel.services import website_app_admin as _adm
from panel.services import websites_access as _wa

S_NOT_WP = ("The panel can reset the administrator password of WordPress, phpBB, Drupal, MyBB and Simple Machines "
            "Forum sites only.")
S_BUSY = "The website is being set up. Wait until it is running or stopped, then try again."
S_USER = "Choose one of the site's administrators."
S_EMAIL = "Enter an email address, or leave it empty to keep the current one."
S_EMAIL_WP = "The panel changes the administrator's email of a WordPress site only. Leave it empty."
S_TOO_LONG = ("This app reads only the first 72 bytes of a password (and Simple Machines Forum counts the "
              "administrator's name in them). Use a shorter password.")


def _no_store(resp):
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Pragma"] = "no-cache"
    return resp


def _refusal(site):
    """The answer refusing to reach `site`'s administrators now, or None."""
    if not _adm.app_of(site):
        return _w.say(409, S_NOT_WP)
    if site.state not in ("running", "stopped") or _w.setting_up(site.id):
        return _w.say(409, S_BUSY)
    return step_up_refusal() if step_up_needed() else None


def _db_port(site):
    db = _w.site_db(site)
    return db[1] if db else 3306


def _fields(app, data):
    """(user, typed password or "", email or "", the refusal sentence or None) from the form."""
    user, typed, email = _text(data, "user"), _text(data, "password"), _w.field(data, "email")
    return user, typed, email, _field_problem(app, user, typed, email)


def _text(data, name):
    value = data.get(name)
    return value if isinstance(value, str) else ""


def _field_problem(app, user, typed, email):
    """The refusal of the form's administrator, typed password and email for `app`, or None."""
    if not _adm.name_ok(app, user):
        return S_USER
    why = _apps._typed_password_problem(typed)
    if why:
        return why
    if typed and _adm.too_long(app, user, typed):
        return S_TOO_LONG
    return _email_problem(app, email)


def _email_problem(app, email):
    """The refusal of a new email: WordPress only, and an address of at most 254 characters."""
    if not email:
        return None
    if app != "wordpress":
        return S_EMAIL_WP
    return S_EMAIL if len(email) > 254 or not _apps._EMAIL_RE.fullmatch(email) else None


def _generated(app, user):
    """A new password from the CSPRNG at the install's length, shorter only where the app's bcrypt would cut it."""
    password = secrets.token_urlsafe(18)
    while _adm.too_long(app, user, password) and len(password) > _MIN_GENERATED:
        password = password[:-1]
    return password


_MIN_GENERATED = 16


def _reset(site, data):
    app = _adm.app_of(site)
    user, typed, email, why = _fields(app, data)
    if why:
        return _w.say(400, why)
    password = typed or _generated(app, user)
    if _adm.too_long(app, user, password):
        return _w.say(400, S_TOO_LONG)
    ok, said = _w.host_call(_sw.app_admin_reset, site.remote, site, app, user, password, email, _db_port(site))
    detail = "new password for %s administrator %s%s" % (_adm.APP_NAMES[app], user, " and a new email" if email else "")
    _w.audit(site, "website_app_admin_password", detail if ok else "%s failed: %s" % (detail, i18n.tr(said)), ok)
    if not ok:
        status = _adm.refused_status(said)
        return _w.say(status, said) if status else _w.done(False, said)
    return _no_store(jsonify({"success": True, "message": i18n.tr(said), "user": user,
                              "password": "" if typed else password, "generated": not typed}))


def register(app):
    """The app administrator routes."""
    @app.route("/websites/<int:site_id>/app-admin/users", methods=["POST"])
    @login_required
    def website_app_admins(site_id):
        site = _wa.site_for(current_user, site_id, _w.manage_perm(site_id))
        refused = _refusal(site)
        if refused is not None:
            return refused
        ok, got = _w.host_call(_sw.app_admins, site.remote, site, _adm.app_of(site), _db_port(site))
        if not ok:
            return _w.done(False, got)
        return _no_store(jsonify({"success": True, "users": got}))

    @app.route("/websites/<int:site_id>/app-admin/reset", methods=["POST"])
    @login_required
    def website_app_admin_reset(site_id):
        site = _wa.site_for(current_user, site_id, _w.manage_perm(site_id))
        refused = _refusal(site)
        refused = refused if refused is not None else action_throttle.refusal(site, "app_admin_reset")
        return refused if refused is not None else _reset(site, _w.body())
