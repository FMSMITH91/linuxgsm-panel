"""A website's databases: the Databases tab's own code, for databases named ws<site id>_<name>.

MANAGE_WEBSITE on the site (site_for, 404 otherwise) lists, adds, reveals and resets the site's
databases; deleting one is MANAGE_WEBSITES. A site's database is a GameDatabase row with website_id
set and game_server_id NULL, made on the site's host by the same verbs as a game server's
(ssh_manager.databases.create, set_password, dump, restore, drop), with its own account and a
generated password stored encrypted (encrypt_secret; OWASP Secrets Management Cheat Sheet, "2.7.1
Creation", "Encryption"; Password Storage is not the question here, as the panel must hand the
password to the site). The password leaves the panel only through the reveal route: POST, no-store,
audited, never in a list, an audit row or a log line (OWASP Logging Cheat Sheet, "Data to exclude").
The name prefix ws<id>_ is what the host helper's database allow-list accepts for a site.
"""
import contextlib

from flask import jsonify
from flask_login import current_user, login_required

from panel.core import i18n
from panel.core.config import decrypt_secret, encrypt_secret, load_config
from panel.db.models import GameDatabase, db
from panel.ops.ssh_manager import databases as _dbs
from panel.routes import databases as _d
from panel.routes import websites as _w
from panel.security import action_throttle
from panel.security.account_guard import step_up_needed, step_up_refusal
from panel.security.auth import MANAGE_WEBSITES
from panel.services import websites_access as _wa

S_CAP = "This website already has {n} databases, the most it may have."
S_EXISTS = "This website already has a database with that name."
S_NO_SUCH = "No such database on this website."


def _cap():
    """How many databases one website may have (config.json websites_db_max, 1-20)."""
    return _d._cfg_int(load_config().get("websites_db_max"), 3, 1, 20)


def site_rows(site):
    """The site's database rows, oldest first."""
    return GameDatabase.query.filter_by(website_id=site.id, remote_id=site.remote_id).order_by(GameDatabase.id).all()


def _row(site, db_id):
    r = db.session.get(GameDatabase, db_id)
    return r if r is not None and r.website_id == site.id and r.remote_id == site.remote_id else None


def row_json(site, r, hd):
    """A database as the site's Database tab shows it: never its password."""
    from panel.routes.databases_sites_reset import confirm_words
    return {"id": r.id, "name": r.name, "user": r.name, "host": "127.0.0.1",
            "port": int(getattr(hd, "port", None) or 3306), "created_by": r.created_by or "",
            "website": site.name, "app_settings": confirm_words(site, r)}


def create_for(site, slug):
    """Make database ws<id>_<slug> for `site`: (ok, sentence, row or None, password or "")."""
    name = _dbs.site_db_name(site.id, slug)
    if len(site_rows(site)) >= _cap():
        return False, i18n.Sentence(S_CAP, n=_cap()), None, ""
    if GameDatabase.query.filter_by(remote_id=site.remote_id, name=name).first() is not None:
        return False, S_EXISTS, None, ""
    state, hd, _p = _d.host_state(site.remote, may_probe="force")    # now: a row's "ready" may be stale
    if state != "ready":
        return False, _d._NOT_READY if state != "unreadable" else _d._UNREAD, None, ""
    secret, maxconn = _dbs.new_password(), _d._maxconn()
    ok, said = _dbs.create(site.remote, hd, name, secret, maxconn)
    if not ok:
        return False, said, None, ""
    row = GameDatabase(remote_id=site.remote_id, game_server_id=None, website_id=site.id, name=name,
                       secret=encrypt_secret(secret), auth_plugin=_dbs.auth_plugin_name(_dbs.plugin_for(hd)),
                       max_conn=maxconn, created_by=(getattr(current_user, "username", "") or "panel")[:80])
    db.session.add(row)
    db.session.commit()
    return True, said, row, secret


def drop(site, r):
    """Delete database `r` of `site` on its host (an archive copy kept first) and its row: (ok, sentence).

    Held as "delete" (databases.database_claim, shared with the game databases): refused while a reset, dump,
    restore or other delete of it runs.
    """
    with _d.database_claim(r.id, "delete") as other:
        if other is not None:
            return False, _d._BUSY_SAID[other]
        return _drop(site, r)


def _drop(site, r):
    """Delete database `r` of `site` and its row (drop's work, the database already held)."""
    hd = _d._host_row(site.remote_id)
    ok, said = _d.drop_row(site.remote, hd, r, site.account)
    if ok:
        db.session.delete(r)
        db.session.commit()
    return ok, said


S_NOT_HELD = "Backup restored. It holds no copy of {names}, so that data was left as it is now."
S_HELD = ("{name} is being dumped, restored, deleted or given a new password right now. Try again when that has "
          "finished.")


def _hold_all(stack, rows, what):
    """Hold every database in `rows` for `what` on `stack`: None, or the sentence naming the first one already held.

    A site's backup dumps all of its databases and a restore loads them all, so one held by a reset, a delete or
    another dump or restore stops the whole run before anything is written: a dump written while the password
    changed, or a restore beside a delete, leaves the stored password and the server's apart (OWASP Transaction
    Authorization Cheat Sheet, 1.5 and 2.8).
    """
    for r in rows:
        if stack.enter_context(_d.database_claim(r.id, what)) is not None:
            return i18n.Sentence(S_HELD, name=r.name)
    return None


def dump_for_backup(site):
    """Dump the site's databases into its ~/panel-db-dumps before a backup, each held as "dump": (ok, sentence)."""
    rows = site_rows(site)
    if not rows:
        return True, ""
    with contextlib.ExitStack() as stack:
        held = _hold_all(stack, rows, "dump")
        if held is not None:
            return False, held
        why = _d._dump_rows(site.remote, site.account, _d._host_row(site.remote_id), rows)
    return (False, why) if why else (True, "")


def restore_after_backup(site):
    """Load each of the site's databases from its dump in ~/panel-db-dumps, each held as "restore": (ok, sentence).

    A database the backup holds no dump of (it was added later) keeps its data, and the sentence names it.
    """
    hd = _d._host_row(site.remote_id)
    rows = site_rows(site)
    with contextlib.ExitStack() as stack:
        held = _hold_all(stack, rows, "restore")
        if held is not None:
            return False, held
        missing = []
        for r in rows:
            ok, said = _dbs.restore(site.remote, hd, site.account, r.name, decrypt_secret(r.secret))
            if ok is False:
                return False, said
            if ok is None:
                missing.append(r.name)
    return True, i18n.Sentence(S_NOT_HELD, names=", ".join(missing)) if missing else "Backup restored."


def _busy_refusal(site, r, other, action):
    """The 409 answering a change of database `r` while `other` (a databases._BUSY_SAID key) runs; audited."""
    said = _d._BUSY_SAID[other]
    _w.audit(site, action, "%s (refused: %s)" % (r.name, i18n.tr(said)), False)
    return _w.say(409, said)


S_ADDED_RESTARTED = "Database added. The website was restarted so it can reach it."
S_ADDED_NEXT_START = "Database added. The website reaches it from its next start."
S_ADDED_NOT_REACHED = ("Database added, but the website could not be set up to reach it ({why}). Retry from its "
                       "page.")


def _reach(site):
    """(True, sentence) for a database just added, once the site's container can reach the database server.

    A site's container gets the server's port forwarded only when it is installed with a database
    (websites.site_db), so the first database added on this tab was unreachable until something reinstalled
    the site. The site is installed again then (as an app install does after its database step): a running
    site is restarted, a stopped one gets its new unit for its next start. A later database is on the same,
    already forwarded server. A site being set up, removed or failed is left to its own install or Retry, which
    forwards the port. The database stays whatever the host answers.
    """
    if len(site_rows(site)) > 1 or site.state not in ("running", "stopped") or _w.setting_up(site.id):
        return True, "Database added."
    running = site.state == "running"
    ok, said = _w.host_install(site, _w.site_db(site), running)
    _w.forget_status(site.id)
    if not ok:
        return True, i18n.Sentence(S_ADDED_NOT_REACHED, why=i18n.tr(said))
    return True, S_ADDED_RESTARTED if running and said != _w._sw.OK_KEPT_STOPPED else S_ADDED_NEXT_START


def _reveal(site, r):
    if _d._BUSY.get(r.id) == "password":
        # A reset is running: the stored password is the one it is replacing, about to stop working.
        return _w.say(409, _d._BUSY_SAID["password"])
    throttled = action_throttle.refusal(site, "reveal")
    if throttled is not None:
        return throttled
    secret = decrypt_secret(r.secret)
    if not secret:
        return _w.say(500, "The stored password can't be read on this panel.")
    _w.audit(site, "website_db_reveal", "revealed the password of database %s" % r.name)
    hd = _d._host_row(site.remote_id)
    return _d._no_store(jsonify(dict(row_json(site, r, hd), success=True, password=secret)))


def register(app):
    """The site database routes."""
    @app.route("/websites/<int:site_id>/databases")
    @login_required
    def website_databases(site_id):
        site = _wa.site_for(current_user, site_id, _w.manage_perm(site_id))
        hd = _d._host_row(site.remote_id)
        return jsonify({"databases": [row_json(site, r, hd) for r in site_rows(site)], "max": _cap(),
                        "prefix": "ws%d_" % site.id})

    @app.route("/websites/<int:site_id>/databases/add", methods=["POST"])
    @login_required
    def website_database_add(site_id):
        site = _wa.site_for(current_user, site_id, _w.manage_perm(site_id))
        slug = _w.field(_w.body(), "name").lower()
        try:
            _dbs.site_db_name(site.id, slug)
        except ValueError:
            return _w.say(400, "A name is 1 to 16 lower-case letters and digits.")
        ok, said, row, _secret = create_for(site, slug)
        name = _dbs.site_db_name(site.id, slug)
        _w.audit(site, "website_db_create", "created database %s" % name if ok else "database %s not created: %s"
                 % (name, i18n.tr(said)), ok)
        if not ok:
            # No database server the panel can use: the tab offers the button that sets one up (a superadmin).
            from panel.routes.websites_view import database_missing
            entry = database_missing(site.remote)
            return _w.done(ok, said, id=None, missing=[entry] if entry else [])
        return _w.done(*_reach(site), id=row.id)

    @app.route("/websites/<int:site_id>/databases/credentials", methods=["POST"])
    @login_required
    def website_database_credentials(site_id):
        site = _wa.site_for(current_user, site_id, _w.manage_perm(site_id))
        try:
            r = _row(site, int(_w.body().get("id")))
        except (TypeError, ValueError):
            r = None
        if r is None:
            return _w.say(404, S_NO_SUCH)
        return step_up_refusal() if step_up_needed() else _reveal(site, r)

    @app.route("/websites/<int:site_id>/databases/<int:db_id>/reset-password", methods=["POST"])
    @login_required
    def website_database_reset(site_id, db_id):
        site = _wa.site_for(current_user, site_id, _w.manage_perm(site_id))
        r = _row(site, db_id)
        if r is None:
            return _w.say(404, S_NO_SUCH)
        from panel.routes import databases_sites_reset
        if step_up_needed():
            return step_up_refusal()
        throttled = action_throttle.refusal(site, "db_reset")
        if throttled is not None:
            return throttled
        with _d.database_claim(r.id, "password") as other:
            if other is not None:
                return _busy_refusal(site, r, other, "website_db_password")
            # Held: a restore beside it could leave the settings file and the database with different passwords.
            return _w.run_held(site, "change", lambda held: databases_sites_reset.reset(held, r))

    @app.route("/websites/<int:site_id>/databases/<int:db_id>/delete", methods=["POST"])
    @login_required
    def website_database_delete(site_id, db_id):
        site = _wa.site_for(current_user, site_id, MANAGE_WEBSITES)
        r = _row(site, db_id)
        if r is None:
            return _w.say(404, S_NO_SUCH)
        if _w.field(_w.body(), "confirm") != r.name:
            return _w.say(400, "Type the database's name to confirm.")
        if step_up_needed():
            return step_up_refusal()
        name = r.name
        with _d.database_claim(r.id, "delete") as other:
            if other is not None:
                return _busy_refusal(site, r, other, "website_db_delete")
            ok, said = _drop(site, r)
        return _w.acted(site, "website_db_delete", ok, said, "deleted database %s" % name)
