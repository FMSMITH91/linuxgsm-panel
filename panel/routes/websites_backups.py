"""A website's backups: list, back up now, download, restore, delete.

Taking and deleting backups is MANAGE_WEBSITE; downloading and restoring one is EDIT_WEBSITE_FILES
(a backup is the site's files, and a restore writes them), each through site_for (404 otherwise). The
work is services/website_backup, as the site's account; a backup's databases are dumped first with
the Databases tab's own verb (routes/databases_sites). A backup counts toward the site's disk, so
none is made when the site has no room left. A restore stops the site, takes a safety backup, checks
the archive, unpacks it, restores the databases' dumps, and starts the site again.
"""
import time as _time

from flask import Response, jsonify, request
from flask_login import current_user, login_required
from werkzeug.exceptions import NotFound

from panel.core import i18n
from panel.core.validation import _attachment_header
from panel.ops.ssh_manager import files as _files
from panel.ops.ssh_manager import websites as _sw
from panel.routes import websites as _w
from panel.routes._shared import game_account_write_refusal
from panel.security.account_guard import step_up_required
from panel.security.auth import EDIT_WEBSITE_FILES
from panel.services import website_backup as _wb
from panel.services import website_claims as _claims
from panel.services import website_files as _wf
from panel.services import websites_access as _wa

S_LOST = ("The host stopped answering during the restore, so the panel doesn't know whether the website's files are the "
          "backup's or the ones from before. Look at the website; {safety} is the backup made just before, if you want "
          "that back.")
S_NOT_STOPPED = "The website could not be stopped, so nothing was restored. {why}"
S_NOT_STARTED = "The website did not start again: {why}"


def _refused(site, reading=False):
    why = game_account_write_refusal(site.remote, site.account, reading=reading)
    return _w.say(409, why) if why else None


def _name(data):
    name = _w.field(data, "name")
    return name if _wb.NAME_RE.match(name) else None


def make_backup(site, spare=""):
    """Dump the site's databases, then back up its files (never removing backup `spare`): (ok, sentence, file name)."""
    from panel.routes import databases_sites
    ok, said = databases_sites.dump_for_backup(site)
    if not ok:
        return False, said, ""
    return _wb.create(site.remote, site.account, site.backup_keep, spare=spare)


def _back_up(site):
    """Back `site` up now (held: a backup beside a restore would keep a half-unpacked copy and prune a whole one)."""
    _wb.tidy(site.remote, site.account)
    _room, why = _wf.room_bytes(site.remote, site)
    if why:
        return _w.say(507, why)
    ok, said, name = make_backup(site)
    return _w.acted(site, "website_backup", ok, said, "backup %s" % name if ok else "")


def _restore(site, name):
    """Restore backup `name`: the site stopped, a safety backup, the files and databases put back.

    The site is started again only when it was running, and nobody stopped it meanwhile: a stopped site stays
    stopped, as its page says. One that could not be stopped is left as it is: its files and databases are never
    replaced under a running site. One that does not come back is failed on its page, and the answer says why.
    """
    why = _wb.check_archive(site.remote, site.account, name)
    if why:
        _w.audit(site, "website_restore", "refused %s: %s" % (name, i18n.tr(why)), False)
        return _w.say(422, why)
    was_running = site.state == "running"
    ok, said = _w.host_call(_sw.stop, site.remote, site)
    if not ok:
        return _w.acted(site, "website_restore", False, i18n.Sentence(S_NOT_STOPPED, why=i18n.tr(said)),
                        "the website could not be stopped, nothing restored")
    # The backup asked for is the oldest one as often as not: the safety backup must never push it out.
    ok, said, safety = make_backup(site, spare=name)
    if not ok:
        said = i18n.Sentences(said, _start_again(site, was_running))
        return _w.acted(site, "website_restore", False, said, "no safety backup, nothing restored")
    ok, said = _put_back(site, name, safety)
    down = _start_again(site, was_running)
    _w.forget_status(site.id)
    if down:
        return _w.acted(site, "website_restore", False, i18n.Sentences(said, down), "%s %s; the website did not start" % (
            "restored" if ok else "not restored:", name))
    detail = "%s (safety backup %s)" % (name, safety)
    return _w.acted(site, "website_restore", ok, said,
                    "restored " + detail if ok else "restore of %s failed: %s" % (detail, i18n.tr(said)))


def _put_back(site, name, safety):
    """The files of backup `name`, then its databases: (ok, sentence). An answer that never came names `safety`."""
    from panel.routes import databases_sites
    ok, said = _wb.restore(site.remote, site.account, name)
    if said == _wb.S_RESTORE_LOST:
        said = i18n.Sentence(S_LOST, safety=safety)
    return databases_sites.restore_after_backup(site) if ok else (ok, said)


def _start_again(site, was_running):
    """Start `site` after a restore stopped it, unless someone stopped it meanwhile: "" or why it is down (stored)."""
    if not was_running:
        return ""
    ok, said = _w.host_call(_sw.start_unless_stopped, site.remote, site)
    if ok:
        return ""
    _w.note_run_state(site, False, said)
    return i18n.Sentence(S_NOT_STARTED, why=i18n.tr(said))


def register(app):
    """The backup routes."""
    @app.route("/websites/<int:site_id>/backups/list")
    @login_required
    def website_backups_list(site_id):
        try:
            site = _wa.site_for(current_user, site_id, _w.manage_perm(site_id))
        except NotFound:
            site = _wa.site_for(current_user, site_id, EDIT_WEBSITE_FILES)
        rows = _wb.listing(site.remote, site.account)
        if rows is None:
            return _w.say(502, _w.S_UNREACHABLE)
        for r in rows:
            r["when"] = _time.strftime("%Y-%m-%d %H:%M UTC", _time.gmtime(r["mtime"]))
        return jsonify({"success": True, "backups": rows, "keep": site.backup_keep})

    @app.route("/websites/<int:site_id>/backups/create", methods=["POST"])
    @login_required
    def website_backups_create(site_id):
        site = _wa.site_for(current_user, site_id, _w.manage_perm(site_id))
        refused = _refused(site)
        if refused:
            return refused
        return _w.run_held(site, "backup", _back_up)

    @app.route("/websites/<int:site_id>/backups/download")
    @login_required
    def website_backups_download(site_id):
        site = _wa.site_for(current_user, site_id, EDIT_WEBSITE_FILES)
        name = _name(request.args)
        refused = _w.say(404, _wb.S_BAD_NAME) if name is None else _refused(site, reading=True)
        if refused:
            return refused
        rel = "%s/%s" % (_wf.BACKUPS, name)
        info = _files.stat_path(site.remote, site.account, rel)
        if not info or info["type"] != "f":
            return _w.say(404, _wb.S_BAD_NAME)
        _w.audit(site, "website_backup_download", name)
        resp = Response(_files.stream_path(site.remote, site.account, rel, limit=info["size"]),
                        mimetype="application/gzip")
        resp.headers["Content-Length"] = str(info["size"])
        resp.headers["Content-Disposition"] = _attachment_header("%s-%s" % (site.name, name))
        return resp

    @app.route("/websites/<int:site_id>/backups/restore", methods=["POST"])
    @login_required
    @step_up_required
    def website_backups_restore(site_id):
        site = _wa.site_for(current_user, site_id, EDIT_WEBSITE_FILES)
        name = _name(_w.body())
        refused = _w.say(404, _wb.S_BAD_NAME) if name is None else _refused(site)
        refused = refused or _w.held_refusal(site, "restore")
        if refused:
            return refused
        try:
            return _restore(site, name)
        finally:
            _claims.release(site.id)

    @app.route("/websites/<int:site_id>/backups/delete", methods=["POST"])
    @login_required
    def website_backups_delete(site_id):
        site = _wa.site_for(current_user, site_id, _w.manage_perm(site_id))
        name = _name(_w.body())
        refused = _w.say(404, _wb.S_BAD_NAME) if name is None else _refused(site)
        if refused:
            return refused
        ok, said = _wb.delete(site.remote, site.account, name)
        return _w.acted(site, "website_backup_delete", ok, said, "deleted backup %s" % name)
