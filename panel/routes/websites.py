"""The Websites tab: the list, a site's page, and running a site (add, start, stop, online, limits, remove).

Every route that names a site calls websites_access.site_for in its own body with the permission it
needs, so a site the user holds nothing on answers 404 exactly as a site that does not exist (OWASP
Insecure Direct Object Reference Prevention Cheat Sheet, "Mitigation"; Authorization Cheat Sheet,
"Deny by Default", "Validate the Permissions on Every Request", "Exit Safely when Authorization Checks
Fail"). The site id comes from the URL only, never from a form field. Every change is a POST under the
panel's CSRF protection (flask-wtf's synchronizer token, OWASP Cross-Site Request Forgery Prevention
Cheat Sheet, "Synchronizer Token Pattern"; no GET changes anything) and writes one audit row naming
the site, with no file contents, passwords or tokens in it (OWASP Logging Cheat Sheet, "Which events
to log", "Event attributes", "Data to exclude").

Who may do what (auth.py, websites_access.py): VIEW_WEBSITES sees a site; MANAGE_WEBSITE starts,
stops and restarts it; MANAGE_WEBSITES administers it (online/offline, which opens ports 80 and 443,
limits, image updates, removal); a superadmin may also give it the internet. Adding a site takes
websites_access.can_create. Putting a site online, deleting it and changing its full-internet switch also
take a recent password check (account_guard.step_up_required; OWASP Authentication Cheat Sheet, "Require
Re-authentication for Sensitive Features"), as do a backup restore and the site's own certificate in their
modules. A site's install, Update, Retry, restore, Delete, Start, Restart, Put online and backup hold the site while they run
(services/website_claims), so a second one meanwhile is refused instead of running beside it. Everything on
the host goes through ssh_manager.websites, which answers (ok, sentence) and never a command's raw output.

The sibling modules (websites_domains, _files, _backups, _settings, _apps, _customers, _proxy, _guard and
databases_sites) share the helpers here and are registered by register().
"""
import logging
import secrets
import threading
import time

from flask import abort, current_app, jsonify, render_template, request, url_for
from flask_login import current_user, login_required
from jinja2 import TemplateNotFound
from panel.core import i18n
from panel.core.clock import utcnow
from panel.core.config import encrypt_secret
from panel.core.http import _json_body, _json_str
from panel.core.validation import WEBSITE_KINDS, WEBSITE_PORT_MAX, WEBSITE_PORT_MIN, website_name_problem
from panel.db.models import Group, RemoteServer, Website, WebsiteProxy, db, group_websites
from panel.ops.ssh_manager import websites as _sw
from panel.security.account_guard import step_up_needed, step_up_refusal, step_up_required
from panel.security.auth import (MANAGE_WEBSITE, MANAGE_WEBSITES, VIEW_WEBSITES, get_host_remote, has_permission,
                                 log_website_action)
from panel.services import website_claims as _claims
from panel.services import website_disk as _disk
from panel.routes import websites_update as _wu
from panel.services import websites_access as _wa

_log = logging.getLogger(__name__)

S_UNREACHABLE = "The website's host did not answer. Nothing was changed; try again."
S_NOT_READY = "This part of websites is not available on this panel yet."
S_NAME_TAKEN = "A website with that name already exists on this host."
S_NO_PORT = "This host has no free website port left (20000-20999)."
S_NO_HOST = "Choose the host the website runs on."
S_QUOTA = "Your group already has as many websites as it may have."
S_CUSTOMER_SUPER = "Only a superadmin can give a new website to a customer."
S_CONFIRM = "Type the website's name to confirm."
S_BAD_LIMIT = "{field} must be a whole number from {low} to {high}."
# The Settings form's labels, so a refusal names the field the way the page does (never the column's name).
LIMIT_LABELS = {"mem_mb": "Memory (MB)", "cpu_milli": "CPU (1000 = one core)", "pids": "Processes", "disk_mb": "Disk (MB)",
                "max_body_mb": "Largest upload (MB)", "backup_keep": "Backups to keep"}
S_STRANDED = "The panel stopped before this website was finished. Delete it and add it again."
S_BUSY = "This website is still being set up. Wait until that finishes (or fails), then delete it."
S_GONE = "This website was removed."
S_REMOVING = "This website is being removed, or its removal stopped part-way. Delete it again."
S_STILL_ONLINE = "The website is still online: the web proxy did not take the change."
S_RETRY_APP = "This app's install did not finish, so it cannot be set up again here. Delete the website and add it again."
STATUS_FRESH = 10                 # seconds a site's status probe is reused
_STATUS = {}                      # site id -> (monotonic time, probe dict)
# An install runs in a thread of the process that started it, so a site still "creating" from before this
# process started has no install running any more (sweep_stranded). _INSTALLING holds the sites whose plain
# install runs now; an app install's job is websites_apps.job_running.
_STARTED = utcnow()
_INSTALLING = set()
_SWEPT = []                       # [True] once this process has swept
# A plain install's progress, for the add dialog (websites_apps.install_json): site id -> {"step", "state"}, the step
# one of ssh_manager.websites.INSTALL_PARTS as the install reports it, the state running, done or failed.
PLAIN = {}
# Limits an administrator may set: (low, high) per column.
LIMITS = {"mem_mb": (64, 65536), "cpu_milli": (100, 64000), "pids": (32, 32768), "disk_mb": (64, 1048576),
          "max_body_mb": (1, 4096)}
# Apache's "client denied" line (AH01630): a request the site's server refused. Nearly always a scanner reaching for a
# private page such as /server-status; hundreds of them would bury the site's own lines, so the page gets their count.
DENIED_MARK = "AH01630"
S_DENIED = ("{n} refused requests (client denied by server configuration) are left out: nearly always scanners "
            "trying private pages such as /server-status.")


# ── answers ─────────────────────────────────────────────────────────────────────────────────────
def say(status, sentence, **extra):
    """A JSON refusal: `sentence` translated, with the same text in error and message."""
    said = i18n.tr(sentence)
    return jsonify(dict({"success": False, "error": said, "message": said}, **extra)), status


def done(ok, sentence, **extra):
    """A JSON answer for a change the host was asked to make: 200 when it was made, else 502."""
    said = i18n.tr(sentence or ("Done." if ok else "Failed"))
    return jsonify(dict({"success": bool(ok), "message": said}, **extra)), 200 if ok else 502


def body():
    """The request's fields: its JSON object, else its form."""
    data = _json_body()
    return data if data else request.form.to_dict()


def field(data, key, default=""):
    """A request field as a stripped string (any JSON type)."""
    return _json_str(data, key, default)


def flag(data, key):
    """A request field as a boolean (true/1/on/yes)."""
    v = data.get(key)
    return v is True or str(v).strip().lower() in ("1", "true", "on", "yes")


# ── audit ───────────────────────────────────────────────────────────────────────────────────────
def audit(site, action, detail="", success=True):
    """One audit row about `site` by the signed-in user (audit_as)."""
    audit_as(current_user, site, action, detail, success)


def audit_as(user, site, action, detail="", success=True):
    """One audit row about `site` (auth.log_website_action: its name as the target, its id in website_id).

    `detail` names what was done (a path, a domain, a setting), made printable; never file contents or a
    secret. `user` is None for the panel itself (a background job whose starter is gone).
    """
    from panel.routes.server_files import _audit_safe
    log_website_action(user, site, action, _audit_safe(detail, 1000), bool(success))


def manage_perm(site_id):
    """Name the permission a "run this site" route asks site_for for.

    MANAGE_WEBSITES when the user administers the site (an administrator runs it too), else
    MANAGE_WEBSITE. Either way site_for decides, per site.
    """
    admin = _wa.visible_sites(current_user, MANAGE_WEBSITES).filter(Website.id == site_id).first()
    return MANAGE_WEBSITES if admin is not None else MANAGE_WEBSITE


def host_call(fn, *args):
    """Call an ssh_manager.websites function: its (ok, sentence), or (False, why) when it raised."""
    try:
        return fn(*args)
    except NotImplementedError:
        return False, S_NOT_READY
    except Exception:  # noqa: BLE001 - a host that cannot be reached is one answer to the page
        _log.warning("website host call %s failed", getattr(fn, "__name__", "?"), exc_info=True)
        return False, S_UNREACHABLE


def host_refusal(remote):
    """Why `remote` cannot run websites (ssh_manager.websites.host_refusal), S_UNREACHABLE when it did not answer."""
    try:
        return _sw.host_refusal(remote)
    except Exception:  # noqa: BLE001 - a host that cannot be reached is one answer to the page
        _log.warning("website host check failed", exc_info=True)
        return S_UNREACHABLE


def site_db(site):
    """(host, port) of the site's database server as its host sees it, or None when the site has no database.

    A site's databases are made by the Databases code on its own host's server, reached on the loopback;
    the container gets that port forwarded (ssh_manager.websites.install's `db`).
    """
    from panel.routes import databases, databases_sites
    if not databases_sites.site_rows(site):
        return None
    hd = databases._host_row(site.remote_id)
    return "127.0.0.1", int(getattr(hd, "port", None) or 3306)


def install_site(site, restart=True, progress=None):
    """(Re)install `site` on its host with its database forwarded, and restart it: (ok, sentence).

    `restart` False starts only what is not running yet: the site keeps serving (the object cache turned on or off).
    A done install that restarted the site records the image and the files' revision it wrote (note_installed), which
    Update compares; one that left a running site alone does not, as its server still runs the files it started with.
    A stopped site gets its new files and image and is not started, whatever asked for the install (an Update, the
    nightly window, a limit, a PHP version): someone stopped it, or the panel did for its disk use. Its next start runs
    them, so they are recorded too.
    `progress` is told each part of the install as it begins (ssh_manager.websites.install).
    """
    if site.state == "stopped":
        ok, said = host_install(site, site_db(site), False)
        if ok:
            note_installed(site)
        return ok, _sw.OK_KEPT_STOPPED if ok and said == _sw.OK_INSTALLED else said
    if progress is not None:
        ok, said = host_install(site, site_db(site), True, restart, progress)
    elif restart:
        ok, said = host_install(site, site_db(site))
    else:
        return host_install(site, site_db(site), True, False)
    if ok and restart:
        note_installed(site)
    return ok, said


def gone(site):
    """Whether `site`'s row is no longer in the database (another request removed it after this one read it)."""
    return db.session.query(Website.id).filter(Website.id == site.id).first() is None


def host_install(site, *args):
    """ssh_manager.websites.install for `site` (with `args`), held as the site's "install": (ok, sentence).

    Every install of a site comes through here, so none runs beside another thread's Delete, Update or restore of
    it (services/website_claims): the install would make the account a Delete is removing again. One refused says
    what is running; a site removed meanwhile is never installed again.
    """
    with _claims.site_claim(site.id, "install") as other:
        if other is not None:
            return False, _claims.busy_sentence(other)
        if gone(site):
            return False, S_GONE
        return host_call(_sw.install, site.remote, site, *args)


def held_refusal(site, what):
    """Claim `site` for `what` for the caller (released with website_claims.release): None, or the refusal to answer.

    Refused, with nothing held, while another action holds it (409, what runs), and a site removed after the
    request read it answers 404 as one that never existed.
    """
    other = _claims.claim(site.id, what)
    if other is not None:
        return say(409, _claims.busy_sentence(other))
    if gone(site):
        _claims.release(site.id)
        abort(404)
    return None


def run_held(site, what, action):
    """Answer with `action(site)`, the site held for `what`: Start, Restart, Put it online, Back up now and a Save.

    Each would otherwise act on a half-restored or half-removed site (OWASP Transaction Authorization Cheat Sheet,
    1.5 and 2.8). Refused (409) while another action holds the site, or once its removal began: the row is read
    again under the hold, since a removal may have started after this request read it.
    """
    refused = held_refusal(site, what)
    if refused is not None:
        return refused
    try:
        db.session.refresh(site)
        return say(409, S_REMOVING) if site.state == "removing" else action(site)
    finally:
        _claims.release(site.id)


def current_image(site):
    """The image the signed catalog has for `site` now (services.websites.image_for), or "" when it has none."""
    from panel.services import websites as _svc
    try:
        return str(_svc.image_for(site) or "")[:200]
    except (NotImplementedError, KeyError, TypeError, ValueError):
        return ""


def note_installed(site):
    """Record on `site` the image and the files' revision an install just wrote (committed)."""
    from panel.services import websites as _svc
    site.image_digest, site.image_key = current_image(site), _svc.SITE_FILES_REV
    db.session.commit()


def put_back(site, was, unsure=True):
    """Store the values `was` ({column: value}) on `site` again: the host did not take the change (committed).

    The page then shows what the site runs with, and Save asks for the change again. Kept, the next Save found
    nothing changed and answered "Saved." with the old limits, or the full internet access, still in force. `unsure`:
    the host may have taken part of it (its files written, its start failed), so the files' recorded revision goes and
    the site is offered Update, which writes what is stored here.
    """
    for key, value in was.items():
        setattr(site, key, value)
    if unsure:
        site.image_key = ""
    db.session.commit()


def update_available(site):
    """Whether Update would bring `site` something: the catalog's image or the files' revision changed since its install.

    A site installed before the panel recorded them has neither, and is offered Update once (its next install records
    both). A site being made or removed is never offered it.
    """
    from panel.services import websites as _svc
    if site.state not in ("running", "stopped", "failed"):
        return False
    now = current_image(site)
    return bool(now) and (site.image_digest != now or site.image_key != _svc.SITE_FILES_REV)


def acted(site, action, ok, said, detail=""):
    """Audit a host action on `site` and answer it."""
    audit(site, action, detail or ("done" if ok else "failed: %s" % i18n.tr(said)), ok)
    return done(ok, said)


# ── what a site looks like to the page ─────────────────────────────────────────────────────────
def is_admin(user, site=None):
    """Whether `user` administers `site` (MANAGE_WEBSITES on it), or any site when `site` is None."""
    if getattr(user, "is_superadmin", False):
        return True
    if site is None:
        return has_permission(user, MANAGE_WEBSITES)
    return _wa.visible_sites(user, MANAGE_WEBSITES).filter(Website.id == site.id).first() is not None


def site_json(site, admin=False):
    """A site as the list and the page read it: never a secret, admin-only fields only for an admin."""
    dom = site.primary_domain
    out = {"id": site.id, "name": site.name, "kind": site.kind, "state": site.state,
           "state_reason": site.state_reason or "", "enabled": bool(site.enabled),
           "domain": dom.address if dom else "", "cert_state": dom.cert_state if dom else "",
           "php_version": site.php_version or "", "runtime": site.runtime or "", "app": site.app_recipe or ""}
    if admin:
        out.update({k: getattr(site, k) for k in LIMITS})
        out.update({"remote_id": site.remote_id, "access_log": bool(site.access_log), "full_egress": bool(site.full_egress),
                    "backup_keep": site.backup_keep, "customer_note": site.customer_note or ""})
    return out


def page(template, **ctx):
    """Render a Websites page; until its template exists, the same context as JSON (the routes work first)."""
    try:
        return render_template(template, **ctx)
    except TemplateNotFound:
        return jsonify({k: (site_json(v) if isinstance(v, Website) else v) for k, v in ctx.items()
                        if isinstance(v, (str, int, bool, list, dict, type(None), Website))})


# ── the web proxy and its ports, after a site goes online or offline ──────────────────────────
def proxy_row(remote_id):
    """The host's WebsiteProxy row, made with its defaults when there is none."""
    row = WebsiteProxy.query.filter_by(remote_id=remote_id).first()
    if row is None:
        row = WebsiteProxy(remote_id=remote_id)
        db.session.add(row)
        db.session.flush()
    return row


def tunnel_mode(remote_id):
    """Whether the host's web proxy is in tunnel mode (visitors come in through the operator's tunnel)."""
    row = WebsiteProxy.query.filter_by(remote_id=remote_id).first()
    return row is not None and row.exposure_mode == "tunnel"


def _cache_checked(remote, opts):
    """`opts` with the page cache left out unless this host's proxy was built with its module."""
    if opts.get("cache_build"):
        ok, out = host_call(_sw.proxy_status, remote)
        opts["cache_build"] = bool(ok) and _sw.parse_proxy_status(out)["cache"]
    return opts


def page_cache_ready(remote):
    """Whether a site's page cache takes effect on `remote`: the setting is on and its proxy has the module."""
    from panel.routes.websites_view import options
    return _cache_checked(remote, {"cache_build": options()["cache_build"]})["cache_build"]


def reconcile_proxy(remote):
    """Bring the host's proxy and ports in line with its online sites: (ok, sentence).

    With a site online: ports first (opened for the exposure mode), then the new proxy configuration,
    rendered with the saved global settings (websites_view.proxy_options: certificates, TLS, HSTS, the
    page cache) and applied with its certificate files, the proxy left running AND enabled. With none:
    the proxy stopped first, then the ports closed. A failure between the two leaves the safe state (a
    port open and nothing listening, or nothing listening at all) for the next try.
    """
    from panel.routes.websites_view import proxy_options
    from panel.services import websites_proxy as _wp
    proxy = proxy_row(remote.id)
    online = Website.query.filter_by(remote_id=remote.id, enabled=True).order_by(Website.id).all()
    if not online:
        ok, said = host_call(_sw.proxy_stop, remote)
        return host_call(_sw.ports_apply, remote, proxy, False) if ok else (ok, said)
    try:
        text = _wp.render(online, proxy, _cache_checked(remote, proxy_options()))
    except NotImplementedError:
        return False, S_NOT_READY
    ok, said = host_call(_sw.ports_apply, remote, proxy, True)
    if not ok:
        return ok, said
    ok, applied = host_call(_sw.proxy_apply, remote, text, online, proxy, True)
    # What the firewall step left to another rule (or to the operator) is said with the proxy's answer.
    notes = said.parts[1:] if isinstance(said, i18n.Sentences) else [said] if said == _sw.UFW_OFF else []
    return ok, (i18n.Sentences(applied, *notes) if notes else applied)


def page_cache_note(remote, only=None):
    """Write the page cache state of `remote`'s WordPress sites into their files, without applying the proxy.

    The state is read from the configuration reconcile_proxy renders (the saved sites and options, the proxy's cache
    module checked), which is what the proxy runs: every change to them is applied at once. An apply writes it too,
    but only a site this process has not written yet, or whose state changed: a site applied before its plugin read
    the file, or before a restart (the record is per process), had no file. An install never removes it (it writes
    only its own bundle's files). `only`: these sites, written even when the same state was written before (a
    Performance save). A write that fails is logged by ssh_manager.websites.note_page_cache; page_cache_tick tries
    it again.
    """
    from panel.routes.websites_view import proxy_options
    from panel.services import websites_proxy as _wp
    sites = only if only is not None else Website.query.filter_by(remote_id=remote.id, kind="wordpress").all()
    if not sites:
        return
    online = Website.query.filter_by(remote_id=remote.id, enabled=True).order_by(Website.id).all()
    try:
        text = _wp.render(online, proxy_row(remote.id), _cache_checked(remote, proxy_options())) if online else ""
        _sw.note_page_cache(remote, text, sites, force=only is not None)
    except Exception:  # noqa: BLE001 - Site Health keeps its last word; the next pass tries again
        _log.warning("page cache state not written on host %s", remote.id, exc_info=True)


def page_cache_tick(app):
    """Write the page cache state of each WordPress site this process has not written it for yet. Never raises.

    One pass from the update-check thread: 30 seconds after boot, then every 30 minutes, one host at a time.
    """
    try:
        with app.app_context():
            todo = {s.remote_id for s in Website.query.filter_by(kind="wordpress").all()
                    if s.account and not _sw.page_cache_noted(s.id)}
            for remote in RemoteServer.query.filter(RemoteServer.id.in_(sorted(todo) or [0])).all():
                page_cache_note(remote)
    except Exception:  # noqa: BLE001 - a background pass: the next one tries again
        _log.warning("page cache pass failed", exc_info=True)


# ── list and pages ──────────────────────────────────────────────────────────────────────────────
def _list_routes(app):
    from panel.routes import websites_view as _view

    @app.route("/websites")
    @login_required
    def websites_page():
        if not _wa.can_open_page(current_user):
            abort(404)
        return page("websites.html", **_list_flags())

    @app.route("/websites/<int:site_id>")
    @login_required
    def website_page(site_id):
        site = _wa.site_for(current_user, site_id, VIEW_WEBSITES)
        tab = request.args.get("tab", "overview")
        return page("website.html", site=site, tab=tab if tab.isalnum() and len(tab) <= 16 else "overview",
                    **_view.page_flags(site))

    @app.route("/api/websites")
    @login_required
    def api_websites():
        if not _wa.can_open_page(current_user):
            return jsonify({"success": True, "sites": [], "can_create": False})
        sweep_stranded()
        return jsonify(_view.list_answer(site_json))

    @app.route("/api/websites/<int:site_id>")
    @login_required
    def api_website(site_id):
        sweep_stranded()
        site = _wa.site_for(current_user, site_id, VIEW_WEBSITES)
        from panel.routes import websites_apps, websites_domains
        websites_domains.refresh_certs(site.remote)
        return jsonify(_view.site_answer(site, _status(site), websites_apps.install_json(site)))


def _list_flags():
    """The Websites list's flags: can_add, site_admin, and for an administrator who cannot add one, why not.

    no_add_host: an administrator below a superadmin, who has no host that runs websites (websites_access.
    admin_website_hosts), sees the reason instead of an Add button whose every Create failed. customers_card: the
    Add a customer card only for someone who administers a site to grant (each of its sites is checked again).
    """
    can_add, admin = _wa.can_create(current_user), is_admin(current_user)
    holds = current_user.is_superadmin or _wa.visible_sites(current_user, MANAGE_WEBSITES).first() is not None
    return {"can_add": can_add, "site_admin": admin, "customers_card": admin and holds,
            "no_add_host": admin and not can_add and creates_as_admin(current_user)}


def _status(site):
    """The site's probe, reused for STATUS_FRESH seconds (one SSH round trip at most per site per window)."""
    now = time.monotonic()
    hit = _STATUS.get(site.id)
    if hit and now - hit[0] < STATUS_FRESH:
        return hit[1]
    ok, said = host_call(_sw.site_probe, site.remote, site)
    # site_probe answers probe_sh's key=value lines (or why it failed): parsed here, or the Overview's figures
    # stay empty however the site is doing.
    from panel.services import websites as _ws
    probe = {"ok": bool(ok), "text": "" if ok else i18n.tr(said), "facts": _ws.parse_probe(said) if ok else {}}
    _STATUS[site.id] = (now, probe)
    return probe


def forget_status(site_id):
    """Drop a site's cached probe (it was just started, stopped or changed)."""
    _STATUS.pop(site_id, None)


# ── adding a site ───────────────────────────────────────────────────────────────────────────────
def _free_port(remote_id, busy=()):
    taken = {p for (p,) in db.session.query(Website.port).filter(Website.remote_id == remote_id)} | set(busy)
    return next((p for p in range(WEBSITE_PORT_MIN, WEBSITE_PORT_MAX + 1) if p not in taken), None)


def _local_host():
    return RemoteServer.query.filter((RemoteServer.is_local.is_(True)) | (RemoteServer.auth_method == "local")).first()


def creates_as_admin(user):
    """Whether `user` adds sites as an administrator (superadmin, or MANAGE_WEBSITES in an ordinary group)."""
    return bool(getattr(user, "is_superadmin", False)) or any(
        MANAGE_WEBSITES in g.get_permissions() and not g.is_customer for g in user.groups)


def _admin_host(data):
    """Find the host an administrator named (host_id).

    Any for a superadmin (the panel's own when none is named), else one their ordinary groups hold MANAGE_WEBSITES
    on (websites_access.admin_website_hosts) and they can reach (get_host_remote): host access alone does not let
    anyone add a site there (OWASP Authorization Cheat Sheet, "Deny by Default"). None when none is named.
    """
    try:
        rid = int(data.get("host_id") or data.get("remote_id"))
    except (TypeError, ValueError):
        return _local_host() if current_user.is_superadmin else None
    if current_user.is_superadmin:
        return db.session.get(RemoteServer, rid)
    return get_host_remote(rid) if rid in _wa.admin_website_hosts(current_user) else None


def add_target(data):
    """(host, customer group or None, refusal or None) for a new site from the add form's fields.

    An administrator names the host (_admin_host) and may give the site to a customer group. A customer's
    site joins their own group and runs on that group's host (its first site's, else the panel's own).
    """
    if creates_as_admin(current_user):
        remote = _admin_host(data)
        group, refused = _customer_group(data)
        return remote, group, refused or (None if remote else (400, S_NO_HOST))
    group = _wa.create_target(current_user)
    if group is None:
        return None, None, (403, S_QUOTA)
    first = next(iter(group.websites or []), None)
    remote = first.remote if first is not None else _local_host()
    return remote, group, (None if remote else (409, S_NO_HOST))


def _customer_group(data):
    """(the customer group an administrator named for a new site or None, refusal or None).

    Only a superadmin gives a site to a customer: a group administrator holding MANAGE_WEBSITES administers their
    own group's sites, never another tenant's, so naming any customer group is refused, not ignored (OWASP
    Authorization Cheat Sheet, "Enforce Least Privileges", "Deny by Default").
    """
    try:
        group = db.session.get(Group, int(data.get("customer_id") or data.get("group_id")))
    except (TypeError, ValueError):
        return None, None
    if group is None or not group.is_customer:
        return None, None
    return (group, None) if current_user.is_superadmin else (None, (403, S_CUSTOMER_SUPER))


def _defaults():
    """What a new site starts with: the Settings card's default limits and access-log switch."""
    from panel.routes.websites_view import options
    opts = options()
    return dict({key: opts[key] for key in LIMITS}, access_log=bool(opts["access_log_default"]))


def _php_fields(data):
    from panel.routes.websites_view import php_versions
    versions = php_versions()
    version = field(data, "php_version") or (versions[-1] if versions else "")
    if version not in versions:
        return {}, (400, "Choose one of the PHP versions this panel offers.")
    return {"php_version": version}, None


def _runtime_fields(data):
    """(a new app site's runtime, version, port and commands, refusal or None): the catalog's defaults for the runtime.

    The signed catalog's runtimes.<name> holds the app's usual port and its start and build commands (Node.js:
    3000, npm start, npm ci); the app's settings change them later. A site without a port could not be made.
    """
    from panel.routes.websites_view import runtime_versions
    from panel.services import websites_catalog
    runtime = field(data, "runtime") or "node"
    versions = runtime_versions().get(runtime, [])
    version = field(data, "runtime_version") or (versions[-1] if versions else "")
    if version not in versions:
        return {}, (400, "Choose a runtime and version this panel offers.")
    entry = websites_catalog.runtimes().get(runtime, {})
    return {"runtime": runtime, "runtime_version": version, "app_port": int(entry.get("port") or 0) or None,
            "start_command": str(entry.get("start") or ""), "build_command": str(entry.get("build") or "")}, None


def runtime_fields(data, kind):
    """(the kind-specific columns of a new site, refusal or None): its PHP version, or its runtime and version."""
    if kind in ("php", "wordpress", "phpbb"):
        return _php_fields(data)
    return _runtime_fields(data) if kind == "app" else ({}, None)


def _next_id(there):
    """The id of a new site when the host's website accounts reach past the database's own numbers, else None.

    A site's account is ws<its id>. After a restored panel backup, or a panel installed again, the host can hold the
    accounts of sites this database never heard of, so the next number is above every ws<n> there (`there`:
    ssh_manager.websites.host_accounts). None leaves the database its own next number, as does a name on the host
    so high that no account number would be left (the first install still refuses an account that is there).
    """
    highest = max(there["accounts"] | there["homes"], default=0)
    handed_out = db.session.execute(db.text("SELECT seq FROM sqlite_sequence WHERE name = 'website'")).scalar() or 0
    used = max(int(handed_out), db.session.query(db.func.max(Website.id)).scalar() or 0)
    return highest + 1 if used <= highest < _TOP_ID else None


_TOP_ID = 900000000               # ws<n> has at most nine digits (validation.WEBSITE_ACCOUNT_RE)


def host_accounts(remote):
    """ssh_manager.websites.host_accounts for a new site: the host's website accounts, or None when they were not read."""
    got = host_call(_sw.host_accounts, remote)
    return got if isinstance(got, dict) else None


def left_accounts(remote):
    """The website accounts (or home folders) on `remote` that no website of this panel has, or None when unread.

    ["ws7", ...]: what a restored backup, or a panel installed again, left without a row. Only ever listed: the panel
    deletes none of them by itself.
    """
    there = host_accounts(remote)
    if there is None:
        return None
    mine = {account for (account,) in db.session.query(Website.account).filter(Website.remote_id == remote.id)}
    return [ws for ws in ("ws%d" % n for n in sorted(there["accounts"] | there["homes"])) if ws not in mine]


def new_site(remote, name, kind, group=None, extra=None, there=None):
    """The new site's row (state creating, account and port chosen, a fresh proxy token), committed.

    None, with nothing kept, when a customer's group is full by now: it was counted before the host was asked
    whether it is ready, and another of the group's requests may have added a site since. This row is written by
    then, so the database gives no other request its turn between this count and the commit (OWASP Multi Tenant
    Security Cheat Sheet, "API Security & Rate Limiting"). `there` is what the host has (host_accounts): the site's
    number, so its account, is above every website account there, and its port is one nothing listens on.
    """
    there = there or {"accounts": set(), "homes": set(), "ports": set()}
    site = Website(id=_next_id(there), remote_id=remote.id, name=name, kind=kind, state="creating", account_held=False,
                   created_by=(current_user.username or "")[:80], **dict(_defaults(), **(extra or {})))
    db.session.add(site)
    db.session.flush()
    site.account, site.port = "ws%d" % site.id, _free_port(remote.id, there["ports"])
    site.proxy_secret = encrypt_secret(secrets.token_urlsafe(32))
    if group is not None:
        group.websites.append(site)
        db.session.flush()
        held = db.session.query(group_websites).filter(group_websites.c.group_id == group.id).count()
        if held > int(group.max_sites or 0) and not creates_as_admin(current_user):
            db.session.rollback()
            return None
    db.session.commit()
    return site


def add_refusal(remote, name, kind):
    """Why a site `name` of `kind` cannot be added on `remote`, as (status, sentence), or None."""
    problem = website_name_problem(name)
    if problem:
        return 400, problem
    if kind not in WEBSITE_KINDS:
        return 400, i18n.Sentence("Choose what kind of website it is.")
    why = host_refusal(remote)
    if why:
        return 409, why                 # refused before the row is made, with the fix: the install would fail it at once
    if Website.query.filter_by(remote_id=remote.id, name=name).first() is not None:
        return 409, S_NAME_TAKEN
    if _free_port(remote.id) is None:
        return 409, S_NO_PORT
    return None


def start_install(site):
    """Run the site's install (account, folders, image, unit, start) in the background."""
    app = current_app._get_current_object()
    _INSTALLING.add(site.id)
    threading.Thread(target=_install_worker, args=(app, site.id), daemon=True).start()


def sweep_stranded():
    """Mark failed each site a stopped panel left "creating" (once per process): it can never finish.

    Only a site made before this process started, and never one whose install job is alive here. Its
    reason says to delete it and add it again (the delete removes whatever part of it reached the host).
    """
    if _SWEPT:
        return
    from panel.routes.websites_apps import job_running
    rows = Website.query.filter(Website.state == "creating",
                                db.or_(Website.created_at < _STARTED, Website.created_at.is_(None))).all()
    stranded = [site for site in rows if site.id not in _INSTALLING and not job_running(site.id)]
    for site in stranded:
        site.state, site.state_reason = "failed", i18n.tr(S_STRANDED)[:200]
        _log.warning("website %s was left creating by a panel that stopped; marked failed", site.id)
    if stranded:
        db.session.commit()
    _SWEPT.append(True)


def setting_up(site_id):
    """Whether this process is setting the site up now: its plain install's thread, or its app install's job.

    A delete then would remove the account while the install still runs as it, and the install's last write
    would land on a deleted row.
    """
    from panel.routes.websites_apps import job_running
    return site_id in _INSTALLING or job_running(site_id)


def _keeps_state(site, ok, said):
    """Whether an install, update or rebuild that answered (`ok`, `said`) leaves the site's state as it was."""
    if site.state == "removing" or (site.state == "creating" and site.app_recipe):
        return True
    return ok and said == _sw.OK_KEPT_STOPPED


def note_run_state(site, ok, said):
    """Record on `site` what an install, update or rebuild that ran it left (committed).

    Done: running, or stopped with the reason when it is an app waiting for its files (OK_WAITING). Failed:
    failed with the reason. A site being made by an app install or being removed keeps its state, and so does one
    that was stopped and only got its new files (OK_KEPT_STOPPED).
    """
    if _keeps_state(site, ok, said):
        return
    if ok and site.disk_state == "stopped":
        _disk.forget(site)          # it runs again: its disk use is measured at the next pass
    waiting = ok and said == _sw.OK_WAITING
    site.state = ("stopped" if waiting else "running") if ok else "failed"
    site.state_reason = i18n.tr(said)[:200] if waiting or not ok else ""
    db.session.commit()


def _install_worker(app, site_id):
    with app.app_context(), _claims.site_claim(site_id, "install"):
        try:
            site = db.session.get(Website, site_id)
            if site is None:
                return
            try:
                ok, said = install_site(site, progress=lambda part: _plain(site_id, part, "running"))
            except Exception:  # noqa: BLE001 - an install that raised ends failed, never "creating" for good
                _log.warning("website install raised", exc_info=True)
                ok, said = False, S_UNREACHABLE
            _plain(site_id, PLAIN.get(site_id, {}).get("step") or "account", "done" if ok else "failed")
            site.state = "running"          # a new site's "creating" ends here, whatever the outcome
            note_run_state(site, ok, said)
            forget_status(site_id)
        finally:
            _INSTALLING.discard(site_id)


def _plain(site_id, step, state):
    """Record a plain install's progress (PLAIN), with the time its part began (website_progress)."""
    was = PLAIN.get(site_id) or {}
    at = was.get("at") if was.get("step") == step and was.get("at") else time.time()
    PLAIN[site_id] = {"step": step, "state": state, "at": at}


def _add_route(app):
    @app.route("/websites/add", methods=["POST"])
    @login_required
    def website_add():
        if not _wa.can_create(current_user):
            abort(404)
        return _add(body())


def _first_domain(site, data):
    """Add the add form's domain to the new `site`: what to say about it ("" when none was given or all is well)."""
    from panel.routes import websites_domains
    if not field(data, "domain"):
        return ""
    return websites_domains.add_first(site, field(data, "domain"), data.get("confirm_shared") in (True, "1", "true", "on")) or ""


def _add(data):
    """Add the site the add form describes (the route has checked can_create)."""
    remote, group, refusal = add_target(data)
    name, kind = field(data, "name").lower(), field(data, "kind") or "static"
    refusal = refusal or add_refusal(remote, name, kind)
    extra, bad = runtime_fields(data, kind) if not refusal else ({}, None)
    if refusal or bad:
        return say(*(refusal or bad))
    there = host_accounts(remote)
    if there is None:
        return say(502, _sw.ACCOUNTS_UNREAD)
    site = new_site(remote, name, kind, group, extra, there)
    return say(403, S_QUOTA) if site is None else _added(site, remote, kind, group, data)


def _added(site, remote, kind, group, data):
    """_add's end for the new row `site`: its first domain, the audit row, and its install started."""
    dom_said = _first_domain(site, data)
    audit(site, "website_create", "created a %s website on %s%s" % (kind, remote.name, " for %s" % group.name if group else ""))
    start_install(site)
    return jsonify({"success": True, "id": site.id, "message": i18n.tr("Website added. It is being set up."),
                    "domain_note": i18n.tr(dom_said) if dom_said else ""})


# ── running a site ──────────────────────────────────────────────────────────────────────────────
def _run_routes(app):
    @app.route("/websites/<int:site_id>/start", methods=["POST"])
    @login_required
    def website_start(site_id):
        return run_held(_wa.site_for(current_user, site_id, manage_perm(site_id)), "change", _start)

    @app.route("/websites/<int:site_id>/stop", methods=["POST"])
    @login_required
    def website_stop(site_id):
        # Never held: a site can be stopped whatever else runs. One being removed is left to its removal.
        site = _wa.site_for(current_user, site_id, manage_perm(site_id))
        if site.state == "removing":
            return say(409, S_REMOVING)
        # Said to the action that holds the site (website_claims.stopping): it must not start it again.
        with _claims.stopping(site.id):
            ok, said = host_call(_sw.stop, site.remote, site)
            return _ran(site, "website_stop", ok, said, "stopped")

    @app.route("/websites/<int:site_id>/restart", methods=["POST"])
    @login_required
    def website_restart(site_id):
        return run_held(_wa.site_for(current_user, site_id, manage_perm(site_id)), "change", _restart)

    @app.route("/websites/<int:site_id>/logs")
    @login_required
    def website_logs(site_id):
        site = _wa.site_for(current_user, site_id, VIEW_WEBSITES)
        reader = getattr(_sw, "site_logs", None)
        if reader is None:
            return say(501, S_NOT_READY)
        ok, said = host_call(reader, site.remote, site)
        lines = readable_logs(said.splitlines()[-500:]) if ok and isinstance(said, str) else []
        return jsonify({"success": bool(ok), "lines": lines, "message": "" if ok else i18n.tr(said)})


def readable_logs(lines):
    """The site's log lines for the page: refused requests (DENIED_MARK) left out and counted in one last line."""
    kept = [ln for ln in lines if DENIED_MARK not in ln]
    left = len(lines) - len(kept)
    return kept + ([i18n.tr(S_DENIED, n=left)] if left else [])


def _start(site):
    """Start `site` (held): a failed one is set up again, one stopped for its disk use only once it is under its limit."""
    over = _disk.start_refusal(site)
    if over:
        return say(507, over)
    if site.state == "failed":
        return _retry(site)
    ok, said = host_call(_sw.start, site.remote, site)
    return _ran(site, "website_start", ok, said, "running")


def _restart(site):
    """Stop and start `site` (held)."""
    over = _disk.start_refusal(site)
    if over:
        return say(507, over)
    ok, said = host_call(_sw.stop, site.remote, site)
    if ok:
        ok, said = host_call(_sw.start, site.remote, site)
    return _ran(site, "website_restart", ok, said, "running")


def _retry(site):
    """Retry a failed site (its page's Retry): install it again, then start it, as an image update does.

    A start alone could never recover a failed first install, which removed the site's account. An app whose
    install stopped part-way (install_step still names a step) is not set up again here: its steps are undone by
    deleting the site, which is then added again.
    """
    if site.app_recipe and site.install_step:
        return say(409, S_RETRY_APP)
    refused = held_refusal(site, "install")
    if refused is not None:
        return refused
    try:
        ok, said = install_site(site)
        note_run_state(site, ok, said)
    finally:
        _claims.release(site.id)
    forget_status(site.id)
    return acted(site, "website_start", ok, said, "set up again after it failed" if ok else "")


def _ran(site, action, ok, said, state):
    if ok and site.state != "creating":
        if state == "running" and site.disk_state == "stopped":
            _disk.forget(site)
        site.state = state
        site.state_reason = ""
        db.session.commit()
    forget_status(site.id)
    return acted(site, action, ok, said)


# ── administering a site ────────────────────────────────────────────────────────────────────────
S_NO_PROXY_SUPER = ("The web proxy is not installed on this host yet. Install it on the Websites page (Web proxy and "
                    "public access), then put the website online.")
S_NO_PROXY = "The web proxy is not installed on this host yet. Ask a superadmin to install it."


def _exposure(site):
    """How the proxy serves `site`'s domains: "tunnel" on a host in tunnel mode, else "public" (websites_proxy._served)."""
    return "tunnel" if tunnel_mode(site.remote_id) else "public"


def online_refusal(site):
    """Why `site` may not go online now (a sentence), or None.

    It needs a domain and the host's web proxy, and every domain's DNS must point at the host or go
    through a known CDN (website_dns.VERIFIED) unless a superadmin puts it online anyway, which is audited
    as such. Even then, a site the web proxy would serve on no address at all is refused: it would say
    online and answer nothing. A host in tunnel mode has no DNS rule: its domains point at the tunnel's
    provider, the tunnel is the way in, and the proxy serves every domain shown to be the site's. Each
    refusal of an address says what stops it (services/website_online): its DNS, or the ownership record.
    """
    from panel.services import website_online as _on
    from panel.services import websites_proxy as _wp
    domains = list(site.domains or [])
    if not domains:
        return i18n.Sentence("Add a domain to this website before putting it online.")
    if not proxy_row(site.remote_id).installed_version:
        return i18n.Sentence(S_NO_PROXY_SUPER if current_user.is_superadmin else S_NO_PROXY)
    mode = _exposure(site)
    off = _dns_first(site, mode, domains)
    if off:
        return _on.sentence(_on.S_DNS_FIRST, off)
    if not _wp.site_domains(site, mode):
        return _on.sentence(_on.S_NONE, _on.problems(site, mode), current_user.is_superadmin)
    return None


def _dns_first(site, mode, domains):
    """The DNS problems that stop anyone below a superadmin (website_online.problems); none in tunnel mode."""
    from panel.services import website_online as _on
    if mode == "tunnel" or current_user.is_superadmin:
        return []
    return [p for p in _on.problems(site, mode, domains) if p["kind"] == "dns"]


def online_ready():
    """The check's answer for a site that may go online, saying whether Put it online asks for the password first."""
    return {"success": True, "ready": True, "step_up": bool(step_up_needed())}


def online_answer(site, why):
    """The JSON fields of a refusal to put `site` online: where it is fixed, and each address's problem."""
    from panel.services import website_online as _on
    if getattr(why, "template", None) in (S_NO_PROXY_SUPER, S_NO_PROXY):
        return {"fix": "proxy"}
    return {"fix": "domains", "problems": _on.problems(site, _exposure(site))}


def _enable(site):
    """Put `site` online (held): its domains checked as they are now, then the web proxy given it."""
    from panel.routes import websites_domains
    websites_domains.check_all(site)          # DNS as it is now, never the answer of an earlier check
    why = online_refusal(site)
    if why:
        audit(site, "website_refused", "not put online: %s" % why)
        return say(409, why, **online_answer(site, why))
    site.enabled = True
    db.session.commit()
    ok, said = reconcile_proxy(site.remote)
    if not ok:
        site.enabled = False
        db.session.commit()
        reconcile_proxy(site.remote)
    unchecked = [d.domain for d in site.domains if d.dns_state not in ("matching", "cdn")]
    said = said or "The website is online."
    from panel.services import website_online as _on
    left = _on.problems(site, _exposure(site)) if ok else []
    if left:
        said = i18n.Sentences(said, _on.sentence(_on.S_SOME, left, current_user.is_superadmin))
    return acted(site, "website_enable", ok, said,
                 "put online" + (" with DNS not matching for %s" % ", ".join(unchecked) if unchecked else ""))


def _admin_routes(app):
    @app.route("/websites/<int:site_id>/enable", methods=["POST"])
    @login_required
    @step_up_required
    def website_enable(site_id):
        return run_held(_wa.site_for(current_user, site_id, MANAGE_WEBSITES), "change", _enable)

    @app.route("/websites/<int:site_id>/enable/check", methods=["POST"])
    @login_required
    def website_enable_check(site_id):
        # Put it online's question before its password check: whether it would go ahead now (its domains checked
        # as they are), so a refusal is said before anyone types a password for nothing, and whether the password
        # will be asked (step_up). It puts nothing online; the enable route asks everything again.
        site = _wa.site_for(current_user, site_id, MANAGE_WEBSITES)
        from panel.routes import websites_domains
        websites_domains.check_all(site)
        why = online_refusal(site)
        if why:
            return say(409, why, **online_answer(site, why))
        return jsonify(online_ready())

    @app.route("/websites/<int:site_id>/disable", methods=["POST"])
    @login_required
    def website_disable(site_id):
        site = _wa.site_for(current_user, site_id, MANAGE_WEBSITES)
        site.enabled = False
        db.session.commit()
        ok, said = reconcile_proxy(site.remote)
        if ok:
            return acted(site, "website_disable", True, said or "The website is offline.", "taken offline")
        # The host still serves it: the page says so and keeps its Take offline button.
        site.enabled = True
        db.session.commit()
        return acted(site, "website_disable", False, i18n.Sentences(S_STILL_ONLINE, said))

    @app.route("/websites/<int:site_id>/delete", methods=["POST"])
    @login_required
    @step_up_required
    def website_delete(site_id):
        site = _wa.site_for(current_user, site_id, MANAGE_WEBSITES)
        if field(body(), "confirm") != site.name:
            return say(400, S_CONFIRM)
        if setting_up(site.id):
            return say(409, S_BUSY)
        return _delete_held(site)

    @app.route("/websites/<int:site_id>/update-image", methods=["POST"])
    @login_required
    def website_update_image(site_id):
        site = _wa.site_for(current_user, site_id, MANAGE_WEBSITES)
        if setting_up(site.id):
            return say(409, _claims.busy_sentence("install"))
        if site.state == "removing":
            return say(409, S_REMOVING)
        refused = held_refusal(site, "update")
        if refused is not None:
            return refused
        # In the background (routes/websites_update), its thread taking this hold over: a PHP image build outlasts a
        # phone's request. Answered as before when it ends in time; else the page follows it. This request's reads
        # end before the update writes.
        try:
            db.session.commit()
            finished, ok, said = _wu.start(site, current_user)
        except Exception:
            _claims.release(site.id)
            raise
        if not finished:
            return jsonify({"success": True, "started": True, "message": i18n.tr(_wu.S_STILL),
                            "status": url_for("website_update_status", site_id=site.id)}), 202
        return done(ok, said)

    @app.route("/websites/<int:site_id>/update-status")
    @login_required
    def website_update_status(site_id):
        site = _wa.site_for(current_user, site_id, MANAGE_WEBSITES)
        return jsonify(_wu.status_json(site.id))

    @app.route("/websites/<int:site_id>/settings", methods=["POST"])
    @login_required
    def website_settings(site_id):
        return run_held(_wa.site_for(current_user, site_id, MANAGE_WEBSITES), "change", lambda s: _settings(s, body()))


def _drop_databases(site):
    """Drop every database of `site` (and its user) through the Databases code: (ok, sentence of the first failure)."""
    from panel.routes import databases_sites
    for row in databases_sites.site_rows(site):
        ok, said = databases_sites.drop(site, row)
        if not ok:
            return False, said
    return True, ""


def _delete_held(site):
    """Delete `site` holding it as "delete": a second Delete meanwhile, or an Update, install or restore, is refused.

    A Delete that claims the site after another Delete removed it finds no row and answers as that one did, with no
    host call and no second audit row.
    """
    with _claims.site_claim(site.id, "delete") as other:
        if other is not None:
            return say(409, _claims.busy_sentence(other))
        if gone(site):
            return done(True, "Website removed.")
        return _delete(site)


def _delete(site):
    """Take `site` offline, drop its databases, remove its container, unit and account, then its row.

    The databases go first: one that cannot be dropped stops the delete with the site still whole (and
    offline), so a retry finds it; none is left behind belonging to no site.
    """
    remote, name = site.remote, site.name
    was_online = site.enabled
    site.state, site.enabled = "removing", False
    db.session.commit()
    if was_online:
        reconcile_proxy(remote)
    ok, said = _drop_databases(site)
    if ok:
        ok, said = host_call(_sw.remove, remote, site)
    removed = said if ok and getattr(said, "template", None) == _sw.REMOVED_HOME_LEFT else "Website removed."
    if not ok:
        site.state, site.state_reason = "failed", i18n.tr(said)[:200]
        db.session.commit()
        return acted(site, "website_delete", False, said)
    sid, domains = site.id, [d.domain for d in site.domains or []]
    PLAIN.pop(sid, None)
    _wu.forget(sid)
    audit(site, "website_delete", "removed website %s, its databases and its account%s" % (
        name, "" if removed == "Website removed." else "; its folder could not be deleted"))
    db.session.delete(site)
    db.session.commit()
    from panel.routes import websites_dns, websites_domains
    websites_domains.release_heirs(remote, domains)
    forget_status(sid)
    return done(True, i18n.Sentences(removed, websites_dns.after_removal(sid, domains)))


def _bad_limit(key, low, high):
    db.session.rollback()
    return say(400, i18n.Sentence(S_BAD_LIMIT, field=i18n.Sentence(LIMIT_LABELS[key]), low=low, high=high))


def _limits(site, fields):
    """Set the limits in `fields` on `site` (not committed): (None, [the limits whose value changed]) or (refusal, [])."""
    given = {}
    for key, (low, high) in LIMITS.items():
        if key not in fields:
            continue
        try:
            v = int(str(fields.get(key)).strip())
        except (TypeError, ValueError):
            v = None
        if v is None or not low <= v <= high:
            return _bad_limit(key, low, high), []
        given[key] = v
    changed = sorted(k for k, v in given.items() if v != getattr(site, k))
    for key in changed:
        setattr(site, key, given[key])
    return None, changed


def _keep(site, fields):
    """Set backup_keep from `fields` when given: None, or the refusal."""
    if "backup_keep" not in fields:
        return None
    try:
        keep = int(str(fields.get("backup_keep")))
    except (TypeError, ValueError):
        keep = 0
    if not 1 <= keep <= 60:
        return _bad_limit("backup_keep", 1, 60)
    site.backup_keep = keep
    return None


def _settings_flags(site, form):
    """Set the access-log and egress switches and the customer note from the form; their audit words."""
    words = []
    for key in ("access_log", "full_egress"):
        if key in form:
            setattr(site, key, flag(form, key))
            words.append("%s=%s" % (key, "on" if getattr(site, key) else "off"))
    if "customer_note" in form:
        site.customer_note = field(form, "customer_note")[:2000]
        words.append("customer note")
    return words


def _settings_apply(site, changed, was):
    """Apply a saved Settings form on the host: (ok, sentence). What the host did not take is put back (put_back).

    The site is installed again (and restarted) only when a limit's value or the full-internet switch changed: the
    form sends every field, and a note or the access log alone never restarts the site. The proxy is applied again
    only when the access log of an online site was switched. `was`: the columns before the save.
    """
    log = {"access_log": was["access_log"]} if site.enabled and bool(site.access_log) != was["access_log"] else {}
    ok, said = install_site(site) if changed else (True, "Saved.")
    if not ok:
        put_back(site, dict({key: was[key] for key in changed}, **log))
        return ok, said
    if "disk_mb" in changed:
        host_call(_sw.quota_set, site.remote, site)
        if site.disk_state != "stopped":        # one the panel stopped is measured when it is started
            _disk.forget(site)
            db.session.commit()
    if log:
        ok, said = reconcile_proxy(site.remote)
        if not ok:
            put_back(site, log, unsure=False)      # the proxy kept its running configuration
    return ok, said


def _egress_refusal(site, form):
    """404 for anyone but a superadmin changing the site's full-internet switch; the step-up answer when it is stale.

    The switch lets the site's container reach the whole internet, past the egress proxy: a change of it asks for a
    recent password proof (account_guard.step_up_needed), as the firewall's own changes do. A save that leaves it as
    it was asks for none. Returns None, or the step-up refusal to answer with.
    """
    changing = "full_egress" in form and flag(form, "full_egress") != bool(site.full_egress)
    if changing and not current_user.is_superadmin:
        abort(404)
    return step_up_refusal() if changing and step_up_needed() else None


def _limit_words(limits):
    """The limits of a saved Settings form, for the audit log."""
    return ["%s=%s" % (k, limits[k]) for k in sorted(limits) if k in LIMITS or k == "backup_keep"]


def _settings(site, form):
    """The Settings form: {limits: {..., backup_keep}, access_log, full_egress, customer_note}."""
    limits = dict(form.get("limits")) if isinstance(form.get("limits"), dict) else {}
    stale = _egress_refusal(site, form)
    if stale is not None:
        return stale
    was = dict({key: getattr(site, key) for key in LIMITS}, access_log=bool(site.access_log),
               full_egress=bool(site.full_egress))
    refused, changed = _limits(site, limits)
    refused = refused or _keep(site, limits)
    if refused is not None:
        return refused
    words = _limit_words(limits) + _settings_flags(site, form)
    # The full-internet switch changes the site's network and WordPress's egress proxy: installed again, like a limit.
    changed += ["full_egress"] if bool(site.full_egress) != was["full_egress"] else []
    db.session.commit()
    ok, said = _settings_apply(site, changed, was)
    return acted(site, "website_settings", ok, said, ", ".join(words) or "none")


def register(app):
    """The Websites routes: these, and the sibling modules'."""
    from panel.routes import (databases_sites, websites_app_admin, websites_apps, websites_backups, websites_customers,
                              websites_dns, websites_domains, websites_files, websites_guard, websites_proxy,
                              websites_settings, websites_view)
    app.jinja_env.globals["websites_nav"] = websites_view.nav_url
    _list_routes(app)
    _add_route(app)
    _run_routes(app)
    _admin_routes(app)
    for mod in (websites_domains, websites_files, websites_backups, websites_settings, websites_apps,
                websites_customers, websites_proxy, websites_guard, databases_sites, websites_app_admin, websites_dns):
        mod.register(app)
