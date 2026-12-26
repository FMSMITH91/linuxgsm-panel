"""One-click apps: "Install an app" makes the site, its database, the app and its admin account, as one job.

Adding a site this way takes websites_access.can_create, as adding any site does. The app is a recipe
from the signed catalog (websites_catalog.recipes), its steps one of the fixed step types the runtime
layer implements (websites.recipe_steps); the job here runs them in order and records each one
finished on the site's row (install_step, install_steps_done), so a failure, or a panel restarted
mid-install, undoes exactly those in reverse and removes the site: no half-installed site, account,
database or container is left behind (the install undo route finishes one a restart cut short).

The app's admin password is generated with a CSPRNG (or typed, then at least ADMIN_PW_MIN
characters, OWASP Authentication Cheat Sheet, "Password Complexity": 15 without MFA) and handed to the
steps only inside the step they need it for, which the runtime layer passes on stdin, never on argv;
it is never stored, never logged, and shown once, in the no-store answer to the request that started
the install (OWASP Secrets Management Cheat Sheet, "2.7.1 Creation"; Logging Cheat Sheet, "Data to
exclude"). The database is made through the Databases tab's own code (routes/databases_sites) with
its own generated password, stored encrypted. Every step's outcome is one audit row.
"""
import re
import secrets
import threading
import time

from flask import abort, current_app, jsonify, request
from flask_login import current_user, login_required

from panel.core import i18n
from panel.core.clock import utcnow
from panel.db.models import Website, db
from panel.ops.ssh_manager import websites as _sw
from panel.routes import websites as _w
from panel.security.auth import MANAGE_WEBSITES
from panel.services import website_progress as _progress
from panel.services import websites as _svc
from panel.services import websites_access as _wa

ADMIN_PW_MIN = 15
_ADMIN_USER_RE = re.compile(r"[A-Za-z0-9_.-]{3,32}")
_EMAIL_RE = re.compile(r"[^@\s]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}")
DB_STEP = "create-database"
S_DB_LEFT = ("The database {name} could not be removed ({why}), so it is still on the database server; delete the "
             "website to try again.")
S_ALL_UNDONE = "Every step was undone."
# The install steps in plain words, by the recipe engine's step type (websites_catalog.STEP_TYPES), and a plain
# site's parts (ssh_manager.websites.INSTALL_PARTS): the dialog, a failure and the audit name a step by these, never
# by its id (create-database-0). A type a recipe uses more than once is numbered (S_STEP_PART).
STEP_WORDS = {"account": "Create the site account", "image": "Build or download the site image (a few minutes on a "
              "small host)", "container": "Start the site container", "create-database": "Create the database",
              "download-verify-unpack": "Download and check the app", "render-config": "Write the app settings",
              "run-in-container": "Run the app's setup", "set-permissions": "Set file permissions",
              "drive-web-installer": "Run the app installer", "verify-install": "Check the install"}
S_STEP_PART = "{step} ({n} of {total})"
S_STEP_OTHER = "Install step {n}"
# site id -> the job's state while it runs and after: {"state", "step", "error"}. Never a password.
_JOBS = {}
_LOCK = threading.Lock()


def _recipe(name):
    from panel.services import websites_catalog
    try:
        recipes = websites_catalog.recipes()
    except NotImplementedError:
        return None, _w.S_NOT_READY
    got = recipes.get(name) if isinstance(recipes, dict) and isinstance(name, str) else None
    return (got, None) if isinstance(got, dict) else (None, "Choose one of the apps this panel offers.")


def _typed_password_problem(typed):
    """The sentence refusing a typed admin password, or None (none typed is fine: one is generated)."""
    if typed and (len(typed) < ADMIN_PW_MIN or len(typed) > 128 or any(c in typed for c in "\x00\r\n")):
        return i18n.Sentence("A typed admin password is {n} to 128 characters on one line.", n=ADMIN_PW_MIN)
    return None


def admin_fields(data):
    """(admin user, email, password, generated?, [problems]) from the form."""
    user, email = _w.field(data, "admin_user"), _w.field(data, "admin_email")
    typed = data.get("admin_password") if isinstance(data.get("admin_password"), str) else ""
    problems = []
    if not _ADMIN_USER_RE.fullmatch(user) or user.lower() in ("admin", "administrator", "root"):
        problems.append("The admin username is 3 to 32 letters, digits, dots, hyphens and underscores, and not "
                        "admin, administrator or root.")
    if len(email) > 254 or not _EMAIL_RE.fullmatch(email):
        problems.append("Enter the admin's email address.")
    why = _typed_password_problem(typed)
    problems += [why] if why else []
    return user, email, typed or secrets.token_urlsafe(18), not typed, problems


def _steps(site):
    """The recipe's steps for `site` (a list of dicts with a "name" and a "type")."""
    steps = _svc.recipe_steps(site.app_recipe)
    return [s for s in steps if isinstance(s, dict) and s.get("name")]


def step_labels(steps):
    """{step name: its plain words, an i18n.Sentence} for the site account and the recipe's `steps`.

    As a str each is English (the audit's); i18n.tr() gives the viewer's language (the page's).
    """
    out = {"account": i18n.Sentence(STEP_WORDS["account"])}
    for i, step in enumerate(steps):
        same = [t.get("name") for t in steps if t.get("type") == step.get("type")]
        words = STEP_WORDS.get(step.get("type"))
        label = i18n.Sentence(words) if words else i18n.Sentence(S_STEP_OTHER, n=i + 1)
        out[step["name"]] = label if len(same) < 2 else i18n.Sentence(S_STEP_PART, step=label,
                                                                       n=same.index(step["name"]) + 1, total=len(same))
    return out


def _mark(site, step_name, finished):
    import json
    done = json.loads(site.install_steps_done or "[]")
    if finished and step_name not in done:
        done.append(step_name)
    site.install_step = step_name[:32]
    site.install_steps_done = json.dumps(done)
    db.session.commit()
    return done


def _run_step(site, step, secret_vals):
    """Run one step: (ok, sentence, database row or None)."""
    if step.get("type") == DB_STEP:
        from panel.routes import databases_sites
        ok, said, row, db_pw = databases_sites.create_for(site, str(step.get("slug") or "app"))
        if not ok:
            return ok, said
        secret_vals.update(db_name=row.name, db_user=row.name, db_password=db_pw)
        # The running site gets the new database's port forwarded now: the app's own installer pages (and the
        # site afterwards) reach it from the site's container, not only the one-off step containers.
        return _w.install_site(site)
    return _w.host_call(_sw.app_install_step, site.remote, site, dict(step, secrets=dict(secret_vals)))


def _undo_step(site, step):
    """Undo one finished step: (ok, the sentence saying what is left when it could not be undone)."""
    if step.get("type") == DB_STEP:
        from panel.routes import databases_sites
        left = []
        for row in databases_sites.site_rows(site):
            ok, said = databases_sites.drop(site, row)
            if not ok:
                left.append(i18n.Sentence(S_DB_LEFT, name=row.name, why=i18n.tr(said)))
        return not left, i18n.Sentences(*left) if left else ""
    return _w.host_call(_sw.app_undo_step, site.remote, site, step)


def undo(site, steps, done):
    """Undo the finished steps `done` (names) in reverse, then the site's container and account. -> [failures].

    The site's install_steps_done becomes the steps still in place (those whose undo failed): the page shows
    them as not undone, and a later undo or delete tries only them again.
    """
    import json
    failed, left = [], set()
    by_name, labels = {s["name"]: s for s in steps}, step_labels(steps)
    for name in reversed(done):
        if name == "account":
            continue
        ok, said = _undo_step(site, by_name.get(name, {"name": name, "type": ""}))
        if not ok:
            failed.append("%s: %s" % (i18n.tr(labels.get(name, name)), i18n.tr(said)))
            left.add(name)
    if "account" in done:
        ok, said = _w.host_call(_sw.remove, site.remote, site)
        if not ok:
            failed.append("site: %s" % i18n.tr(said))
            left.add("account")
    site.install_steps_done = json.dumps([n for n in done if n in left])
    db.session.commit()
    return failed


def _job(site_id, **fields):
    with _LOCK:
        _JOBS.setdefault(site_id, {}).update(fields)


def job_running(site_id):
    """Whether an app install job of this process is running for the site now."""
    with _LOCK:
        return (_JOBS.get(site_id) or {}).get("state") == "running"


def _install(site, secret_vals):
    """The job body: (ok, the step that failed or "", why)."""
    steps = _steps(site)
    _mark(site, "account", True)          # marked first: a part-made account or container is undone too
    _job(site.id, step="account", part="account", at=time.time())
    # Each part of the account's setup (account, image, container) is progress the dialog shows (website_progress).
    ok, said = _w.host_install(site, None, True, True, lambda part: _job(site.id, part=part, at=time.time()))
    if not ok:
        return False, "account", said, steps
    _w.note_installed(site)
    for step in steps:
        _job(site.id, step=step["name"], part=step.get("type") or "", at=time.time())
        _mark(site, step["name"], False)
        ok, said = _run_step(site, step, secret_vals)
        if not ok:
            return False, step["name"], said, steps
        _mark(site, step["name"], True)
    return True, "", "", steps


def _worker(app, site_id, uid, secret_vals):
    """The app install job's thread: the site held as its "install" for the whole job (services/website_claims)."""
    from panel.db.models import User
    from panel.services import website_claims as _claims
    with app.app_context(), _claims.site_claim(site_id, "install") as other:
        site, user = db.session.get(Website, site_id), db.session.get(User, uid)
        try:
            if other is not None:       # another action holds the site: nothing is installed, nothing to undo
                ok, step, said, steps = False, "account", _claims.busy_sentence(other), []
            else:
                ok, step, said, steps = _install(site, secret_vals)
        except Exception:  # noqa: BLE001 - any failure is undone, never left half-done
            _w._log.warning("app install raised", exc_info=True)
            ok, step, said, steps = False, site.install_step or "account", _w.S_UNREACHABLE, _safe_steps(site)
        _finish(site, user, ok, step, said, steps)


def _safe_steps(site):
    try:
        return _steps(site)
    except Exception:  # noqa: BLE001 - the undo still runs with the names alone
        return []


def _finish(site, user, ok, step, said, steps):
    import json
    if ok:
        site.state, site.install_step, site.state_reason = "running", "", ""
        db.session.commit()
        _job(site.id, state="done", step="")
        _w.audit_as(user, site, "website_app_install", "installed %s %s" % (site.app_recipe, site.app_version))
        return
    failed = undo(site, steps, json.loads(site.install_steps_done or "[]"))
    reason = i18n.tr(said)[:200]
    left = "NOT undone: %s" % "; ".join(failed) if failed else ""
    # The step's own sentence never speaks for the undo (it is worded before the undo runs): this line does.
    _job(site.id, state="failed", step=step, error=("%s %s" % (reason, left or i18n.tr(S_ALL_UNDONE))).strip())
    _w.audit_as(user, site, "website_app_install", "%s failed at %s: %s; %s" % (
        site.app_recipe, str(step_labels(steps).get(step, step)), reason, left or "undone"), False)
    if failed:
        # The site's row stays (failed, saying what is left), and so do its database rows: a delete retries them.
        site.state, site.state_reason = "failed", left[:200]
        db.session.commit()
    else:
        # Nothing is left, so the row goes; the job keeps its outcome and its steps for the dialog that started it
        # (job_status), which would otherwise read the deleted site as a finished one.
        _job(site.id, steps=install_json(site)["steps"], gone=True)
        db.session.delete(site)
        db.session.commit()


_NO_INSTALL = {"state": "", "steps": [], "error": "", "site_url": "", "admin_url": ""}


def _step_word(name, done, current, state, order=()):
    """One install step's state for the page: running, done, or pending; once the install failed, _failed_word's.

    The step running now is "running" even when it is already in `done`: the site account is marked done before it
    is made (so a part-made one is undone too), and it was shown done while its image was still being built.
    """
    if state == "failed":
        return _failed_word(name, done, current, order)
    if name == current and state == "running":
        return "running"
    return "done" if name in done else "pending"


def _failed_word(name, done, current, order):
    """A step's state after a failed install's undo: left (its undo failed: still in `done`), failed, undone or pending.

    The steps run in `order`, so every step before the one that failed was done; undo() kept in `done` only
    those it could not undo.
    """
    if name in done:
        return "left"
    if name == current:
        return "failed"
    return "undone" if current in order and order.index(name) < order.index(current) else "pending"


def _job_state(site, job):
    if job.get("state"):
        return job["state"]
    return {"running": "done", "failed": "failed"}.get(site.state, "running")


def _urls(site, state):
    """(site url, admin url) of a finished install: the admin url is the recipe's own admin_path on the site."""
    from panel.services import websites_catalog
    dom = site.primary_domain
    url = "https://%s/" % dom.address if dom and state == "done" else ""
    path = str((websites_catalog.recipe(site.app_recipe) or {}).get("admin_path") or "/") if url else "/"
    return url, (url + path.lstrip("/") if url else "")


def install_json(site):
    """The install block of GET /api/websites/<id>: {state, steps: [{key, label, state}], error, site_url, admin_url}.

    Empty steps for a site that was not made by an app install. Never the admin password: that is in
    the answer to the request that started the install, once.
    """
    import json
    if not site.app_recipe:
        return _plain_json(site)
    with _LOCK:
        job = dict(_JOBS.get(site.id) or {})
    state = _job_state(site, job)
    done = json.loads(site.install_steps_done or "[]")
    current = job.get("step") or site.install_step or ""
    recipe_steps = _safe_steps(site)
    order, labels = ["account"] + [s["name"] for s in recipe_steps], step_labels(recipe_steps)
    steps = [{"key": n, "label": i18n.tr(labels.get(n, n)), "state": _step_word(n, done, current, state, order)}
             for n in order]
    _annotate_current(steps, current, job)
    site_url, admin_url = _urls(site, state)
    return {"state": state, "steps": steps, "error": job.get("error", "") or (site.state_reason or ""),
            "site_url": site_url, "admin_url": admin_url}


def _annotate_current(steps, current, job):
    """Add to the step running now its time since progress and what it does (website_progress), from the job."""
    kind = job.get("part") or ("account" if current == "account" else "")
    for entry in steps:
        if entry["key"] == current:
            _progress.annotate(entry, kind, job.get("at"))


def _plain_word(i, at, state):
    """A plain site's part `i` for the page, the install being at part `at` in `state`."""
    if i < at or state == "done":
        return "done"
    if i > at:
        return "pending"
    return "running" if state == "running" else "failed"


def _plain_json(site):
    """The install block of a site added without an app, while (and once) this process sets it up.

    Its steps are ssh_manager.websites.INSTALL_PARTS as the install reports them (websites.PLAIN): the account,
    the image (built on the host for a PHP site: minutes on a small one), the container. Empty when this process
    did not set it up (an older site, or a panel restarted since).
    """
    got = _w.PLAIN.get(site.id)
    if not got:
        return dict(_NO_INSTALL)
    parts = list(_sw.INSTALL_PARTS)
    at = parts.index(got["step"]) if got["step"] in parts else 0
    state = got["state"]
    steps = [_progress.annotate({"key": p, "label": i18n.tr(STEP_WORDS.get(p, p)), "state": _plain_word(i, at, state)},
                                p, got.get("at")) for i, p in enumerate(parts)]
    return dict(_NO_INSTALL, state=state, steps=steps, error=(site.state_reason or "") if state == "failed" else "")


def app_php_version(recipe, data):
    """(the PHP version an app's new site runs, None), or (None, the refusal as (status, sentence)).

    The one the form names, else the newest that both the signed catalog offers today and the recipe
    lists (every offered version when the recipe lists none); "" for an app that does not run PHP.
    """
    from panel.routes.websites_view import php_versions
    if str(recipe.get("kind") or "php") not in _svc.KINDS_PHP:
        return "", None
    listed = recipe.get("php") if isinstance(recipe.get("php"), list) else []
    offered = [v for v in php_versions() if not listed or v in listed]
    version = _w.field(data, "php_version") or (offered[-1] if offered else "")
    if version not in offered:
        return None, (409, "This app needs a PHP version this panel no longer offers.")
    return version, None


def _form_refusal(data):
    """((recipe, admin fields), None) for the form's app, admin and domain, or (None, the refusal)."""
    recipe, why = _recipe(_w.field(data, "app"))
    if why:
        return None, _w.say(400 if why != _w.S_NOT_READY else 501, why)
    fields = admin_fields(data)
    if fields[4]:
        return None, _w.say(400, " ".join(i18n.tr(p) for p in fields[4]))
    if not _w.field(data, "domain"):
        # Every app's installer writes its address into its configuration (phpBB refuses an empty one).
        return None, _w.say(400, "An app needs its domain.")
    return (recipe, fields), None


def _start_refusal(data):
    """((recipe name, recipe, admin fields, host, group, site name), None) for the form, or (None, the refusal)."""
    recipe_name = _w.field(data, "app")
    got, refused = _form_refusal(data)
    if refused is not None:
        return None, refused
    recipe, fields = got
    remote, group, refusal = _w.add_target(data)
    name = _w.field(data, "name").lower() or recipe_name
    refusal = refusal or _w.add_refusal(remote, name, str(recipe.get("kind") or "php"))
    version, bad = app_php_version(recipe, data) if not refusal else (None, None)
    if refusal or bad:
        return None, _w.say(*(refusal or bad))
    no_db = _database_refusal(remote, recipe)
    if no_db is not None:
        return None, no_db
    return (recipe_name, dict(recipe, _php_version=version), fields, remote, group, name), None


def _database_refusal(remote, recipe):
    """The refusal of an app that needs a database on a host with no server it could use, or None.

    Asked before anything is made (the host is probed when the Databases code knows nothing yet), so the install
    no longer fails at its database step after the account and container were made. The answer carries the add
    dialog's entry, with the button that sets databases up for a superadmin.
    """
    from panel.routes.websites_view import database_missing
    entry = database_missing(remote, probe=True) if recipe.get("database") else None
    return _w.say(409, entry["text"], missing=[entry]) if entry else None


def _start(data):
    got, refused = _start_refusal(data)
    if refused is not None:
        return refused
    recipe_name, recipe, (user, email, password, generated, _p), remote, group, name = got
    site = _w.new_site(remote, name, str(recipe.get("kind") or "php"), group, {"php_version": recipe["_php_version"]})
    if site is None:
        return _w.say(403, _w.S_QUOTA)
    site.app_recipe, site.app_version = recipe_name, str(recipe.get("version") or "")
    site.install_started_at, site.install_steps_done = utcnow(), "[]"
    db.session.commit()
    from panel.routes import websites_domains
    refused = websites_domains.add_first(site, _w.field(data, "domain"), data.get("confirm_shared") in (True, "1", "true", "on"))
    if refused:
        db.session.delete(site)     # nothing is on the host yet: the install has not started
        db.session.commit()
        return _w.say(400, refused)
    _w.audit(site, "website_app_install", "started %s %s, admin %s%s" % (recipe_name, site.app_version, user,
                                                                         " (generated password)" if generated else ""))
    _job(site.id, state="running", step="account", error="", uid=current_user.id, gone=False)
    secret_vals = {"admin_user": user, "admin_email": email, "admin_password": password}
    app = current_app._get_current_object()
    _w.threading.Thread(target=_worker, args=(app, site.id, current_user.id, secret_vals), daemon=True).start()
    resp = jsonify({"success": True, "id": site.id, "password": password if generated else "",
                    "message": i18n.tr("Installing. This takes a few minutes.")})
    resp.headers["Cache-Control"] = "no-store"     # the generated admin password, shown this once
    return resp


def job_status(site_id, user):
    """GET /websites/install-app/status?id=<site id>: an app install's outcome for the user who started it, or None.

    A failed install that undid every step deletes its site, so the site's own answer is a 404; the job (in
    this process) keeps its state, steps and reason. Only its starter reads it: anyone else gets None (a 404,
    the same answer as for no job at all; OWASP Insecure Direct Object Reference Prevention Cheat Sheet,
    "Mitigation"). Never a password: the job holds none.
    """
    with _LOCK:
        job = dict(_JOBS.get(site_id) or {})
    if not job or job.get("uid") != getattr(user, "id", None):
        return None
    return {"state": job.get("state") or "running", "steps": list(job.get("steps") or []), "error": job.get("error", ""),
            "site_url": "", "admin_url": "", "gone": bool(job.get("gone"))}


def register(app):
    """The one-click install routes."""
    @app.route("/websites/install-app/status")
    @login_required
    def website_install_status():
        # Only someone who may add sites starts an install, and only its starter reads its outcome. The id is a
        # query value, not part of the path: the site it names is gone (there is nothing for site_for to find).
        sid = request.args.get("id", type=int)
        got = job_status(sid, current_user) if sid and _wa.can_create(current_user) else None
        if got is None:
            abort(404)
        return jsonify({"success": True, "install": got})

    @app.route("/websites/install-app", methods=["POST"])
    @login_required
    def website_install_app():
        if not _wa.can_create(current_user):
            abort(404)
        return _start(_w.body())

    @app.route("/websites/<int:site_id>/install/undo", methods=["POST"])
    @login_required
    def website_install_undo(site_id):
        import json
        site = _wa.site_for(current_user, site_id, MANAGE_WEBSITES)
        with _LOCK:
            running = (_JOBS.get(site.id) or {}).get("state") == "running"
        if running or site.state != "creating" or not site.app_recipe:
            return _w.say(409, "Only an app install that stopped part-way can be undone.")
        failed = undo(site, _safe_steps(site), json.loads(site.install_steps_done or "[]"))
        if failed:
            return _w.acted(site, "website_app_install", False, "NOT undone: " + "; ".join(failed))
        _w.audit(site, "website_app_install", "an install cut short was undone")
        db.session.delete(site)
        db.session.commit()
        return _w.done(True, "The half-installed website was removed.")
