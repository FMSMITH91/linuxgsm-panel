"""A superadmin's DNS provider (Cloudflare): connect it, and create or delete a website's DNS records there.

Superadmin only, every route (the connection's: superadmin_required, 403 for anyone else; a site's: 404, as for
a site they cannot reach): the credential reaches the operator's DNS,
and a customer's domain proves itself with its TXT record whoever runs its DNS. Connecting, replacing and
disconnecting ask for the password again (step-up) and are audited without the credential (OWASP Secrets
Management Cheat Sheet, "2.3 Access Control", "2.6 Auditing"; Authentication Cheat Sheet, "Reauthentication
After Risk Events" is the panel's step-up). Deleting a record the panel did not make asks for it too.

    GET  /websites/dns-provider                      the connection (no credential) and the records the panel made
    POST /websites/dns-provider/connect              {kind, credential}: checked at the provider, then kept
    POST /websites/dns-provider/disconnect           forget the credential
    POST /websites/dns-provider/records/delete       {id}: delete one record the panel made
    GET  /websites/<id>/dns-provider                 what the provider has for each of the site's domains
    POST /websites/<id>/dns-provider/plan            {id, kind}: what a change would do (changes nothing)
    POST /websites/<id>/dns-provider/apply           {id, kind, proxied, delete: [record ids]}: make it
`kind` is "address" (A/AAAA records to this host) or "ownership" (the _lgsm-verify TXT record).
"""
from flask import abort, jsonify
from flask_login import current_user, login_required

from panel.core import i18n
from panel.core import outside_services as _outside
from panel.routes import websites as _w
from panel.security.account_guard import step_up_needed, step_up_refusal, step_up_required
from panel.security.auth import log_action, superadmin_required
from panel.services import dns_control as _dc
from panel.services import websites_access as _wa
from panel.services.dns_providers import DnsError

KINDS = ("address", "ownership")
S_CONNECTED = "Connected to {provider}: the panel reaches {n} zone(s)."
S_DISCONNECTED = ("Disconnected: the panel forgot the API token. Delete the token in Cloudflare too (My Profile → API "
                  "Tokens) so it can never be used again.")
S_KIND = "Choose the address records or the ownership record."
S_NO_SUCH = "No such domain on this website."
S_NO_RECORD = "No such record made by the panel."


def _failed(e, status=502):
    """A provider failure as JSON: its sentence, never the credential or the provider's raw answer."""
    return _w.say(status, e.sentence)


def _super_or_404():
    """404 for anyone but a superadmin on a site's routes, as for a site they cannot reach (nothing is there for them)."""
    if not current_user.is_superadmin:
        abort(404)


def _row_of(site):
    """(the site's domain row the body's id names, the body); the row is None when it is not the site's."""
    form = _w.body()
    try:
        did = int(form.get("id"))
    except (TypeError, ValueError):
        did = None
    return next((d for d in site.domains or [] if d.id == did), None), form


def _status_json():
    return {"success": True, "connection": _dc.connection(), "made": _dc.made_list(),
            "outside_on": _outside.enabled(_outside.CLOUDFLARE_DNS)}


def _connect():
    form = _w.body()
    kind, credential = _w.field(form, "kind") or "cloudflare", form.get("credential")
    replacing = _dc.connection() is not None
    ok, got = _dc.connect(kind, credential, current_user.username)
    action = "dns_provider_replace" if replacing else "dns_provider_connect"
    if not ok:
        log_action(current_user, action, target=kind, detail="refused: %s" % got, success=False)
        return _w.say(400, got)
    zones = [z.name for z in got["zones"]]
    log_action(current_user, action, target=kind,
               detail="API token checked (%s token): %d zone(s): %s" % (got.get("scope") or "-", len(zones),
                                                                         ", ".join(zones[:20])))
    said = i18n.Sentence(S_CONNECTED, provider="Cloudflare", n=len(zones))
    return jsonify(dict(_status_json(), message=i18n.tr(said)))


def _applied_detail(done):
    """The audit detail of an apply: what was deleted (always confirmed by a tick) and what was created."""
    parts = []
    if done["deleted"]:
        parts.append("deleted (confirmed, not made by the panel): " + _dc.said_records(done["deleted"]))
    if done.get("unsure"):
        parts.append("no answer whether deleted (confirmed): " + _dc.said_records(done["unsure"]))
    parts.append(("created: " + _dc.said_records(done["created"])) if done["created"] else "nothing created")
    return "; ".join(parts)


def _apply(site, row, form):
    kind = _w.field(form, "kind")
    if kind not in KINDS:
        return _w.say(400, S_KIND)
    ticked = form.get("delete") if isinstance(form.get("delete"), list) else []
    if ticked and step_up_needed():
        return step_up_refusal()     # deleting a record the panel did not make is a high-risk change
    try:
        said, plan, done = _dc.apply_plan(site, row, kind, _w.flag(form, "proxied"), ticked, current_user.username)
    except _dc.InTheWay as e:
        return _w.say(409, e.sentence, plan=e.plan)
    except DnsError as e:
        detail, before = "%s (%s): %s" % (row.domain, kind, e.sentence), _dc.said_done(e.done)
        _w.audit(site, "website_dns_create", detail + ("; before that: " + _applied_detail(e.done) if before else ""),
                 False)
        return _w.say(502, i18n.Sentences(e.sentence, before)) if before else _failed(e)
    _w.audit(site, "website_dns_create", "%s in %s: %s" % (row.domain, plan["zone"], _applied_detail(done)))
    out = {"success": True, "message": i18n.tr(said), "plan": plan}
    if kind == "ownership":
        from panel.routes import websites_domains
        out["check"] = websites_domains._check(site, row)     # proven at once when the resolver already sees it
    return jsonify(out)


def _drop_after(site_id, domains, site=None):
    """For a removal the superadmin asked to clean up: delete what the panel made for `domains`. -> sentence or ""."""
    try:
        said, gone = _dc.drop_made(site_id, domains)
    except DnsError as e:
        return i18n.tr(e.sentence)
    if gone and site is not None:
        _w.audit(site, "website_dns_delete", "after removal: " + _dc.said_records(gone))
    elif gone:
        log_action(current_user, "website_dns_delete", target="website %d" % site_id,
                   detail="after removal: " + _dc.said_records(gone))
    return i18n.tr(said) if said else ""


def after_removal(site_id, domains, site=None):
    """Called by a domain's or a site's removal: deletes what the panel made when a superadmin ticked it ("" else).

    The request's `dns_delete` says so; nobody else's removal reaches the provider. `site` is None once the site
    itself is gone (the audit row then names its id).
    """
    if not (getattr(current_user, "is_superadmin", False) and _w.flag(_w.body(), "dns_delete")):
        return ""
    return _drop_after(site_id, domains, site)


def after_check(site, row):
    """After a superadmin's Check again: the ownership record the panel made is deleted once `row` is proven.

    -> the sentence saying so, or "" (nothing made, not proven, not connected, or someone else checking: only a
    superadmin's request reaches the provider).
    """
    if not getattr(current_user, "is_superadmin", False) or _dc.connection() is None:
        return ""
    try:
        gone = _dc.drop_ownership(site, row)
    except DnsError as e:
        return i18n.tr(e.sentence)
    if not gone:
        return ""
    _w.audit(site, "website_dns_delete", "%s: ownership record deleted once proven" % row.domain)
    return i18n.tr(i18n.Sentence(_dc.S_DELETED, records=_dc.said_records(gone)))


def register(app):
    """The DNS provider routes: the connection's, then a site's."""
    _connection_routes(app)
    _site_routes(app)


def _connection_routes(app):
    """The connection card's routes."""
    @app.route("/websites/dns-provider")
    @login_required
    @superadmin_required
    def website_dns_provider():
        return jsonify(_status_json())

    @app.route("/websites/dns-provider/connect", methods=["POST"])
    @login_required
    @superadmin_required
    @step_up_required
    def website_dns_provider_connect():
        return _connect()

    @app.route("/websites/dns-provider/disconnect", methods=["POST"])
    @login_required
    @superadmin_required
    @step_up_required
    def website_dns_provider_disconnect():
        was = _dc.connection()
        _dc.disconnect()
        log_action(current_user, "dns_provider_disconnect", target=(was or {}).get("kind", "-"),
                   detail="API token forgotten" if was else "nothing was connected")
        return jsonify(dict(_status_json(), message=i18n.tr(S_DISCONNECTED)))

    @app.route("/websites/dns-provider/records/delete", methods=["POST"])
    @login_required
    @superadmin_required
    def website_dns_provider_record_delete():
        try:
            gone = _dc.delete_one(int(_w.body().get("id")))
        except (TypeError, ValueError):
            gone = None
        except DnsError as e:
            return _failed(e)
        if gone is None:
            return _w.say(404, S_NO_RECORD)
        what = _dc.said_records([gone])
        log_action(current_user, "website_dns_delete", target=gone["name"], detail="deleted: " + what)
        return jsonify(dict(_status_json(), message=i18n.tr(i18n.Sentence(_dc.S_DELETED, records=what))))



def _site_routes(app):
    """A site's Domains tab routes."""
    @app.route("/websites/<int:site_id>/dns-provider")
    @login_required
    def website_dns_provider_view(site_id):
        _super_or_404()
        site = _wa.site_for(current_user, site_id, _w.manage_perm(site_id))
        if _dc.connection() is None:
            return jsonify({"success": True, "connected": False, "domains": []})
        try:
            got = _dc.view(site)
        except DnsError as e:
            return _failed(e)
        for d in got:
            if d.get("ownership_deleted"):
                _w.audit(site, "website_dns_delete", "%s: ownership record deleted once proven" % d["domain"])
        return jsonify({"success": True, "connected": True, "domains": got,
                        "made": _dc.made_count(site.id), "provider": "Cloudflare"})

    @app.route("/websites/<int:site_id>/dns-provider/plan", methods=["POST"])
    @login_required
    def website_dns_provider_plan(site_id):
        _super_or_404()
        site = _wa.site_for(current_user, site_id, _w.manage_perm(site_id))
        row, form = _row_of(site)
        if row is None:
            return _w.say(404, S_NO_SUCH)
        kind = _w.field(form, "kind")
        if kind not in KINDS:
            return _w.say(400, S_KIND)
        try:
            return jsonify({"success": True, "plan": _dc.plan(site, row, kind)})
        except DnsError as e:
            return _failed(e, 409)

    @app.route("/websites/<int:site_id>/dns-provider/apply", methods=["POST"])
    @login_required
    def website_dns_provider_apply(site_id):
        _super_or_404()
        site = _wa.site_for(current_user, site_id, _w.manage_perm(site_id))
        row, form = _row_of(site)
        if row is None:
            return _w.say(404, S_NO_SUCH)
        return _apply(site, row, form)
