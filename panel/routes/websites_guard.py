"""Blocked visitors: a site's list and its Unban, the host's guard settings, and the audit of every ban.

A site's list (GET /websites/<id>/blocked) is the host's deny list (services/websites_guard: fail2ban's bans kept
inside the web proxy) narrowed to the addresses banned while asking for one of that site's addresses (a site in a
folder by its domain and folder): their address, why (the jail), since when and until when. The ban holds for every site on the host (a visitor that tried one
site's sign-in is kept from all of them), and the page says so. Unban (POST /websites/<id>/blocked/unban) lifts
one of those addresses: fail2ban forgets it (and its firewall ban in public mode) and the proxy's list drops it,
audited. Both need the site's manage permission (site_for, 404 otherwise), as the other per-site routes.

WHOSE BAN IT IS. The helper credits a ban to every site its counted lines asked for (an address that guessed
passwords on two tenants' sites is both tenants' ban), and adds a second ban of the same address to its entry. A
superadmin, the host's operator, lifts any ban, as before. Anybody else lifts a ban only when every site it names is
one they manage: otherwise its own site's visitors stay protected by a ban another tenant cannot cancel (OWASP
Multi-Tenant Security Cheat Sheet, "Preventing Cross-Tenant Data Access": a tenant's scope is checked on the object;
Authorization Cheat Sheet, "Deny by Default"). The helper removes it only if its entry still names what the panel
checked, compared and removed under the deny list's lock, and lifts only that ban's jails (website-guard-release-if;
OWASP Transaction Authorization Cheat Sheet, 2.6 and 2.8: what was authorized cannot change before it is carried out,
and a final gate checks it right before). A lift is audited on every site the ban named.

The host's settings (the numbers, the ban times, the allow list) are saved through the proxy card's settings route
(websites_proxy, superadmin), and applied with the proxy's configuration.

AUDIT. fail2ban bans as root at any moment; the helper numbers each ban and unban in a file the panel reads after
the last it recorded (record_events): at each list read and Unban, and on the update-check thread
every 30 minutes, so each ban is an audit row (its own time in the detail) even when nobody opens the list. The
helper also says the number its file ends at: one below the last recorded means the file was started again (the host
was set up anew), and it is read from its first event.
"""
import threading
from datetime import datetime, timezone

from flask import jsonify
from flask_login import current_user, login_required

from panel.core import i18n
from panel.db.models import RemoteServer, Website, WebsiteDomain, db
from panel.ops.ssh_manager import websites as _sw
from panel.routes import websites as _w
from panel.security import action_throttle
from panel.security.auth import log_action, log_website_action
from panel.services import websites_access as _wa
from panel.services import websites_guard as _wg

CURSOR_KEY = "websites_guard_seq"
_RECORD_LOCK = threading.Lock()      # one reading's events recorded at a time: a page and the tick may read at once
S_NOT_BLOCKED = "That address is not blocked on this website."
S_ALREADY = "It was already unblocked."
S_OTHERS_TOO = ("This address is blocked for other websites too, so only the administrator can unblock it. Ask "
                "them.")
# The helper's event kinds: a ban ended by its time (unban), lifted on the host before its time (lift: fail2ban's unbanip
# by hand), every ban of a jail lifted at once (flush: the jail stopped or restarted). The panel's own Unblock is a
# "release", audited by its route with who asked.
_KINDS = {"ban": "website_ban", "unban": "website_unban", "lift": "website_unban", "flush": "website_unban"}


def _when(epoch):
    if epoch is None:
        return "a time that could not be read"
    return datetime.fromtimestamp(int(epoch), timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _cursor(remote_id):
    from panel.core.config import load_config
    got = load_config().get(CURSOR_KEY) or {}
    value = got.get(str(remote_id)) if isinstance(got, dict) else None
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def _set_cursor(remote_id, seq):
    from panel.core.config import update_config

    def put(cfg):
        got = cfg.get(CURSOR_KEY) if isinstance(cfg.get(CURSOR_KEY), dict) else {}
        got[str(remote_id)] = int(seq)
        cfg[CURSOR_KEY] = got
    update_config(put)


def _site_of(remote, host):
    """The site on `remote` at address `host` (a domain, or domain/folder for a site in a folder), or None."""
    domain, slash, folder = host.partition("/")
    row = (WebsiteDomain.query.join(Website, WebsiteDomain.website_id == Website.id)
           .filter(Website.remote_id == remote.id, WebsiteDomain.domain == domain,
                   WebsiteDomain.path == (slash + folder if slash else "")).first())
    return row.website if row is not None else None


def _event_detail(kind, ip, jail, host, at):
    label = _wg.JAIL_LABELS.get(jail, jail)
    if kind == "ban":
        # nosemgrep: python.flask.security.audit.directly-returned-format-string.directly-returned-format-string -- audit-log text for a helper, not a view
        return "%s blocked: %s, on %s, at %s" % (ip, label, host, _when(at))
    if kind == "flush":
        # nosemgrep: python.flask.security.audit.directly-returned-format-string.directly-returned-format-string -- audit-log text for a helper, not a view
        return ("every address the %s jail held was unblocked: the jail stopped or restarted (a restart blocks the "
                "addresses whose ban is still running again), at %s" % (jail, _when(at)))
    if kind == "lift":
        # nosemgrep: python.flask.security.audit.directly-returned-format-string.directly-returned-format-string -- audit-log text for a helper, not a view
        return "%s unblocked on the host before its ban ended (fail2ban was told to lift it), at %s" % (ip, _when(at))
    # nosemgrep: python.flask.security.audit.directly-returned-format-string.directly-returned-format-string -- audit-log text for a helper, not a view
    return "%s unblocked: its ban ended, at %s" % (ip, _when(at))


def record_events(remote, events, last=None):
    """Write an audit row for each ban event numbered after the last one recorded for `remote`, then move the cursor.

    A release (the panel's own Unban) is audited by its route, with who asked, so it is not written again. `last`,
    the number the host's file ends at, moves the cursor past an event that could not be read. The cursor only
    moves forward: a slow reading that ends after a newer one holds nothing new.
    """
    with _RECORD_LOCK:
        after = _cursor(remote.id)
        for event in sorted(events, key=lambda e: e[0]):
            if event[0] > after and event[2] in _KINDS:
                _audit_event(remote, event)
        newest = max([e[0] for e in events] + [last or 0])
        if newest > after:
            _set_cursor(remote.id, newest)


def _restarted(remote, asked, last):
    """Whether the host's event file was started again since the panel read it: it ends below the number asked after.

    The cursor then goes back to 0, unless another reading has already moved it.
    """
    if last is None or last >= asked:
        return False
    with _RECORD_LOCK:
        if _cursor(remote.id) == asked:
            _set_cursor(remote.id, 0)
    return True


def _audit_event(remote, event):
    """One audit row for one ban event: about the site it named when there is one, else about the host."""
    _seq, at, kind, ip, jail, host = event
    site = _site_of(remote, host) if host != "-" else None
    detail = _event_detail(kind, ip, jail, host, at)
    if site is not None:
        log_website_action(None, site, _KINDS[kind], detail, kind != "ban")
    elif kind == "ban":
        log_action(None, "website_ban", target=ip, detail=detail, success=False, remote=remote)
    else:
        log_action(None, "website_unban", target=ip if ip != "-" else remote.name, detail=detail, remote=remote)


def read(remote):
    """(ok, entries or a sentence): the host's deny list, its new events audited on the way."""
    asked = _cursor(remote.id)
    ok, got = _w.host_call(_sw.guard_list, remote, asked)
    if ok and _restarted(remote, asked, got[2]):
        # A host set up again numbers its events from 1: none was printed, so they are asked for from the first.
        ok, got = _w.host_call(_sw.guard_list, remote, 0)
    if not ok:
        return False, got
    entries, events, last = got
    record_events(remote, events, last)
    return True, entries


def tick(app):
    """The update-check thread's pass (every 30 minutes): each host with a web proxy has its new ban events audited.

    Asking a managed host whether it runs websites (runs_websites) also brings the panel's helper there up to date
    (websites_host.ready_refusal). One host that fails is logged and the others are still read.
    """
    try:
        with app.app_context():
            from panel.db.models import WebsiteProxy
            for row in WebsiteProxy.query.filter(WebsiteProxy.installed_version != "").all():
                _tick_host(app, db.session.get(RemoteServer, row.remote_id))
    except Exception:  # noqa: BLE001 - a background pass; the next one reads the same events again
        app.logger.debug("website ban audit tick failed", exc_info=True)


def _tick_host(app, remote):
    """The tick's work for one host: its helper checked, then its new ban events read. Never raises."""
    try:
        if remote is not None and _sw.runs_websites(remote):
            read(remote)
    except Exception:  # noqa: BLE001 - this host is read again at the next pass
        app.logger.debug("website ban audit failed for one host", exc_info=True)


def _hosts(e):
    """The sites a ban names (a list read from an older parse names one, `host`)."""
    return e.get("hosts") or [e["host"]]


def _jails(e):
    return e.get("jails") or [e["jail"]]


def _entry_json(e, names=(), mine=None):
    """One ban as the list shows it.

    `site` names the address of THIS site it was made on when that is a folder of a domain (`names`, the site's
    addresses; another site's address is never shown here). `others_too` says the ban names a site the viewer does
    not manage (`mine`; None for a superadmin, who lifts any ban): the page says only the administrator can lift it.
    """
    folders = [h for h in _hosts(e) if "/" in h and h in names]
    return {"ip": e["ip"], "jail": e["jail"], "since": _when(e["at"]), "until": _when(e["until"]),
            "reason": "; ".join(i18n.tr(_wg.JAIL_LABELS.get(j, j)) for j in _jails(e)),
            "site": ", ".join(folders), "others_too": mine is not None and not set(_hosts(e)) <= mine}


def _shown(ip):
    """`ip` as an audit row names it: an address as typed, anything else (never one) cut short and made printable."""
    return ip if _wg.is_address(ip) else repr(ip[:64])


def _listed(entries, ip):
    """Whether the host's deny list `entries` holds address `ip` (for any site)."""
    return any(e["ip"] == ip for e in entries)


def site_entries(site, entries):
    """The entries of the host's list banned while asking for one of `site`'s addresses (domain/folder in a folder).

    A ban the helper recorded before folders names the domain alone: it is the site's at that domain's root. A ban
    credited to several sites is on each of their lists.
    """
    names = {d.address for d in site.domains}
    return [e for e in entries if names & set(_hosts(e))]


def own_addresses(user, remote_id):
    """The addresses of the sites on host `remote_id` that `user` manages; None for a superadmin (every ban is theirs)."""
    if getattr(user, "is_superadmin", False):
        return None
    from panel.services import website_folders as _wfo
    rows = (WebsiteDomain.query.join(Website, WebsiteDomain.website_id == Website.id)
            .filter(Website.remote_id == remote_id).all())
    managed = _wfo._managed(user, [r.website_id for r in rows])
    return {r.address for r in rows if r.website_id in managed}


def _audit_lift(site, entry, ok, said):
    """Audit an Unblock on every site the ban named, the site it was asked on included; answer it."""
    detail = "%s unblocked by hand" % entry["ip"] if ok else "%s not unblocked: %s" % (entry["ip"], i18n.tr(said))
    named = {_site_of(site.remote, h) for h in _hosts(entry) if h not in ("-", "+")}
    for other in sorted((o for o in named if o is not None and o.id != site.id), key=lambda o: o.id):
        _w.audit(other, "website_unban", "%s (asked on %s)" % (detail, site.name), ok)
    return _w.acted(site, "website_unban", ok, said, detail)


def guard_json(remote_id):
    """What the pages say of the host's guard: on or off, and whether fail2ban took the last apply."""
    from panel.routes.websites import proxy_row
    s = _wg.settings(proxy_row(remote_id).guard)
    state = _sw.GUARD_STATE.get(remote_id) or {}
    return {"enabled": bool(s["enabled"]), "fail2ban": state.get("fail2ban", "")}


def _lift(site, entry):
    """Lift the ban `entry` for the signed-in user, as WHOSE BAN IT IS says.

    Any ban for a superadmin; for anybody else only one whose every site they manage, and only if the host's entry is
    still the one checked.
    """
    own = own_addresses(current_user, site.remote_id)
    if own is None:
        ok, said = _w.host_call(_sw.guard_release, site.remote, entry["ip"])
        return _audit_lift(site, entry, ok, said)
    if not set(_hosts(entry)) <= own:
        _w.audit(site, "website_unban", "%s not unblocked: the ban names other websites too" % entry["ip"], False)
        return _w.say(403, S_OTHERS_TOO, others_too=True)
    got = _w.host_call(_sw.guard_release_if, site.remote, entry)     # a host that raised: (False, why)
    ok, said, changed = got if len(got) == 3 else (got[0], got[1], False)
    if changed:
        _w.audit(site, "website_unban", "%s not unblocked: its ban changed while asked" % entry["ip"], False)
        return _w.say(409, said, changed=True)
    return _audit_lift(site, entry, ok, said)


def register(app):
    """The blocked visitors routes."""
    @app.route("/websites/<int:site_id>/blocked")
    @login_required
    def website_blocked(site_id):
        site = _wa.site_for(current_user, site_id, _w.manage_perm(site_id))
        ok, got = read(site.remote)
        if not ok:
            return _w.say(502, got)
        mine = site_entries(site, got)
        names, own = {d.address for d in site.domains}, own_addresses(current_user, site.remote_id)
        # The other addresses the host blocks (they attacked another site) are kept off this one too: counted, never
        # named, as this site's users may not see another site's visitors.
        return jsonify({"success": True, "entries": [_entry_json(e, names, own) for e in mine], "count": len(mine),
                        "others": len(got) - len(mine), "guard": guard_json(site.remote_id)})

    @app.route("/websites/<int:site_id>/blocked/unban", methods=["POST"])
    @login_required
    def website_blocked_unban(site_id):
        site = _wa.site_for(current_user, site_id, _w.manage_perm(site_id))
        ip = _w.field(_w.body(), "ip").lower()
        throttled = action_throttle.refusal(site, "unblock")      # audited once per minute when refused
        if throttled is not None:
            return throttled
        ok, got = read(site.remote)
        if not ok:
            _w.audit(site, "website_unban", "%s not unblocked: %s" % (_shown(ip), i18n.tr(got)), False)
            return _w.say(502, got)
        entry = next((e for e in site_entries(site, got) if e["ip"] == ip), None)
        if entry is None:
            # Lifted already (its ban ended, or fail2ban's unbanip on the host): the host lists it nowhere, so the
            # row the page still shows goes. An address another site's attackers list holds is not this site's to lift.
            # Audited either way: every Unblock leaves a row, so a run of them is never invisible.
            if _wg.is_address(ip) and not _listed(got, ip):
                _w.audit(site, "website_unban", "%s was already unblocked" % ip)
                return jsonify({"success": True, "message": i18n.tr(S_ALREADY), "already": True})
            _w.audit(site, "website_unban", "%s not unblocked: not blocked for this website" % _shown(ip), False)
            return _w.say(404, S_NOT_BLOCKED)
        return _lift(site, entry)
