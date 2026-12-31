"""The Updates page: every update waiting, in one list, the nightly window's settings, and one history.

Registered from remote_vps.register (nothing is added to app.py); its loop is started by os_updates.register.

GET /updates              the page (updates.html, js/updates.js), for anyone who can see a group below.
GET /api/updates          {groups, count, safe, settings, history}: what this viewer may see, read from what the
                          panel already holds (services/updates). A row's action is its item's own route.
GET /api/updates/count    the nav's count (cached per viewer for a minute).
POST /api/updates/window  the window's start and end (superadmin).
POST /api/updates/auto    automatic updates on or off for one item (who may update that item).
POST /api/updates/safe    "Update everything safe now": every listed update this viewer may run that kicks no
                          player and needs no reboot (websites, add-ons on an empty server, LinuxGSM's
                          update-lgsm), one at a time in the background, each through its own code
                          (services/updates_auto, routes/server_detail._run_action). Confirmed with the password
                          (step-up, as an add-on's Update is): it runs new images as the servers' accounts.

Who sees what: the panel's update and the panel host's packages a superadmin; another host's packages who may
manage it (remote_vps.os_update_hosts); a game server's game and its LinuxGSM who may run its Update and update-lgsm
(routes/updates_game for the game's rows and routes); its add-ons who holds Manage add-ons on it; a website whoever
may see it (a customer their own sites), its Update now only who administers it.
"""
import re
import threading
from datetime import timezone

from flask import jsonify, render_template, url_for
from flask_login import current_user, login_required

from panel.core import i18n
from panel.core.http import _json_body
from panel.db.models import AuditLog, GameServer, db
from panel.security.account_guard import step_up_required
from panel.security.auth import (MANAGE_ADDONS, MANAGE_REMOTES, MANAGE_WEBSITES, VIEW_CONSOLE, VIEW_WEBSITES,
                                 _perm_for_action, get_user_servers, has_permission, log_action, superadmin_required)
from panel.routes import updates_game as _ug
from panel.services import update_versions as _uv, updates as U, updates_auto as UA, websites_access as _wa

HISTORY_ACTIONS = ("panel_self_update", "os_update_run", "remote_os_update", "update-lgsm_server", "update_server",
                   "force-update_server", "update_complete", "update_when_empty", "update_warned", "addon_update",
                   "website_update", "update_skipped", "update_left_stopped")
HISTORY_MAX = 40
_LGSM = "update-lgsm"
S_NOTHING_SAFE = "Nothing to update that is safe to run now."
S_SAFE_STARTED = "Updating {n} item(s) one at a time. The history below shows each one as it ends."
S_DENIED = "You can't change that."


# ── who may see what ───────────────────────────────────────────────────────────────────────────
def _may_addons(user):
    return user.is_superadmin or has_permission(user, MANAGE_ADDONS)


def _may_lgsm(user):
    return user.is_superadmin or has_permission(user, _perm_for_action(_LGSM))


def may_open(user):
    """Whether `user` sees any group of the page (the nav entry shows only then)."""
    if not getattr(user, "is_authenticated", False):
        return False
    return bool(user.is_superadmin or has_permission(user, MANAGE_REMOTES) or _may_addons(user)
                or _may_lgsm(user) or _ug.may_update(user) or _wa.can_open_page(user))


def nav_url():
    """updates_nav(): the page's address when the viewer may open it, else ''."""
    try:
        return url_for("updates_page") if may_open(current_user) else ""
    except Exception:  # noqa: BLE001 - the sidebar never breaks a page
        db.session.rollback()
        return ""


# ── the rows ───────────────────────────────────────────────────────────────────────────────────
# When the window updates an item by itself, by where the host's clock is (services/updates.window_phase): inside
# the window now, before tonight's start, or after it (the next night). A start already past never reads "tonight".
WHEN_AUTO = {"now": "By itself now, in tonight's window (until {end}, the host's clock).",
             "tonight": "By itself tonight at {at} (the host's clock).",
             "next": "By itself the next night at {at} (the host's clock)."}
WHEN_SECURITY = {
    "now": "A security update: it installs by itself now, in tonight's window (until {end}), though automatic updates "
           "are off for it.",
    "tonight": "A security update: it installs by itself tonight at {at}, though automatic updates are off for it.",
    "next": "A security update: it installs by itself the next night at {at}, though automatic updates are off for it."}


def _when_auto(auto, security, cfg, tried=False, remote=None):
    """When the nightly window updates an item on `remote`; `tried`: it was tried in tonight's window already and waits."""
    if tried and (auto or security):
        return U.tr("Tried in tonight's window, it waits: by itself the next night at {at} (the host's clock).",
                    at=cfg["start"])
    if auto or security:
        said = (WHEN_AUTO if auto else WHEN_SECURITY)[U.window_phase(remote, cfg)]
        return U.tr(said, at=cfg["start"], end=cfg["end"])
    return U.tr("Automatic updates are off for it: it waits for Update now.")


def _row(kind, ref, name, **kw):
    row = {"kind": kind, "ref": ref, "name": name, "title": "", "versions": [], "host": "", "what": [], "notes": [],
           "cost": "", "security": False, "safe": False, "auto": None, "auto_editable": False, "when": "",
           "when_link": None, "action": None, "link": ""}
    row.update(kw)
    return row


def _panel_rows(user):
    from panel.ops import system_ops as so
    st = so.panel_update_cached() if user.is_superadmin else None
    if not st or not st.get("update_available"):
        return []
    return [_row("panel", "panel", "LinuxGSM Panel", title=U.tr(_uv.S_TITLE_PANEL), versions=_panel_versions(st),
                 what=[c[:120] for c in (st.get("changes") or [])[:8]], cost=U.tr(U.COST_PANEL),
                 when=U.tr("Waits for Update now: the panel never updates itself."),
                 action={"href": url_for("server_management", update="panel") + "#updates"},
                 link=url_for("server_management") + "#updates")]


S_PANEL_NOT_KNOWN = "not known (the panel could not read its own version)"
S_PANEL_NEW = "a newer release (its version is not read yet)"


def _version_sha(version, sha, unknown):
    """Say a release as "<version> (<sha>)", either part alone when the other is not known, else `unknown` in words."""
    version, sha = (version or "").strip(), (sha or "").strip()[:7]
    if version and sha:
        return "%s (%s)" % (version, sha)
    return version or sha or U.tr(unknown)


def _panel_versions(st):
    """The panel row's Installed and Available lines, from its cached update check (system_ops.panel_update_cached)."""
    return _uv.labelled(_version_sha(st.get("current_version"), st.get("current_sha"), S_PANEL_NOT_KNOWN),
                        _version_sha(st.get("remote_version"), st.get("target_sha") or st.get("remote_sha"),
                                     S_PANEL_NEW))


def _pkg_change(p):
    """One package of a host's upgrade as "name old to new" (apt's versions), or its name when apt gave none."""
    name = p.get("label") or p.get("name") or ""
    if p.get("from") and p.get("version"):
        return U.tr("{name} {old} to {new}", name=name, old=p["from"], new=p["version"])
    return name or U.tr("a package apt did not name")


def _os_rows(user):
    if not (user.is_superadmin or has_permission(user, MANAGE_REMOTES)):
        return []
    from panel.core.panel_state import _os_update_seen
    from panel.routes.remote_vps import os_update_hosts
    rows = []
    for h in os_update_hosts(user):
        pkgs = (_os_update_seen.get(h["id"]) or {}).get("packages") or []
        names = [_pkg_change(p) for p in pkgs][:10]
        what = [U.tr("{n} package(s), {sec} of them security updates.", n=h["count"], sec=h["security"])]
        rows.append(_row("os", "os:%d" % h["id"], h["name"], title=U.tr(_uv.S_TITLE_OS),
                         what=what + ([", ".join(names)] if names else []),
                         security=bool(h["security"]), cost=U.tr(U.COST_OS),
                         when=U.tr("Security packages install by themselves where automatic security updates are on "
                                   "(the host's page says); the rest wait for Update now."),
                         action={"href": h["url"] + "?update=os#os-updates"}, link=h["url"]))
    return rows


def _servers(user):
    return [gs for gs in get_user_servers(user) if gs.installed]


def _lgsm_when(gs):
    """(when, link) of a server's LinuxGSM: the update-lgsm task of its crontab, as its Scheduled tasks card read it."""
    seen = U.lgsm_cron_seen(gs.id)
    tasks = {"href": url_for("server_files", server_id=gs.id) + "#schedule", "title": U.tr("Scheduled tasks")}
    if seen is None:
        return U.tr("Whether one of its scheduled tasks updates LinuxGSM is not read yet: its Scheduled tasks card "
                    "says. Until then it waits for Update now."), tasks
    if seen["schedule"]:
        return U.tr("By itself: its scheduled task runs update-lgsm ({schedule}, the host's clock).",
                    schedule=seen["schedule"]), None
    return U.tr("Updates are manual for this server: Update now, or schedule update-lgsm on its Scheduled tasks "
                "card."), tasks


def _lgsm_rows(user, servers):
    if not _may_lgsm(user):
        return []
    from panel.routes import _lgsm_update
    rows = []
    for gs in servers:
        info = U.lgsm_seen(gs.id)
        if not info.get("behind"):
            continue
        notes = [{"title": r["tag"], "url": r["url"]} for r in _lgsm_update.notes_behind(info)][:6]
        when, when_link = _lgsm_when(gs)
        rows.append(_row("lgsm", "lgsm:%d" % gs.id, gs.name, host=gs.remote.display_name if gs.remote else "",
                         title=U.tr(_uv.S_TITLE_LGSM), notes=notes,
                         versions=_uv.labelled(U.tr("LinuxGSM {version}", version=info["release"]),
                                               U.tr("LinuxGSM {version}", version=info["latest"])),
                         cost=U.tr(U.COST_LGSM), safe=True, when=when, when_link=when_link,
                         action={"post": url_for("api_server_action", server_id=gs.id), "body": {"action": _LGSM}},
                         link=url_for("server_detail", server_id=gs.id)))
    return rows


def _addon_rows(user, servers, cfg, sec):
    if not _may_addons(user):
        return []
    from panel.services import addons as _ad
    return [_addon_row(gs, k, seen, cfg, sec) for gs in servers for k, seen in sorted(U.addons_seen(gs.id).items())
            if seen.get("reason") == "image" and k in _ad.CATALOG]


S_ADDON_OLD = "not recorded (the panel did not read the running image's version)"


def _addon_row(gs, k, seen, cfg, sec):
    """The row of add-on `k` on server `gs`, whose image differs from the catalog's (`seen`: note_addons's)."""
    from panel.services import addons as _ad
    ref, security = "addon:%d:%s" % (gs.id, k), k in sec["addons"]
    auto = U.auto_on(ref, cfg)
    tried = UA.tried_now(ref, gs.remote, cfg)
    versions = _uv.labelled(seen.get("version") or U.tr(S_ADDON_OLD),
                            seen.get("new") or U.tr("a newer version of the add-on"))
    return _row("addon", ref, "%s · %s" % (_ad.CATALOG[k]["name"], gs.name),
                host=gs.remote.display_name if gs.remote else "", versions=versions,
                title=U.tr(_uv.S_TITLE_ADDON, addon=_ad.CATALOG[k]["name"]),
                what=[sec["note"]] if security and sec["note"] else [],
                notes=[{"title": U.tr("Release notes"), "url": _ad.CATALOG[k]["source"] + "/releases"}],
                cost=U.tr(U.COST_ADDON), safe=True, security=security, auto=auto, auto_editable=True,
                when=_when_auto(auto, security, cfg, tried, gs.remote),
                action={"post": url_for("api_server_addon_update", server_id=gs.id, addon_id=k), "step_up": True},
                link=url_for("server_detail", server_id=gs.id))


# What each revision of a site's files (services/websites.SITE_FILES_REV) changes, for the kinds it changes; a site
# behind on an older one, or on one that changes nothing it can see, reads the general line.
FILES_NOTES = {
    "files-12": (("static", "app"), "Its web server (and its object cache, when on) runs an image built on its "
                                    "host with Alpine's latest security fixes."),
    "files-11": (("php", "wordpress", "phpbb"), "Apps that check a server's certificate only when PHP names its trusted "
                                                "authorities (MyBB, for one) now check every server they connect to, "
                                                "and MyBB, phpBB and Drupal reach their own update servers."),
    "files-10": (("wordpress",), "Pretty links, robots.txt and the REST API keep working after WordPress's Permalinks "
                                 "settings are saved (they answered \"Not Found\")."),
    "files-9": (("php", "wordpress", "phpbb"), "A redirect its server makes keeps the visitor's https address instead "
                                               "of naming the server's inside port."),
    "files-8": (("wordpress",), "WordPress's Site Health says when the panel has not reported its page cache yet, "
                                "instead of calling it off."),
    "files-7": (("wordpress",), "WordPress's Site Health reads the web proxy's own page cache (a page cache it found "
                                "nothing of before)."),
    "files-6": (("php", "wordpress", "phpbb"), "Its answers no longer name the web proxy's private header in Vary."),
    "files-5": (("wordpress",), "WordPress may reach the two more WordPress.org addresses its Site Health and "
                                "background updates need."),
}
S_FILES_GENERAL = "New server settings from the panel for its container."


def _files_changes(site):
    """What the site files' revisions after the one `site` runs bring it, in the viewer's words."""
    from panel.services import websites as _svc
    have = re.fullmatch(r"files-([0-9]{1,4})", site.image_key or "")
    want = int(_svc.SITE_FILES_REV.split("-")[1])
    revs = ["files-%d" % n for n in range(want, int(have.group(1)), -1)] if have else []
    if not have or any(r not in FILES_NOTES for r in revs):
        return [U.tr(S_FILES_GENERAL)]
    said = [U.tr(FILES_NOTES[r][1]) for r in revs if site.kind in FILES_NOTES[r][0]]
    return said or [U.tr(S_FILES_GENERAL)]


def site_changes(site):
    """What a website's Update brings, in the viewer's words ([] when nothing)."""
    from panel.routes import websites as _w
    from panel.services import websites as _svc
    if not _w.update_available(site):
        return []
    out = []
    if site.image_digest != _w.current_image(site):
        out.append(U.tr("A newer signed image of its software: base system and security fixes."))
    if site.image_key != _svc.SITE_FILES_REV:
        out += _files_changes(site)
    return out


S_SITE_OLD = "not recorded (installed before the panel kept it)"
S_SITE_IMAGE = "image {name} ({digest})"
S_SITE_FILES = "the panel's server settings, revision {rev}"


def _image_said(ref):
    """Say an image reference as "image <name> (<its last 12 characters>)", as the website's Software line does."""
    name = ref.split("@", 1)[0].rsplit(":", 1)[0].rsplit("/", 1)[-1]
    return U.tr(S_SITE_IMAGE, name=name, digest=ref[-12:])


def site_versions(site):
    """A website row's Installed and Available lines: its software image, else the revision of its server settings."""
    from panel.routes import websites as _w
    from panel.services import websites as _svc
    now = _w.current_image(site)
    if site.image_digest != now:
        old = _image_said(site.image_digest) if site.image_digest else U.tr(S_SITE_OLD)
        return _uv.labelled(old, _image_said(now))
    old = (site.image_key or "").rpartition("-")[2]
    return _uv.labelled(U.tr(S_SITE_FILES, rev=old) if old else U.tr(S_SITE_OLD),
                        U.tr(S_SITE_FILES, rev=_svc.SITE_FILES_REV.rpartition("-")[2]))


def site_cost(site):
    """What a website's Update costs: a build first only when its image changes and the panel builds it on the host."""
    from panel.routes import websites as _w
    from panel.services import websites as _svc
    builds = site.image_digest != _w.current_image(site) and _svc.site_build(site) is not None
    return U.tr(U.COST_SITE_BUILD if builds else U.COST_SITE)


def site_schedule(site, cfg=None, sec=None):
    """{"auto", "security", "at", "when"} of a website: whether and when the nightly window updates it."""
    cfg = cfg or U.settings()
    sec = sec or U.security()
    ref = "website:%d" % site.id
    auto, security = U.auto_on(ref, cfg), U.site_part(site) in sec["sites"]
    tried = site.remote is not None and UA.tried_now(ref, site.remote, cfg)
    return {"auto": auto, "security": security, "at": cfg["start"], "when": _when_auto(auto, security, cfg, tried, site.remote),
            "note": "" if auto else U.tr(U.S_AUTO_OFF_NOTE), "cost": site_cost(site)}


def _site_rows(user, cfg, sec):
    sites = _wa.visible_sites(user, VIEW_WEBSITES).all()
    admin = {s.id for s in _wa.visible_sites(user, MANAGE_WEBSITES).all()} if sites else set()
    rows = []
    for site in sites:
        what = site_changes(site)
        if not what:
            continue
        sched = site_schedule(site, cfg, sec)
        rows.append(_row("website", "website:%d" % site.id, site.name, title=_uv.site_title(site),
                         versions=site_versions(site), what=what
                         + ([sec["note"]] if sched["security"] and sec["note"] else []),
                         cost=sched["cost"], safe=True, security=sched["security"], auto=sched["auto"],
                         auto_editable=site.id in admin, when=sched["when"],
                         action={"post": url_for("website_update_image", site_id=site.id)} if site.id in admin else None,
                         link=url_for("website_page", site_id=site.id)))
    return rows


GROUPS = (("panel", "Panel"), ("os", "Host system"), ("game", "Game servers"), ("lgsm", "LinuxGSM"),
          ("addon", "Add-ons"), ("website", "Websites"))


def collect(user):
    """{"groups": [{key, title, items}], "count"}: every update `user` may see, grouped as the page shows them."""
    cfg, sec = U.settings(), U.security()
    servers = _servers(user) if (_may_lgsm(user) or _may_addons(user) or _ug.may_update(user)) else []
    rows = (_panel_rows(user) + _os_rows(user) + _ug.game_rows(user, servers, cfg) + _lgsm_rows(user, servers)
            + _addon_rows(user, servers, cfg, sec) + _site_rows(user, cfg, sec))
    groups = [{"key": k, "title": i18n.tr(t), "items": [r for r in rows if r["kind"] == k]} for k, t in GROUPS]
    return {"groups": [g for g in groups if g["items"]], "count": len(rows)}


def _remote_ids(model, ids):
    """{row id: its remote_id} of `model`'s rows `ids` (one query)."""
    return {x.id: x.remote_id for x in model.query.filter(model.id.in_(sorted(ids) or [0])).all()}


def _row_host(r, servers, sites):
    """The remote id an audit row is about: its own, its game server's or its website's (None: the panel's host)."""
    return r.remote_id or servers.get(r.game_server_id) or sites.get(r.website_id)


def _row_zones(rows):
    """{audit row id: the IANA zone of the host it is about, or None for the panel's own host}.

    The host is the row's own (remote_id), its game server's or its website's; read in three queries for the page.
    """
    from panel.db.models import RemoteServer, Website
    servers = _remote_ids(GameServer, {r.game_server_id for r in rows if r.game_server_id})
    sites = _remote_ids(Website, {r.website_id for r in rows if r.website_id})
    rid = {r.id: _row_host(r, servers, sites) for r in rows}
    remotes = {x.id: x for x in RemoteServer.query.filter(RemoteServer.id.in_(sorted(set(rid.values()) - {None}) or [0]))}
    return {k: U.host_zone(remotes[v]) if v in remotes else None for k, v in rid.items()}


def host_time(stamp, zone):
    """A naive UTC audit time as "YYYY-MM-DD HH:MM" on the clock of the host in `zone` (None: the panel's host)."""
    from zoneinfo import ZoneInfo
    aware = stamp.replace(tzinfo=timezone.utc)
    return (aware.astimezone(ZoneInfo(zone)) if zone else aware.astimezone()).strftime("%Y-%m-%d %H:%M")


def history(user):
    """The last HISTORY_MAX update rows of the audit log that `user` may read (audit.audit_scope).

    Each row's time is on the clock of the host it is about (`at_host`), as the nightly window's times are.
    """
    from panel.routes.audit import audit_scope
    q = AuditLog.query.filter(AuditLog.action.in_(HISTORY_ACTIONS))
    scope = audit_scope(user)
    if scope is not None:
        q = q.filter(scope)
    rows = q.order_by(AuditLog.id.desc()).limit(HISTORY_MAX).all()
    zones = _row_zones(rows)
    return [{"at": r.timestamp.strftime("%Y-%m-%dT%H:%M:%SZ") if r.timestamp else "",
             "at_host": host_time(r.timestamp, zones.get(r.id)) if r.timestamp else "", "who": r.username or "",
             "action": r.action, "target": r.target or "", "ok": bool(r.success), "badge": _badge(r),
             "detail": plain_detail(r)}
            for r in rows]


_BUILT_RE = re.compile(r"Updated to build ([A-Za-z0-9][A-Za-z0-9._+:-]{0,63})\. ")


def _badge(r):
    """The History's mark for an audit row: done, failed, waited (the window skipped it), queued or cancelled."""
    if r.action == "update_when_empty":
        return "queued" if r.detail == "queued" else "cancelled"
    if r.action == "update_skipped":
        return "waited"
    return "done" if r.success else "failed"


def plain_detail(r):
    """What the History says of an audit row, in the viewer's words.

    A game update's end is one plain line (the build it installed when the panel read it); LinuxGSM's raw output
    stays in the audit log, never cut mid-word here. Update when empty says what it waits for.
    """
    if r.action == "update_when_empty":
        return U.tr("Queued for when players leave." if r.detail == "queued" else "No longer waiting for players to "
                    "leave.")
    if r.action == "update_complete":
        if not r.success:
            return U.tr("The update failed: the audit log keeps LinuxGSM's output.")
        m = _BUILT_RE.match(r.detail or "")
        return U.tr("Updated to build {build}.", build=m.group(1)) if m else U.tr("Updated.")
    return (r.detail or "")[:300]


def _settings_json(user, cfg):
    return {"start": cfg["start"], "end": cfg["end"], "can_edit": bool(user.is_superadmin),
            "owasp_auto": U.OWASP_AUTO, "off": len(cfg["off"]), "checking": _ug.checking(user),
            "can_check": bool(user.is_superadmin or has_permission(user, VIEW_CONSOLE))}


# ── Update everything safe now ─────────────────────────────────────────────────────────────────
def _safe_rows(user):
    """The listed rows `user` may start that kick no player and need no reboot."""
    from panel.services.monitoring import _cached_player_count
    out = []
    for g in collect(user)["groups"]:
        for r in g["items"]:
            if not (r["safe"] and r["action"] and "post" in r["action"]):
                continue
            if r["kind"] == "addon" and (_cached_player_count(int(r["ref"].split(":")[1])) or 0) > 0:
                continue        # an add-on on a server with players on waits (as the nightly window does)
            out.append(r["ref"])
    return out


def _run_safe(app, user_id, refs):
    """Run each update in `refs` in turn, as the viewer who asked (their audit rows).

    A nightly pass, or the items before it, can keep one waiting for hours: before each, the account, its permission,
    its access and "no players on" are asked again (OWASP Multi-Tenant Security, "Tenant-Aware Asynchronous Work").
    One that no longer passes is skipped, and the history says so.
    """
    from panel.db.models import User
    with UA.RUN_LOCK, app.test_request_context():      # never beside the nightly window's own pass
        for ref in refs:
            try:
                db.session.expire_all()
                user = db.session.get(User, user_id)
                if user is None or not user.is_active or ref not in _safe_rows(user):
                    _safe_skipped(user, ref)
                    continue
                _run_one(app, user, ref)
            except Exception:  # noqa: BLE001 - one item failing never stops the next
                db.session.rollback()
                app.logger.debug("update %s failed", ref, exc_info=True)
        U.forget_counts()


def _safe_skipped(user, ref):
    """The history's row for an item of "Update everything safe now" that no longer may, or need, run at its turn."""
    kind, _sep, rest = ref.partition(":")
    gs = db.session.get(GameServer, int(rest.split(":")[0])) if kind in ("addon", "lgsm") else None
    log_action(user, "update_skipped", target=gs.name if gs is not None else ref, server=gs, success=False,
               detail="%s not run: players are on, it was updated meanwhile, or the account that asked is no longer "
                      "active or allowed" % ref)


def _run_one(app, user, ref):
    from panel.db.models import Website
    kind, _sep, rest = ref.partition(":")
    if kind == "website":
        site = db.session.get(Website, int(rest))
        if site is not None:
            UA.update_site(app, site, user.username, user)
        return
    gs = db.session.get(GameServer, int(rest.split(":")[0]))
    if gs is None:
        return
    if kind == "addon":
        UA.update_addon(app, gs, rest.split(":", 1)[1], user.username)
    elif kind == "lgsm":
        from panel.routes.server_detail import _run_action
        _run_action(app, gs, gs.remote, _LGSM, user)


def _auto_target(ref, on):
    """(the viewer's row `ref`, None) when they may switch its automatic updates to `on`, else (None, the refusal).

    Only a row the viewer sees with its switch (who may update that item): anything else is refused.
    """
    if not isinstance(on, bool) or not isinstance(ref, str) or not U.REF_RE.match(ref):
        return None, (jsonify({"success": False, "message": i18n.tr(U.S_BAD_REF)}), 400)
    row = next((r for g in collect(current_user)["groups"] for r in g["items"] if r["ref"] == ref), None)
    if row is None or not row["auto_editable"]:
        return None, (jsonify({"success": False, "message": i18n.tr(S_DENIED)}), 403)
    return row, None


def register(app):
    """The page, its API and the nav entry (updates_nav). The nightly window's loop is os_updates's to start."""
    app.jinja_env.globals["updates_nav"] = nav_url
    _ug.register(app)

    @app.route("/updates")
    @login_required
    def updates_page():
        if not may_open(current_user):
            return render_template("updates.html", allowed=False), 404
        return render_template("updates.html", allowed=True)

    @app.route("/api/updates")
    @login_required
    def api_updates():
        if not may_open(current_user):
            return jsonify({"success": False, "message": i18n.tr(S_DENIED)}), 404
        got = collect(current_user)
        cfg = U.settings()
        return jsonify({"success": True, "groups": got["groups"], "count": got["count"],
                        "settings": _settings_json(current_user, cfg), "history": history(current_user)})

    @app.route("/api/updates/count")
    @login_required
    def api_updates_count():
        if not may_open(current_user):
            return jsonify({"count": 0})
        return jsonify({"count": U.count_cached(current_user.id, lambda: collect(current_user)["count"])})

    @app.route("/api/updates/window", methods=["POST"])
    @login_required
    @superadmin_required
    def api_updates_window():
        data = _json_body()
        why = U.save_window(data.get("start"), data.get("end"))
        if why:
            return jsonify({"success": False, "message": i18n.tr(why)}), 400
        log_action(current_user, "updates_window", target="automatic updates",
                   detail="%s-%s" % (data["start"], data["end"]))
        return jsonify({"success": True, "message": i18n.tr("Saved.")})

    @app.route("/api/updates/auto", methods=["POST"])
    @login_required
    def api_updates_auto():
        # Who may update something with a switch (an add-on, a website); each item is checked again below.
        if not (has_permission(current_user, MANAGE_ADDONS) or has_permission(current_user, MANAGE_WEBSITES)
                or _ug.may_update(current_user)):
            return jsonify({"success": False, "message": i18n.tr(S_DENIED)}), 403
        data = _json_body()
        ref, on = data.get("ref"), data.get("on")
        row, refused = _auto_target(ref, on)
        if refused:
            return refused
        U.set_auto(ref, on)
        log_action(current_user, "updates_auto", target=row["name"], detail="%s %s" % (ref, "on" if on else "off"))
        U.forget_counts()
        note = "" if on else i18n.tr(_ug.S_GAME_OFF_NOTE if ref.startswith("game:") else U.S_AUTO_OFF_NOTE)
        return jsonify({"success": True, "auto": on, "note": note})

    @app.route("/api/updates/safe", methods=["POST"])
    @login_required
    @step_up_required
    def api_updates_safe():
        # Who may update a safe kind at all (LinuxGSM, an add-on, a website); each row is its own check (_safe_rows).
        if not any(has_permission(current_user, p) for p in (MANAGE_ADDONS, MANAGE_WEBSITES, _perm_for_action(_LGSM))):
            return jsonify({"success": False, "message": i18n.tr(S_DENIED)}), 403
        refs = _safe_rows(current_user)
        if not refs:
            return jsonify({"success": True, "started": 0, "message": i18n.tr(S_NOTHING_SAFE)})
        log_action(current_user, "updates_safe", target="updates", detail=", ".join(refs)[:400])
        threading.Thread(target=_run_safe, args=(app, current_user.id, refs), daemon=True).start()
        return jsonify({"success": True, "started": len(refs), "message": i18n.tr(S_SAFE_STARTED, n=len(refs))}), 202
