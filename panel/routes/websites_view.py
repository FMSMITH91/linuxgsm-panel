"""What the Websites pages read: GET /api/websites (the list) and GET /api/websites/<id> (one site).

The shapes are the ones the pages' scripts document (static/js/websites.js, websites_proxy.js,
website_site.js, website_tuning.js). Every field is cut to what the viewer may see: secrets never (a
tunnel token or an object-cache password only as "set"; an app's environment by its names), admin
fields (limits, the customer note, hosts, customers, how many sites are online) only for an
administrator of that site, the proxy and its settings only for a superadmin, a site's databases only
for someone who may manage it. The caller has already passed site_for.
"""
import json
import time

from flask_login import current_user

from panel.core import i18n
from panel.core.config import load_config
from panel.db.models import Group, RemoteServer, Website, WebsiteProxy, db
from panel.security.auth import EDIT_WEBSITE_FILES, MANAGE_WEBSITE, MANAGE_WEBSITES, VIEW_WEBSITES
from panel.services import website_disk
from panel.services import websites_access as _wa

# Global website settings (config.json websites_<key>): default, low, high (None for text and switches).
# OWASP's recommended values are printed beside them by the page; a value outside them is saved with a
# note (HTTP Strict Transport Security Cheat Sheet, "Examples": max-age=63072000; Transport Layer
# Security Cheat Sheet: TLS 1.3 preferred, TLS 1.2 allowed for compatibility; Multifactor Authentication Cheat Sheet).
OPTIONS = {"hsts_max_age": (63072000, 0, 126144000), "tls_min": ("1.2", None, None), "acme_contact": ("", None, None),
           "acme_staging": (False, None, None), "local_certs": (False, None, None),
           "hsts_subdomains": (False, None, None), "hsts_preload": (False, None, None),
           "cache_build": (False, None, None), "access_log_default": (False, None, None),
           "access_log_days": (7, 1, 90), "max_sites": (3, 1, 100), "require_2fa": (True, None, None),
           "mem_mb": (512, 64, 65536), "cpu_milli": (1000, 100, 64000), "pids": (256, 32, 32768),
           "disk_mb": (2048, 64, 1048576), "max_body_mb": (64, 1, 4096)}
TLS_CHOICES = ("1.2", "1.3")
# An option stored under another config key: the customers' 2FA rule is the one account_guard reads.
CONFIG_KEYS = {"require_2fa": "websites_customer_2fa"}


def config_key(option):
    """The config.json key an option is stored under."""
    return CONFIG_KEYS.get(option, "websites_" + option)


def _catalog(fn_name, default):
    """A websites_catalog answer, or `default` while the catalog layer has none."""
    from panel.services import websites_catalog
    try:
        got = getattr(websites_catalog, fn_name)()
    except NotImplementedError:
        return default
    return got if isinstance(got, type(default)) else default


def php_versions():
    """The PHP versions a site may choose now: the signed catalog's, still supported upstream, oldest first.

    The catalog's `php` section is {version: {image, eol}} (websites_catalog.php_versions reads it).
    """
    return list(_catalog("php_versions", []))


def runtime_versions():
    """{runtime: [versions]} the signed catalog offers."""
    out = {}
    for name, entry in _catalog("runtimes", {}).items():
        versions = entry.get("versions") if isinstance(entry, dict) else None
        if isinstance(versions, dict):
            out[str(name)] = sorted(versions)
    return out


def _whole(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _option_or_default(key, v):
    """Stored option `v` for `key` when it has the option's type and range, else the default."""
    default, low, high = OPTIONS[key]
    if isinstance(default, bool):
        return v if isinstance(v, bool) else default
    if isinstance(default, int):
        return v if _whole(v) and low <= v <= high else default
    if key == "tls_min":
        return v if v in TLS_CHOICES else default
    return v if isinstance(v, str) and len(v) <= 254 else default


def options():
    """The global website settings in force, each checked against its type and range (else its default)."""
    cfg = load_config()
    return {key: _option_or_default(key, cfg.get(config_key(key), OPTIONS[key][0])) for key in OPTIONS}


# The saved options the proxy's configuration reads (websites_proxy.options), by websites_proxy's names:
# the Settings card's certificate contact is the proxy's ACME email.
PROXY_OPTION_NAMES = {"hsts_max_age": "hsts_max_age", "hsts_subdomains": "hsts_subdomains",
                      "hsts_preload": "hsts_preload", "tls_min": "tls_min", "acme_contact": "acme_email", "acme_staging": "acme_staging",
                      "local_certs": "local_certs", "cache_build": "cache_build", "access_log_days": "access_log_days"}


def proxy_options():
    """The saved global settings as websites_proxy.render's `opts` (websites_proxy.DEFAULTS' keys)."""
    got = options()
    return {proxy_key: got[key] for key, proxy_key in PROXY_OPTION_NAMES.items()}


def _proxy_json(remote, row):
    from panel.routes.websites_proxy import proxy_json
    if row is None:
        row = WebsiteProxy(remote_id=remote.id)
    return dict(proxy_json(row), host_id=remote.id, host_name=remote.name, installed=bool(row.installed_version),
                version=row.installed_version or "")


def _ports(sites):
    online = [s for s in sites if s.enabled]
    rows = {p.remote_id: p for p in WebsiteProxy.query.filter(
        WebsiteProxy.remote_id.in_(sorted({s.remote_id for s in sites}) or [0])).all()}
    modes = [rows[s.remote_id].exposure_mode for s in online if s.remote_id in rows]
    mode = max(set(modes), key=modes.count) if modes else "public"
    return {"mode": mode, "open": bool(online) and mode != "tunnel", "sites_enabled": len(online),
            "firewall": _ports_firewall(online, mode)}


def _ports_firewall(online, mode):
    """The firewall's state where it matters: hosts with an online site, outside tunnel mode (no port is open)."""
    return _firewall({s.remote for s in online}) if online and mode != "tunnel" else "unknown"


FIREWALL_FRESH = 60               # seconds a host's firewall reading is reused by the list
_FIREWALL = {}                    # remote id -> (monotonic time, "on" | "off" | "unknown")


def _firewall_of(remote):
    """The host's firewall: "on" or "off" (ufw; not installed is off), "unknown" when it could not be read."""
    hit = _FIREWALL.get(remote.id)
    if hit and time.monotonic() - hit[0] < FIREWALL_FRESH:
        return hit[1]
    from panel.ops.ssh_manager import firewall as _fw
    try:
        got = _fw.remote_ufw_status(remote) or {}
    except Exception:  # noqa: BLE001 - a host that cannot be read is "unknown", never a broken list
        got = {"unreachable": True}
    state = "unknown" if got.get("unreachable") or got.get("permission_denied") else "on" if got.get("enabled") else "off"
    _FIREWALL[remote.id] = (time.monotonic(), state)
    return state


def _firewall(remotes):
    """The firewall line's state for the hosts with an online site.

    "off" when any one's is off (80 and 443 are then reachable there whatever the mode), "on" when every one's is
    on, else "unknown".
    """
    states = {_firewall_of(r) for r in remotes if r is not None}
    return "off" if "off" in states else "on" if states == {"on"} else "unknown"


S_NO_DB = ("This host has no database server yet, and an app needs one. Set up databases first: MariaDB, reached "
           "from this machine only.")
S_DB_SETTING_UP = "Databases are being set up on this host. An app can be installed once that is done."
S_DB_NOT_READY = ("This host's database server cannot be used by the panel yet, and an app needs one. See the "
                  "Databases tab of a game server on this host.")
S_DB_STOPPED = "This host's database server is installed but stopped, and an app needs it running."


def database_missing(remote, probe=False):
    """The add dialog's entry for a host with no database server an app could use, or None.

    Read from what the Databases code knows (its stored server, or its 10-minute probe); `probe` True asks the host
    now, even with a stored server (the app install's own check, before anything is made): a server set up a few
    minutes ago and stopped since read as ready from its row, so the install went ahead and failed at its database
    step instead of offering the Start button. Nothing known and nothing asked, or a host that did not answer, is no
    entry: the install's database step still refuses then.
    """
    from panel.routes import databases as _d
    if remote is None:
        return None
    state = _d.host_state(remote, may_probe="force" if probe else False)[0]
    if state in ("ready", "unknown", "unreadable"):
        return None
    if state == "unsupported" and _d.probe_detail(remote) == "stopped":
        # Installed but stopped: the dialog's button starts it (POST /api/remote/<id>/databases/start).
        return {"key": "database-stopped", "text": S_DB_STOPPED, "kinds": ["install"], "host_id": remote.id,
                "fix_url": ""}
    text = S_NO_DB if state == "none" else S_DB_SETTING_UP if state == "setting_up" else S_DB_NOT_READY
    return {"key": "database" if state == "none" else "database-wait", "text": text, "kinds": ["install"],
            "host_id": remote.id, "fix_url": ""}


def _missing(admin):
    if not admin:
        return []
    from panel.routes.websites import _local_host
    out = []
    if WebsiteProxy.query.filter(WebsiteProxy.installed_version != "").first() is None:
        fix = "" if not current_user.is_superadmin else "/websites#proxy"
        # Not blocking: a site can be made without the proxy, so Create stays available beside the note.
        out.append({"key": "proxy", "text": "The web proxy is not installed yet: sites can be made, but none can go "
                    "online.", "fix_url": fix, "blocking": False})
    db_entry = database_missing(_local_host())
    return out + ([db_entry] if db_entry else [])


def _hosts():
    """The hosts the add dialog offers, the panel's own first: every host for a superadmin, else the viewer's own.

    An administrator below a superadmin gets the hosts their ordinary groups hold MANAGE_WEBSITES on
    (websites_access.admin_website_hosts), never the panel's own. A host that cannot run websites is listed and
    refused by the add with the reason and the fix (ssh_manager.websites.host_refusal), which asks the host: the
    list itself sends nothing to any host.
    """
    rows = RemoteServer.query
    if not current_user.is_superadmin:
        rows = rows.filter(RemoteServer.id.in_(sorted(_wa.admin_website_hosts(current_user)) or [0]))
    local = db.or_(RemoteServer.is_local.is_(True), RemoteServer.auth_method == "local")
    modes = _exposures()
    return [{"id": r.id, "name": r.name, "exposure": modes.get(r.id, "public")}
            for r in rows.order_by(db.case((local, 0), else_=1), RemoteServer.id).all()]


def _exposures():
    """{host id: how visitors reach its sites (public, restricted or tunnel)}, for each host with a web proxy row."""
    return {p.remote_id: p.exposure_mode for p in WebsiteProxy.query.all()}


def _quota():
    """A customer's "{used} of {max} websites used": only for a group that may add its own sites (CREATE_WEBSITES)."""
    from panel.security.auth import CREATE_WEBSITES
    group = next((g for g in current_user.groups if g.is_customer and CREATE_WEBSITES in g.get_permissions()),
                 None) if not current_user.is_superadmin else None
    return {"used": len(group.websites or []), "max": int(group.max_sites or 0)} if group is not None else None


def _apps():
    return [{"key": k, "name": str(v.get("name") or k), "version": str(v.get("version") or "")}
            for k, v in sorted(_catalog("recipes", {}).items()) if isinstance(v, dict)]


def _admin_parts(out, sites, admin):
    """Add what only administrators read: ports (site admins), hosts (who add as one), customers (superadmins).

    The customers are named to superadmins alone, who are the only ones to give a new site to one (websites.
    _customer_group): a group administrator is a tenant too, and never learns the others' names (OWASP Multi
    Tenant Security Cheat Sheet, "Preventing Cross-Tenant Data Access").
    """
    from panel.routes.websites import creates_as_admin
    if admin:
        out["ports"] = _ports(sites)
    if creates_as_admin(current_user):
        out["hosts"] = _hosts()
        out["customer_max_sites"] = options()["max_sites"]      # the Add a customer card's default
    if current_user.is_superadmin:
        out["customers"] = [{"id": g.id, "name": g.name} for g in Group.query.filter_by(is_customer=True).order_by(Group.name)]
        rows = {p.remote_id: p for p in WebsiteProxy.query.all()}
        out["proxies"] = [_proxy_json(r, rows.get(r.id)) for r in RemoteServer.query.order_by(RemoteServer.id)]
        out["options"] = options()


def _listed(row, site, tunnels):
    """A list row, its certificate said as the tunnel's on a host in tunnel mode (the provider serves HTTPS there)."""
    if site.remote_id in tunnels and row.get("domain"):
        row["cert_state"] = "tunnel"
    return row


def _tunnel_part(tunnel):
    """What the Domains tab says on a host in tunnel mode (the service address to route in the provider), or None."""
    from panel.services.websites_proxy import TUNNEL_PORT
    return {"service": "http://localhost:%d" % TUNNEL_PORT} if tunnel else None


def list_answer(site_json):
    """GET /api/websites."""
    from sqlalchemy.orm import selectinload
    from panel.routes.websites import is_admin
    # A fixed number of queries whatever the number of sites: the domains in one, the sites the viewer
    # administers in one (not one of each per site).
    sites = _wa.visible_sites(current_user, VIEW_WEBSITES).options(selectinload(Website.domains)).all()
    admin = is_admin(current_user)
    mine = {sid for (sid,) in _wa.visible_sites(current_user, MANAGE_WEBSITES).with_entities(Website.id)}
    tunnels = {p.remote_id for p in WebsiteProxy.query.filter_by(exposure_mode="tunnel")}
    out = {"success": True, "sites": [_listed(site_json(s, s.id in mine), s, tunnels) for s in sites],
           "can_create": _wa.can_create(current_user), "missing": _missing(admin), "quota": _quota(),
           "php_versions": php_versions(), "runtimes": runtime_versions(), "apps": _apps()}
    _admin_parts(out, sites, admin)
    return out


# ── one site ────────────────────────────────────────────────────────────────────────────────────
FAILED_LOG_LINES = 20             # the last lines a failed site's alert shows


def _holds(site, perm):
    return _wa.visible_sites(current_user, perm).filter(Website.id == site.id).first() is not None


S_UNREAD_HOST = "The website's host did not answer."
S_UNREAD_STOPPED = "The website is not running."
S_UNREAD_PODMAN = "Podman said: {why}"
S_UNREAD_DISK = "Its folder could not be measured."
S_CPU_ACCOUNT = ("This host does not let the website's account limit its own containers, so the CPU limit is set on "
                 "the whole account (its share and its quota).")


def _unread(probe, facts, key):
    """Why figure `key` (mem_mb, cpu_pct, disk_mb, image) could not be read, as the viewer's sentence."""
    if not (probe or {}).get("ok"):
        return i18n.tr(S_UNREAD_HOST)
    if key == "disk_mb":
        return i18n.tr(S_UNREAD_DISK)
    if facts.get("state") != "running":
        return i18n.tr(S_UNREAD_STOPPED)
    why = facts.get("image_error" if key == "image" else "stats_error") or ""
    return i18n.tr(S_UNREAD_PODMAN, why=why)


def _usage(probe):
    """The Overview's figures: each value read, or in `unread` why not (never an empty bar that looks measured)."""
    facts = (probe or {}).get("facts") or {}
    out = {k: facts[k] for k in ("mem_mb", "disk_mb", "cpu_pct") if isinstance(facts.get(k), (int, float))}
    read = set(out) | ({"image"} if facts.get("image") else set())
    out["unread"] = {k: _unread(probe, facts, k) for k in ("mem_mb", "disk_mb", "cpu_pct", "image") if k not in read}
    if facts and not facts.get("cpu_delegated"):
        out["cpu_note"] = i18n.tr(S_CPU_ACCOUNT)
    return out


def _image(site, probe):
    """The Software line and whether Update would bring the site a newer image (websites.update_available).

    With an update waiting: `ready` ("N updates ready: what") and `when` (the nightly window's time, or why it
    waits), the Overview's words for it (routes/updates.site_changes, site_schedule), and `note` while automatic
    updates are off for it.
    """
    from panel.routes import updates as _ru
    from panel.routes.websites import update_available
    name, version = _image_ref(site, probe)
    out = {"name": name, "version": version, "update_available": update_available(site)}
    if out["update_available"]:
        what = _ru.site_changes(site)
        sched = _ru.site_schedule(site)
        out.update(ready=i18n.tr(i18n.Sentence("{n} update(s) ready: {what}", n=len(what), what=" ".join(what))),
                   when=sched["when"], note=sched["note"], security=sched["security"], auto=sched["auto"],
                   cost=sched["cost"])
    return out


def _image_ref(site, probe):
    """The Software line's (name, version).

    The image the last install recorded (image_digest, image_for's reference), else the reference the running
    container names (a site installed before the panel recorded its image).
    """
    ref = site.image_digest or ""
    if ref:
        return ref.split("@", 1)[0].rsplit(":", 1)[0].rsplit("/", 1)[-1], ref[-12:]
    ref = ((probe or {}).get("facts") or {}).get("image") or ""
    name, _sep, digest = ref.partition("@sha256:")
    if digest:
        return name, digest[:12]
    head, colon, tag = name.rpartition(":")
    return (head, tag) if colon and "/" not in tag else (name, "")


# The Overview's Software line names what a person knows, each with its own version, never the image's name and hash.
APP_NAMES = {"wordpress": "WordPress", "phpbb": "phpBB"}
# The floor catalog's one-click apps by recipe, for a recipe the catalog in use no longer names.
RECIPE_NAMES = {"drupal": "Drupal", "mybb": "MyBB", "phpbb": "phpBB", "smf": "Simple Machines Forum",
                "wordpress": "WordPress"}
S_STATIC_SOFTWARE = "Its files, served as they are"
# An app whose own health page warns that the settings file the panel keeps read-only (its recipe's set-permissions
# step) is not writable: by recipe, that file and the Overview's line saying it is deliberate, so nobody opens it up.
LOCKED_CONFIG = {"mybb": ("inc/config.php", "MyBB's System Health says inc/config.php is not writable: the panel keeps "
                          "it read-only on purpose, so the database password in it cannot be rewritten. Leave it as it "
                          "is (do not CHMOD it to 777).")}


def app_name(site):
    """The app a site runs, as people know it ("phpBB"), or "": its one-click recipe's name, else its kind's.

    A one-click app's kind is the server it runs on ("php" for phpBB, Drupal, MyBB and SMF), so the kind alone said
    "PHP site" for a forum.
    """
    recipe = getattr(site, "app_recipe", "") or ""
    if recipe:
        from panel.services import websites_catalog
        try:
            name = (websites_catalog.recipe(recipe) or {}).get("name")
        except NotImplementedError:
            name = None
        return name if isinstance(name, str) and name else RECIPE_NAMES.get(recipe, recipe)
    return APP_NAMES.get(site.kind, "")


def config_note(site):
    """The Overview's line for an app whose health page warns about its read-only settings file (LOCKED_CONFIG), or "".

    Only when the site's recipe really makes that file read-only, and only once it is installed.
    """
    got = LOCKED_CONFIG.get(getattr(site, "app_recipe", "") or "")
    if not got or site.state == "creating":
        return ""
    return i18n.tr(got[1]) if _read_only(site.app_recipe, got[0]) else ""


def _read_only(recipe, path):
    """Whether `recipe`'s set-permissions step makes `path` read-only (False when the recipe cannot be read)."""
    from panel.services import websites as _svc
    try:
        steps = _svc.recipe_steps(recipe) or []
    except (NotImplementedError, KeyError, TypeError, ValueError):
        return False
    return any(isinstance(s, dict) and s.get("type") == "set-permissions" and path in (s.get("readonly") or [])
               for s in steps)


def software_line(site):
    """The Overview's Software line: "phpBB 3.3.19 · PHP 8.4", "PHP 8.4", "Node.js 22" or a plain site's words.

    Each product names its own version, so a bare "Version 7.1.5" never leaves the reader guessing which one. A
    one-click app is named by its recipe with the version the panel installed or updated it to.
    """
    def named(product, version):
        return ("%s %s" % (product, version)).strip()
    parts = []
    app = app_name(site)
    if app:
        parts.append(named(app, site.app_version or ""))
    if site.kind in ("php", "wordpress", "phpbb") and site.php_version:
        parts.append(named("PHP", site.php_version))
    if site.kind == "app":
        parts.append(named("Node.js", site.runtime_version or ""))
    if parts:
        return " · ".join(parts)
    return i18n.tr(S_STATIC_SOFTWARE) if site.kind == "static" else ""


def _last_backup(probe):
    """The newest backup's time as the Backups tab writes it; "" when the host said there is none; None when unread."""
    if not (probe or {}).get("ok"):
        return None
    when = ((probe or {}).get("facts") or {}).get("last_backup")
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(when)) if isinstance(when, int) else ""


def _open_url(site):
    dom = site.primary_domain
    return "https://%s/" % dom.address if dom and site.enabled else ""


def _setup_unfinished(site):
    """Whether `site` is an app whose install stopped part-way (it is deleted and added again, never retried)."""
    return bool(site.app_recipe and site.install_step)


def _site_block(site, admin, probe):
    out = {"id": site.id, "name": site.name, "kind": site.kind, "state": site.state, "state_reason": site.state_reason or "",
           "enabled": bool(site.enabled), "open_url": _open_url(site),
           "image": _image(site, probe), "software": software_line(site),
           "app": site.app_recipe or "", "app_version": site.app_version or "", "php_version": site.php_version or "",
           "runtime_version": site.runtime_version or "", "last_backup": _last_backup(probe), "usage": _usage(probe),
           "setup_unfinished": _setup_unfinished(site), "config_note": config_note(site)}
    out["disk_note"] = website_disk.note(site)
    if admin:
        out["quota_note"] = website_disk.quota_note(site)
        out["limits"] = {k: getattr(site, k) for k in ("mem_mb", "cpu_milli", "pids", "disk_mb", "max_body_mb", "backup_keep")}
        out.update(access_log=bool(site.access_log), full_egress=bool(site.full_egress), customer_note=site.customer_note or "")
    return out


S_PHP_EOL = "PHP {version} reached the end of its security support and is no longer offered: choose a newer version."


def php_in_force(site):
    """{php.ini key: the value the site's php.ini holds}: its saved value where that is valid, else the panel's default.

    What services.websites.php_ini writes, so the PHP and Performance tabs show the values in force from the first
    visit (a new site has saved none), never an empty field.
    """
    from panel.services import websites as _svc
    try:
        saved = json.loads(site.php_settings or "{}")
    except ValueError:
        saved = {}
    saved = saved if isinstance(saved, dict) else {}
    return {key: (saved[key] if key in saved and not check(saved[key]) else default)
            for key, default, check in _svc.PHP_FORM}


def _php(site):
    versions = [{"version": v, "eol": False} for v in php_versions()]
    current = site.php_version or ""
    left = bool(current) and current not in {v["version"] for v in versions}
    if left:        # a version the catalog no longer offers stays in the list, marked, so the select is never blank
        versions.append({"version": current, "eol": True})
    return {"versions": versions, "version": current,
            "settings": {k: v for k, v in php_in_force(site).items() if not k.startswith("opcache.")},
            "custom": site.php_ini_custom or "", "eol_note": i18n.tr(S_PHP_EOL, version=current) if left else ""}


def _page_cache_state(site):
    """(whether the page cache takes effect on the site's host, why not as a sentence or "")."""
    from panel.routes import websites_settings
    from panel.routes.websites import page_cache_ready
    if page_cache_ready(site.remote):
        return True, ""
    return False, i18n.tr(websites_settings.S_PURGE_NOT_BUILT)


def _perf(site):
    values = php_in_force(site)
    ready, why = _page_cache_state(site)
    return {"opcache": bool(site.opcache), "opcache_memory_mb": int(values["opcache.memory_consumption"]),
            "opcache_revalidate_s": int(values["opcache.revalidate_freq"]), "object_cache": bool(site.object_cache),
            "object_cache_host": "127.0.0.1" if site.object_cache else "", "object_cache_port": 6379 if site.object_cache else None,
            "object_cache_file": _svc_run_file() if site.object_cache else "", "object_cache_wordpress": site.kind == "wordpress",
            "page_cache": bool(site.page_cache), "page_cache_ttl": site.page_cache_ttl, "static_cache": bool(site.static_cache),
            "page_cache_ready": ready, "page_cache_why": why}


def _svc_run_file():
    """Where a PHP site's code reads the object cache's password: a read-only file of the panel's (websites.RUN_IN)."""
    from panel.services import websites as _svc
    return _svc.RUN_IN + "/" + _svc.CACHE_PASSWORD_FILE.rsplit("/", 1)[1]


def _app(site):
    from panel.core.config import decrypt_secret
    from panel.services import website_settings, websites_catalog
    default = websites_catalog.runtimes().get(site.runtime or "node", {})      # what a new app starts with
    return {"versions": runtime_versions().get(site.runtime or "node", []), "version": site.runtime_version or "",
            "build_default": str(default.get("build") or ""), "start_default": str(default.get("start") or ""),
            "build": site.build_command or "", "start": site.start_command or "", "port": site.app_port,
            "env_names": website_settings.env_names(site.env_enc, decrypt_secret)}


def _manager_parts(out, site):
    """Add what someone who runs the site reads: its databases, PHP, performance, rules and app."""
    from panel.routes.databases_sites import site_rows
    from panel.routes.databases_sites_reset import confirm_words
    out["databases"] = [{"id": r.id, "name": r.name, "user": r.name, "app_settings": confirm_words(site, r)}
                        for r in site_rows(site)]
    out["php"] = _php(site)
    out["perf"] = _perf(site)
    out["rules"] = json.loads(site.custom_rules or "[]")
    out["app"] = _app(site) if site.kind == "app" else None
    out["folder_domains"] = _folder_domains(site)
    if current_user.is_superadmin:
        out["raw_rules"] = site.raw_proxy_snippet or ""


def _folder_domains(site):
    """The domains the Domains tab's folder form offers: those held by sites the viewer manages on this host."""
    from panel.services import website_folders
    return website_folders.host_domains(current_user, site)


def _failed_logs(site):
    """A failed site's last log lines, read from its host (refused requests counted, not listed); [] otherwise."""
    if site.state != "failed":
        return []
    from panel.ops.ssh_manager import websites as _sw
    from panel.routes.websites import host_call, readable_logs
    ok, said = host_call(_sw.site_logs, site.remote, site)
    return readable_logs(said.splitlines())[-FAILED_LOG_LINES:] if ok and isinstance(said, str) else []


def site_answer(site, probe, install):
    """GET /api/websites/<id>."""
    from panel.routes.websites import is_admin, tunnel_mode
    from panel.routes.websites_domains import domain_json, site_cert_json
    from panel.services import website_dns
    admin = is_admin(current_user, site)
    manage = admin or _holds(site, MANAGE_WEBSITE)
    records = website_dns.records(site.remote)
    tunnel = tunnel_mode(site.remote_id)
    out = {"success": True, "site": _site_block(site, admin, probe), "install": install, "logs": _failed_logs(site),
           "domains": [domain_json(site, d, tunnel) for d in site.domains], "tunnel": _tunnel_part(tunnel),
           "exposure": _exposures().get(site.remote_id, "public"),
           "site_cert": site_cert_json(site),
           "dns": {"a": [v for t, v in records if t == "A"], "aaaa": [v for t, v in records if t == "AAAA"]},
           "can": {"manage": manage, "files": _holds(site, EDIT_WEBSITE_FILES), "admin": admin}}
    if manage:
        _manager_parts(out, site)
    return out


def page_flags(site):
    """The flags website.html reads for `site`: can_manage, can_files, site_admin."""
    from panel.routes.websites import is_admin
    admin = is_admin(current_user, site)
    return {"can_manage": admin or _holds(site, MANAGE_WEBSITE), "can_files": _holds(site, EDIT_WEBSITE_FILES),
            "site_admin": admin}


def nav_url():
    """websites_nav(): the Websites page's address when the viewer may open it, else ''."""
    from flask import url_for
    try:
        return url_for("websites_page") if _wa.can_open_page(current_user) else ""
    except Exception:  # noqa: BLE001 - the sidebar never breaks a page
        db.session.rollback()
        return ""
