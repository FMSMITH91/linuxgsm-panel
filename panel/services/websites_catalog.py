"""The websites' pinned images, proxy binary, allow-list presets, runtimes and app recipes.

WHERE THEY COME FROM
    The `sites` section of the add-on catalog: the floor (panel/addon_images/catalog.json, shipped with
    the panel) and the signed catalog, read through addons_catalog.section(): one signature, one
    store, one rollback and freeze rule. A signed catalog's section is used only when every part of
    it passes sites_problems(); otherwise the floor's is used and the refusal is logged once. So a
    refused section changes nothing, and nothing here installs anything: a site's Update does (pressed, or run by
    the nightly window: services/updates_auto.py).

WHAT IS CHECKED (OWASP Input Validation Cheat Sheet: allow-list, fullmatch; Docker Security Cheat
Sheet rule 13: images pinned by digest; SSRF Prevention Cheat Sheet, application layer: downloads
only from an allow-list of fixed https hosts, with no query, port or user part)
    Every image is pinned by a full sha256 digest; every downloaded file (the proxy binary, an app
    release) carries an https URL on ALLOWED_HOSTS and its sha256; the proxy's URL is exactly the
    upstream release asset for its version and architecture. PHP and Node versions carry the date
    their upstream security support ends, and a version past it is not offered. Recipes use only the
    step types the panel implements (STEP_TYPES), with fields of fixed shapes; a placeholder in a
    command line may only name a value that is not a secret (secrets go on stdin or in the
    environment, never on argv).

This module needs nothing but the standard library at import, so tools/addon_catalog.py (which signs
catalogs) can load it by path and refuse a catalog the panels would refuse.
"""
import ipaddress
import json
import logging
import re
from datetime import date

_log = logging.getLogger("panel.websites.catalog")

# The same digest shape addons_catalog._DIGEST holds (a unit check keeps them equal).
_DIGEST = r"[a-z0-9][a-z0-9._-]*(?:/[a-z0-9][a-z0-9._-]*)+@sha256:[0-9a-f]{64}"
_SHA = r"[0-9a-f]{64}"
_DATE = r"20[0-9]{2}-[01][0-9]-[0-3][0-9]"
_VERSION = r"[0-9A-Za-z][0-9A-Za-z.+-]{0,31}"
_PHP = r"[0-9]\.[0-9]{1,2}"
_RUNTIME_VERSION = r"[0-9]{1,3}"
_NAME = r"[a-z][a-z0-9-]{0,31}"
ARCHES = ("amd64", "arm64")
# The only hosts a site file is ever downloaded from (the SSRF cheat sheet's allow-list).
ALLOWED_HOSTS = ("github.com", "download.phpbb.com", "ftp.drupal.org", "downloads.wordpress.org",
                 "download.simplemachines.org")
_URL_PATH = r"/[A-Za-z0-9._~/+-]{1,200}"
_CADDY_URL = "https://github.com/caddyserver/caddy/releases/download/v{v}/caddy_{v}_linux_{a}.tar.gz"
# The hosts a site may reach while it builds or runs (WordPress's updates, npm's registry): relayed
# one by one, never a route to the internet. WordPress core's own server-side requests reach api.wordpress.org
# (version, plugin, theme and translation checks, checksums, Site Health's PHP check), downloads.wordpress.org
# (core, plugin, theme and translation packages, and their .sig signatures beside them), downloads.w.org (the
# package host of the version check's background "autoupdate" offer) and developer.wordpress.org (where
# https://api.wordpress.org itself redirects: Site Health's "Could not reach WordPress.org" test follows it). The other
# apps' own update hosts (websites.APP_EGRESS_HOSTS says which request reaches which): mybb.com, version.phpbb.com
# and updates.drupal.org.
EGRESS_HOSTS = ("api.wordpress.org", "developer.wordpress.org", "downloads.w.org", "downloads.wordpress.org",
                "registry.npmjs.org", "mybb.com", "version.phpbb.com", "updates.drupal.org")
SITE_KEYS = ("caddy", "caddy_cache", "static", "php", "wordpress", "wpcli", "tunnel", "object_cache", "runtimes",
             "presets", "origin_pull", "recipes")
# Optional: what the pages call each CDN preset and, for a CDN with its own origin certificates, their name and its
# strict TLS mode (cdn_info). A signed catalog without it names each preset by its key.
OPTIONAL_KEYS = ("cdn",)
# The page cache's proxy build (panel/website_images/caddy-cache/Containerfile, built on the host by the
# helper): this module, at an exact version, compiled into Caddy by xcaddy in the pinned builder image.
CACHE_MODULE = "github.com/caddyserver/cache-handler"
# Its builder and base are Caddy's official images: the helper builds as root from this repository and no other
# (tools/panel-helper v_caddy_image), so a catalog naming another one is refused here first.
CACHE_IMAGE_RE = r"docker\.io/library/caddy@sha256:[0-9a-f]{64}"
TUNNEL_PROVIDERS = ("cloudflare",)
# The CDNs whose published networks the catalog carries as allow-list presets (.github/scripts/cdn_ranges.py keeps
# them current), and the ones of them whose client certificate authority it carries for authenticated origin pulls.
PRESETS = ("cloudflare", "fastly")
ORIGIN_PULL = ("cloudflare",)
# A CDN's client certificate authority for authenticated origin pulls (public; PEM).
_PEM = r"-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]{100,8000}-----END CERTIFICATE-----\n"

# ── recipes ─────────────────────────────────────────────────────────────────────────────────────
STEP_TYPES = ("download-verify-unpack", "create-database", "render-config", "run-in-container",
              "set-permissions", "drive-web-installer", "verify-install")
RECIPE_KINDS = ("php", "wordpress", "app")
# Values a recipe may name in braces. SECRETS are never put on a command line or in a URL. base_path and cookie_path
# are the site's folder ("/forums", "/forums/"; "/" at a domain's root: websites_recipes.values_for).
PLACEHOLDERS = ("db_name", "db_user", "db_password", "db_host", "db_host_name", "db_port", "site_name",
                "site_url", "domain", "admin_user", "admin_email", "admin_password", "salt", "trusted_hosts",
                "base_path", "cookie_path")
SECRETS = ("db_password", "admin_password", "salt")
_PH_RE = re.compile(r"\{([a-z_]{1,24})\}")
_REL = r"(?:[A-Za-z0-9_][A-Za-z0-9_.-]{0,63})(?:/[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}){0,5}"
_ENV_NAME = r"[A-Z][A-Z0-9_]{0,31}"
_FIELD = r"[A-Za-z0-9_\[\]]{1,64}"
_ARGV_WORD = r"[^\x00-\x1f\x7f]{1,2000}"
TEMPLATE_MAX = 16384
PAGES_MAX = 20
ARGV_MAX = 24


def _full(rx, value):
    return isinstance(value, str) and re.fullmatch(rx, value) is not None


def _whole(value):
    """Whether `value` is an int and not a bool (True and False are ints in Python)."""
    return isinstance(value, int) and not isinstance(value, bool)


def _obj(value, keys, optional=()):
    """Whether `value` is a dict holding every key of `keys` and nothing outside `keys` + `optional`."""
    return isinstance(value, dict) and set(keys) <= set(value) <= set(keys) | set(optional)


def _url_ok(url):
    """Whether `url` is https on ALLOWED_HOSTS with a plain path (no port, user, query or fragment)."""
    if not isinstance(url, str) or not url.startswith("https://"):
        return False
    host, _sep, path = url[len("https://"):].partition("/")
    return host in ALLOWED_HOSTS and _full(_URL_PATH, "/" + path) and ".." not in path


def _file_ok(entry):
    return _obj(entry, ("url", "sha256")) and _url_ok(entry["url"]) and _full(_SHA, entry["sha256"])


def _caddy_problems(entry, key):
    if not _obj(entry, ("version", "assets")) or not _full(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}", entry["version"]):
        return ["%s: needs a version x.y.z and its assets" % key]
    assets = entry["assets"]
    if not _obj(assets, ("amd64",), ARCHES):
        return ["%s: needs an amd64 asset (and at most %s)" % (key, ", ".join(ARCHES))]
    out = []
    for arch, a in sorted(assets.items()):
        if not _file_ok(a):
            out.append("%s.%s: needs an https url on an allowed host and its sha256" % (key, arch))
        elif key == "caddy" and a["url"] != _CADDY_URL.format(v=entry["version"], a=arch):
            out.append("%s.%s: the url is not the upstream release asset for %s" % (key, arch, entry["version"]))
    return out


def _image_problems(entry, key, extra=("version",)):
    if not _obj(entry, ("image",), extra) or not _full(_DIGEST, entry["image"]):
        return ["%s: an image pinned by a full sha256 digest" % key]
    if "version" in entry and not _full(_VERSION, entry["version"]):
        return ["%s: a version of letters, digits and dots" % key]
    if "eol" in entry and not _date_ok(entry["eol"]):
        return ["%s: eol is a date YYYY-MM-DD" % key]
    return []


def _date_ok(text):
    if not _full(_DATE, text):
        return False
    try:
        date.fromisoformat(text)
    except ValueError:
        return False
    return True


def _versions_problems(entries, key, shape, need_eol):
    if not isinstance(entries, dict) or not entries:
        return ["%s: at least one version" % key]
    out = []
    for ver, entry in sorted(entries.items()):
        if not _full(shape, ver):
            out.append("%s: %r is not a version" % (key, ver))
            continue
        extra = ("eol",) if need_eol else ()
        out += _image_problems(entry, "%s.%s" % (key, ver), extra)
        if need_eol and not (isinstance(entry, dict) and "eol" in entry):
            out.append("%s.%s: needs the date its security support ends (eol)" % (key, ver))
    return out


def _wordpress_problems(entry):
    if not _obj(entry, ("version", "php")) or not _full(_VERSION, entry["version"]):
        return ["wordpress: needs a version and its images per PHP version"]
    return _versions_problems(entry["php"], "wordpress.php", _PHP, False)


def _tunnel_problems(entry):
    """The tunnel connectors' pins: each provider's image, and the image its certificate authorities come from.

    The connector is built on the host on an empty base (panel/website_images/cloudflared), with the certificate
    authorities taken from `certs` (a Debian image, by digest): both are required.
    """
    if not isinstance(entry, dict) or not entry or not set(entry) <= set(TUNNEL_PROVIDERS):
        return ["tunnel: one entry per provider of %s" % ", ".join(TUNNEL_PROVIDERS)]
    out = []
    for name, e in sorted(entry.items()):
        out += _image_problems(e, "tunnel.%s" % name, ("version", "certs"))
        if isinstance(e, dict) and not _full(_DIGEST, e.get("certs")):
            out.append("tunnel.%s.certs: the certificate authorities' image pinned by a full sha256 digest" % name)
    return out


def _runtime_problems(name, entry):
    key = "runtimes.%s" % name
    if not _full(r"[a-z][a-z0-9]{0,15}", name):
        return ["%s: not a runtime name" % key]
    if not _obj(entry, ("versions", "build", "start", "port"), ("egress", "npm")):
        return ["%s: needs versions, build, start and port" % key]
    out = _versions_problems(entry["versions"], key + ".versions", _RUNTIME_VERSION, True) + _npm_problems(name, entry)
    for cmd in ("build", "start"):
        if not (isinstance(entry[cmd], str) and 0 < len(entry[cmd]) <= 1000 and _full(_ARGV_WORD, entry[cmd])):
            out.append("%s.%s: one line of at most 1000 characters" % (key, cmd))
    if not (_whole(entry["port"]) and 1024 <= entry["port"] <= 65535):
        out.append("%s.port: 1024-65535" % key)
    out += _egress_problems(entry.get("egress", []), key)
    return out


def _npm_problems(name, entry):
    """Node.js's image is built on the host with npm at this exact version (panel/website_images/node): required."""
    if (name == "node" or "npm" in entry) and not _full(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}", entry.get("npm")):
        return ["runtimes.%s.npm: an exact npm version x.y.z" % name]
    return []


def _egress_problems(hosts, key):
    if not isinstance(hosts, list) or any(h not in EGRESS_HOSTS for h in hosts):
        return ["%s.egress: only hosts of %s" % (key, ", ".join(EGRESS_HOSTS))]
    return []


def _failed(checks):
    """The messages of `checks` ([(test, message)], each test a no-argument callable) whose test is false.

    A test that raises (a value of the wrong type) counts as failed: the shape is wrong.
    """
    out = []
    for test, message in checks:
        try:
            ok = test()
        except (TypeError, ValueError, KeyError, AttributeError):
            ok = False
        if not ok:
            out.append(message)
    return out


def _preset_problem(name, nets):
    if not isinstance(nets, list) or not nets or len(nets) > 200:
        return "presets.%s: a list of 1-200 networks" % name
    if any(_canonical_net(n) != n for n in nets):
        return "presets.%s: every network canonical (host bits clear), public" % name
    if {ipaddress.ip_network(n).version for n in nets} != {4, 6}:
        return "presets.%s: both IPv4 and IPv6 networks" % name
    return ""


def _presets_problems(entry):
    if not _obj(entry, PRESETS):
        return ["presets: exactly %s" % ", ".join(PRESETS)]
    return [p for p in (_preset_problem(n, nets) for n, nets in sorted(entry.items())) if p]


# A CDN's name, origin certificate or TLS mode as the pages show it: a short plain label (no braces or markup).
_CDN_LABEL = r"[A-Za-z0-9][A-Za-z0-9 .()&+'-]{0,39}"


def _cdn_problems(entry):
    """Why the optional `cdn` section is unusable: {preset: {name[, origin_cert, strict_mode]}}, every key a preset."""
    if not isinstance(entry, dict) or not set(entry) <= set(PRESETS):
        return ["cdn: only the presets %s" % ", ".join(PRESETS)]
    out = []
    for name, info in sorted(entry.items()):
        has = set(info) if isinstance(info, dict) else set()
        if has not in ({"name"}, {"name", "origin_cert", "strict_mode"}):
            out.append("cdn.%s: name, and origin_cert with strict_mode or neither" % name)
        elif not all(_full(_CDN_LABEL, info[k]) for k in has):
            out.append("cdn.%s: short plain labels" % name)
    return out


def _canonical_net(text):
    try:
        net = ipaddress.ip_network(text, strict=True)
    except (TypeError, ValueError):
        return None
    if not net.is_global or net.prefixlen < (8 if net.version == 4 else 16):
        return None
    return str(net)


# ── recipe steps ────────────────────────────────────────────────────────────────────────────────
def _placeholders(text):
    return set(_PH_RE.findall(text))


def _unknown_placeholders(text):
    return sorted(_placeholders(text) - set(PLACEHOLDERS))


def _step_download(step, recipe):
    if not _obj(step, ("type",), ("strip",)) or ("strip" in step and not _full(_REL, step["strip"])):
        return ["a download step names at most a folder to strip"]
    return [] if "url" in recipe else ["a download step needs the recipe's url and sha256"]


def _template_ok(tpl):
    return isinstance(tpl, str) and 0 < len(tpl) <= TEMPLATE_MAX and "\x00" not in tpl and not _unknown_placeholders(tpl)


def _step_render(step, _recipe):
    if not _obj(step, ("type", "dest", "escape", "template"), ("append",)):
        return ["a config step has dest, escape, template (and append)"]
    return _failed([
        (lambda: _full(_REL, step["dest"]) and ".." not in step["dest"], "dest is not a path inside the site"),
        (lambda: step["escape"] in ("php", "yaml"), "escape is php or yaml"),
        (lambda: _template_ok(step["template"]),
         "template is text of at most %d characters naming only known values" % TEMPLATE_MAX),
        (lambda: isinstance(step.get("append", False), bool), "append is true or false"),
    ])


def _argv_ok(argv):
    return isinstance(argv, list) and 0 < len(argv) <= ARGV_MAX and all(_full(_ARGV_WORD, w) for w in argv)


def _argv_names_ok(argv):
    named = set().union(*(_placeholders(w) for w in argv))
    return not named & set(SECRETS) and not named - set(PLACEHOLDERS)


def _argv_no_prompt(argv):
    """Whether no word asks a command to prompt for a value: wp-cli echoes what it read, and the command line."""
    return not any("--prompt" in w for w in argv)


def _values_ok(values):
    return isinstance(values, dict) and len(values) <= 16 and all(_full(_ENV_NAME, k) and v in PLACEHOLDERS
                                                                  for k, v in values.items())


def _step_run(step, _recipe):
    if not _obj(step, ("type", "image", "argv"), ("stdin", "values")):
        return ["a run step has image and argv (and stdin, values)"]
    return _failed([
        (lambda: step["image"] in ("site", "wpcli"), "image is site or wpcli"),
        (lambda: _argv_ok(step["argv"]), "argv is 1-%d words without control characters" % ARGV_MAX),
        (lambda: _argv_names_ok(step["argv"]), "argv may name only values that are not secrets"),
        (lambda: _argv_no_prompt(step["argv"]), "argv may not ask for a prompt (its answer is echoed)"),
        (lambda: step.get("stdin", "admin_password") in PLACEHOLDERS, "stdin names one value"),
        (lambda: _values_ok(step.get("values", {})), "values maps file NAMES to values"),
    ])


def _paths_ok(paths):
    return isinstance(paths, list) and len(paths) <= 16 and all(_full(_REL, p) and ".." not in p for p in paths)


def _step_permissions(step, _recipe):
    if not _obj(step, ("type",), ("readonly", "remove")):
        return ["a permissions step has readonly and remove lists"]
    return ["%s is a list of paths inside the site" % k for k in ("readonly", "remove") if not _paths_ok(step.get(k, []))]


def _step_installer(step, _recipe):
    if not _obj(step, ("type", "pages")):
        return ["a web installer step has pages"]
    pages = step["pages"]
    if not isinstance(pages, list) or not 0 < len(pages) <= PAGES_MAX:
        return ["pages is a list of 1-%d pages" % PAGES_MAX]
    return ["page %d: %s" % (i + 1, p) for i, page in enumerate(pages) for p in _page_problems(page)]


def _field_ok(name, value):
    return (_full(_FIELD, name) and isinstance(value, str) and len(value) <= 200 and "\x00" not in value
            and not _unknown_placeholders(value))


def _page_problems(page):
    if not _obj(page, ("path", "method", "form", "expect")):
        return ["has path, method, form and expect"]
    return _failed([
        (lambda: _full(r"/[A-Za-z0-9_./-]{0,120}(?:\?[A-Za-z0-9_=&.-]{1,120})?", page["path"]) and ".." not in page["path"],
         "path is a local path on the site"),
        (lambda: page["method"] in ("GET", "POST"), "method is GET or POST"),
        (lambda: isinstance(page["form"], dict) and len(page["form"]) <= 32
         and all(_field_ok(k, v) for k, v in page["form"].items()), "form maps field names to short values"),
        (lambda: 0 < len(page["expect"]) <= 120 and _full(_ARGV_WORD, page["expect"]), "expect is the text the page must show"),
    ])


def _step_verify(step, recipe):
    """A verify-install step: files to find not empty, a table prefix to find in the database, a page to answer."""
    if not _obj(step, ("type",), ("files", "tables", "page")) or len(step) < 2:
        return ["a verify step names files, tables or a page to check"]
    page = step.get("page", {"path": "/", "expect": "x"})
    return _failed([
        (lambda: _paths_ok(step.get("files", [])), "files is a list of paths inside the site"),
        (lambda: _full(r"[a-z0-9_]{0,16}", step.get("tables", "")), "tables is a table prefix of [a-z0-9_]"),
        (lambda: "tables" not in step or recipe.get("database") is True, "tables needs the recipe's database"),
        (lambda: _obj(page, ("path", "expect")) and not _page_problems(dict(page, method="GET", form={})),
         "page has a local path and the text it must show"),
    ])


def _step_database(step, _recipe):
    return [] if _obj(step, ("type",)) else ["a database step has no fields"]


_STEP_CHECKS = {"download-verify-unpack": _step_download, "create-database": _step_database,
                "render-config": _step_render, "run-in-container": _step_run, "set-permissions": _step_permissions,
                "drive-web-installer": _step_installer, "verify-install": _step_verify}


def _step_problems(key, i, step, recipe):
    kind = step.get("type") if isinstance(step, dict) else None
    if kind not in STEP_TYPES:
        return ["%s.steps[%d]: a type of %s" % (key, i, ", ".join(STEP_TYPES))]
    return ["%s.steps[%d]: %s" % (key, i, p) for p in _STEP_CHECKS[kind](step, recipe)]


def recipe_problems(name, recipe):
    """Why `recipe` (catalog entry `name`) is not one the panel runs; [] when it is."""
    key = "recipes.%s" % name
    if not _full(_NAME, name):
        return ["%s: not a recipe name" % key]
    if not _obj(recipe, ("name", "kind", "version", "php", "database", "steps", "admin_path"),
                ("url", "sha256", "installer_path", "egress", "runtime")):
        return ["%s: has name, kind, version, php, database, steps and admin_path" % key]
    out = _recipe_head_problems(key, recipe)
    steps = recipe["steps"]
    if not isinstance(steps, list) or not 0 < len(steps) <= 12:
        return out + ["%s.steps: 1-12 steps" % key]
    for i, step in enumerate(steps):
        out += _step_problems(key, i, step, recipe)
    return out + _steps_order_problems(key, recipe, steps)


def _types(steps):
    return [s.get("type") if isinstance(s, dict) else None for s in steps]


def _steps_order_problems(key, recipe, steps):
    """A database step exactly when the recipe has a database, and one verify-install step, the last."""
    kinds = _types(steps)
    out = []
    if recipe["database"] != ("create-database" in kinds):
        out.append("%s: needs a database step exactly when database is true" % key)
    if [i for i, k in enumerate(kinds) if k == "verify-install"] != [len(kinds) - 1]:
        out.append("%s: ends with one verify-install step (what the install left is checked before it is done)" % key)
    return out


def _release_ok(recipe):
    if "url" not in recipe and "sha256" not in recipe:
        return True
    return _file_ok({"url": recipe.get("url"), "sha256": recipe.get("sha256")})


def _recipe_head_problems(key, recipe):
    local = r"/[A-Za-z0-9_./-]{0,80}"
    return _failed([
        (lambda: 0 < len(recipe["name"]) <= 40 and _full(_ARGV_WORD, recipe["name"]), "%s.name: a short display name" % key),
        (lambda: recipe["kind"] in RECIPE_KINDS and _full(_VERSION, recipe["version"]),
         "%s: kind of %s and a version" % (key, ", ".join(RECIPE_KINDS))),
        (lambda: isinstance(recipe["php"], list) and all(_full(_PHP, v) for v in recipe["php"]),
         "%s.php: a list of PHP versions" % key),
        (lambda: isinstance(recipe["database"], bool), "%s.database: true or false" % key),
        (lambda: _release_ok(recipe), "%s: a release url on an allowed host with its sha256, or neither" % key),
        (lambda: _full(local, recipe["admin_path"]) and _full(local, recipe.get("installer_path", "/")),
         "%s: admin_path and installer_path are local paths" % key),
    ]) + _egress_problems(recipe.get("egress", []), key)


# ── the whole section ───────────────────────────────────────────────────────────────────────────
def _runtimes_problems(runtimes):
    if not isinstance(runtimes, dict) or not runtimes:
        return ["runtimes: at least one runtime"]
    return [p for name, entry in sorted(runtimes.items()) for p in _runtime_problems(name, entry)]


def _recipes_problems(recipes):
    if not isinstance(recipes, dict):
        return ["recipes: an object of recipes"]
    return [p for name, r in sorted(recipes.items()) for p in recipe_problems(name, r)]


def _origin_pull_problems(entry):
    if _obj(entry, ORIGIN_PULL) and all(_full(_PEM, v) for v in entry.values()):
        return []
    return ["origin_pull: one PEM certificate for each of %s" % ", ".join(ORIGIN_PULL)]


def sites_problems(obj):
    """Why `obj` is not a `sites` section this panel uses; [] when it is."""
    if not _obj(obj, SITE_KEYS, OPTIONAL_KEYS):
        return ["sites: exactly %s (and optionally %s)" % (", ".join(SITE_KEYS), ", ".join(OPTIONAL_KEYS))]
    parts = [_caddy_problems(obj["caddy"], "caddy"), _image_problems(obj["static"], "static"),
             _versions_problems(obj["php"], "php", _PHP, True), _wordpress_problems(obj["wordpress"]),
             _image_problems(obj["wpcli"], "wpcli"), _tunnel_problems(obj["tunnel"]),
             _image_problems(obj["object_cache"], "object_cache"), _runtimes_problems(obj["runtimes"]),
             _presets_problems(obj["presets"]), _origin_pull_problems(obj["origin_pull"]),
             _recipes_problems(obj["recipes"])]
    parts.append(_cache_build_problems(obj["caddy_cache"], obj["caddy"]))
    if "cdn" in obj:
        parts.append(_cdn_problems(obj["cdn"]))
    return [p for part in parts for p in part]


def _cache_build_problems(entry, caddy):
    """The page cache's build pins: Caddy's version (the proxy's own), builder and base images, the module's exact tag."""
    if not _obj(entry, ("caddy", "builder", "base", "module", "version")):
        return ["caddy_cache: caddy, builder, base, module and version"]
    return _failed([
        (lambda: entry["caddy"] == caddy["version"], "caddy_cache.caddy: the proxy's own version"),
        (lambda: _full(CACHE_IMAGE_RE, entry["builder"]) and _full(CACHE_IMAGE_RE, entry["base"]),
         "caddy_cache: builder and base from Caddy's official image, pinned by digest"),
        (lambda: entry["module"] == CACHE_MODULE, "caddy_cache.module: %s" % CACHE_MODULE),
        (lambda: _full(r"v[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}", entry["version"]), "caddy_cache.version: an exact vX.Y.Z"),
    ])


_REFUSED_SEEN = set()


def section(overlay=True):
    """(the `sites` section in use, its source): the signed catalog's when it passes, else the floor's.

    With `overlay`, the newer releases the panel resolved from their publishers (upstream_versions) are
    laid over it when the result still passes sites_problems.
    """
    sites, source = _chosen()
    return (_upstream(sites), source) if overlay else (sites, source)


_OVERLAY = {"key": None, "sites": None, "value": None}


def _upstream(sites):
    """`sites` with the resolved newer pins over it when they pass sites_problems, else `sites` (cached per result)."""
    from panel.services import upstream_versions as _up   # imported here: tools/addon_catalog.py loads this file alone
    mark = (id(sites), _up.version(), _up.enabled())
    if _OVERLAY["key"] != mark or _OVERLAY["sites"] is not sites:
        newer, _at = _up.apply("sites", sites)
        bad = sites_problems(newer) if newer is not None else ["none"]
        if newer is not None and bad:
            _log.warning("the resolved upstream releases fail the websites' check (%s); the catalog's pins are used",
                         bad[0])
        _OVERLAY.update(key=mark, sites=sites, value=newer if not bad else sites)
    return _OVERLAY["value"]


def _chosen():
    """(the signed catalog's `sites` when it passes, else the floor's; its source)."""
    from panel.services import addons_catalog as _cat   # imported here: tools/addon_catalog.py loads this file alone
    floor, stored, source = _cat.section("sites")
    if stored is not None:
        bad = sites_problems(stored)
        if not bad:
            return stored, source
        mark = (source.get("seq"), len(bad))
        if mark not in _REFUSED_SEEN:
            _REFUSED_SEEN.add(mark)
            _log.warning("signed catalog #%s: its sites section is refused (%d problem(s), first: %s); "
                         "the built-in one is used", source.get("seq"), len(bad), bad[0])
    return floor, {"kind": "floor"}


def _copy(value):
    return json.loads(json.dumps(value))


def pins(kind):
    """The pins for `kind`, a copy: "static", "php", "wordpress", "wpcli", "caddy", "caddy_cache", "tunnel" or "object_cache".

    KeyError for anything else.
    """
    sites, _source = section()
    if kind not in ("static", "php", "wordpress", "wpcli", "caddy", "caddy_cache", "tunnel", "object_cache"):
        raise KeyError(kind)
    return _copy(sites[kind])


def supported(versions, today=None):
    """The keys of `versions` ({version: {..., "eol": date}}) whose security support has not ended, sorted."""
    today = today or date.today()
    return sorted((v for v, e in versions.items() if date.fromisoformat(e["eol"]) >= today),
                  key=lambda v: tuple(int(n) for n in v.split(".")))


def php_versions(today=None):
    """The PHP versions a site may choose today (security-supported upstream), oldest first."""
    return supported(pins("php"), today)


def php_image(kind, version, today=None):
    """The image of a PHP-based `kind` ("php" or "wordpress") at PHP `version`, or None when not offered today."""
    if version not in php_versions(today):
        return None
    if kind == "wordpress":
        return pins("wordpress")["php"].get(version, {}).get("image")
    return pins("php")[version]["image"]


def static_image():
    """The static kind's image (nginx, unprivileged)."""
    return pins("static")["image"]


def caddy_asset(arch):
    """{url, sha256, version} of the proxy binary for `arch` ("amd64" or "arm64"), or None when not pinned."""
    caddy = pins("caddy")
    asset = caddy["assets"].get(arch)
    return dict(asset, version=caddy["version"]) if asset else None


def preset_info(name):
    """{ranges, issued}: preset `name`'s networks and the date of the signed catalog they came from ("" for the floor's)."""
    sites, source = section()
    if name not in sites["presets"]:
        raise KeyError(name)
    return {"ranges": list(sites["presets"][name]), "issued": str((source or {}).get("issued") or "")[:10]}


def preset_ranges(name):
    """The networks of allow-list preset `name` (one of PRESETS), IPv4 and IPv6, as canonical strings."""
    sites, _source = section()
    if name not in PRESETS:
        raise KeyError(name)
    return list(sites["presets"][name])


def cdn_ranges():
    """{preset: its networks} for every CDN preset of the catalog in use (each a list of canonical strings)."""
    sites, _source = section()
    return {name: list(sites["presets"][name]) for name in PRESETS if name in sites["presets"]}


def cdn_info(name):
    """{name, origin_cert, strict_mode}: what the pages call preset `name`'s CDN.

    origin_cert and strict_mode are the CDN's own origin certificate and its strict TLS mode when the catalog names
    them ("" otherwise). A catalog without the details names the CDN by its key.
    """
    sites, _source = section()
    info = (sites.get("cdn") or {}).get(name) or {}
    return {"name": info.get("name") or str(name).capitalize(), "origin_cert": info.get("origin_cert", ""),
            "strict_mode": info.get("strict_mode", "")}


def origin_pull_ca(name):
    """The PEM certificate a CDN (`name`, one of ORIGIN_PULL) presents for authenticated origin pulls."""
    sites, _source = section()
    if name not in ORIGIN_PULL:
        raise KeyError(name)
    return sites["origin_pull"][name]


def runtimes(today=None):
    """The runtimes the catalog offers: {name: {versions: {version: image}, build, start, port, egress, npm}}.

    Only versions still supported upstream today are listed. `npm` is the exact npm version a runtime's image is
    built with (Node.js), or None.
    """
    sites, _source = section()
    out = {}
    for name, entry in sites["runtimes"].items():
        live = supported(entry["versions"], today)
        out[name] = {"versions": {v: entry["versions"][v]["image"] for v in live}, "build": entry["build"],
                     "start": entry["start"], "port": entry["port"], "egress": list(entry.get("egress", [])),
                     "npm": entry.get("npm")}
    return out


def recipes():
    """The one-click app recipes the catalog offers: {name: {kind, runtime, version, url, sha256, steps, ...}} (copies)."""
    sites, _source = section()
    return _copy(sites["recipes"])


def recipe(name):
    """The recipe `name` (a copy), or None when the catalog has none of that name."""
    return recipes().get(name)
