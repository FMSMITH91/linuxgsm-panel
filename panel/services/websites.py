"""A website's containers on its host: the unit files, server configs and shell the panel runs as the site's account.

WHERE A SITE RUNS
    Under its own account (ws<site id>, made by the helper's website-account-create: home 0700, no login
    shell, subordinate ids, lingering, enrolled in the panel's group first), in rootless Podman, from an
    image pinned by digest in the signed catalog (websites_catalog). Folders in the account's home:
    ~/site/html (the files, the only thing the container may write besides tmpfs), ~/site/backups,
    ~/site/conf (0700: the server config holding the proxy token, php.ini, the object cache's config,
    an app's environment and commands) and ~/panel-websites/site.json (what the panel installed).

THE CONTAINER (OWASP Docker Security Cheat Sheet: rule 2 a user, 3 capabilities, 4 no new
privileges, 5 inter-container connectivity, 7 resources, 8 read-only file system, 11 rootless, 13
images by digest; the same hardening as panel/services/addons.py)
    UserNS=keep-id with the account's own numeric uid and gid (an image's USER wins over keep-id's
    default on Podman 4.9.3), DropCapability=all, NoNewPrivileges, ReadOnly with tmpfs for /tmp and the
    server's run folders, memory with no swap, CPU, pids and open files limited, a start limit, no
    name server (RESOLV_CONF over /etc/resolv.conf: a lookup is refused at once). Its server listens on
    8080 inside and is published on 127.0.0.1:<site port> only. WordPress's scheduled tasks run from a
    user timer in the running container (cron_units), never during a visitor's request.

THE PROXY TOKEN
    Every request the web proxy forwards carries X-Panel-Proxy-Token, the site's own secret. The
    site's server answers 403 without it, so another account on the host reaching the loopback port
    directly gets nothing. nginx (static sites, and the gate in front of a runtime app) compares it in
    its config; Apache (PHP kinds) refuses the request in a <Location> <If> that applies after every
    .htaccess, and removes the header before PHP runs. The header is removed in the fixup phase, so a
    request a site's .htaccess rewrites (WordPress sends every path that is not a file to index.php:
    pretty links, robots.txt, a missing favicon) reaches index.php as an internal redirect without it;
    the gate lets such a redirect through only when the request it came from passed (Apache sets
    REDIRECT_STATUS=200 on it, and a client cannot set a request's environment). A redirect to an error
    page after a refusal carries REDIRECT_STATUS=403 and is refused too. The token lives in
    ~/site/conf (0600), written from stdin, never on a command line.
    That <If> is authorization, and Apache does not run authorization again on an internal redirect
    whose merged configuration is the same as the request it came from: a site's own .htaccess line
    `ErrorDocument 403 /index.php` turned every refused request into one that ran index.php. So the
    gate is checked first in the virtual host's own rewrite rules (translate_name, before any .htaccess
    is read, on every request and every internal redirect alike), which a .htaccess cannot change: a
    request with the token is marked (PANEL_GATE=1), an internal redirect is marked only when the request
    it came from was (Apache renames its variables REDIRECT_*: REDIRECT_PANEL_GATE, set by nothing a
    client sends), and anything else is refused (403) before a .htaccess or PHP sees it.

THE NETWORK (pasta; see addons.network)
    No route out: the container reaches only what pasta forwards to the host's loopback: its database
    (3306 inside) and, for a PHP app with update hosts of its own (WordPress, MyBB, phpBB, SMF, Drupal) and an
    app's build, an egress proxy (3128 inside: panel/services/websites_egress.py, run as the account) that
    connects to a fixed list of hosts on 443 only, and its name service (53/udp inside) for those hosts only.
    The egress guard (helper verb website-egress-guard) keeps the site's uid off the host's other local
    addresses, which pasta on Ubuntu 24.04 does not. An object cache (Valkey) and a runtime
    app's gate join the site's own network namespace (Network=container:), so they are private to it.

EGRESS FOR WORDPRESS
    The recipe's wp-config names the proxy (WP_PROXY_HOST 127.0.0.1, WP_PROXY_PORT 3128) once, at install.
    A site with full egress (the superadmin's switch) has no proxy and no 3128 forward, so every request
    WordPress made failed at once ("Failed to connect to 127.0.0.1 port 3128"); and a site with the proxy
    could check for updates but not download one: download_url() uses WordPress's own address check,
    which looks the name up, and the container has no name server. The loopback plugin (LOOPBACK_PLUGIN,
    written at every install) reads EGRESS_HOSTS_FILE, written only while the site has the proxy: with
    no hosts nothing is sent to the proxy (full egress connects directly); with hosts, an HTTPS request to
    one of them skips WordPress's lookup, as the proxy resolves the name, checks every address and
    connects for those hosts on 443 only. Switching full egress installs the site again (its network).

EGRESS FOR OTHER APPS
    Each one-click PHP app reaches its own update hosts (APP_EGRESS_HOSTS and its recipe's catalog list) through
    the same proxy. Its container's environment names the proxy for libcurl (EGRESS_ENV: Drupal's and phpBB's
    Guzzle, SMF's and MyBB's curl), and the php.ini prepends PREPEND_FILE, which sets PHP's default stream context
    to the proxy (MyBB's File Verification reads its checksums with file_get_contents, once allow_url_fopen is on).
    The proxy's name service answers the listed hosts' names (SMF and MyBB look the name up themselves first, and
    refuse a private address), lets a tunnel to such an address through only for the host the TLS hello names
    (MyBB asks for the address it found), and fetches phpBB's plain-HTTP version check over HTTPS.
"""
import base64
import hashlib
import json
import os
import re
import shlex
import zoneinfo

from panel.services import addons as _ad

HOME_DIR = "panel-websites"
META_FILE = "site.json"
SITE = "site"
HTML = SITE + "/html"
BACKUPS = SITE + "/backups"
CONF = SITE + "/conf"
QUADLET_DIR = _ad.QUADLET_DIR
USER_UNIT_DIR = _ad.USER_UNIT_DIR
UNIT = "lgsm-site"
CACHE_UNIT = "lgsm-site-cache"
GATE_UNIT = "lgsm-site-gate"
EGRESS_UNIT = "lgsm-site-egress"
DB_RELAY_UNIT = "lgsm-site-db"
CRON_UNIT = "lgsm-site-cron"
TUNNEL_ACCOUNT = "lgsmtunnel"
TUNNEL_UNIT = "lgsm-tunnel"
INNER_PORT = 8080
EGRESS_INNER_PORT = 3128
# Host ports beside the site's own (Website.port, 20000-20999): its egress proxy and its database relay.
EGRESS_PORT_BASE = 22000
DB_RELAY_PORT_BASE = 23000
RESTART_BURST = 5
RESTART_WINDOW = 600
NOFILE = 4096
OBJECT_CACHE_MB = 64
TUNNEL_MEMORY_MB = 256
STOP_TIMEOUT = 20
KINDS_PHP = ("php", "wordpress", "phpbb")
# The revision of the files an install writes for a site (its server's config, its units). Raised when a change to
# them must reach the sites already installed: a site installed with an older one is offered Update, which installs
# it again. 2: the Apache gate lets a request the site's .htaccess rewrote through (see THE PROXY TOKEN). 3: the
# folder of files the site's code reads (RUN_IN: WordPress's loopback token, the object cache's password), WordPress's
# loopback plugin, and the egress proxy's unit (each checked address tried, its task limit). 4: the gate checked in
# the virtual host's rewrite rules too (an error page a .htaccess names is refused without the token), WordPress's
# egress hosts (EGRESS_HOSTS_FILE) and its plugin sending to the egress proxy only what it reaches. 5: WordPress's
# egress hosts gain developer.wordpress.org and downloads.w.org (WP_EGRESS_HOSTS), in its proxy's unit and hosts file.
# 6: the gate's <If> reads the token's header with req_novary(), so no answer names that header in Vary. 7: WordPress's
# loopback plugin reports the web proxy's own page cache state in Site Health (PAGE_CACHE_FILE). 8: with no such file
# yet, Site Health says the panel has not reported it, instead of calling the page cache off. 9: Apache names the
# visitor's https address in the redirects it builds itself, never its inside port (http://<domain>:8080/...). 10:
# WordPress's unknown paths go to its index.php without its .htaccess (FallbackResource), and its loopback plugin tells
# it its server rewrites URLs: a Permalinks save that wrote an empty .htaccess block left every pretty link answering 404.
# 11: the php.ini names the image's CA bundle (openssl.cafile, curl.cainfo: PHP_FORCED), so an app that asks PHP for
# its bundle verifies certificates; every PHP app with update hosts of its own gets the egress proxy (its unit, its
# name service's forward, the container's proxy environment and the php.ini's prepend file: EGRESS FOR OTHER APPS).
# 12: a static site, an app's gate and the object cache run images built on the host with Alpine's security updates
# (STATIC_FOLDER, CACHE_FOLDER), no longer the pinned images as they are.
SITE_FILES_REV = "files-12"
DOCROOT = {"static": "/usr/share/nginx/html", "app": "/app"}
DOCROOT_PHP = "/var/www/html"
GATE_HEADER = "X-Panel-Proxy-Token"
# What a PHP site's own code reads from the panel: a 0700 folder of 0600 files in ~/site/conf, mounted read-only at
# RUN_IN (always, so a file added or removed there reaches the running site with no restart). WordPress's proxy
# token, for its requests to its own address (LOOPBACK_PLUGIN), and the object cache's password while the cache is
# on (the recipe's wp-config reads it for the Redis Object Cache plugin). Written from stdin, never on a command line
# or in an environment, never logged (OWASP Secrets Management Cheat Sheet, "5.1 Injection of Secrets (file,
# in-memory)", "8.3 Detection lifecycle").
RUN_DIR = "site/conf/panel"
RUN_IN = "/run/panel"
TOKEN_FILE = RUN_DIR + "/proxy-token"
CACHE_PASSWORD_FILE = RUN_DIR + "/object-cache-password"
# The hosts WordPress's egress proxy reaches, one a line, while the site has the proxy (needs_egress); none with full
# egress, which has no proxy. WordPress's loopback plugin reads it (see EGRESS FOR WORDPRESS).
EGRESS_HOSTS_FILE = RUN_DIR + "/egress-hosts"
# Whether the web proxy caches this site's pages, as the configuration it is running says (page_cache_text): "on <ttl
# seconds>" or "off". Written by the proxy's apply (ssh_manager.websites.proxy_apply), after a WordPress site's
# Performance save, and by the panel's pass at boot and every 30 minutes for a site this process has not written
# it for (routes/websites.page_cache_note, page_cache_tick); read by WordPress's loopback plugin for Site
# Health's page cache test. No secret in it.
PAGE_CACHE_FILE = RUN_DIR + "/page-cache"
# The hosts WordPress core's own update and Site Health requests reach (websites_catalog.EGRESS_HOSTS says which
# request reaches which). Each redirect is a new CONNECT the proxy checks against the list on its own, so a redirect
# to a host not listed here is refused like any other.
WP_EGRESS_HOSTS = ("api.wordpress.org", "developer.wordpress.org", "downloads.w.org", "downloads.wordpress.org")
# The hosts each one-click app's own update and verification requests reach (EGRESS FOR OTHER APPS), read from the
# projects' source, whatever the signed catalog's recipe lists (a catalog published before a host was added lists
# fewer): MyBB's version check and File Verification (mybb.com/version_check.php, mybb.com/checksums/), phpBB's
# version check (version.phpbb.com/phpbb/versions.json, asked over plain HTTP: the proxy fetches it over HTTPS) and
# Drupal's Update Status (updates.drupal.org/release-history/). Exact names, no wildcards. MyBB's news feed
# (feeds.feedburner.com, plain HTTP on a third party's host) is not an update host and is left out. Simple Machines
# Forum gets none: its fetcher (Class-CurlFetchWeb) checks after connecting that the address it reached is the
# host's own, and through a proxy that address is 127.0.0.1, so it throws every answer away (TEST VPS, SMF 2.1.8);
# an allowance it cannot use would only widen what the site may reach.
APP_EGRESS_HOSTS = {"wordpress": WP_EGRESS_HOSTS, "mybb": ("mybb.com",), "phpbb": ("version.phpbb.com",),
                    "drupal": ("updates.drupal.org",)}
# What a PHP app other than WordPress reads to use the egress proxy: libcurl reads the environment (https_proxy for
# HTTPS; http_proxy for plain HTTP, which the proxy fetches over HTTPS for a host it upgrades), and PHP's own URL
# streams read the default stream context PREPEND_FILE sets. HTTP_PROXY in capitals is never set: a request's
# "Proxy:" header can reach a CGI program under that name (httpoxy), and libcurl reads only the lowercase one.
EGRESS_URL = "http://127.0.0.1:%d" % EGRESS_INNER_PORT
EGRESS_ENV = (("https_proxy", EGRESS_URL), ("HTTPS_PROXY", EGRESS_URL), ("http_proxy", EGRESS_URL),
              ("no_proxy", "localhost,127.0.0.1"), ("NO_PROXY", "localhost,127.0.0.1"))
PREPEND_FILE = RUN_DIR + "/egress-streams.php"
PREPEND_TEXT = ("<?php\n// Written by linuxgsm-panel: PHP's URL streams (file_get_contents of an https:// address, while\n"
                "// allow_url_fopen is on) go through this website's egress proxy, which reaches only its app's own hosts.\n"
                "stream_context_set_default(['http' => ['proxy' => 'tcp://127.0.0.1:%d']]);\n" % EGRESS_INNER_PORT)
_TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{32,128}\Z")
_ACCOUNT_RE = re.compile(r"ws[1-9][0-9]{0,8}\Z")

_MARK_INSTALLED = "SITE_INSTALLED"
_MARK_STARTED = "SITE_STARTED"
_MARK_STOPPED = "SITE_STOPPED"
_MARK_REMOVED = "SITE_REMOVED"
MARK_APP_EMPTY = "SITE_APP_EMPTY"
FAIL_MARKS = {
    "SITE_PULL_FAILED": "The site's image could not be downloaded. Check the host's internet connection and try again.",
    "SITE_BUILD_FAILED": ("The site's image could not be built. Check the host's internet connection and free "
                          "disk space, then try again."),
    "SITE_FILES_REFUSED": "The panel refused to write one of the site's files. Nothing was changed.",
    "SITE_START_LIMIT": "The site was started too often in a short time. Wait ten minutes, then start it again.",
    "SITE_START_FAILED": "The site's container did not start. Its last log lines are below.",
    "SITE_NOT_EMPTY": "The site's folder already holds files, so the app was not unpacked over them.",
    "SITE_SHA_MISMATCH": "The downloaded file did not match the catalog's checksum and was deleted. Nothing was installed.",
    "SITE_DOWNLOAD_FAILED": "The app's release could not be downloaded. Try again later.",
    "SITE_UNPACK_FAILED": "The app's archive could not be unpacked safely, so nothing was kept.",
    "SITE_STEP_FAILED": "An install step failed. Its output is below.",
    "SITE_WRITE_FAILED": "A file of the app's configuration could not be written.",
    "SITE_INSTALLER_LEFT": "The app's installer folder is still there after install, so the site was not made public.",
    "SITE_VERIFY_FAILED": ("The app's installer did not finish: its settings, its database tables or its first page "
                           "are missing."),
}

# The account's shell starts here (the addons' _ENV: the user manager's runtime folder, home, cd).
_ENV = _ad._ENV


def _q(text):
    return shlex.quote(text)


def _b64(text):
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def _home(account):
    if not _ACCOUNT_RE.match(account or "") and account != TUNNEL_ACCOUNT:
        raise ValueError("not a website account: %r" % (account,))
    return "/home/%s" % account


def unit_service(name=UNIT):
    """The systemd user service Quadlet generates from the unit `name`."""
    return "%s.service" % name


# ── settings and their checks ───────────────────────────────────────────────────────────────────
def _settings(site):
    try:
        got = json.loads(site.php_settings or "{}")
    except ValueError:
        got = {}
    return got if isinstance(got, dict) else {}


# The form's php.ini values: (key, default, check) where check returns "" or a sentence.
_SIZE_RE = re.compile(r"([1-9][0-9]{0,4})([KMG])\Z")


def _size_mb(text):
    m = _SIZE_RE.match(text or "") if isinstance(text, str) else None
    if not m:
        return None
    n, unit = int(m.group(1)), m.group(2)
    return n / 1024 if unit == "K" else n * 1024 if unit == "G" else n


def _check_size(lo, hi):
    def check(value):
        mb = _size_mb(value)
        if mb is None or not lo <= mb <= hi:
            return "a size like 256M, from %dM to %dM" % (lo, hi)
        return ""
    return check


def _check_int(lo, hi):
    def check(value):
        ok = isinstance(value, str) and re.fullmatch(r"-?[0-9]{1,6}", value) and lo <= int(value) <= hi
        return "" if ok else "a whole number from %d to %d" % (lo, hi)
    return check


def _check_tz(value):
    return "" if isinstance(value, str) and value in zoneinfo.available_timezones() else "a time zone like Europe/Paris"


def _check_onoff(value):
    return "" if value in ("On", "Off") else "On or Off"


PHP_FORM = (
    ("memory_limit", "256M", _check_size(16, 4096)),
    ("upload_max_filesize", "64M", _check_size(1, 4096)),
    ("post_max_size", "64M", _check_size(1, 4096)),
    ("max_execution_time", "60", _check_int(1, 3600)),
    ("max_input_time", "60", _check_int(-1, 3600)),
    ("max_input_vars", "3000", _check_int(100, 100000)),
    ("date.timezone", "UTC", _check_tz),
    ("display_errors", "Off", _check_onoff),
    # Off by default (PHP_DEFAULTS, OWASP's value); a site's own switch on its PHP tab for an app that opens web
    # addresses as files (MyBB's File Verification). allow_url_include stays forced Off (PHP_FORCED).
    ("allow_url_fopen", "Off", _check_onoff),
    ("opcache.memory_consumption", "128", _check_int(16, 1024)),
    ("opcache.revalidate_freq", "2", _check_int(0, 3600)),
)
PHP_FORM_KEYS = tuple(k for k, _d, _c in PHP_FORM)


def php_settings_problems(values):
    """What is wrong with the form's php.ini values (a dict of strings), as sentences; [] when none."""
    if not isinstance(values, dict):
        return ["The settings are a set of named values."]
    out = ["%s is not a setting of this form." % k for k in sorted(values) if k not in PHP_FORM_KEYS]
    for key, _default, check in PHP_FORM:
        if key in values:
            why = check(values[key])
            if why:
                out.append("%s must be %s." % (key, why))
    return out


# The panel's defaults (OWASP PHP Configuration Cheat Sheet: error handling, general settings, session
# handling), written before the site's own values so the site may change them...
PHP_DEFAULTS = (
    ("display_startup_errors", "Off"), ("log_errors", "On"), ("error_log", "/proc/self/fd/2"),
    ("html_errors", "Off"), ("allow_url_fopen", "Off"), ("enable_dl", "Off"), ("zend.exception_ignore_args", "On"),
    ("session.use_strict_mode", "1"), ("session.use_only_cookies", "1"), ("session.cookie_httponly", "1"),
    ("session.cookie_secure", "1"), ("session.cookie_samesite", "Lax"),
    ("session.save_path", "/tmp"),  # nosec B108 - the site container's own tmpfs, not the host's /tmp
    ("upload_tmp_dir", "/tmp"),  # nosec B108 - the site container's own tmpfs, not the host's /tmp
)
# The CA bundle of the site's image (Debian's ca-certificates, which the official PHP and WordPress images carry; the
# panel's builds check it is there). With neither key set PHP's own default paths still verify a stream's certificate,
# but an app that asks PHP where its bundle is (MyBB's get_ca_bundle_path reads openssl.cafile and curl.cainfo) and
# finds none turns certificate checks off: its version check and other fetches accepted any certificate. OWASP
# Transport Layer Security Cheat Sheet, "Client Certificates and Mutual TLS": a client that accepts an attacker's
# certificate for the target domain lets the attacker read its traffic; "Use an Appropriate Certification Authority":
# only certificates signed by a trusted CA are trusted.
PHP_CA_BUNDLE = "/etc/ssl/certs/ca-certificates.crt"
# ...and the hardening written after everything, which no setting of the site can undo (PHP reads
# the last value of a key; the Advanced editor refuses these keys anyway).
PHP_FORCED = (("expose_php", "Off"), ("allow_url_include", "Off"), ("openssl.cafile", PHP_CA_BUNDLE),
              ("curl.cainfo", PHP_CA_BUNDLE))
# Keys the Advanced editor refuses: they load code into PHP, run a program, or are the panel's.
PHP_REFUSED = ("extension", "zend_extension", "extension_dir", "sendmail_path", "mail.log", "opcache.preload",
               "opcache.preload_user", "ffi.enable", "ffi.preload", "user_ini.filename", "cgi.fix_pathinfo",
               "doc_root", "user_dir") + tuple(k for k, _v in PHP_FORCED)
# Keys whose value is a path: allowed only inside the site's files or /tmp.
PHP_PATH_KEYS = ("auto_prepend_file", "auto_append_file", "open_basedir", "include_path", "session.save_path",
                 "upload_tmp_dir", "error_log", "opcache.file_cache", "sys_temp_dir")
PHP_INI_MAX = 8192
PHP_INI_LINES = 200
_INI_LINE_RE = re.compile(r"([a-z][a-z0-9_.]{0,63})[ \t]*=[ \t]*(.{0,1024})\Z")
# A path value: one of these roots, then folders of 1-64 of these characters (an allow-list: OWASP
# Input Validation Cheat Sheet). Checked with string operations rather than a repeated-group regex, as
# the value is a user's text (the cheat sheet's ReDoS warning on regular expressions).
PHP_PATH_ROOTS = ("/var/www/html", "/tmp")  # nosec B108 - paths inside the site container, not the host's
_PATH_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-")


def _path_value_ok(key, value):
    raw = value.strip().strip('"')
    if key == "error_log" and raw == "/proc/self/fd/2":
        return True
    parts = raw.split(":") if key in ("open_basedir", "include_path") else [raw]
    return all(p == "." or (_path_inside(p) and "/../" not in p + "/") for p in parts if p)


def _path_inside(path):
    """Whether `path` is a PHP_PATH_ROOTS root, or one followed by /folder parts of 1-64 _PATH_CHARS each."""
    for root in PHP_PATH_ROOTS:
        if path == root:
            return True
        if path.startswith(root + "/"):
            return all(0 < len(part) <= 64 and _PATH_CHARS.issuperset(part) for part in path[len(root) + 1:].split("/"))
    return False


# A quoted value: one pair of quotes, an escaped double quote inside allowed, then at most a comment. PHP reads an
# open quote on over the lines after it, so a value holds a quote only in this form.
_INI_QUOTED_RE = re.compile(r"""(?:"(?:[^"\\]|\\[^\\])*"|'[^']+')[ \t]*(?:;.*)?""")


def _ini_value_whole(value):
    """Whether PHP's reader is done with `value` at the end of its line (quotes closed, brackets paired)."""
    if value[:1] in ("\"", "'"):
        return bool(_INI_QUOTED_RE.fullmatch(value))
    bare = value.partition(";")[0]
    return "\"" not in bare and "'" not in bare and bare.count("(") == bare.count(")")


def _ini_line_problem(key, value):
    if key in PHP_REFUSED:
        return "%s cannot be set here: the panel sets it, or it loads code or runs a program" % key
    if "${" in value or "\x00" in value:
        return "%s: a value may not read the environment" % key
    if not _ini_value_whole(value):
        return "%s: write a value with quotes or brackets whole on its line, like \"my value\"" % key
    if key in PHP_PATH_KEYS and not _path_value_ok(key, value):
        return "%s may only name a path inside the site's files (/var/www/html) or /tmp" % key
    return ""


def php_ini_problems(text):
    """What is wrong with an Advanced php.ini text, line by line, as a list of sentences (empty: none)."""
    if not isinstance(text, str):
        return ["The advanced settings are text."]
    if len(text) > PHP_INI_MAX:
        return ["The advanced settings are at most %d characters." % PHP_INI_MAX]
    lines = text.splitlines()
    if len(lines) > PHP_INI_LINES:
        return ["The advanced settings are at most %d lines." % PHP_INI_LINES]
    out = []
    for n, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped[0] in ";#":
            continue
        m = _INI_LINE_RE.match(stripped)
        if not m:
            out.append("Line %d: write one setting as key = value." % n)
            continue
        why = _ini_line_problem(m.group(1), m.group(2))
        if why:
            out.append("Line %d: %s." % (n, why))
    return out


def php_ini(site):
    """The site's conf.d/zz-panel.ini text: its form values, its Advanced lines, then the panel's hardening."""
    values = _settings(site)
    lines = ["; Written by linuxgsm-panel for this site. The panel rewrites it.", "; The panel's defaults"]
    lines += ["%s = %s" % kv for kv in PHP_DEFAULTS] + _prepend_lines(site)
    lines.append("; The site's settings")
    for key, default, check in PHP_FORM:
        if key.startswith("opcache."):
            continue
        value = values.get(key, default)
        lines.append("%s = %s" % (key, value if not check(value) else default))
    lines += _opcache_lines(site, values)
    lines += _advanced_lines(site)
    lines.append("; The panel's hardening: always last, never removable")
    lines += ["%s = %s" % kv for kv in PHP_FORCED]
    return "\n".join(lines) + "\n"


def _advanced_lines(site):
    """The site's Advanced php.ini lines after a first copy of the panel's hardening, or none.

    PHP drops the rest of a file at the first line it cannot read, so what must hold comes before them too.
    """
    custom = site.php_ini_custom or ""
    if not custom.strip() or php_ini_problems(custom):
        return []
    return (["%s = %s" % kv for kv in PHP_FORCED] + ["; The site's advanced settings"]
            + [ln.strip() for ln in custom.splitlines()])


def _prepend_lines(site):
    """The php.ini line naming the egress prepend file (as the container sees it) while the site uses it, else none."""
    return ["auto_prepend_file = %s%s" % (RUN_IN, PREPEND_FILE[len(RUN_DIR):])] if uses_prepend(site) else []


def php_files(site):
    """{path: text} of the site's php.ini and, while the php.ini names it (uses_prepend), its prepend file.

    Always written together (the install and a PHP settings save alike): a php.ini naming a missing prepend file
    would stop every request with a fatal error.
    """
    out = {CONF + "/php.ini": php_ini(site)}
    if uses_prepend(site):
        out[PREPEND_FILE] = PREPEND_TEXT
    return out


def _opcache_lines(site, values):
    if not site.opcache:
        return ["opcache.enable = 0"]
    form = dict((k, (d, c)) for k, d, c in PHP_FORM)
    mem = values.get("opcache.memory_consumption", form["opcache.memory_consumption"][0])
    freq = values.get("opcache.revalidate_freq", form["opcache.revalidate_freq"][0])
    mem = mem if not form["opcache.memory_consumption"][1](mem) else form["opcache.memory_consumption"][0]
    freq = freq if not form["opcache.revalidate_freq"][1](freq) else form["opcache.revalidate_freq"][0]
    # No zend_extension line: the PHP images load OPcache already (docker-php-ext-opcache.ini), and a
    # second load logs "Cannot load Zend OPcache - it was already loaded" on every PHP start.
    return ["; OPcache", "opcache.enable = 1", "opcache.validate_timestamps = 1",
            "opcache.memory_consumption = %s" % mem, "opcache.revalidate_freq = %s" % freq]


def php_effective_sh(account):
    """Shell (as the account) printing the PHP settings in effect inside the site's container, key=value."""
    keys = ",".join("'%s'" % k for k in PHP_FORM_KEYS + tuple(k for k, _v in PHP_FORCED) + ("opcache.enable",))
    code = "foreach([%s] as $k){echo $k,'=',var_export(ini_get($k),true),PHP_EOL;}" % keys
    _home(account)
    return _ENV + "podman exec %s php -r %s" % (UNIT, _q(code))


# WordPress's own address (its home and siteurl options), set to the site's primary domain after Make primary. WordPress's
# API in the site's running container, through `podman exec` as the scheduled-task timer runs it (the site's PHP image has no
# wp-cli; a one-off wp-cli container would need the database password on its values). The address is a validated domain
# (validation.website_domain: letters, digits, hyphens, dots), never a secret, so it travels inside the code. WP_URL_SET
# is printed only when both options hold it afterwards.
WP_URL_MARK = "WP_URL_SET"


def wp_address_sh(account, domain):
    """Shell (as the account) setting WordPress's home and siteurl to https://<domain> in its running container.

    `domain` is the site's address: a domain, and its folder for a site in one (example.org/forums).
    """
    head, slash, tail = (domain or "").partition("/")
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", head) or (slash and _base("/" + tail) != "/" + tail):
        raise ValueError("not a domain")
    url = "https://%s" % domain
    code = ("define('WP_USE_THEMES', false); require '%s/wp-load.php'; "
            "update_option('home', '%s'); update_option('siteurl', '%s'); "
            "if (get_option('home') === '%s' && get_option('siteurl') === '%s') { echo '%s', PHP_EOL; } else { exit(3); }"
            % (DOCROOT_PHP, url, url, url, url, WP_URL_MARK))
    _home(account)
    return _ENV + "podman exec %s php -r %s" % (UNIT, _q(code))


def parse_effective(out):
    """php_effective_sh's output as {key: value} (quotes of var_export removed)."""
    got = {}
    for line in (out or "").splitlines():
        key, sep, value = line.partition("=")
        if sep and key in PHP_FORM_KEYS + tuple(k for k, _v in PHP_FORCED) + ("opcache.enable",):
            got[key] = value.strip().strip("'")
    return got


# ── the in-container servers ────────────────────────────────────────────────────────────────────
def _token(token):
    if not _TOKEN_RE.match(token or ""):
        raise ValueError("a proxy token is 32-128 URL-safe characters")
    return token


def _base(base):
    """A site's folder ("/forums") as validation stores it, "" for none; anything else is refused."""
    from panel.core.validation import website_folder
    if base and website_folder(base) != base:
        raise ValueError("a site's folder is like /forums")
    return base or ""


def nginx_conf(token, upstream_port=None, base=""):
    """The static site's (or a runtime app's gate's) nginx server block, refusing requests without `token`.

    A static site in a folder (`base`, "/forums") is served there too: the web proxy keeps the folder in the path
    (websites_proxy, SITES IN FOLDERS), and an alias maps it to the site's files. A runtime app is passed the whole
    path: it is told its folder on its Domains tab.
    """
    _token(token)
    base = _base(base)
    lines = ["# Written by linuxgsm-panel. Requests without the web proxy's token are refused.",
             "server {", "    listen %d;" % INNER_PORT, "    server_name _;", "    server_tokens off;",
             "    absolute_redirect off;", "    port_in_redirect off;", "    client_max_body_size 0;",
             '    if ($http_x_panel_proxy_token != "%s") {' % token, "        return 403;", "    }"]
    if upstream_port is None:
        lines += ["    root %s;" % DOCROOT["static"], "    index index.html index.htm;",
                  "    location ~ /\\. {", "        deny all;", "    }"]
        if base:
            lines += ["    location = %s {" % base, "        return 301 %s/;" % base, "    }",
                      "    location %s/ {" % base, "        alias %s/;" % DOCROOT["static"].rstrip("/"),
                      "        try_files $uri $uri/ =404;", "    }"]
        lines += ["    location / {", "        try_files $uri $uri/ =404;", "    }"]
    else:
        lines += ["    location / {", "        proxy_pass http://127.0.0.1:%d;" % int(upstream_port),
                  "        proxy_http_version 1.1;", "        proxy_set_header %s \"\";" % GATE_HEADER,
                  "        proxy_set_header Host $host;", "        proxy_set_header Upgrade $http_upgrade;",
                  '        proxy_set_header Connection "upgrade";',
                  "        proxy_set_header X-Forwarded-For $http_x_forwarded_for;",
                  "        proxy_set_header X-Forwarded-Proto $http_x_forwarded_proto;",
                  "        proxy_read_timeout 120s;", "    }"]
    return "\n".join(lines + ["}", ""])


def apache_conf(token, base="", front=False):
    """The PHP kinds' Apache config: 8080, the token checked after every .htaccess, then removed before PHP.

    A site in a folder (`base`, "/forums") is also served there, by an Alias to its files: the web proxy keeps the
    folder in the path (websites_proxy, SITES IN FOLDERS), so the app sees the address the browser asked for, its
    .htaccess rewrites under it (Apache 2.4.16 and later need no RewriteBase for an Alias), and PHP's SCRIPT_NAME
    names it.

    `front` (WordPress): a path that is no file or folder goes to the site's index.php (FallbackResource), whatever
    its .htaccess holds. WordPress writes its pretty links' rules into .htaccess when its Permalinks settings are
    saved, and a save that wrote an empty block left every pretty link, robots.txt and the REST API answering
    Apache's 404. Its own rules, when there, still run first (mod_rewrite before mod_dir).
    """
    _token(token)
    base = _base(base)
    alias = ["    Alias %s %s" % (base, DOCROOT_PHP)] if base else []
    fallback = ["        FallbackResource %s/index.php" % base] if front else []
    return "\n".join([
        "# Written by linuxgsm-panel. Requests without the web proxy's token are refused.",
        "Listen %d" % INNER_PORT, "ServerName localhost", "ServerTokens Prod", "ServerSignature Off", "TraceEnable Off",
        "<IfModule !headers_module>", "    LoadModule headers_module /usr/lib/apache2/modules/mod_headers.so",
        "</IfModule>", "<IfModule !rewrite_module>",
        "    LoadModule rewrite_module /usr/lib/apache2/modules/mod_rewrite.so", "</IfModule>",
        "<VirtualHost *:%d>" % INNER_PORT,
        # A redirect Apache builds to itself (DirectorySlash's /forums -> /forums/) named its inside port and
        # scheme (http://<domain>:8080/forums/): the port of `*:8080` is the virtual host's own. Every visitor
        # reaches a site over HTTPS on 443 (the web proxy, or the tunnel's provider), so that is the server's
        # name for such URLs (Apache's ServerName docs, for a server behind a proxy that holds the TLS), and the
        # host is the one the visitor asked for (UseCanonicalName Off), never a port of this container.
        "    ServerName https://localhost:443", "    UseCanonicalName Off", "    UseCanonicalPhysicalPort Off",
        "    DocumentRoot %s" % DOCROOT_PHP] + alias + [
        # The gate before authorization and before any .htaccess (THE PROXY TOKEN): [NV] keeps the header's name
        # out of Vary; a subrequest ([NS]) is only ever made inside a request that passed here. The <If> below reads
        # it with req_novary() for the same reason: %{HTTP:...} in an expression adds the header's name to Vary, and
        # every visitor's answer named the panel's internal header (Apache's expression docs, "Functions").
        "    RewriteEngine On", "    RewriteCond %%{HTTP:%s} =%s [NV,OR]" % (GATE_HEADER, token),
        "    RewriteCond %{ENV:REDIRECT_PANEL_GATE} =1", "    RewriteRule ^ - [E=PANEL_GATE:1]",
        "    RewriteCond %{ENV:PANEL_GATE} !=1", "    RewriteRule ^ - [F,NS]",
        "    <Directory %s>" % DOCROOT_PHP, "        Options -Indexes +SymLinksIfOwnerMatch", "        AllowOverride All",
        "        Require all granted"] + fallback + ["    </Directory>",
        '    <Location "/">',
        "        <If \"req_novary('%s') != '%s' && %%{ENV:REDIRECT_STATUS} != '200'\">" % (GATE_HEADER, token),
        "            Require all denied", "        </If>", "    </Location>",
        "    RequestHeader unset %s" % GATE_HEADER,
        "    ErrorLog /proc/self/fd/2", "    CustomLog /dev/null common", "</VirtualHost>", ""])


APACHE_PORTS = "# Written by linuxgsm-panel: the site's server listens in apache_conf.\n"


def valkey_conf(password):
    """The object cache's config: loopback in the site's namespace, a password, no persistence, a memory cap."""
    if not _TOKEN_RE.match(password or ""):
        raise ValueError("an object cache password is 32-128 URL-safe characters")
    return "\n".join([
        "# Written by linuxgsm-panel: this site's private object cache.", "bind 127.0.0.1 -::1", "port 6379",
        "protected-mode yes", "requirepass %s" % password, 'save ""', "appendonly no",
        "maxmemory %dmb" % OBJECT_CACHE_MB, "maxmemory-policy allkeys-lru", "enable-debug-command no",
        "enable-module-command no", "enable-protected-configs no", "dir /tmp", ""])


# ── the units ───────────────────────────────────────────────────────────────────────────────────
def _limits(site, cpu=True):
    """The container's podman limits; --cpus only where the host delegates the cpu controller (`cpu`)."""
    out = ["--memory=%dm" % int(site.mem_mb), "--memory-swap=%dm" % int(site.mem_mb)]
    out += ["--cpus=%.2f" % (int(site.cpu_milli) / 1000.0)] if cpu else []
    out += ["--stop-timeout=%d" % STOP_TIMEOUT]
    return out if site.full_egress else out + ["--dns=none"]


# A site container has no route out, so no name server can answer it. With --dns=none Podman left the image's own
# /etc/resolv.conf (WordPress's names 1.1.1.1 and 1.0.0.1), and every lookup waited about 20 seconds for servers
# it cannot reach: WordPress's visitor-triggered scheduled-task run looks up the site's own name, so one visit a
# minute waited, and the page cache's 10-second limit answered 504. This file names no server (the resolver then
# asks 127.0.0.1:53 in the container's own network namespace, where nothing listens, and is refused at once) and
# caps a lookup at one try of one second. Mounted read-only over /etc/resolv.conf; the network is unchanged.
RESOLV_FILE = CONF + "/resolv.conf"
RESOLV_CONF = ("# Written by linuxgsm-panel: this website has no route out, so it has no name server either; a\n"
               "# lookup is refused at once instead of waiting for servers it cannot reach.\n"
               "options timeout:1 attempts:1\n")


def resolv_mount(site):
    """The no-name-server file over /etc/resolv.conf (RESOLV_FILE) as a podman -v value; None with full egress.

    A site with full egress (the superadmin's switch) keeps the name servers Podman gives it.
    """
    return None if site.full_egress else "%s/%s:/etc/resolv.conf:ro" % (_home(site.account), RESOLV_FILE)


def _resolv_lines(site):
    mount = resolv_mount(site)
    return ["Volume=%s" % mount] if mount else []


# Where a site's CPU limit is enforced (the site card and docs say which, never silently none):
#   container: --cpus on the container (the account's user manager has the cpu controller);
#   account:   the host does not delegate it, so the helper's website-cpu-limit sets CPUQuota and
#              CPUWeight on the account's whole user slice (its site, cache and gate together);
#   none:      neither could be set.
CPU_MODES = {
    "container": "CPU limit: applied to the website's container.",
    "account": ("CPU limit: this host does not let the website's account limit its own containers, so the panel "
                "limits the whole account (its share and its quota) instead."),
    "none": "CPU limit: this host allows no CPU limit for websites, so this website runs without one.",
}


def _hardening(ids, pids):
    return ["UserNS=keep-id", "User=%d" % int(ids[0]), "Group=%d" % int(ids[1]), "ReadOnly=true",
            "DropCapability=all", "NoNewPrivileges=true", "PidsLimit=%d" % int(pids),
            "Ulimit=nofile=%d:%d" % (NOFILE, NOFILE), "HealthCmd=none"]


def _head(desc, needs=()):
    return (["# Written by linuxgsm-panel for this website. The panel rewrites it.", "[Unit]",
             "Description=%s (linuxgsm-panel website)" % desc,
             "StartLimitIntervalSec=%d" % RESTART_WINDOW, "StartLimitBurst=%d" % RESTART_BURST]
            + ["Requires=%s" % n for n in needs] + ["After=%s" % n for n in needs])


def _tail(restart="always"):
    return ["", "[Service]", "Restart=%s" % restart, "RestartSec=10", "TimeoutStartSec=300",
            "", "[Install]", "WantedBy=default.target", ""]


# The images the panel builds on the host, as the account that runs them, from the catalog's pinned images: each
# from panel/website_images/<folder>/Containerfile, which install_sh writes into BUILD_DIR and builds there with
# rootless Podman. The pins are only the builds' bases: the builds apply the distribution's security updates (and
# Node.js's npm at the catalog's version), so a fix published after upstream's last rebuild still reaches the site.
# A built image's tag names its folder, version and a hash of its build arguments and Containerfile, so a new pin
# or a changed Containerfile is a new build. Every kind runs one (an app's runtime when a folder has its name; a
# static site the nginx image, STATIC_FOLDER, which is also an app's gate); WordPress's install steps run wp-cli from
# one (WPCLI_FOLDER), the object cache is one (CACHE_FOLDER), and the tunnel connector is one (tunnel_apply).
IMAGES_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "website_images")
IMAGE_REPO = "localhost/lgsm-site-"        # + the folder's name
BUILD_DIR = SITE + "/image"
BUILD_FILE = BUILD_DIR + "/Containerfile"   # the image the account runs
WPCLI_FOLDER = "wpcli"
WPCLI_FILE = BUILD_DIR + "/wpcli.Containerfile"
STATIC_FOLDER = "static"
GATE_FILE = BUILD_DIR + "/gate.Containerfile"            # an app's gate: the static sites' image
CACHE_FOLDER = "object-cache"
CACHE_FILE = BUILD_DIR + "/object-cache.Containerfile"
TUNNEL_FOLDER = "cloudflared"
_ARG_RE = re.compile(r"^ARG[ \t]+([A-Za-z_][A-Za-z0-9_]*)", re.M)


def containerfile(folder):
    """The Containerfile of website image `folder` (panel/website_images/<folder>/Containerfile), as shipped."""
    with open(os.path.join(IMAGES_DIR, folder, "Containerfile"), encoding="utf-8") as fh:
        return fh.read()


def builds_image(folder):
    """Whether the panel builds website image `folder` (it ships a Containerfile for it)."""
    return bool(re.fullmatch(r"[a-z][a-z0-9-]{0,31}", folder or "")) and os.path.isfile(
        os.path.join(IMAGES_DIR, folder, "Containerfile"))


def build_tag(folder, label, args):
    """The local tag of `folder`'s image built with `args` ([(ARG, value)]); `label` names its version."""
    text = "".join("%s=%s\n" % a for a in args) + containerfile(folder)
    return "%s%s:%s-%s" % (IMAGE_REPO, folder, re.sub(r"[^A-Za-z0-9_.-]", "-", label)[:40],
                           hashlib.sha256(text.encode("utf-8")).hexdigest()[:20])


def build(folder, label, args):
    """{folder, tag, args} of `folder`'s image built with `args`, or None when an ARG lacks its value.

    Every ARG the Containerfile declares must have a value from the catalog: without one a build would fail, or
    take whatever the tool installs by default (npm@ with no version is the newest release).
    """
    if any(not v for _n, v in args) or set(_ARG_RE.findall(containerfile(folder))) - {n for n, _v in args}:
        return None
    return {"folder": folder, "tag": build_tag(folder, label, args), "args": list(args)}


def pinned_image(site):
    """The image an automatic update's rollback puts `site` back on (services/updates_auto), "" for the catalog's.

    Set on the row object for that one install only (never stored): the image the site ran before, which the
    failed update left on the host. image_for answers it, and site_build answers None, so the install neither
    builds nor pulls anything new.
    """
    got = getattr(site, "rollback_image", "")
    return got if isinstance(got, str) else ""


def site_build(site):
    """The build of the image `site` runs ({folder, tag, args}), or None when it runs a pulled image or none."""
    from panel.services import websites_catalog as _wc     # imported here: the unit text is tested without it
    if pinned_image(site):
        return None
    if site.kind == "static":
        return static_build()
    if site.kind in ("php", "phpbb", "wordpress"):
        base = _wc.php_image("wordpress" if site.kind == "wordpress" else "php", site.php_version)
        folder, label = ("wordpress", "php") if site.kind == "wordpress" else ("php", "")
        return build(folder, label + site.php_version, [("BASE_IMAGE", base)]) if base else None
    return _runtime_build(site) if site.kind == "app" else None


def _runtime_build(site):
    """The build of an app's runtime image (its version's pin, npm's exact version), or None when none is built."""
    from panel.services import websites_catalog as _wc
    if not builds_image(site.runtime):
        return None
    rt = _wc.runtimes().get(site.runtime, {})
    base = rt.get("versions", {}).get(site.runtime_version)
    args = [("BASE_IMAGE", base)] + ([("NPM_VERSION", rt["npm"])] if rt.get("npm") else [])
    return build(site.runtime, site.runtime_version, args) if base else None


def wpcli_build():
    """The build of the wp-cli image WordPress's install steps run ({folder, tag, args}), or None."""
    from panel.services import websites_catalog as _wc
    return build(WPCLI_FOLDER, _wc.pins("wpcli").get("version") or "cli", [("BASE_IMAGE", _wc.pins("wpcli")["image"])])


def _pinned_build(folder, kind):
    """The build of `folder` from the catalog's sites.<kind> pin ({folder, tag, args}), or None without one."""
    from panel.services import websites_catalog as _wc
    try:
        pin = _wc.pins(kind)
    except (KeyError, TypeError, ValueError):
        return None
    return build(folder, pin.get("version") or kind, [("BASE_IMAGE", pin.get("image"))])


def static_build():
    """The build of the static sites' nginx image ({folder, tag, args}), also an app's gate; None without a pin."""
    return _pinned_build(STATIC_FOLDER, "static")


def object_cache_build():
    """The build of the object cache's Valkey image ({folder, tag, args}), or None without a pin."""
    return _pinned_build(CACHE_FOLDER, "object_cache")


def _built_tag(b, what):
    """The tag of build `b`, or ValueError naming `what` when the catalog has nothing to build it from."""
    if not b:
        raise ValueError("the catalog has no %s image to build" % what)
    return b["tag"]


def tunnel_build(provider="cloudflare"):
    """The build of the tunnel connector's image ({folder, tag, args}), or None when the catalog lacks a pin."""
    from panel.services import websites_catalog as _wc
    e = _wc.pins("tunnel").get(provider) or {}
    return build(TUNNEL_FOLDER, e.get("version") or provider, [("BASE_IMAGE", e.get("image")),
                                                               ("CERTS_IMAGE", e.get("certs"))])


def uses_wpcli(site):
    """Whether one of the install steps of `site`'s recipe runs in the wp-cli image (WordPress's do)."""
    from panel.services import websites_catalog as _wc
    rec = _wc.recipe(getattr(site, "app_recipe", None) or "") or {}
    return any(step.get("image") == "wpcli" for step in rec.get("steps", []))


def image_for(site):
    """The image `site` runs (its kind and PHP or runtime version), or None when the catalog offers none.

    The tag of the image built on the host from its pinned base (site_build), except an app runtime the panel has
    no Containerfile for, which runs its pinned image by digest.
    """
    from panel.services import websites_catalog as _wc
    if pinned_image(site):
        return pinned_image(site)
    if site.kind == "app" and not builds_image(site.runtime):
        return _wc.runtimes().get(site.runtime, {}).get("versions", {}).get(site.runtime_version)
    b = site_build(site)
    return b["tag"] if b else None


def network(site, db_port=None, relays=(), splice=False):
    """The site container's Network= value: addons.network with the site's forwards (database, egress proxy)."""
    rl = list(relays)
    if needs_egress(site):
        rl.append(("egress", "127.0.0.1", EGRESS_INNER_PORT, EGRESS_PORT_BASE + int(site.port) - 20000,
                   "egress proxy"))
    net = _ad.network(None, db_port, rl, splice)
    if needs_egress(site):
        # The proxy's name service (UDP, the same port number): the container's resolver asks 127.0.0.1:53, as its
        # resolv.conf names no server, and gets the listed hosts' addresses only.
        net += ",-U,53:%d" % (EGRESS_PORT_BASE + int(site.port) - 20000)
    if site.full_egress:
        # The superadmin's per-site switch: outbound to the internet (and DNS), still never the host's
        # own other addresses (the egress guard). --splice-only would close the internet too.
        net = net.replace("pasta:--splice-only", "pasta:-4").replace("pasta:-4,-o,127.0.0.1", "pasta:-4")
    return net


def egress_hosts(site):
    """The hosts a PHP site's own code reaches through its egress proxy, sorted; [] with full egress or no app's.

    Its app's APP_EGRESS_HOSTS (WordPress's for the wordpress kind) and the hosts its recipe in the signed catalog
    lists (websites_catalog.EGRESS_HOSTS only: the catalog's check refuses any other).
    """
    if site.kind not in KINDS_PHP or getattr(site, "full_egress", False):
        return []
    return sorted(set(_app_floor(site)) | set(_recipe_listed(site)))


def _app_floor(site):
    return APP_EGRESS_HOSTS.get("wordpress" if site.kind == "wordpress" else getattr(site, "app_recipe", "") or "", ())


def _recipe_listed(site):
    """The hosts the site's recipe in the signed catalog lists ([] for a site of no recipe)."""
    name = getattr(site, "app_recipe", "") or ""
    if not name:
        return []
    from panel.services import websites_catalog as _wc     # imported here: the unit text is tested without it
    return list((_wc.recipe(name) or {}).get("egress") or [])


def needs_egress(site):
    """Whether the running site gets the egress proxy: a PHP app with hosts of its own (egress_hosts), without full egress.

    An app the panel names (APP_EGRESS_HOSTS) needs no catalog read to say so.
    """
    if site.kind not in KINDS_PHP or getattr(site, "full_egress", False):
        return False
    return bool(_app_floor(site)) or bool(_recipe_listed(site))


def uses_prepend(site):
    """Whether the site's PHP reads the egress environment and stream context: an app other than WordPress with the proxy.

    WordPress names the proxy in its own wp-config (WP_PROXY_HOST) and sends it only what it reaches.
    """
    return site.kind != "wordpress" and needs_egress(site)


def egress_env_lines(site):
    """The Environment= lines of the egress proxy for the site's container (uses_prepend), else none."""
    return ["Environment=%s=%s" % kv for kv in EGRESS_ENV] if uses_prepend(site) else []


def quadlet(site, ids, net, image=None, cpu=True):
    """The site's Quadlet .container text for numeric `ids` (uid, gid) and network options `net`.

    `image` defaults to image_for(site). A runtime app has its own: app_quadlet. `cpu` False leaves
    --cpus out (the host does not delegate the cpu controller; CPU_MODES "account" limits it instead).
    """
    if site.kind == "app":
        return app_quadlet(site, ids, net, image, cpu)
    image = image or image_for(site)
    home = _home(site.account)
    lines = _head("website %s" % site.name, [DB_RELAY_UNIT + ".socket"] if "-T,3306:%d" % (
        DB_RELAY_PORT_BASE + int(site.port) - 20000) in net else []) + [
        "", "[Container]", "Image=%s" % image, "ContainerName=%s" % UNIT, "Pull=never", "Network=%s" % net,
        "PublishPort=127.0.0.1:%d:%d" % (int(site.port), INNER_PORT)] + _resolv_lines(site)
    if site.kind == "static":
        lines += ["Volume=%s/%s:%s:ro" % (home, HTML, DOCROOT["static"]),
                  "Volume=%s/%s/nginx.conf:/etc/nginx/conf.d/default.conf:ro" % (home, CONF),
                  "Tmpfs=/tmp:rw,mode=1777,size=64m"]
    else:
        lines += ["Volume=%s/%s:%s" % (home, HTML, DOCROOT_PHP),
                  "Volume=%s/%s/apache.conf:/etc/apache2/sites-enabled/000-default.conf:ro" % (home, CONF),
                  "Volume=%s/%s/ports.conf:/etc/apache2/ports.conf:ro" % (home, CONF),
                  "Volume=%s/%s/php.ini:/usr/local/etc/php/conf.d/zz-panel.ini:ro" % (home, CONF),
                  "Volume=%s/%s:%s:ro" % (home, RUN_DIR, RUN_IN),
                  "Tmpfs=/tmp:rw,mode=1777,size=256m", "Tmpfs=/run/apache2:rw,mode=1777,size=16m",
                  "Tmpfs=/run/lock/apache2:rw,mode=1777,size=4m"] + egress_env_lines(site)
    lines += _hardening(ids, site.pids) + ["PodmanArgs=%s" % " ".join(_limits(site, cpu))]
    if site.kind in KINDS_PHP:
        lines.append("Exec=apache2-foreground")
    return "\n".join(lines + _tail())


def app_quadlet(site, ids, net, image=None, cpu=True):
    """A runtime app's Quadlet text: the runtime's pinned image, its start command and port (behind the gate)."""
    image = image or image_for(site)
    home = _home(site.account)
    port = int(site.app_port or 0)
    if port == INNER_PORT or not 1024 <= port <= 65535:
        raise ValueError("an app's port is 1024-65535 and not %d (the gate's)" % INNER_PORT)
    lines = _head("website %s (app)" % site.name) + [
        "", "[Container]", "Image=%s" % image, "ContainerName=%s" % UNIT, "Pull=never", "Network=%s" % net,
        "PublishPort=127.0.0.1:%d:%d" % (int(site.port), INNER_PORT)] + _resolv_lines(site) + [
        "Volume=%s/%s:/app" % (home, HTML), "Volume=%s/%s/start.sh:/panel/start.sh:ro" % (home, CONF),
        "EnvironmentFile=%s/%s/app.env" % (home, CONF), "Environment=PORT=%d" % port, "Environment=NODE_ENV=production",
        "Environment=HOME=/tmp", "WorkingDir=/app", "Tmpfs=/tmp:rw,mode=1777,size=256m",
    ] + _hardening(ids, site.pids) + ["PodmanArgs=%s" % " ".join(_limits(site, cpu)), "Exec=/bin/sh /panel/start.sh"]
    return "\n".join(lines + _tail())


# The gate and the object cache join the site container's network namespace (Network=container:), so they have
# exactly its network: the same loopback, and no route out but what pasta forwards for the site. Podman refuses a
# DNS option (--dns=none) beside Network=container: ("conflicting options: dns and the network mode"); the name
# servers are the joined container's, and the site's own --dns=none already leaves it none.
def gate_quadlet(site, ids, image):
    """The token gate in front of a runtime app: nginx in the app's own network namespace, on 8080."""
    home = _home(site.account)
    lines = _head("website %s (gate)" % site.name, [unit_service(UNIT)]) + [
        "BindsTo=%s" % unit_service(UNIT), "", "[Container]", "Image=%s" % image, "ContainerName=%s" % GATE_UNIT,
        "Pull=never", "Network=container:%s" % UNIT,
        "Volume=%s/%s/nginx.conf:/etc/nginx/conf.d/default.conf:ro" % (home, CONF),
        "Tmpfs=/tmp:rw,mode=1777,size=32m"] + _hardening(ids, 64) + [
        "PodmanArgs=--memory=64m --memory-swap=64m --stop-timeout=%d" % STOP_TIMEOUT]
    return "\n".join(lines + _tail())


def object_cache_quadlet(site, ids, image=None):
    """The site's object cache (Valkey) Quadlet text, in the site's own network namespace (private to it)."""
    if image is None:
        image = _built_tag(object_cache_build(), "object cache")
    home = _home(site.account)
    lines = _head("website %s (object cache)" % site.name, [unit_service(UNIT)]) + [
        "BindsTo=%s" % unit_service(UNIT), "", "[Container]", "Image=%s" % image, "ContainerName=%s" % CACHE_UNIT,
        "Pull=never", "Network=container:%s" % UNIT,
        "Volume=%s/%s/valkey.conf:/etc/valkey/valkey.conf:ro" % (home, CONF), "Tmpfs=/tmp:rw,mode=1777,size=16m",
    ] + _hardening(ids, 64) + [
        "PodmanArgs=--memory=%dm --memory-swap=%dm --stop-timeout=%d" % (OBJECT_CACHE_MB * 2, OBJECT_CACHE_MB * 2,
                                                                          STOP_TIMEOUT),
        "Exec=valkey-server /etc/valkey/valkey.conf"]
    return "\n".join(lines + _tail())


def tunnel_quadlet(proxy, ids, image=None):
    """The tunnel connector's Quadlet .container text (exposure mode 'tunnel'); its token goes in a 0600 file.

    It runs as its own account (TUNNEL_ACCOUNT), reaches the web proxy on the host's loopback port
    TUNNEL_PORT (forwarded by pasta) and connects out to its provider; the egress guard keeps it off
    the host's other local addresses. The token is read from a file (--token-file), never argv or env.
    """
    from panel.services import websites_proxy as _wp
    if (proxy.tunnel_provider or "") != "cloudflare":
        raise ValueError("no tunnel provider is set")
    if image is None:
        image = (tunnel_build(proxy.tunnel_provider) or {}).get("tag")
        if not image:
            raise ValueError("the catalog has no tunnel connector to build")
    home = _home(TUNNEL_ACCOUNT)
    lines = _head("web proxy tunnel") + [
        "", "[Container]", "Image=%s" % image, "ContainerName=%s" % TUNNEL_UNIT, "Pull=never",
        "Network=pasta:-T,%d" % _wp.TUNNEL_PORT, "Volume=%s/tunnel/token:/etc/cloudflared/token:ro" % home,
        "Tmpfs=/tmp:rw,mode=1777,size=16m"] + _hardening(ids, 128) + [
        "PodmanArgs=--memory=%dm --memory-swap=%dm --stop-timeout=%d" % (TUNNEL_MEMORY_MB, TUNNEL_MEMORY_MB,
                                                                          STOP_TIMEOUT),
        "Exec=tunnel --no-autoupdate run --token-file /etc/cloudflared/token"]
    return "\n".join(lines + _tail())


# Two threads per connection (one each way) at the proxy's connection cap (websites_egress.MAX_CONNECTIONS), its main
# thread, its name service's thread and a margin: the old 64 fell one short at the cap, and the proxy's accept loop
# then died for want of a thread.
EGRESS_TASKS = 2 * 32 + 8


def egress_unit(site, hosts):
    """The site's egress proxy user unit: CONNECT to `hosts` on 443 only, and their names, listening on 127.0.0.1."""
    from panel.services import websites_catalog as _wc
    bad = [h for h in hosts if h not in _wc.EGRESS_HOSTS]
    if bad or not hosts:
        raise ValueError("egress hosts must come from the catalog's list: %r" % bad)
    port = EGRESS_PORT_BASE + int(site.port) - 20000
    return ("# Written by linuxgsm-panel: this website's only way out (CONNECT to the listed hosts on 443).\n"
            "[Unit]\nDescription=linuxgsm-panel website egress proxy\n\n[Service]\n"
            "ExecStart=/usr/bin/python3 -I %%h/%s/egress_proxy.py %d %s\nRestart=on-failure\nRestartSec=10\n"
            "MemoryMax=64M\nTasksMax=%d\n\n[Install]\nWantedBy=default.target\n"
            % (HOME_DIR, port, " ".join(sorted(set(hosts))), EGRESS_TASKS))


# WordPress's scheduled tasks (wp-cron). Its recipe's wp-config sets DISABLE_WP_CRON, so no visitor's request
# starts them (that run is a request to the site's own address, which the visitor waited for); this user timer
# runs them in the site's running container instead, as the site's account, every CRON_MINUTES minutes. One
# `podman exec` in the running container (about 0.13 s of Podman's own time where a one-off wp-cli container took
# 0.29 s, before a second PHP and its memory). Each site's timer keeps a fixed offset within the interval
# (FixedRandomDelay, per account), so a host's sites do not all run at once. The page output goes nowhere
# (StandardOutput=null); PHP's errors reach the account's journal through stderr, its arguments left out
# (zend.exception_ignore_args). It is skipped while the site is stopped or WordPress is not installed yet.
CRON_MINUTES = 5


def cron_units():
    """{path: text} of WordPress's scheduled-task timer and its service (USER_UNIT_DIR/CRON_UNIT.*)."""
    head = "# Written by linuxgsm-panel: WordPress's scheduled tasks, run in this website's container.\n"
    service = (head + "[Unit]\nDescription=linuxgsm-panel website scheduled tasks\n\n[Service]\nType=oneshot\n"
               "ExecCondition=/usr/bin/test -f %%h/%s/wp-config.php\n" % HTML
               + "ExecCondition=/usr/bin/systemctl --user -q is-active %s\n" % unit_service(UNIT)
               + "ExecStart=/usr/bin/podman exec %s php %s/wp-cron.php\n" % (UNIT, DOCROOT_PHP)
               + "StandardOutput=null\nTimeoutStartSec=15min\n")
    timer = (head + "[Unit]\nDescription=linuxgsm-panel website scheduled tasks, every %d minutes\n\n[Timer]\n"
             "OnCalendar=*:0/%d\nRandomizedDelaySec=%dmin\nFixedRandomDelay=true\nAccuracySec=10s\n\n"
             "[Install]\nWantedBy=timers.target\n" % (CRON_MINUTES, CRON_MINUTES, CRON_MINUTES - 1))
    return {"%s/%s.service" % (USER_UNIT_DIR, CRON_UNIT): service, "%s/%s.timer" % (USER_UNIT_DIR, CRON_UNIT): timer}


def db_relay_units(site, target):
    """A database on another machine: a socket on the host's loopback relaying to `target` ("host:port")."""
    if not re.fullmatch(r"[0-9a-f.:]{3,45}:[0-9]{1,5}", target or ""):
        raise ValueError("a relay target is an address and port")
    port = DB_RELAY_PORT_BASE + int(site.port) - 20000
    return {DB_RELAY_UNIT + ".socket": ("# Written by linuxgsm-panel: this website's database relay.\n[Unit]\n"
                                        "Description=linuxgsm-panel website database relay\n\n[Socket]\n"
                                        "ListenStream=127.0.0.1:%d\n\n[Install]\nWantedBy=sockets.target\n" % port),
            DB_RELAY_UNIT + ".service": ("# Written by linuxgsm-panel: this website's database relay.\n[Unit]\n"
                                         "Description=linuxgsm-panel website database relay\nRequires=%s.socket\n"
                                         "After=%s.socket\n\n[Service]\nExecStart=%s --exit-idle-time=5min %s\n"
                                         % (DB_RELAY_UNIT, DB_RELAY_UNIT, _ad.SOCKET_PROXYD, target))}


def db_forward(site, db_host, db_port):
    """(the db_port network() forwards, the relay target or None) for a database at `db_host`:`db_port`."""
    if not db_host:
        return None, None
    if db_host == "127.0.0.1":
        return int(db_port), None
    return DB_RELAY_PORT_BASE + int(site.port) - 20000, "%s:%d" % (db_host, int(db_port))


# ── an app's environment and commands ───────────────────────────────────────────────────────────
_ENV_KEY_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}\Z")
ENV_MAX = 100
_ENV_RESERVED = ("PORT", "NODE_ENV", "HOME", "PATH")


def env_problems(env):
    """What is wrong with an app's variables ({KEY: value}), as sentences; [] when none."""
    if not isinstance(env, dict) or len(env) > ENV_MAX:
        return ["An app has at most %d variables." % ENV_MAX]
    out = []
    for key, value in sorted(env.items()):
        if not _ENV_KEY_RE.match(str(key)) or key in _ENV_RESERVED:
            out.append("%s is not a variable name an app may set." % key)
        elif not isinstance(value, str) or len(value) > 4096 or any(c in value for c in "\x00\r\n"):
            out.append("The value of %s must be one line of at most 4096 characters." % key)
    return out


def env_file(site, env=None):
    """The app's 0600 environment file text from its decrypted variables (KEY=value lines, keys validated)."""
    if env is None:
        from panel.core.config import decrypt_secret
        raw = decrypt_secret(site.env_enc or "") or "{}"
        try:
            env = json.loads(raw)
        except ValueError:
            env = {}
    if env_problems(env):
        raise ValueError("the app's variables are refused")
    return "".join("%s=%s\n" % (k, env[k]) for k in sorted(env))


def _command(site, field):
    from panel.services import websites_catalog as _wc
    text = getattr(site, field) or _wc.runtimes().get(site.runtime, {}).get(field.split("_")[0], "")
    if not text or len(text) > 1000 or any(c in text for c in "\x00\r\n"):
        raise ValueError("the app's %s is not one line" % field)
    return text


def start_script(site):
    """The app's start script (mounted read-only at /panel/start.sh), from its start command."""
    return "#!/bin/sh\n# Written by linuxgsm-panel: this app's start command.\nexec %s\n" % _command(site, "start_command")


def build_script(site):
    """The app's build script, run once in its image with the build-time egress proxy."""
    return "#!/bin/sh\n# Written by linuxgsm-panel: this app's install and build.\nset -e\n%s\n" % _command(
        site, "build_command")


def build_sh(account, site, ids=None, image=None):
    """Bash that runs the app's install/build command inside its container as the site's account.

    A one-off container with the same hardening, its files at /app, and the build-time egress proxy
    (the runtime's hosts only: npm's registry) at 127.0.0.1:3128 through HTTPS_PROXY. The proxy is a
    unit started for the build and stopped after it; the running app gets none unless granted. With no
    files yet it builds nothing and prints MARK_APP_EMPTY. The build has no name server either (RESOLV_CONF,
    written first where an install from before it has none): npm hands its registry's name to the proxy.
    npm's update notice is off, so the build's last lines on the page are the build's own.
    """
    home = _home(account)
    image = image or image_for(site)
    eport = EGRESS_PORT_BASE + int(site.port) - 20000
    # --log-driver=none: the build's output reaches only build.log (the page shows its last lines), never the
    # account's journal; nothing reads lgsm-site-build there (logs_sh reads the site's own containers).
    args = ["podman", "run", "--rm", "--name", "lgsm-site-build", "--pull=never", "--log-driver=none", "--userns=keep-id",
            "--read-only", "--cap-drop=all", "--security-opt=no-new-privileges", "--pids-limit=%d" % int(site.pids),
            "--memory=%dm" % int(site.mem_mb), "--memory-swap=%dm" % int(site.mem_mb), "--dns=none",
            "--network=pasta:-4,-o,127.0.0.1,-T,%d:%d" % (EGRESS_INNER_PORT, eport),
            "--tmpfs=/tmp:rw,mode=1777,size=512m", "-v", "%s/%s:/app" % (home, HTML),
            "-v", "%s/%s:/etc/resolv.conf:ro" % (home, RESOLV_FILE),
            "-v", "%s/%s/build.sh:/panel/build.sh:ro" % (home, CONF), "-w", "/app",
            "-e", "HOME=/tmp", "-e", "HTTPS_PROXY=http://127.0.0.1:%d" % EGRESS_INNER_PORT,
            "-e", "npm_config_https_proxy=http://127.0.0.1:%d" % EGRESS_INNER_PORT, "-e", "npm_config_cache=/tmp/npm",
            "-e", "npm_config_update_notifier=false"]
    if ids:
        args += ["--user", "%d:%d" % (int(ids[0]), int(ids[1]))]
    args += [image, "/bin/sh", "/panel/build.sh"]
    return (_ENV + "[ -n \"$(ls -A %s 2>/dev/null)\" ] || { echo %s; exit 0; }; " % (_q(HTML), MARK_APP_EMPTY)
            + "[ -f %s ] || (umask 077; printf %%s %s > %s) || exit 1; " % (_q(RESOLV_FILE), _q(RESOLV_CONF), _q(RESOLV_FILE))
            + "systemctl --user start %s.service || exit 1; " % EGRESS_UNIT
            + "%s > %s/build.log 2>&1; rc=$?; systemctl --user stop %s.service; " % (shlex.join(args), _q(home + "/" + CONF), EGRESS_UNIT)
            + "tail -n 40 %s/build.log; echo \"build_rc=$rc\"; exit $rc" % _q(home + "/" + CONF))


# ── what is written to the account's home ───────────────────────────────────────────────────────
# Files the account-side writer accepts, by path relative to the home: nothing else is written.
FILE_NAMES = ("%s/%s.container" % (QUADLET_DIR, UNIT), "%s/%s.container" % (QUADLET_DIR, CACHE_UNIT),
              "%s/%s.container" % (QUADLET_DIR, GATE_UNIT), "%s/%s.container" % (QUADLET_DIR, TUNNEL_UNIT),
              "%s/%s.service" % (USER_UNIT_DIR, EGRESS_UNIT), "%s/%s.socket" % (USER_UNIT_DIR, DB_RELAY_UNIT),
              "%s/%s.service" % (USER_UNIT_DIR, DB_RELAY_UNIT), "%s/%s.service" % (USER_UNIT_DIR, CRON_UNIT),
              "%s/%s.timer" % (USER_UNIT_DIR, CRON_UNIT), CONF + "/nginx.conf", CONF + "/apache.conf",
              BUILD_FILE, WPCLI_FILE, GATE_FILE, CACHE_FILE,
              CONF + "/ports.conf", CONF + "/php.ini", CONF + "/valkey.conf", CONF + "/app.env", CONF + "/start.sh",
              CONF + "/build.sh", RESOLV_FILE, HOME_DIR + "/" + META_FILE, HOME_DIR + "/egress_proxy.py", "tunnel/token",
              TOKEN_FILE, CACHE_PASSWORD_FILE, EGRESS_HOSTS_FILE, PAGE_CACHE_FILE, PREPEND_FILE)


def bundle(files):
    """The stdin text write_files_sh reads: one `<path> <base64>` line per file (paths from FILE_NAMES only)."""
    bad = [p for p in files if p not in FILE_NAMES]
    if bad:
        raise ValueError("not a file the panel writes for a site: %r" % bad)
    return "".join("%s %s\n" % (p, _b64(files[p])) for p in sorted(files))


def write_files_sh(build_dir=False):
    """Shell (as the account) writing each file of the stdin bundle, 0600 or 0700 folders, atomically.

    Every path is matched against FILE_NAMES in the shell too; anything else prints SITE_FILES_REFUSED
    and writes nothing more. No content is ever on the command line. `build_dir`: the image build folder
    (BUILD_DIR) is made too, for an account whose image is built on the host; others get none.
    """
    names = "|".join(FILE_NAMES)
    return ("umask 077; mkdir -p %s %s %s %s %s %stunnel || exit 1; chmod 0700 %s %s; "
            "while read -r p b; do case \"$p\" in %s) ;; *) echo SITE_FILES_REFUSED; exit 25 ;; esac; "
            "printf %%s \"$b\" | base64 -d > \"$p.new\" && mv -f -T \"$p.new\" \"$p\" || exit 1; done; "
            % (_q(QUADLET_DIR), _q(USER_UNIT_DIR), _q(CONF), _q(HOME_DIR), _q(HTML),
               _q(BUILD_DIR) + " " if build_dir else "", _q(CONF), _q(HOME_DIR), names))


def egress_proxy_source():
    """The egress proxy's source (panel/services/websites_egress.py, standard library only), for the account's home."""
    from panel.services import websites_egress as _eg
    with open(_eg.__file__, encoding="utf-8") as fh:
        return fh.read()


def _cache_and_run_files(site, ids, token, cache_password):
    """{path: text} of the object cache (its config, unit, and its password in RUN_DIR) and WordPress's TOKEN_FILE."""
    files = {}
    if site.object_cache and cache_password:
        files[CONF + "/valkey.conf"] = valkey_conf(cache_password)
        files["%s/%s.container" % (QUADLET_DIR, CACHE_UNIT)] = object_cache_quadlet(site, ids)
        files[CACHE_FILE] = containerfile(CACHE_FOLDER)
        if site.kind in KINDS_PHP:
            files[CACHE_PASSWORD_FILE] = cache_password
    if site.kind == "wordpress":
        files[TOKEN_FILE] = _token(token)
    return files


def site_files(site, ids, net, token, cache_password=None, image=None, egress_hosts=(), cpu=True):
    """{path: text} of every file `site` needs in its account's home (bundle() turns it into stdin)."""
    files = {"%s/%s.container" % (QUADLET_DIR, UNIT): quadlet(site, ids, net, image, cpu),
             HOME_DIR + "/" + META_FILE: json.dumps({"kind": site.kind, "image": image or image_for(site),
                                                     "port": int(site.port), "name": site.name}, sort_keys=True),
             RESOLV_FILE: RESOLV_CONF}
    if site.kind == "wordpress":
        files.update(cron_units())
    if site.kind == "static":
        files[CONF + "/nginx.conf"] = nginx_conf(token, base=getattr(site, "base_path", ""))
    elif site.kind == "app":
        files[CONF + "/nginx.conf"] = nginx_conf(token, site.app_port)
        gate = _built_tag(static_build(), "gate")
        files["%s/%s.container" % (QUADLET_DIR, GATE_UNIT)] = gate_quadlet(site, ids, gate)
        files[GATE_FILE] = containerfile(STATIC_FOLDER)
        files[CONF + "/start.sh"] = start_script(site)
        files[CONF + "/build.sh"] = build_script(site)
        files[CONF + "/app.env"] = env_file(site)
    else:
        files[CONF + "/apache.conf"] = apache_conf(token, getattr(site, "base_path", ""), site.kind == "wordpress")
        files[CONF + "/ports.conf"] = APACHE_PORTS
        files.update(php_files(site))
        if uses_wpcli(site):
            files[WPCLI_FILE] = containerfile(WPCLI_FOLDER)     # its install steps' wp-cli, built when one runs
    b = site_build(site)
    if b:
        files[BUILD_FILE] = containerfile(b["folder"])
    files.update(_cache_and_run_files(site, ids, token, cache_password))
    if egress_hosts:
        files[HOME_DIR + "/egress_proxy.py"] = egress_proxy_source()
        files["%s/%s.service" % (USER_UNIT_DIR, EGRESS_UNIT)] = egress_unit(site, egress_hosts)
        if needs_egress(site):
            files[EGRESS_HOSTS_FILE] = "".join(h + "\n" for h in sorted(set(egress_hosts)))
    return files


# ── the shell run as the account ────────────────────────────────────────────────────────────────
def _units(site):
    units = [UNIT]
    if site.kind == "app":
        units.append(GATE_UNIT)
    if site.object_cache:
        units.append(CACHE_UNIT)
    return units


def _side_builds_sh(site):
    """([builds], shell) of the images beside the site's own: an app's gate and the object cache, built from their pins.

    With the object cache off, the shell stops its container and removes its unit and its config (with the password).
    """
    extra = [(static_build(), GATE_FILE)] if site.kind == "app" else []
    extra += [(object_cache_build(), CACHE_FILE)] if site.object_cache else []
    sh = "".join(image_build_sh(xb, path) if xb else "echo SITE_BUILD_FAILED; exit 24; " for xb, path in extra)
    if not site.object_cache:
        sh += "systemctl --user stop %s 2>/dev/null; rm -f %s %s %s; " % (
            unit_service(CACHE_UNIT), _q("%s/%s.container" % (QUADLET_DIR, CACHE_UNIT)), _q(CONF + "/valkey.conf"),
            _q(CACHE_PASSWORD_FILE))
    return extra, sh


def install_sh(account, site, image=None):
    """Bash that lays out the site's folders, writes its files from stdin, builds or pulls its image and reloads units.

    stdin is bundle(site_files(...)). Prints SITE_INSTALLED, or a FAIL_MARKS key and exits non-zero.
    """
    _home(account)
    image = image or image_for(site)
    b = site_build(site)
    pull = image_build_sh(b) if b else "podman pull -q %s >/dev/null || { echo SITE_PULL_FAILED; exit 23; }; " % _q(image)
    if pinned_image(site):
        # A rollback: the image the site ran before is still on the host (a built one has no registry to pull from).
        pull = "podman image exists %s || { echo SITE_PULL_FAILED; exit 23; }; " % _q(image)
    extra, extra_sh = _side_builds_sh(site)
    pull += extra_sh
    if not b and not extra:
        pull += "rmdir %s 2>/dev/null; " % _q(BUILD_DIR)     # the empty folder an earlier install made
    if site.kind == "app":
        # An app with no files yet (a new site) is not started: its start command has nothing to run.
        pull += "[ -n \"$(ls -A %s 2>/dev/null)\" ] || echo %s; " % (_q(HTML), MARK_APP_EMPTY)
    if site.kind == "wordpress":
        pull += loopback_sh()
    pull += no_egress_sh(site)
    run_dir = "umask 077; mkdir -p %s || exit 1; " % _q(RUN_DIR) if site.kind in KINDS_PHP else ""
    return (_ENV + run_dir + write_files_sh(bool(b or extra)) + "mkdir -p %s && chmod 0700 %s %s || exit 1; " % (
        _q(BACKUPS), _q(SITE), _q(BACKUPS)) + pull + "systemctl --user daemon-reload; echo %s" % _MARK_INSTALLED)


# WordPress's requests to its own address (Site Health's REST API and loopback tests, the editor's checks): inside the
# site's container that address leads nowhere (no name server, no route out, and the site's server refuses a request
# without the proxy token), so they failed, and Site Health said so as critical issues. This must-use plugin, written
# into the site's files at every install, sends a request for one of the site's own names to its own server on the
# container's loopback (INNER_PORT), with the name, the scheme and the token the server expects, read from TOKEN_FILE
# (mounted read-only at RUN_IN) and never logged; every other request goes its usual way. No new way out: the request
# never leaves the container. Written by a writer that refuses a link anywhere on its path (the site's own code may
# change its files), so it can only ever land in the site's files; a refusal leaves the install going, without it.
LOOPBACK_PLUGIN = "wp-content/mu-plugins/lgsm-panel-loopback.php"
_LOOPBACK_PHP = r"""<?php
/**
 * Plugin Name: linuxgsm-panel loopback
 * Description: Sends this site's requests to its own address to its own server, inside its container. Written by
 * linuxgsm-panel at every install of the site: a change here is replaced.
 */

defined( 'ABSPATH' ) || exit;
defined( 'LGSM_PANEL_TOKEN_FILE' ) || define( 'LGSM_PANEL_TOKEN_FILE', '@TOKEN@' );
defined( 'LGSM_PANEL_PORT' ) || define( 'LGSM_PANEL_PORT', @PORT@ );
defined( 'LGSM_PANEL_EGRESS_FILE' ) || define( 'LGSM_PANEL_EGRESS_FILE', '@EGRESS@' );
defined( 'LGSM_PANEL_PAGE_CACHE_FILE' ) || define( 'LGSM_PANEL_PAGE_CACHE_FILE', '@PAGECACHE@' );

/* The site's own names: the host of its home and site addresses. */
function lgsm_panel_own_hosts() {
	$hosts = array();
	foreach ( array( home_url(), site_url() ) as $address ) {
		$host = wp_parse_url( $address, PHP_URL_HOST );
		if ( $host ) {
			$hosts[] = strtolower( $host );
		}
	}
	return $hosts;
}

/* A request for one of the site's own names, sent to its own server on the container's loopback. */
function lgsm_panel_loopback( $pre, $args, $url ) {
	if ( false !== $pre || ! empty( $args['lgsm_panel_loopback'] ) ) {
		return $pre;
	}
	$parts = wp_parse_url( $url );
	if ( empty( $parts['host'] ) || ! in_array( strtolower( $parts['host'] ), lgsm_panel_own_hosts(), true ) ) {
		return $pre;
	}
	$token = is_readable( LGSM_PANEL_TOKEN_FILE ) ? trim( (string) file_get_contents( LGSM_PANEL_TOKEN_FILE ) ) : '';
	if ( '' === $token ) {
		return $pre;
	}
	$headers = isset( $args['headers'] ) ? $args['headers'] : array();
	if ( is_string( $headers ) ) {
		$processed = WP_Http::processHeaders( $headers );
		$headers   = $processed['headers'];
	}
	$headers['Host']                = $parts['host'] . ( isset( $parts['port'] ) ? ':' . $parts['port'] : '' );
	$headers['X-Forwarded-Proto']   = ( isset( $parts['scheme'] ) && 'https' === $parts['scheme'] ) ? 'https' : 'http';
	$headers['@HEADER@'] = $token;
	$left                           = isset( $args['redirection'] ) ? (int) $args['redirection'] : 5;
	$inner                          = $args;
	$inner['headers']               = $headers;
	$inner['redirection']           = 0;
	$inner['reject_unsafe_urls']    = false;
	$inner['lgsm_panel_loopback']   = true;
	$path     = ( isset( $parts['path'] ) ? $parts['path'] : '/' ) . ( isset( $parts['query'] ) ? '?' . $parts['query'] : '' );
	$response = wp_remote_request( 'http://127.0.0.1:' . LGSM_PANEL_PORT . $path, $inner );
	$code     = (int) wp_remote_retrieve_response_code( $response );
	$next     = wp_remote_retrieve_header( $response, 'location' );
	if ( $left > 0 && $code >= 300 && $code < 400 && is_string( $next ) && '' !== $next ) {
		$args['redirection'] = $left - 1;
		return wp_remote_request( WP_Http::make_absolute_url( $next, $url ), $args );
	}
	return $response;
}
add_filter( 'pre_http_request', 'lgsm_panel_loopback', 10, 3 );

/* The hosts the site's egress proxy reaches (written by the panel, one a line); none when the site has no proxy. */
function lgsm_panel_egress_hosts() {
	static $hosts = null;
	if ( null === $hosts ) {
		$text  = is_readable( LGSM_PANEL_EGRESS_FILE ) ? (string) file_get_contents( LGSM_PANEL_EGRESS_FILE ) : '';
		$hosts = array_values( array_filter( array_map( 'trim', explode( "\n", strtolower( $text ) ) ) ) );
	}
	return $hosts;
}

/* Nothing goes to the egress proxy (WP_PROXY_HOST) when the site has none (full egress: it connects directly), and
   the container's own loopback never does: the proxy would refuse it. */
function lgsm_panel_no_proxy( $send, $uri, $check ) {
	if ( array() === lgsm_panel_egress_hosts() ) {
		return false;
	}
	return ( isset( $check['host'] ) && '127.0.0.1' === $check['host'] ) ? false : $send;
}
add_filter( 'pre_http_send_through_proxy', 'lgsm_panel_no_proxy', 10, 3 );

/* An HTTPS request to one of the proxy's hosts skips WordPress's own address check, which looks the name up: the
   container has no name server, so it refused every update download (download_url). The proxy makes that check
   where it connects, on every hop of a redirect too: it resolves the name itself, connects only to global
   addresses, and only for those hosts on 443. */
function lgsm_panel_egress_args( $args, $url ) {
	$parts = wp_parse_url( $url );
	if ( ! is_array( $parts ) || empty( $parts['host'] ) || empty( $parts['scheme'] ) || 'https' !== strtolower( $parts['scheme'] )
		|| isset( $parts['user'] ) || isset( $parts['pass'] ) || ( isset( $parts['port'] ) && 443 !== (int) $parts['port'] ) ) {
		return $args;
	}
	if ( in_array( strtolower( $parts['host'] ), lgsm_panel_egress_hosts(), true ) ) {
		$args['reject_unsafe_urls'] = false;
	}
	return $args;
}
add_filter( 'http_request_args', 'lgsm_panel_egress_args', 10, 2 );

/* The web proxy's page cache for this site, as the panel wrote it: array( on, ttl in seconds ). On is null while there
   is no file: the panel has not reported it yet, which says nothing about whether the cache is on. */
function lgsm_panel_page_cache_state() {
	if ( ! is_readable( LGSM_PANEL_PAGE_CACHE_FILE ) ) {
		return array( null, 0 );
	}
	$text = trim( (string) file_get_contents( LGSM_PANEL_PAGE_CACHE_FILE ) );
	if ( 1 === preg_match( '/^on ([0-9]{1,6})$/', $text, $m ) ) {
		return array( true, (int) $m[1] );
	}
	return array( false, 0 );
}

/* Site Health's page cache test, answered from the panel's word. WordPress's own test looks for caching headers on
   requests to the site's own address, which this plugin sends to the site's own server inside its container, never
   through the web proxy that caches the pages: it could only ever say "not detected". */
function lgsm_panel_page_cache_test() {
	list( $on, $ttl ) = lgsm_panel_page_cache_state();
	if ( null === $on ) {
		return array(
			'label'       => 'The panel has not reported the page cache yet',
			'status'      => 'recommended',
			'badge'       => array( 'label' => __( 'Performance' ), 'color' => 'blue' ),
			'actions'     => '',
			'test'        => 'page_cache',
			'description' => '<p>' . esc_html( 'The panel writes whether the web proxy in front of this site caches '
				. 'its pages within half an hour of starting, and whenever this site\'s Performance settings are saved. '
				. 'Check again later.' ) . '</p>',
		);
	}
	$result = array(
		'label'       => $on ? __( 'Page cache is enabled' ) : __( 'Page cache is not enabled' ),
		'status'      => $on ? 'good' : 'recommended',
		'badge'       => array( 'label' => __( 'Performance' ), 'color' => 'blue' ),
		'actions'     => '',
		'test'        => 'page_cache',
	);
	$on_text  = 'The web proxy in front of this site caches its pages for %d seconds. '
		. 'Logged-in visitors, comments and the admin pages are never cached.';
	$off_text = 'The web proxy in front of this site does not cache its pages. '
		. 'An administrator can turn the page cache on in the panel, on this site\'s Performance settings.';
	$result['description'] = '<p>' . esc_html( $on ? sprintf( $on_text, $ttl ) : $off_text ) . '</p>';
	return $result;
}

function lgsm_panel_site_status_tests( $tests ) {
	unset( $tests['async']['page_cache'] );
	$tests['direct']['page_cache'] = array( 'label' => __( 'Page cache' ), 'test' => 'lgsm_panel_page_cache_test' );
	return $tests;
}
add_filter( 'site_status_tests', 'lgsm_panel_site_status_tests' );

/*
 * The site's server is Apache with mod_rewrite (the panel's own configuration), whatever WordPress detects from where
 * it runs (wp-cli has no Apache to ask): a Permalinks save then writes its rules into .htaccess, never an empty block.
 */
add_filter( 'got_rewrite', '__return_true' );
add_filter( 'got_url_rewrite', '__return_true' );
"""
# The writer (python3 -I -c, as the account; arguments: the path inside ~/site/html, the file's text in base64). Each
# folder on the path is made when missing and refused when it is a link; the file is written beside, then renamed.
_LOOPBACK_PY = r"""
import base64, os, sys
html = os.path.realpath(os.path.expanduser("~/site/html"))
parts = sys.argv[1].split("/")
d = html
for part in parts[:-1]:
    d = os.path.join(d, part)
    if os.path.islink(d):
        print("loopback=refused"); sys.exit(0)
    if not os.path.isdir(d):
        os.mkdir(d, 0o755)
path = os.path.join(d, parts[-1])
if os.path.realpath(d) != d or os.path.islink(path):
    print("loopback=refused"); sys.exit(0)
fd = os.open(path + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
with os.fdopen(fd, "wb") as fh:
    fh.write(base64.b64decode(sys.argv[2]))
os.replace(path + ".new", path)
print("loopback=written")
"""


def loopback_plugin():
    """The text of WordPress's must-use plugin for its requests to its own address (LOOPBACK_PLUGIN)."""
    return (_LOOPBACK_PHP.replace("@TOKEN@", RUN_IN + "/proxy-token").replace("@PORT@", str(INNER_PORT))
            .replace("@HEADER@", GATE_HEADER).replace("@EGRESS@", RUN_IN + "/" + EGRESS_HOSTS_FILE.rsplit("/", 1)[1])
            .replace("@PAGECACHE@", RUN_IN + "/" + PAGE_CACHE_FILE.rsplit("/", 1)[1]))


def page_cache_text(ttl):
    """PAGE_CACHE_FILE's text: "on <ttl>" while the proxy caches the site's pages for `ttl` seconds, "off" for None."""
    return "off\n" if ttl is None else "on %d\n" % int(ttl)


def loopback_sh():
    """Shell (as the account) writing loopback_plugin() into the site's files; no secret is in it (the token is a file)."""
    return "python3 -I -c %s %s %s; " % (_q(_LOOPBACK_PY), _q(LOOPBACK_PLUGIN), _q(_b64(loopback_plugin())))


def no_egress_sh(site):
    """Shell (as the account): a PHP site without the proxy (full egress) loses its unit, hosts file and prepend file.

    Nothing for a site that has the proxy, or is not a PHP site (an app's build has its own).
    """
    if site.kind not in KINDS_PHP or needs_egress(site):
        return ""
    return "systemctl --user disable --now %s.service 2>/dev/null; rm -f %s%s; " % (
        EGRESS_UNIT, _q(EGRESS_HOSTS_FILE), "" if site.kind == "wordpress" else " " + _q(PREPEND_FILE))


def image_build_sh(b, path=BUILD_FILE):
    """Shell (as the account) that builds image `b` (site_build, wpcli_build, tunnel_build) unless it is there already.

    Built from the Containerfile the bundle wrote at `path` (in BUILD_DIR), its bases pulled by their digests; the
    build reaches the distribution's archive (and npm's registry) through the host's network, the build only (the
    site's own container never does). In Docker's image format (--format docker): Podman's default OCI format
    ignores a Containerfile's SHELL line. A failure prints SITE_BUILD_FAILED and the build's last lines. Only the
    built image stays: no intermediate image (--layers=false), its bases removed once it is built (the layers it
    shares with them stay, as its own), older builds of the same image removed (one still in use stays until the
    next install).
    """
    log = _q(CONF + "/image-build.log")
    tag = b["tag"]
    flags = "".join("--build-arg %s " % _q("%s=%s" % a) for a in b["args"])
    bases = " ".join(_q(v) for n, v in b["args"] if n.endswith("_IMAGE"))
    return ("podman image exists %s || { podman build -q --format docker --layers=false --pull=missing --network=host "
            "%s-t %s -f %s %s > %s 2>&1 || { echo SITE_BUILD_FAILED; tail -n 20 %s; exit 24; }; "
            "podman rmi -i %s >/dev/null 2>&1; }; "
            % (_q(tag), flags, _q(tag), _q(path), _q(BUILD_DIR), log, log, bases)
            + "podman images --format '{{.Repository}}:{{.Tag}}' %s | grep -vxF %s | xargs -r podman rmi >/dev/null "
              "2>&1; podman image prune -f >/dev/null 2>&1; " % (_q(tag.rsplit(":", 1)[0]), _q(tag)))


# A site's units start with its account's manager (WantedBy=default.target), which lingers: at every boot. Stop leaves a
# drop-in on each unit whose condition never holds, so a boot, or anything else on the host, skips them; Start takes it
# away. The drop-in is the mark, so a site whose units were written before it needs no update. (systemd.unit(5),
# "ConditionPathExists="; a drop-in in ~/.config/systemd/user applies to a unit Quadlet generates too.)
KEPT_STOPPED = "50-lgsm-stopped.conf"
_KEPT_STOPPED_TEXT = "# Written by linuxgsm-panel: this website was stopped, so its host does not start it.\n[Unit]\nConditionPathExists=!/\n"
_KEPT_UNITS = (UNIT, GATE_UNIT, CACHE_UNIT, EGRESS_UNIT)


def _kept_files():
    return ["%s/%s.d/%s" % (USER_UNIT_DIR, unit_service(u), KEPT_STOPPED) for u in _KEPT_UNITS]


def keep_stopped_sh():
    """Shell text (from the account's home) that keeps the site's units from starting until may_start_sh."""
    return "".join("mkdir -p %s && printf %%s %s > %s; " % (_q(p.rsplit("/", 1)[0]), _q(_KEPT_STOPPED_TEXT), _q(p))
                   for p in _kept_files()) + "systemctl --user daemon-reload; "


def may_start_sh():
    """Shell text (from the account's home) that lets the site's units start again."""
    return "rm -f %s; " % " ".join(_q(p) for p in _kept_files())


def start_sh(account, site, restart=False):
    """Bash that starts the site's container (and its gate, object cache and egress proxy), clearing the start limit.

    `restart` restarts them instead: after an install rewrote the units, a running container is replaced by
    one from the new unit (`start` does nothing to a unit that is already running).
    """
    _home(account)
    units = " ".join(unit_service(u) for u in _units(site))
    egress = ""
    if needs_egress(site):
        egress = ("systemctl --user enable %s.service; systemctl --user restart %s.service; " % (EGRESS_UNIT, EGRESS_UNIT)
                  if restart else "systemctl --user enable --now %s.service; " % EGRESS_UNIT)
    # WordPress's scheduled-task timer (cron_units) once the site runs; it skips its runs while the site is stopped.
    cron = "systemctl --user enable --now %s.timer; " % CRON_UNIT if site.kind == "wordpress" else ""
    return (_ENV + may_start_sh() + "systemctl --user daemon-reload; " + egress
            + "systemctl --user reset-failed %s 2>/dev/null; " % units
            + "if systemctl --user %s %s; then %secho %s; else " % ("restart" if restart else "start", units, cron,
                                                                   _MARK_STARTED)
            + "[ \"$(systemctl --user show -p Result --value %s 2>/dev/null)\" = start-limit-hit ] "
              "&& echo SITE_START_LIMIT || echo SITE_START_FAILED; " % unit_service(UNIT)
            + "journalctl --user -u %s -n 20 --no-pager -o cat 2>/dev/null | tail -n 20; exit 1; fi" % unit_service(UNIT))


def stop_sh(account, site):
    """Bash that stops the site's container (its gate, object cache and egress proxy with it) and keeps it stopped."""
    _home(account)
    units = " ".join(unit_service(u) for u in reversed(_units(site)))
    # WordPress's scheduled-task timer on its own line: one unit a site does not have must not keep the others running.
    return (_ENV + "systemctl --user stop %s.timer 2>/dev/null; " % CRON_UNIT
            + "systemctl --user stop %s %s.service 2>/dev/null; " % (units, EGRESS_UNIT)
            + keep_stopped_sh() + "echo %s" % _MARK_STOPPED)


def remove_sh(account, site):
    """Bash that stops and removes the site's containers and units (the account is removed by the helper)."""
    _home(account)
    units = " ".join(unit_service(u) for u in (UNIT, GATE_UNIT, CACHE_UNIT))
    files = " ".join(_q(p) for p in FILE_NAMES if p.startswith((QUADLET_DIR, USER_UNIT_DIR)))
    return (_ENV + "systemctl --user disable --now %s.timer 2>/dev/null; " % CRON_UNIT
            + "systemctl --user disable --now %s.service %s.socket 2>/dev/null; " % (EGRESS_UNIT, DB_RELAY_UNIT)
            + "systemctl --user stop %s 2>/dev/null; rm -f %s; systemctl --user daemon-reload; " % (units, files)
            + "podman rm -f -i %s %s %s >/dev/null 2>&1; podman image prune -a -f >/dev/null 2>&1; echo %s"
            % (UNIT, GATE_UNIT, CACHE_UNIT, _MARK_REMOVED))


LOG_LINES = 500


def logs_sh(account, lines=LOG_LINES):
    """Bash (as the site's account) printing the last `lines` log lines of the site's containers, oldest first.

    The containers' own output (Podman's journald driver names them), with the time; nothing of the host.
    """
    _home(account)
    names = " + ".join("CONTAINER_NAME=%s" % u for u in (UNIT, GATE_UNIT, CACHE_UNIT))
    return (_ENV + "journalctl --user %s -n %d --no-pager -o short-iso 2>/dev/null | grep -v '^-- No entries --$'; true"
            % (names, max(1, min(int(lines), 2000))))


def probe_sh(account, site):
    """Bash that prints the site's state as key=value lines for parse_probe (one SSH round trip)."""
    _home(account)
    return (_ENV + '. /etc/os-release 2>/dev/null; echo "os=${VERSION_ID:-}"; '
            'echo "podman=$(podman --version 2>/dev/null | head -n 1)"; '
            'pasta --help 2>&1 | grep -q -- "--splice-only" && echo splice=1; echo "uid=$(id -u)"; echo "gid=$(id -g)"; '
            "echo \"state=$(systemctl --user is-active %s 2>/dev/null | head -n 1)\"; " % unit_service(UNIT)
            + "echo \"result=$(systemctl --user show -p Result --value %s 2>/dev/null)\"; " % unit_service(UNIT)
            + "echo \"image=$(podman inspect --format '{{.ImageName}}' %s 2>&1 | head -n 1)\"; " % UNIT
            + "echo \"stats=$(podman stats --no-stream --format '{{.MemUsage}}|{{.CPUPerc}}' %s 2>&1 | head -n 1)\"; "
            % UNIT
            + "d=$(du -sxm %s 2>/dev/null) && echo \"disk_mb=${d%%%%[[:space:]]*}\"; " % _q(SITE)
            # The newest backup's time (seconds since the epoch), for the Overview's "Last backup".
            + "b=$(find %s -maxdepth 1 -name 'backup-*.tar.gz' -printf '%%T@\\n' 2>/dev/null | sort -n | tail -n 1) "
              "&& [ -n \"$b\" ] && echo \"last_backup=${b%%%%.*}\"; " % _q(SITE + "/backups")
            + 'u=$(id -u); grep -qw cpu "/sys/fs/cgroup/user.slice/user-$u.slice/user@$u.service/cgroup.controllers" '
              '2>/dev/null && echo cpu_delegated=1; '
            + "[ -f %s ] && echo installed=1; true" % _q(HOME_DIR + "/" + META_FILE))


_STATES = {"active": "running", "activating": "starting", "deactivating": "stopping", "inactive": "stopped",
           "failed": "failed", "reloading": "running"}


# podman stats' MemUsage|CPUPerc line: "47.21MB / 536.9MB|0.52%" (decimal units; kB, MB, GB, or B).
_STATS_RE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*(B|[kKMGT]i?B)\s*/[^|]*\|\s*([0-9]+(?:\.[0-9]+)?)%\s*\Z")
_MB = {"B": 1e-6, "kB": 1e-3, "KB": 1e-3, "KiB": 1.024e-3, "MB": 1.0, "MiB": 1.048576, "GB": 1e3, "GiB": 1073.741824,
       "TB": 1e6, "TiB": 1099511.627776}
# What podman inspect prints for a container: an image reference (registry/name, then @digest or :tag).
_IMAGE_REF_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,199}(?::[A-Za-z0-9._-]{1,128})?(?:@sha256:[0-9a-f]{64})?\Z")


def _plain_reason(text):
    """A tool's error line, printable and short (it goes to the page as data, never as markup)."""
    text = "".join(c if c.isprintable() else " " for c in (text or "")).strip()
    return text[:160]


def _stats(text):
    """(memory MB, CPU %, why it could not be read) from probe_sh's stats= line."""
    m = _STATS_RE.match(text or "")
    if not m or m.group(2) not in _MB:
        return None, None, _plain_reason(text) or "no answer"
    return round(float(m.group(1)) * _MB[m.group(2)]), round(float(m.group(3)), 1), ""


def _image(text):
    """(image reference, why it could not be read) from probe_sh's image= line."""
    text = (text or "").strip()
    return (text, "") if _IMAGE_REF_RE.match(text) else ("", _plain_reason(text) or "no answer")


def parse_probe(out):
    """probe_sh's output as a dict: state, result, image, mem_mb, cpu_pct, disk_mb, uid, gid, installed, splice.

    A figure that could not be read is None (image ""), with podman's own words in stats_error / image_error:
    an empty value is never a measurement.
    """
    kv = _ad.kv_lines(out)
    disk = kv.get("disk_mb", "")
    mem_mb, cpu_pct, stats_error = _stats(kv.get("stats", ""))
    image, image_error = _image(kv.get("image", ""))
    return {"state": _STATES.get(kv.get("state", ""), "unknown"), "result": kv.get("result", ""),
            "image": image, "image_error": image_error, "mem_mb": mem_mb, "cpu_pct": cpu_pct, "stats_error": stats_error,
            "disk_mb": int(disk) if disk.isdecimal() else None,
            "uid": int(kv["uid"]) if kv.get("uid", "").isdecimal() else None,
            "gid": int(kv["gid"]) if kv.get("gid", "").isdecimal() else None,
            "installed": kv.get("installed") == "1", "splice": kv.get("splice") == "1",
            "cpu_delegated": kv.get("cpu_delegated") == "1",
            "os": kv.get("os", ""), "podman": kv.get("podman", ""),
            "last_backup": int(kv["last_backup"]) if kv.get("last_backup", "").isdecimal() else None}


def runtime_refusal(os_version, podman_version):
    """Why this host can't run websites (an English sentence), or ""."""
    why = _ad.runtime_refusal(os_version, podman_version)
    return why.replace("Add-ons need", "Websites need").replace("on the game's host", "on the website's host")


# ── disk ────────────────────────────────────────────────────────────────────────────────────────
DISK_WARN = 0.8
DISK_REFUSE = 1.0
DISK_STOP = 1.2


def disk_state(used_mb, limit_mb, own_mb=None):
    """'ok', 'warn' (80 %), 'full' (100 %: uploads refused), 'over' (120 %: the site is stopped) or 'unread'.

    `own_mb` is what the site itself wrote (its folder less its backups): only that can be 'over'. A count that could
    not be read (None) is 'unread', never 'ok'.
    """
    if used_mb is None:
        return "unread"
    if not limit_mb:
        return "ok"
    ratio, own = used_mb / float(limit_mb), (used_mb if own_mb is None else own_mb) / float(limit_mb)
    return "over" if own >= DISK_STOP else "full" if ratio >= DISK_REFUSE else "warn" if ratio >= DISK_WARN else "ok"


# ── one-click app recipes ───────────────────────────────────────────────────────────────────────
def recipe_steps(recipe):
    """A one-click app recipe's install steps, each one of the fixed step types the panel implements.

    `recipe` is a catalog recipe, or its name (the signed catalog's entry is used; [] when it has none).
    Raises ValueError for a recipe websites_catalog would refuse. Each step is a copy with its index
    (`n`) and a `name` (type and index) the install job records in Website.install_steps_done.
    """
    from panel.services import websites_catalog as _wc
    if isinstance(recipe, str):
        recipe = _wc.recipe(recipe)
        if recipe is None:
            return []
    bad = _wc.recipe_problems("recipe", recipe)
    if bad:
        raise ValueError("the recipe is refused: %s" % bad[0])
    return [dict(step, n=i, name="%s-%d" % (step["type"], i)) for i, step in enumerate(recipe["steps"])]


def step_sh(account, site, step, values):
    """Bash that runs one install step as the site's account (websites_recipes.step_sh); secrets on stdin."""
    from panel.services import websites_recipes as _wr
    return _wr.step_sh(account, site, step, values)


def undo_sh(account, site, step):
    """Bash that undoes one finished install step (the job runs these in reverse on a failure)."""
    from panel.services import websites_recipes as _wr
    return _wr.undo_sh(account, site, step)
