"""The report's privacy pass: pseudonymise known names, classify IPs, normalise paths (R72, R73).

Sections are written never to print identifying values (see _base.py); this runs
over the finished text anyway, because log lines, installer output and other sections' detail are
free text.

prepare(ctx)              builds the in-memory name map once per report (request greenlet: DB reads).
scrub(ctx, text) -> text  applied by the assembler to the whole report and the summary.
scrub_lines(ctx, lines)   the same for a list of log lines, or None when the pass failed and the
                          lines must be withheld.
scrub_early(ctx, text)    installer output: paths, URL userinfo and _redact BEFORE the pass, so a
                          path run is never eaten as one long token.
map_tailscale(ctx, info)  map the names of the report's one Tailscale reading now (for a section
                          that prints Tailscale's own free text).
footer(ctx) -> [lines]    what was pseudonymised and what was kept, stated truthfully.
findings(ctx)             At-a-glance findings when the pass ran incompletely.

The order inside scrub: the checkout, data dir, virtualenv and home paths are normalised first (so a
traceback frame keeps its module and loses the account), then the syslog host field, then the known
names (longest first, case-insensitive, never inside a longer word), then the generic patterns that
need no names (*.ts.net, login URLs, URL userinfo, IP addresses by class, long ids, SteamIDs,
'@github' logins, SQLAlchemy bound parameters, a chat's or chat user's id, a website's account, the
host of a URL outside _OPEN_HOSTS and any domain on a website or web proxy line), and last
system_ops._redact. The map is never
logged or printed: only the tokens and counts are. The footer counts every replacement, as the
number of distinct values: what was pseudonymised (a token that stands for a value) apart from what
was redacted (a fixed marker that stands for nothing).
"""
import ipaddress
import os
import re
import sys
import threading

from panel.ops import system_ops as _so
from panel.ops.debug_report._base import finding

_MIN_NAME = 3
_MIN_LABEL = 5      # one word of a domain alone; a shorter one is too often an ordinary word
# Names that are words of the report or of the platform. Pseudonymising them would mangle the
# report ("Ubuntu 24.04" -> "[account-1] 24.04") and hide nothing: they identify no one.
_STOP_WORDS = frozenset((
    "root", "admin", "admins", "administrator", "ubuntu", "debian", "user", "users", "panel",
    "server", "servers", "game", "games", "host", "hosts", "local", "localhost", "linuxgsm",
    "linuxgsm-panel", "lgsmpanel", "lgsm", "lgsmpanel-games", "python", "python3", "systemd",
    "sudo", "kernel", "default", "main", "test", "none", "null", "true", "false", "www-data",
    "nobody", "daemon", "steam", "docker", "the", "and", "error", "warning", "info", "debug",
    "status", "online", "offline", "running", "started", "stopped", "update", "updates",
    "backup", "backups", "tailscale", "console", "database", "config", "network", "service",
    "unknown", "system", "journal", "helper", "privileged", "operator", "everyone",
    # generic first labels of a host's FQDN, which is mapped by its first label too: these name no
    # one, and "home" would turn every /home/[user] path into a token
    "www", "mail", "vps", "srv", "node", "box", "web", "app", "api", "home", "data", "dev",
    "prod", "cloud", "gateway", "router", "remote",
    # the report's OWN vocabulary: address classes, marker and token words. The final pass
    # re-scrubs text that already holds "[ip:public]" and "[tag-3]", and a name may match after
    # the '[' or ':' -- so a tag named "Public" turned every "public 2 · tailnet 1" and
    # "[ip:public]" into "[tag-3]". These identify no one. (Not a "never after '['" rule instead:
    # a log's own "[mcserver] started" must still be pseudonymised.)
    "public", "private", "tailnet", "loopback", "link-local", "multicast", "redacted", "email",
    "withheld", "failed", "secret", "account", "domain", "steamid", "ts-name", "tailscale-url",
    "panel-host", "site-domain", "site-title", "ntfy-topic", "ntfy-host", "tailnet-name", "tag",
    "group", "name", "login", "cut", "end", "parameters",
    "site", "sites", "website", "websites", "chat", "site-account",
))
ETC_PASSWD = "/etc/passwd"  # nosec B105 - a file path, not a password
ETC_GROUP = "/etc/group"
# Tailscale's fixed ranges, from their one definition (system_ops._TAILNET_RANGES).
_TAILNET_NETS = tuple(ipaddress.ip_network(n) for n in _so._TAILNET_RANGES)

# A journal line's host field, by position: after the timestamp (journalctl's short or short-iso
# form) and before the "ident[pid]:" tag. The tag is required, so a log line that merely starts
# with a date and a word is not taken for one.
_SYSLOG_HOST_RE = re.compile(
    r"^((?:[A-Z][a-z]{2}[ \t]+\d{1,2}[ \t]+[\d:]{5,8}|\d{4}-\d\d-\d\dT[\d:.]{5,15}"
    r"(?:[+-]\d\d:?\d\d|Z)?)[ \t]+)(\S{1,255})([ \t]+[\w./@-]{1,64}(?:\[\d{1,10}\])?:)", re.M)
_HOME_RE = re.compile(r"(/(?:home|srv|opt|var/home|Users))/(?!\[user\])[^/\s\"':;,)\]]{1,64}")
_VENV_RE = re.compile(r"(?:/[^\s/\"':]{1,255}){0,32}/(?:site|dist)-packages(?=/)")
# URL userinfo, up to the LAST '@' before the path: userinfo can itself hold an unencoded '@'.
# Named, not indexed: scrub_early runs this one rule on its own, before _redact.
_URL_USERINFO = (re.compile(r"\b([A-Za-z][A-Za-z0-9+.-]{0,15}://)[^/\s]{1,256}@"), r"\1[redacted]@",
                 "url")
_GENERIC = (
    (re.compile(r"\[parameters: [^\n]*"), "[parameters: withheld]", "sql-params"),
    _URL_USERINFO,
    (re.compile(r"(?:https?://)?login\.tailscale\.com[^\s)\"'>\]]*"), "[tailscale-url]", "url"),
    (re.compile(r"(?<![\w.-])[\w-]{1,63}(?:\.[\w-]{1,63}){0,8}\.ts\.net\b"), "[ts-name]", "ts-name"),
    (re.compile(r"(?<![\w.-])[\w.-]{1,64}@github\b"), "[login]", "login"),
    (re.compile(r"STEAM_[0-5]:[01]:\d{1,12}|\[U:1:\d{1,12}\]"), "[steamid]", "steamid"),
    # A chat's or a chat user's id: Telegram's have 5 to 13 digits, too few for _LONG_ID_RE.
    (re.compile(r"(?i)\b(chat(?:[_ ]id)?|telegram(?:[_ ]user)?|from user)([ =:#]{1,3})-?\d{5,}\b"), r"\1\2[id]", "id"),
    # A website's account is 'ws' and its row's id: one of a site deleted since is in no table.
    (re.compile(r"(?<![A-Za-z0-9])ws\d{1,9}(?![A-Za-z0-9])"), "[site-account]", "site-account"),
)
# Hosts a URL in the log may name: the services the panel, LinuxGSM and the hosts' package managers use.
# They say which download failed, and name no one. The host of any other URL is somebody's.
_OPEN_HOSTS = (
    "github.com", "githubusercontent.com", "ghcr.io", "linuxgsm.com", "linuxgsm.sh", "telegram.org", "t.me",
    "discord.com", "discord.gg", "discordapp.com", "ntfy.sh", "tailscale.com", "tailscale.io", "pypi.org",
    "pythonhosted.org", "python.org", "nodejs.org", "npmjs.org", "npmjs.com", "ubuntu.com", "debian.org",
    "launchpad.net", "launchpadcontent.net", "nodesource.com", "docker.io", "docker.com", "quay.io",
    "letsencrypt.org", "zerossl.com", "cloudflare.com", "mariadb.org", "mysql.com", "php.net", "wordpress.org",
    "phpbb.com", "composer.org", "packagist.org", "golang.org", "caddyserver.com", "steampowered.com",
    "steamcontent.com", "steamcommunity.com", "steamstatic.com", "mojang.com", "minecraft.net", "papermc.io",
    "modrinth.com", "maxmind.com", "mozilla.com", "mozilla.org", "googleapis.com", "windows.com", "apple.com",
    "owasp.org",
)
# Words of a domain that name no one: the services' own ('github' of site.github.io) and common host names.
_HOST_WORDS = frozenset(word for host in _OPEN_HOSTS for word in host.split(".")) | frozenset((
    "alert", "alerts", "assets", "cache", "files", "forum", "images", "media", "portal", "proxy", "secure", "static",
    "stats", "store", "support", "video"))
_DOMAIN_RX = r"(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.){1,8}(?:xn--[A-Za-z0-9-]{1,59}|[A-Za-z]{2,63})(?!\.?[\w-])"
_UNDER_DOMAIN_RE = re.compile(r"(?<![\w.-])(?:[A-Za-z0-9_-]{1,63}\.){1,8}(?=\[(?:other-)?domain-\d+\])")
# What stands after "://" is a host whatever its ending (.sh, .md and .py are top-level domains), written
# in any alphabet.
_URL_HOST_RE = re.compile(r"(?<=://)(?:\w(?:[\w-]{0,61}\w)?\.){1,8}(?:xn--[A-Za-z0-9-]{1,59}|[^\W\d_]{2,63})(?!\.?[\w-])")
_BARE_DOMAIN_RE = re.compile(r"(?<![\w./@<>\]-])" + _DOMAIN_RX)
# A line about a website or the web proxy, past its logger's own dotted name: any domain there is a site's.
_SITE_LINE_RE = re.compile(r"(?i)^(.*?\b(?:website|web proxy|page cache|allow list|caddy)s?\b)([^\n]*)", re.M)
# The last part of a file's name, not of a domain's.
_FILE_ENDS = frozenset(("py", "sh", "js", "ts", "mjs", "cjs", "json", "html", "css", "php", "go", "conf", "ini", "yml",
                        "yaml", "toml", "log", "txt", "md", "service", "timer", "socket", "container", "gz", "tar",
                        "zip", "sql", "db", "lock", "pem", "key", "crt", "env", "ph", "caddyfile"))
_IPV4_RE = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d])")
# Not preceded by a hex digit, ':' or '.', so a match starts at the first character an address can
# start at, even when a word is glued to it ('src2a01:...'); up to 45 characters, so a full-form
# address with a ':port' after it is one candidate. _ip_sub validates every candidate, and trims a
# trailing ':' or ':port' and a glued prefix before it gives up.
_IPV6_RE = re.compile(r"(?<![0-9A-Fa-f:.%])[0-9A-Fa-f:]{2,45}(?:(?<=:)\d{1,3}(?:\.\d{1,3}){3})?"
                      r"(?:%[\w.-]{1,32})?")
# An address carried inside a provider's reverse-DNS name, dotted (static.9.9.9.9.clients...,
# often reversed) or dashed (ec2-9-9-9-9..., ip-51-38-12-34...): four octets between hostname
# labels. Each octet is checked to be 0-255 before it is replaced.
_IP_DOTTED_NAME_RE = re.compile(r"(?<=[A-Za-z]\.)()(\d{1,3}(?:\.\d{1,3}){3})(?=\.[A-Za-z])")
_IP_DASHED_NAME_RE = re.compile(r"\b([A-Za-z][A-Za-z0-9]{0,15}-)(\d{1,3}(?:-\d{1,3}){3})"
                                r"(?=\.[A-Za-z]|[^\w-]|\Z)")
_LONG_ID_RE = re.compile(r"(?<!\d)\d{15,}(?!\d)")
# An account written before an address or a host name the pass has already replaced: 'name@<IPv4>'
# is 'name@[ip:tailnet]' by the time _redact's email rule runs, and 'name@<known host>' is
# 'name@[host-1]', so neither is email-shaped any more and the account printed (tailscaled's
# '…->alice@100.64.0.10:22'). The account is pseudonymised like any other: an [account-N] token.
# Shaped as an account name (a letter or '_' first, as useradd requires), and never a fragment
# glued to a token ('[account-1].smith@'): a year or a fragment taken for one is replaced in every
# later mention ('2026@10.0.0.1' made every date read '[account-1]-10-03').
_ACCOUNT_AT_RE = re.compile(r"(?<![\w.+\]-])([A-Za-z_][\w.+-]{0,63})@(?=\[\[?(?:ip:[a-z-]{1,16}|"
                            r"host-\d{1,9}|panel-host|ts-name|tailnet-name-\d{1,9})\])")
# An address the name pass made unreadable to _redact's email rule: its local part, or its domain's
# first label, is a token ('[account-1]@corp.example', 'root@[host-1].corp.example'). Groups: the
# local part, the domain, the domain's first label.
_PSEUDONYM_RX = r"\[[a-z][a-z0-9-]{0,40}\]"
_TOKEN_EMAIL_RE = re.compile(r"(%s|(?<![\w.+-])[\w.+-]{1,64})@((%s|[\w-]{1,63})\.[\w.-]{1,253})"
                             % (_PSEUDONYM_RX, _PSEUDONYM_RX))
_WITHHELD = "_(withheld: pseudonymisation unavailable)_"


class _State(object):
    """One report's name map, what it replaced (for the footer), and what failed."""

    def __init__(self):
        """Start empty: no names, nothing replaced, nothing failed."""
        self.names = {}            # lowercased name -> token
        self.kinds = {}            # lowercased name -> kind, for the footer's counts
        self.counters = {}         # kind -> next sequential number (for names with no DB id)
        self.stats = {}            # kind -> set of what was replaced (never printed)
        self.source_errors = []    # (source, fixed reason or exception class)
        self.pattern_error = None  # exception class when the generic pass itself failed
        self.cred_key_missing = False
        self.ts_done = False
        self.ts_suffix = ""        # the tailnet's own MagicDNS suffix when it is not ts.net
        self.lock = threading.Lock()

    def add(self, name, kind, ident=None):
        """Map `name` to a typed token; ident is a DB id when the name belongs to a row.

        Keyed by _name_key (folded case, single spaces). A name whose full case folding differs
        ('Straße' -> 'strasse') is mapped under that spelling too, to the same token.
        """
        if not isinstance(name, str):
            return
        key = _name_key(name)
        with self.lock:
            if not _usable_name(key) or key in self.names:
                return
            if ident is None:
                ident = self.counters.get(kind, 0) + 1
                self.counters[kind] = ident
            token = "[%s-%s]" % (kind, ident) if ident != "" else "[%s]" % kind
            for variant in (key, _name_key(name.casefold())):
                if variant not in self.names and _usable_name(variant):
                    self.names[variant], self.kinds[variant] = token, kind

    def snapshot(self):
        """A copy of the map, safe to iterate while another thread adds a name."""
        with self.lock:
            return dict(self.names), dict(self.kinds)

    def hit(self, kind, value):
        """Record that `value` of `kind` was replaced."""
        self.stats.setdefault(kind, set()).add(value)


def _fold(text):
    """`text` lower-cased one character for one.

    A match found in it is then at the same offset in `text` ('İ'.lower() is two characters; its
    first is the simple lower case 'i').
    """
    low = text.lower()
    return low if len(low) == len(text) else "".join(ch.lower()[:1] or ch for ch in text)


def _name_key(name):
    """A name as the map keys it: folded, its whitespace runs single spaces."""
    return " ".join(_fold(name).split())


def _usable_name(key):
    """Whether a lowercased name is long enough, not a common word, and not an address."""
    if len(key) < _MIN_NAME or key in _STOP_WORDS or "\n" in key:
        return False
    try:
        ipaddress.ip_address(key)
        return False                       # the IP rule classifies addresses
    except ValueError:
        return True


# ── the name map ────────────────────────────────────────────────────────────────────────────────
def prepare(ctx):
    """The report's privacy state, built once (DB, OS and config names). Never raises."""
    try:
        return ctx.memo("privacy", lambda: _build(ctx))
    except Exception as exc:  # noqa: BLE001 - an empty map, said in the footer and At a glance
        name = type(exc).__name__
        return ctx.memo("privacy_fallback", lambda: _failed_state(name))


def _failed_state(name):
    st = _State()
    st.source_errors.append(("the name map", name))
    return st


def _build(ctx):
    st = _State()
    for source, fn in (("database names", _names_db), ("OS names", _names_os),
                       ("config names", _names_config)):
        try:
            fn(ctx, st)
        except Exception as exc:  # noqa: BLE001 - one source missing is said, never fatal
            st.source_errors.append((source, type(exc).__name__))
    return st


class NoAppContext(LookupError):
    """There is no Flask app to read the database through (a CLI or test caller)."""


def _in_app(ctx, fn):
    """fn() inside an app context: the current one, else ctx.app's; raises without either."""
    from flask import has_app_context
    if has_app_context():
        return fn()
    if ctx.app is None:
        raise NoAppContext("no app")
    with ctx.app.app_context():
        return fn()


def _names_db(ctx, st):
    from panel.core import config as cfgmod
    # _key_missing, not .exists(): an EMPTY cred_key is missing to _cred_keyring too, and a decrypt
    # past this gate would write a new key on the install being diagnosed.
    st.cred_key_missing = cfgmod._key_missing(cfgmod.CRED_KEY_FILE)
    _in_app(ctx, lambda: _read_db_names(st))
    if st.cred_key_missing:
        st.source_errors.append(("host addresses and accounts", "cred_key missing"))


def _read_db_names(st):
    from panel.db.models import Group, ServerTag, User, db
    _read_host_names(st)
    _read_server_names(st)
    for model, col, kind in ((User, User.username, "user"), (ServerTag, ServerTag.name, "tag"),
                             (Group, Group.name, "group"), (User, User.display_name, "user")):
        for ident, name in db.session.query(model.id, col):
            st.add(name, kind, ident)
    _read_site_names(st)
    if not st.cred_key_missing:         # the column is encrypted: see _read_host_names
        for (chat,) in db.session.query(User.telegram_chat).filter(User.telegram_chat != ""):
            st.add(str(chat or ""), "id")
            st.add(str(chat or "").lstrip("-"), "id")


def _read_site_names(st):
    """Hosted websites: each one's name, account and domains, and the other hosts their settings name.

    The DNS records the panel made are read too, the removed ones with them: a domain taken off a site is
    still in older log lines.
    """
    from urllib.parse import urlsplit
    from panel.db.models import Website, WebsiteDomain, WebsiteProxy, db
    from panel.db.website_models import WebsiteDnsRecord
    for sid, name, account in db.session.query(Website.id, Website.name, Website.account):
        st.add(name, "site", sid)
        st.add(account, "site-account", sid)
    for did, domain in db.session.query(WebsiteDomain.id, WebsiteDomain.domain):
        _add_domain(st, domain, did)
    for row in db.session.query(WebsiteDnsRecord.domain, WebsiteDnsRecord.zone_name, WebsiteDnsRecord.name):
        for value in row:
            _add_domain(st, value)
    for (url,) in db.session.query(WebsiteProxy.allow_url).filter(WebsiteProxy.allow_url != ""):
        try:
            _add_domain(st, urlsplit(str(url)).hostname)
        except ValueError:
            continue                    # not a URL: the generic rules still apply


def _add_domain(st, domain, ident=None):
    """Map a domain (`ident`: its WebsiteDomain row), each parent of it, and each of its words that may be a name.

    A log names 'example.org' for a site on shop.example.org, and a project or a folder is often called
    by one word of the domain alone. The first token found stands for all of them.
    """
    domain = str(domain or "").strip().strip(".").lower()
    labels = domain.split(".")
    if len(labels) < 2:
        return
    kind = "other-domain" if ident is None else "domain"
    st.add(domain, kind, ident)
    for i in range(1, len(labels) - 1):
        st.add(".".join(labels[i:]), kind, ident)
    for word in labels[:-1]:
        if len(word) >= _MIN_LABEL and word not in _HOST_WORDS:
            st.add(word, kind, ident)


def _read_host_names(st):
    from panel.db.models import RemoteServer, db
    if st.cred_key_missing:
        # Reading the encrypted columns would call decrypt_secret, which CREATES a new cred_key
        # when it is missing. Only the plain name column is read; the generic rules still apply.
        for rid, name in db.session.query(RemoteServer.id, RemoteServer.name):
            st.add(name, "host", rid)
        return
    for row in db.session.query(RemoteServer.id, RemoteServer.name, RemoteServer.host,
                                RemoteServer.public_ip, RemoteServer.username,
                                RemoteServer.linuxgsm_user):
        for value in row[1:4]:
            st.add(value, "host", row[0])
            st.add(_first_label(value), "host", row[0])
        for value in row[4:]:
            st.add(value, "account")


def _first_label(value):
    """A host name's first label ('zephyr' of 'zephyr.example.org'); '' for an address.

    Also '' for a name with no dot. Logs often print a host by its short name.
    """
    value = str(value or "").strip()
    if "." not in value:
        return ""
    try:
        ipaddress.ip_address(value)
        return ""
    except ValueError:
        label = value.split(".", 1)[0]
        return "" if label.isdecimal() else label


def _read_server_names(st):
    """Game-server names; a short name that is LinuxGSM's own ('<game>server') is vocabulary."""
    from panel.db.models import GameServer, db
    for sid, name, short, gtype in db.session.query(GameServer.id, GameServer.name,
                                                     GameServer.short_name, GameServer.game_type):
        common = {(gtype or "").lower(), (gtype or "").lower() + "server"}
        for value in (name, short):
            if (value or "").strip().lower() not in common:
                st.add(value, "server", sid)


def _names_os(_ctx, st):
    import socket
    host = socket.gethostname() or ""
    for value in (host, _first_label(host)):
        st.add(value, "panel-host", "")
    for value in _etc_hosts_names(host):
        st.add(value, "panel-host", "")
    for value in _os_accounts():
        st.add(value, "account")


def _etc_hosts_names(host):
    """The other names /etc/hosts gives this machine (on a line naming it, or on 127.0.1.1)."""
    out = []
    try:
        with open("/etc/hosts", encoding="utf-8", errors="replace") as f:
            lines = f.read(65536).splitlines()
    except OSError:
        return out
    for line in lines:
        parts = line.split("#", 1)[0].split()
        if len(parts) > 1 and (parts[0] == "127.0.1.1" or host in parts[1:]):
            out.extend(parts[1:])
    return out


def _os_accounts():
    """The panel's own account, every login account (uid 1000+), and the game-account group.

    Parsed from /etc/passwd and /etc/group, never pwd.getpwall()/grp.getgrnam(): those are NSS
    calls that can fall through to LDAP/SSSD, native calls that block the eventlet hub, and this
    runs in the request greenlet. Only getpwuid(own uid) is asked of NSS.
    """
    import pwd
    names = [pwd.getpwuid(os.getuid()).pw_name]
    for parts in _etc_rows(ETC_PASSWD):
        if len(parts) > 2 and parts[2].isdecimal() and 1000 <= int(parts[2]) < 65534:
            names.append(parts[0])
    for parts in _etc_rows(ETC_GROUP):
        if len(parts) > 3 and parts[0] == "lgsmpanel-games":
            names += [m for m in parts[3].split(",") if m]
    return names


def _etc_rows(path):
    """The ':'-split rows of a local account file; [] when it cannot be read."""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return [line.rstrip("\n").split(":") for line in fh.read(4 * 1024 * 1024).splitlines()
                    if line and not line.startswith("#")]
    except OSError:
        return []


def _names_config(_ctx, st):
    from panel.core import config as cfgmod
    cfg = cfgmod.load_config()
    if cfgmod.is_unreadable(cfg):
        raise ValueError("config.json unreadable")
    if (cfg.get("site_title") or "") != cfgmod.DEFAULT_CONFIG.get("site_title"):
        st.add(cfg.get("site_title"), "site-title", "")
    st.add(cfg.get("site_domain"), "site-domain", "")
    _names_origins(st, cfg)
    _names_notifications(st, cfg.get("notifications") or {})


def _names_origins(st, cfg):
    """Map the host names an operator configured for the panel to be reached by.

    A reverse proxy's domain in socketio_cors_origins, a bind_host given as a name: engineio logs
    a refused origin verbatim at ERROR, and the panel logs its bind at start.
    """
    from urllib.parse import urlsplit
    origins = cfg.get("socketio_cors_origins")
    origins = [origins] if isinstance(origins, str) else list(origins or [])
    names = []
    for origin in origins:
        try:
            names.append(urlsplit(str(origin)).hostname or "")
        except ValueError:
            continue                        # not a URL: the generic rules still apply
    names.append(str(cfg.get("bind_host") or ""))
    for name in names:
        st.add(name, "site-domain", "")
        st.add(_first_label(name), "site-domain", "")


def _ids(value):
    """A list of ids from a config value that is a list, or a comma/space separated string."""
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value]
    return [v for v in re.split(r"[\s,]+", str(value or "")) if v]


def _names_bot(st, conf, key):
    if not isinstance(conf, dict):
        return
    for value in [conf.get(key)] + _ids(conf.get("command_users")):
        st.add(str(value or ""), "id")
        # a group's chat id is negative; logs and API errors often print it without the sign
        st.add(str(value or "").strip().lstrip("-"), "id")
    for field in ("token", "bot_token", "webhook"):
        for form in _dbr_secret_forms(conf.get(field)):
            st.add(form, "secret", "")
            if field == "webhook":
                st.add(_dbr_webhook_token(form), "secret", "")


def _dbr_secret_forms(value):
    """A configured secret as config.json holds it, and its plaintext when that is ciphertext.

    notifications.py stores every token and webhook encrypted ("enc:v1:...") and load_config does
    not decrypt, so mapping only the stored form never matched the secret a log line carries. The
    plaintext is read only while cred_key exists: decrypt_secret CREATES a missing key (as
    _read_host_names says), and a report must never write one.
    """
    from panel.core import config as cfgmod
    raw = str(value or "")
    forms = [raw]
    if cfgmod.is_encrypted(raw) and not cfgmod._key_missing(cfgmod.CRED_KEY_FILE):
        forms.append(cfgmod.decrypt_secret(raw))
    return forms


def _dbr_webhook_token(url):
    """The token segment of a webhook URL (its last path segment), which can be logged alone."""
    from urllib.parse import urlsplit
    try:
        return urlsplit(url).path.rstrip("/").rsplit("/", 1)[-1]
    except ValueError:
        return ""


def _names_ntfy(st, ntfy):
    from urllib.parse import urlsplit
    if not isinstance(ntfy, dict):
        return
    st.add(str(ntfy.get("topic") or ""), "ntfy-topic", "")
    for form in _dbr_secret_forms(ntfy.get("token")):
        st.add(form, "secret", "")
    try:
        st.add(urlsplit(str(ntfy.get("server") or "")).hostname or "", "ntfy-host", "")
    except ValueError:
        pass                            # not a URL: the generic rules still apply


def _names_notifications(st, notif):
    if not isinstance(notif, dict):
        return
    _names_bot(st, notif.get("telegram"), "chat_id")
    _names_bot(st, notif.get("discord"), "channel_id")
    _names_ntfy(st, notif.get("ntfy"))


# Keys of tailscale data whose string values name a node, a person or the tailnet.
_TS_KEYS = re.compile(r"(?i)name|host|dns|login|display|tailnet|suffix|user|domain|node|peer|owner")
# Keys mapped by their whole value only. A node's first label is its name, but a self-hosted control
# server's is usually a word ("login", "vpn", "headscale") that would be replaced report-wide.
_TS_WHOLE_KEYS = frozenset(("control_host",))


def _names_tailscale(info, st, key="", depth=0):
    """Walk _src_tailscale.info()'s dict and map every identity-looking string in it."""
    if depth > 6:
        return
    if isinstance(info, dict):
        for k, v in list(info.items())[:2000]:
            _names_tailscale(v, st, str(k), depth + 1)
    elif isinstance(info, (list, tuple)):
        for v in list(info)[:2000]:
            _names_tailscale(v, st, key, depth + 1)
    elif isinstance(info, str) and _TS_KEYS.search(key):
        _names_tailscale_value(info, st, key)


def _names_tailscale_value(info, st, key):
    """Map one identity-looking string of the tailscale data, and the parts of it that print alone."""
    value = info.strip().rstrip(".")
    st.add(value, "tailnet-name")
    low = value.lower()
    if key == "magic_dns_suffix" and "." in value and not (low == "ts.net" or low.endswith(".ts.net")):
        st.ts_suffix = value.lower()
    if key in _TS_WHOLE_KEYS:
        return
    # A name of several words ("Jane Q Doe", a DisplayName) is mapped by its leading words too:
    # errors._cell and logs._quote cut free text at a word boundary BEFORE this map exists, and
    # a cut between two of its words left "Jane …", which the whole phrase cannot match.
    # Longest-first matching still maps the whole name as itself wherever it is whole.
    words = value.split()
    for i in range(1, min(len(words), 8)):
        st.add(" ".join(words[:i]), "tailnet-name")
    st.add(value.split(".")[0], "tailnet-name")
    if "@" in value:                    # a login's handle prints on its own too
        st.add(value.split("@", 1)[0], "tailnet-name")


def _tailscale_names(ctx, st, wait):
    """Add Tailscale's names, from the report's one read when a section already made it.

    The read is never forced here: when no section has made it, it runs in a thread waited on for
    at most `wait` seconds, so a cold Tailscale cache cannot hold the report past its budget.
    """
    with st.lock:
        if st.ts_done:
            return
        st.ts_done = True
    from panel.ops.debug_report import _src_tailscale
    box, done = {}, threading.Event()

    def _read():
        # shared_read, not shared_info: info() answers None both for "not installed" and for a
        # status that could not be read, and only the second leaves names unmapped.
        try:
            state, val = _src_tailscale.shared_read(ctx, wait=wait)
            if state == "error":
                box["error"] = str(val)
            elif state == "ok":
                box["info"] = val
        except Exception as exc:  # noqa: BLE001 - reported as a source error below
            box["error"] = type(exc).__name__
        finally:
            done.set()

    threading.Thread(target=_read, name="debug-report-tailscale-names", daemon=True).start()
    if not done.wait(max(0.1, wait)):
        st.source_errors.append(("tailscale names", "timed out"))
    elif "error" in box:
        st.source_errors.append(("tailscale names", box["error"]))
    elif box.get("info") is not None:
        _names_tailscale(box["info"], st)


# ── the pass ────────────────────────────────────────────────────────────────────────────────────
def _paths(text, st):
    """The data dir, the virtualenv, the checkout and home directories as fixed placeholders."""
    from panel.core import config as cfgmod
    text = _replace_dir(text, str(cfgmod.DATA_DIR), "<data>")
    if "-packages/" in text:
        text = _VENV_RE.sub("<venv>", text)
    if sys.prefix != sys.base_prefix:      # a virtualenv's own root (bin/python and the like)
        text = _replace_dir(text, sys.prefix, "<venv>")
    text = _replace_dir(text, _so.PANEL_DIR, "<panel>")
    # gamedig's tree, before the directory it sits in: 'gamedig/current/node_modules' is itself
    # exactly 28 characters, one "long token" even after <panel-lib>.
    text = _replace_dir(text, _gamedig_dir(), "<gamedig>")
    # The root-owned pieces' directory (the helper and root's copies of the installer): fixed by
    # install.sh, so naming it identifies nothing, and left alone its 42-character helper path is
    # one "long token" to _redact -- every sudo line read 'COMMAND=/[redacted] <verb>'.
    text = _replace_dir(text, _priv_lib_dir(), "<panel-lib>")

    def _home(m):
        st.hit("home", m.group(0))
        return m.group(1) + "/[user]"
    return _HOME_RE.sub(_home, text)


def _priv_lib_dir():
    """The directory install.sh places the root-owned helper in (privileged.HELPER_PATH's)."""
    from panel.security import privileged as _priv
    return os.path.dirname(_priv.HELPER_PATH)


def _gamedig_dir():
    """Where install.sh installs gamedig (privileged.GAMEDIG_DIR, held equal to install.sh's)."""
    from panel.security import privileged as _priv
    return _priv.GAMEDIG_DIR


def _replace_dir(text, path, token):
    """`text` with `path` (as given and as resolved) replaced by `token`, longest first."""
    for variant in sorted({path, os.path.realpath(path)}, key=len, reverse=True):
        if len(variant) > 1:
            text = text.replace(variant, token)
    return text


def _syslog_hosts(text, st):
    """The journal's host field rewritten by position.

    The name is also MAPPED, so the same name later in the message ('unable to resolve host <old
    name>') is caught by the known-name pass: an old hostname is in no other source.
    """
    def _host(m):
        if m.group(2).startswith("["):
            return m.group(0)
        st.hit("panel-host", m.group(2).lower())
        st.add(m.group(2), "panel-host", "")
        return m.group(1) + "[panel-host]" + m.group(3)
    return _SYSLOG_HOST_RE.sub(_host, text)


def _is_heading(line):
    """Whether `line` is one of the assembler's own headings (fixed text).

    Those are never pseudonymised, and are kept when bodies are withheld. Any other line starting
    with '#' is content, a log line.
    """
    if not line.startswith(("## ", "### ")):
        return False
    from panel.ops.debug_report import SECTIONS
    rest = line.split(" ", 1)[1]
    titles = [sec[1] for sec in SECTIONS] + list(_OWN_HEADINGS)
    return any(rest == t or rest.startswith((t + " _(", t + ": ", t + " (")) for t in titles)


_OWN_HEADINGS = ("LinuxGSM Panel debug report", "At a glance", "Verdicts", "All findings",
                 "Privacy")


def _name_rx(key):
    """The pattern for one map key: its words with any run of whitespace between them."""
    return r"\s+".join(map(re.escape, key.split(" ")))


def _known_names(text, st, only=None):
    """Every known name in `text` replaced by its token. Headings are fixed text and skipped.

    Matched over each run of non-heading lines, so a name split across a line break is still
    one match; the token keeps the line breaks it replaced, so the line count never changes.
    `only`, a set of tokens, limits it to the names those tokens stand for.
    """
    names, kinds = st.snapshot()
    low = _fold(text)
    present = [n for n in names if (only is None or names[n] in only)
               and n.split(" ", 1)[0] in low]
    if not present:
        return text
    present.sort(key=len, reverse=True)
    rx = re.compile(r"(?<![A-Za-z0-9])(?:%s)(?![A-Za-z0-9])" % "|".join(map(_name_rx, present)),
                    re.I)

    def _sub(m):
        key = _name_key(m.group(0))
        st.hit(kinds.get(key, "name"), key)
        return names.get(key, "[name]") + "\n" * m.group(0).count("\n")

    out, run = [], []
    for line in text.split("\n"):
        if _is_heading(line):
            if run:
                out.append(rx.sub(_sub, "\n".join(run)))
                run = []
            out.append(line)
        else:
            run.append(line)
    if run:
        out.append(rx.sub(_sub, "\n".join(run)))
    return "\n".join(out)


def _ip_class(ip):
    """The class an address prints as, or None for one kept as it is (loopback, unspecified)."""
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_loopback or ip.is_unspecified:
        return None
    if any(ip.version == n.version and ip in n for n in _TAILNET_NETS):
        return "tailnet"
    for attr, cls in (("is_link_local", "link-local"), ("is_private", "private"),
                      ("is_multicast", "multicast")):
        if getattr(ip, attr):
            return cls
    return "public"


def _v4(raw):
    """An IPv4 address written with zero-padded octets ('009.009.009.009'), or None."""
    parts = raw.split(".")
    if len(parts) != 4 or not all(p.isdecimal() and int(p) <= 255 for p in parts):
        return None
    return ipaddress.ip_address(".".join(str(int(p)) for p in parts))


def _ip_candidates(raw):
    """(prefix, address, suffix) readings of a candidate, most literal first."""
    yield "", raw, ""
    yield "", raw.split("%", 1)[0], ""               # its zone (an interface name) dropped
    if ":" not in raw:
        return
    stripped = raw.rstrip(":")
    if stripped != raw:                              # 'addr: message'
        yield "", stripped, raw[len(stripped):]
    port = re.match(r"(.+):(\d{1,5})\Z", stripped)
    if port:                                         # a full-form address and its ':port'
        yield "", port.group(1), raw[len(port.group(1)):]
    if stripped.count(":") >= 3:                     # a word glued in front of it ('src2a01:...')
        for cut in range(1, 5):
            yield raw[:cut], stripped[cut:], raw[len(stripped):]


def _ip_parse(raw):
    """(prefix, ipaddress object, suffix) for the first reading that is an address, or None."""
    for prefix, addr, suffix in _ip_candidates(raw):
        try:
            return prefix, ipaddress.ip_address(addr), suffix
        except ValueError:
            ip = _v4(addr) if "." in addr and ":" not in addr else None
            if ip is not None:
                return prefix, ip, suffix
    return None


def _v6_skip(m):
    """Whether an IPv6 candidate is not one to read.

    A word glued to fewer than three colons ('Type::bad'), or the '::ffff:' left in front of an
    IPv4 address already replaced.
    """
    text, start, end = m.string, m.start(), m.end()
    glued = start > 0 and (text[start - 1].isalnum() or text[start - 1] == "_")
    return (glued and m.group(0).count(":") < 3) or text[end:end + 1] == "["


def _ip_sub(st):
    def _sub(m):
        raw = m.group(0)
        if ":" in raw and _v6_skip(m):
            return raw
        got = _ip_parse(raw)
        if got is None:
            return raw
        prefix, ip, suffix = got
        cls = _ip_class(ip)
        if cls is None:
            return raw
        st.hit("ip:" + cls, str(ip))
        return "%s[ip:%s]%s" % (prefix, cls, suffix)
    return _sub


def _ip_in_name(st):
    def _sub(m):
        octets = re.split(r"[.-]", m.group(2))
        if not all(int(o) <= 255 for o in octets):
            return m.group(0)
        st.hit("ip:in-hostname", ".".join(octets))
        return m.group(1) + "[ip:in-hostname]"
    return _sub


def _count_generic(rx, repl, kind, text, st):
    """Record each match of a generic rule that the rule changes.

    Not one it leaves as it is: the summary and the report are each scrubbed, and installer lines
    are scrubbed twice (scrub_early), so an earlier pass's own 'https://[redacted]@' or
    '[parameters: withheld]' is seen again and is not a second value.
    """
    if rx.search(text):
        for m in rx.finditer(text):
            if m.expand(repl) != m.group(0):
                st.hit(kind, m.group(0).lower())


def _account_at(st, found):
    """re.sub's callback for _ACCOUNT_AT_RE: the account as its token, mapped as an OS account.

    A name the report keeps everywhere (root, ubuntu, a word under _MIN_NAME characters) is kept
    here too. Any other is added to the map, so it is the same token wherever else it appears, and
    its token is put in `found` for scrub to replace this text's other mentions of it.
    """
    def _sub(m):
        key = _name_key(m.group(1))
        if not _usable_name(key):
            return m.group(0)
        st.add(m.group(1), "account")
        token = st.snapshot()[0].get(key)
        if token is None:
            return m.group(0)
        st.hit("account", key)
        found.add(token)
        return token + "@"
    return _sub


def _site_domains(text, st):
    """The host of every URL outside _OPEN_HOSTS, and every domain on a website's line, as [domain]."""
    def _host(m):
        host = m.group(0).lower()
        if any(host == h or host.endswith("." + h) for h in _OPEN_HOSTS):
            return m.group(0)
        st.hit("domain-shape", host)
        return "[domain]"

    def _bare(m):
        return m.group(0) if m.group(0).lower().rsplit(".", 1)[-1] in _FILE_ENDS else _host(m)
    if "://" in text:
        text = _URL_HOST_RE.sub(_host, text)
    return _SITE_LINE_RE.sub(lambda m: m.group(1) + _BARE_DOMAIN_RE.sub(_bare, m.group(2)), text)


def _generic(text, st, found=None):
    for rx, repl, kind in _GENERIC:
        _count_generic(rx, repl, kind, text, st)
        text = rx.sub(repl, text)
    text = _site_domains(text, st)
    sub = _ip_sub(st)
    for rx in (_IP_DOTTED_NAME_RE, _IP_DASHED_NAME_RE):
        text = rx.sub(_ip_in_name(st), text)
    text = _IPV4_RE.sub(sub, text)
    if ":" in text:
        text = _IPV6_RE.sub(lambda m: sub(m) if m.group(0).count(":") >= 2 else m.group(0), text)
    if "@" in text:
        text = _ACCOUNT_AT_RE.sub(_account_at(st, set() if found is None else found), text)

    def _long(m):
        st.hit("id", m.group(0))
        return "[id]"
    return _LONG_ID_RE.sub(_long, text)


def scrub(ctx, text):
    """`text` pseudonymised; when the pattern pass itself fails, every body is withheld."""
    st = prepare(ctx)
    if st.pattern_error:
        # Failed on an earlier piece: withheld here too, as scrub_lines and scrub_text already do.
        # The final pass over the whole report ran again and could succeed, so the bodies of the
        # sections scrubbed before the failure printed under a footer saying every body was
        # withheld; what the reader is told is now what was done.
        return _withhold(text)
    try:
        text = _paths(text, st)
        text = _syslog_hosts(text, st)
    except Exception as exc:  # noqa: BLE001 - nothing pattern-only is printed after this
        st.pattern_error = type(exc).__name__
        return _withhold(text)
    try:
        text = _r16b_named_tokens(_r40_tailnet_names(text, st), st)
    except Exception as exc:  # noqa: BLE001 - withhold rather than print a token in fragments
        st.pattern_error = type(exc).__name__
        return _withhold(text)
    text = _names_pass(text, st)
    found = set()
    try:
        text = _redact(_generic(text, st, found), st)
    except Exception as exc:  # noqa: BLE001 - withhold rather than print pattern-free text
        st.pattern_error = type(exc).__name__
        return _withhold(text)
    if found:
        # An account _generic mapped from 'name@<address>' after the name pass above: its other
        # mentions in this text, before or after, are its token too, not the name. After _redact,
        # so an address or a long token holding the name is still redacted whole.
        text = _names_pass(text, st, only=found)
    return text


def _r40_tailnet_names(text, st):
    """Every name under the tailnet's own MagicDNS suffix as [ts-name], as *.ts.net is (_GENERIC).

    A self-hosted control server (Headscale) names nodes under its own base domain, which no fixed
    rule knows. Run before the names pass: that pass maps the suffix alone to a token, and a node's
    own label was left printed in front of it ("peer1.[tailnet-name-2]").
    """
    suffix = st.ts_suffix
    if not suffix or suffix not in text.lower():
        return text
    rx = re.compile(r"(?<![\w.-])[\w-]{1,63}(?:\.[\w-]{1,63}){0,8}\.%s(?![\w-])" % re.escape(suffix), re.I)

    def _sub(m):
        st.hit("ts-name", m.group(0))
        return "[ts-name]"
    return rx.sub(_sub, text)


def _r16b_named_tokens(text, st):
    """`text` with every long token that holds a known name redacted whole, before the names run.

    The names run before _redact, and a name is matched between any non-alphanumerics, so a
    28+-character secret with a known name inside it between '-', '_', '/' or '+' became
    fragments around the name's token, each under the long-token rule's 28 — and printed. The
    same token holding no known name was redacted whole; now this one is too. A traceback frame
    path the long-token rule keeps (_so._SAFE_FRAME_PATH_RE) is kept here as well.

    A name holding a character the token alphabet lacks ('alice.smith', a dotted server or host
    name) was never INSIDE a token: the '.' ends one. So `S-alice.smith-S` left both halves as
    tokens of their own, printed beside the name's token. Each present name is therefore masked
    with token characters of the same length (so every offset still holds), the tokens are found
    in that, and a token holding a masked name is redacted whole in the text (review 1012b).
    """
    rx = _r17b_present_names(text, st)
    spans = [m.span() for m in rx.finditer(text)] if rx is not None else []
    if not spans:
        return text
    masked = rx.sub(lambda m: "a" * len(m.group(0)), text)
    safe = [m.span(2) for m in _so._FRAME_RE.finditer(text)
            if _so._SAFE_FRAME_PATH_RE.match(m.group(2))]
    out, at = [], 0
    for a, b in (m.span() for m in _so._LONG_TOKEN_RE.finditer(masked)):
        if _r17b_holds_name(a, b, spans, safe) and not _r18b_name_led(a, b, spans, text):
            st.hit("redact:token", text[a:b])
            out += [text[at:a], "[redacted]"]
            at = b
    return "".join(out + [text[at:]])


def _r17b_present_names(text, st):
    """A regex of the known names present in `text` (longest first), or None when there are none."""
    low = _fold(text)
    present = sorted((n for n in st.snapshot()[0] if " " not in n and n in low), key=len, reverse=True)
    if not present:
        return None
    return re.compile(r"(?<![A-Za-z0-9])(?:%s)(?![A-Za-z0-9])" % "|".join(map(re.escape, present)),
                      re.I)


def _r17b_holds_name(a, b, spans, safe):
    """Whether the token at [a, b) holds a name's span and is not inside a safe frame path."""
    return (any(a <= x and y <= b for x, y in spans)
            and not any(x <= a and b <= y for x, y in safe))


def _r18b_name_led(a, b, spans, text):
    """Whether the token at [a, b) is a name, or a name and then a `/` path: nothing to redact here.

    Masked, a name is a run of token characters, so a 28+-character FQDN or MagicDNS name was a
    long token on its own, and a URL path after one joined it ("myhost.tail4a2b3c.ts.net/lgsm/
    server/12"): either printed as [redacted], and the report no longer said which host a line was
    about. The leak this pass closes is a secret the name SPLITS into two short halves; a token that
    starts with the name has one other part, the path, and the long-token rule still reads that on
    its own once the name is its token. A name with a run glued on before it, or after it by '-',
    '_' or '+', is still redacted whole, and so is a path holding another name, which could split one.
    """
    inside = [(x, y) for x, y in spans if a <= x and y <= b]
    return len(inside) == 1 and inside[0][0] == a and (inside[0][1] == b or text[inside[0][1]] == "/")


def _names_pass(text, st, only=None):
    """_known_names; when it fails, the failure is recorded and the generic rules still run.

    What stands before a domain's token is a subdomain of it ('old-shop.' of old-shop.[domain-3]) and goes too.
    """
    try:
        return _UNDER_DOMAIN_RE.sub("", _known_names(text, st, only))
    except Exception as exc:  # noqa: BLE001 - the generic rules still run
        st.source_errors.append(("name matching", type(exc).__name__))
        return text


def _redact(text, st):
    """system_ops._redact, each value it replaces recorded for the footer ("redact:<rule>")."""
    return _so._redact(_token_emails(text, st), lambda kind, value: st.hit("redact:" + kind, value))


def _token_emails(text, st):
    """`text` with each address the name pass made a token in replaced by [email].

    The names run before _redact, so with alice known 'alice@corp.example' reached the email rule
    as '[account-1]@corp.example', which has no local part it reads, and the domain printed; a
    known host's name as the domain's first label did the same ('root@[host-1].corp.example').
    Only a name's token counts: a fixed marker stands for no name ('https://[redacted]@host' is
    URL userinfo), and an address with no token is _redact's own. As for any address, a systemd
    unit or a package@version after the '@' is kept.
    """
    if "]@" not in text and "@[" not in text:
        return text
    tokens = set(st.snapshot()[0].values())

    def _sub(m):
        named = [t for t in (m.group(1), m.group(3)) if t.startswith("[")]
        if not named or any(t not in tokens for t in named) or _so._not_an_address(m.group(2)):
            return m.group(0)
        st.hit("redact:email", m.group(0).lower())
        return "[email]"
    return _TOKEN_EMAIL_RE.sub(_sub, text)


def scrub_lines(ctx, lines):
    """`lines` scrubbed one for one, or None when they must be withheld (the pass failed)."""
    out = scrub(ctx, "\n".join(lines)).split("\n")
    if prepare(ctx).pattern_error or len(out) != len(lines):
        return None
    return out


def scrub_text(ctx, text):
    """One piece of free text scrubbed before a section cuts it.

    '(withheld)' when the pass failed: the assembler then withholds every body anyway.
    """
    out = scrub(ctx, text)
    return "(withheld)" if prepare(ctx).pattern_error else out


def scrub_early(ctx, text):
    """Installer output: paths normalised, URL userinfo and _redact applied, then scrub_text.

    _redact's long-token rule eats any 28-character run of path characters, so a path it sees
    before _paths prints as '/[redacted]' ('home/ubuntu/linuxgsm-panel/data' is 31). And it must
    still run before the known names: a name inside a long token splits it into fragments under 28
    characters, and those would print. URL userinfo goes before _redact, or its email rule reads
    'user:tok@github.com' as 'user:[email]'.
    """
    st = prepare(ctx)
    try:
        text = _paths(text, st)
        rx, repl, kind = _URL_USERINFO
        _count_generic(rx, repl, kind, text, st)
        text = _redact(rx.sub(repl, text), st)
    except Exception as exc:  # noqa: BLE001 - the assembler then withholds every body
        st.pattern_error = type(exc).__name__
        return "(withheld)"
    return scrub_text(ctx, text)


def _withhold(text):
    """Headings kept, every other line replaced by one 'withheld' line per section."""
    out = []
    for line in text.split("\n"):
        if _is_heading(line):
            out.extend([line, _WITHHELD])
    return "\n".join(out) + "\n"


def finish(ctx, wait):
    """Before the final pass: add Tailscale's names (waiting at most `wait` s for them)."""
    try:
        _tailscale_names(ctx, prepare(ctx), wait)
    except Exception as exc:  # noqa: BLE001 - reported in the footer
        prepare(ctx).source_errors.append(("tailscale names", type(exc).__name__))


def map_tailscale(ctx, info):
    """Map the names of `info`, the report's one Tailscale reading, now rather than at finish().

    For a section that prints Tailscale's own free text (its health messages): the names enter
    the map only at finish(), after the sections, so text scrubbed before then keeps a node or
    login name, and a cut through it leaves a fragment the final pass cannot match. finish() is
    then a no-op; it would have mapped this same reading.
    """
    st = prepare(ctx)
    with st.lock:
        if st.ts_done:
            return
        st.ts_done = True
    try:
        _names_tailscale(info, st)
    except Exception as exc:  # noqa: BLE001 - reported in the footer
        st.source_errors.append(("tailscale names", type(exc).__name__))


# ── what the reader is told ─────────────────────────────────────────────────────────────────────
def findings(ctx):
    """At-a-glance findings for a pass that did not fully run."""
    st = prepare(ctx)
    out = []
    if st.pattern_error:
        out.append(finding("fail", "Privacy", "pattern redaction failed; section bodies withheld"))
    if st.source_errors:
        out.append(finding("warn", "Privacy", "some known names could not be read; only pattern "
                                              "redaction covers them; review names before posting"))
    return out


_FOOTER_KINDS = (("host", "host"), ("server", "game server"), ("user", "panel user"),
                 ("account", "OS or SSH account"), ("tag", "tag"), ("group", "group"),
                 ("panel-host", "panel hostname"), ("tailnet-name", "Tailscale name"),
                 ("ts-name", "*.ts.net name"), ("login", "@github login"),
                 ("site-title", "site title"), ("site-domain", "site domain"),
                 ("site", "website"), ("domain", "website domain"), ("other-domain", "website setting's domain"),
                 ("site-account", "website account"),
                 ("ntfy-topic", "ntfy topic"), ("ntfy-host", "ntfy server"),
                 ("id", "long id"), ("steamid", "SteamID"), ("home", "home-directory path"))
# Replaced by a fixed marker, not a token: nothing in the report stands for the value.
_REDACTED_KINDS = (("redact:email", "email-shaped string"),
                   ("redact:token", "long token"), ("redact:secret", "key=value secret"),
                   ("secret", "configured secret"), ("url", "URL credential or login link"),
                   ("sql-params", "SQL parameter list"), ("domain-shape", "other domain"),
                   ("tailscale-domain", "Tailscale health-message domain"),
                   ("tailscale-issuer", "Tailscale health-message certificate issuer"))


def count_redacted(ctx, kind, value):
    """Count `value`, which a section replaced by a fixed marker of its own, for the footer.

    `kind` is one of _REDACTED_KINDS. For text a section reduces itself before or after the pass
    (the Tailscale health messages' [domain] and [issuer withheld]): the pass never saw the value,
    so without this the footer said "Redacted: nothing" above the markers.
    """
    prepare(ctx).hit(kind, value)


def _listed(st, kinds):
    """'2 hosts', '1 SteamID', ... for each kind in `kinds` that replaced anything."""
    parts = []
    for kind, label in kinds:
        n = len(st.stats.get(kind, ()))
        if n:
            parts.append("%d %s%s" % (n, label, "" if n == 1 else "s"))
    return parts


def _counts(st):
    parts = _listed(st, _FOOTER_KINDS)
    ips = {k[3:]: len(v) for k, v in st.stats.items() if k.startswith("ip:")}
    if ips:
        parts.append("%d IPs (%s)" % (sum(ips.values()), ", ".join(
            "%d %s" % (n, cls) for cls, n in sorted(ips.items(), key=lambda kv: -kv[1]))))
    return parts


def footer(ctx):
    """The Privacy section: what the pass replaced and kept, and what it could not cover."""
    st = prepare(ctx)
    parts = _counts(st)
    redacted = _listed(st, _REDACTED_KINDS)
    lines = ["### Privacy",
             "- **Pseudonymised**: %s. Loopback and unspecified addresses (0.0.0.0, ::) kept."
             % ("; ".join(parts) if parts else "nothing matched a known name or pattern"),
             "- **Redacted** (a fixed marker such as [email], [redacted], [domain] or [parameters: "
             "withheld] in place of the value; a long token is any run of 28+ key, hash or path "
             "characters): %s." % ("; ".join(redacted) if redacted else "nothing"),
             ("- Paths: the checkout prints as <panel>, the data directory as <data>, the "
              "virtualenv as <venv>, the root-owned helper's directory as <panel-lib> and "
              "gamedig's as <gamedig>, home directories as /home/[user]. Counts are of distinct "
              "values. Tokens are the same in every section; [host-N], [server-N], [user-N], "
              "[tag-N], [group-N], [site-N] and [domain-N] carry the row's database id.")]
    if st.pattern_error:
        lines.append("- **Pattern redaction FAILED** (%s): every section body was withheld."
                     % st.pattern_error)
    for source, why in st.source_errors:
        lines.append("- **Known-name pseudonymisation incomplete**: %s unavailable (%s); only "
                     "pattern redaction covers them. Review host and server names before posting."
                     % (source, why))
    lines.append("- Not covered: names under %d characters, common words, and names deleted "
                 "since (an IP address, a URL's host and a domain on a website's line are still caught "
                 "by their rules; a host NAME deleted since is not, nor a website's). This is a best-effort pass: "
                 "review the report before posting it."
                 % _MIN_NAME)
    return lines
