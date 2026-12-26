"""The website verbs of the panel's privileged table (privileged._ARGV), kept beside it.

The same shapes tools/panel-helper holds for its website-* verbs: a site account is ws<digits> or
the tunnel connector's own account; the web proxy's release is x.y.z with its sha256; the page cache build's images are pinned by
digest in Caddy's official repository and its module by an exact version; a quota is MB, a CPU share thousandths.
Every one is performed by the helper itself (an empty argv) and is local-only: they write root-owned
units, nftables and the proxy's binary, which no shell form reproduces, and ssh_manager.websites
refuses a host without the helper in words, so none ever reaches the remote branch.
privileged.py merges them into its table (install) after VerbError and _choice exist.
"""
import re

ACCOUNT_RE = r"ws[1-9][0-9]{0,8}"
TUNNEL_ACCOUNT = "lgsmtunnel"
# The page cache build's two images: Caddy's official repository only, as the helper's v_caddy_image takes them.
CADDY_IMAGE_RE = r"docker\.io/library/caddy@sha256:[0-9a-f]{64}"
# The verb whose document travels on the helper's stdin: the proxy configuration with any certificate an
# operator supplied. ssh_manager.websites runs it through the helper with that stdin itself.
STDIN_VERBS = frozenset({"website-proxy-apply"})


# Blocked visitors: the websites' two fail2ban jails (services/websites_guard.JAILS), and a visitor's address as the
# helper takes it (v_guard_ip): an IPv4 or IPv6 address and nothing else, no zone.
GUARD_JAILS = ("lgsm-web-login", "lgsm-web-scan")
# A tenant's Unblock names the jails and sites the ban's entry named (website-guard-release-if): the helper's
# WEB_GUARD_JAIL_LIST and WEB_GUARD_SITES, the same shapes.
GUARD_JAIL_LIST = r"(?:lgsm-web-login|lgsm-web-scan)(?:,(?:lgsm-web-login|lgsm-web-scan))?"
_GUARD_SITE = r"[a-z0-9.-]{1,253}(?:/[a-z0-9_-]{1,63}){0,8}"
GUARD_SITES = r"(?:-|(?:%s|\+)(?:,(?:%s|\+)){0,16})" % (_GUARD_SITE, _GUARD_SITE)


def _guard_jails_ok(s):
    return bool(re.fullmatch(GUARD_JAIL_LIST, s)) and s.split(",") == sorted(set(s.split(",")))


def _guard_ip_ok(s):
    import ipaddress
    if not re.fullmatch(r"[0-9a-fA-F:.]{2,45}", s):
        return False
    try:
        ipaddress.ip_address(s)
    except ValueError:
        return False
    return True


def _matcher(test, why, error):
    def check(s):
        s = str(s)
        if not test(s):
            raise error(why)
        return s
    return check


def argv(error, choice):
    """{verb: (validators, build, stdin)} for the website verbs; `error` is VerbError, `choice` _choice."""
    account = _matcher(lambda s: bool(re.fullmatch(ACCOUNT_RE, s)) or s == TUNNEL_ACCOUNT, "not a website account",
                       error)
    version = _matcher(lambda s: bool(re.fullmatch(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}", s)), "not a release version",
                       error)
    sha256 = _matcher(lambda s: bool(re.fullmatch(r"[0-9a-f]{64}", s)), "not a sha256", error)
    quota = _matcher(lambda s: s.isdecimal() and int(s) <= 10 * 1024 * 1024, "not a size in MB", error)
    image = _matcher(lambda s: bool(re.fullmatch(CADDY_IMAGE_RE, s)),
                     "not Caddy's official image pinned by digest", error)
    module = _matcher(lambda s: bool(re.fullmatch(r"v[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}", s)),
                      "not an exact module version", error)
    cpu = _matcher(lambda s: s.isdecimal() and 100 <= int(s) <= 64000, "not a CPU share in thousandths", error)
    ip = _matcher(_guard_ip_ok, "not an address", error)
    jail = choice(*GUARD_JAILS)
    jails = _matcher(_guard_jails_ok, "not website jails", error)
    sites = _matcher(lambda s: len(s) <= 8192 and bool(re.fullmatch(GUARD_SITES, s)), "not the sites of a ban", error)
    seq = _matcher(lambda s: s.isdecimal() and len(s) <= 12, "not an event number", error)
    bantime = _matcher(lambda s: bool(re.fullmatch(r"[0-9]{1,9}(?:\.[0-9]{1,6})?", s)) and 1 <= float(s) <= 31536000,
                       "not a ban time", error)
    stamp = _matcher(lambda s: bool(re.fullmatch(r"[0-9]{1,12}(?:\.[0-9]{1,9})?", s)), "not a time", error)
    validators = {
        "website-account-create": [account], "website-account-remove": [account],
        "website-proxy-install": [version, choice("amd64", "arm64"), sha256],
        "website-proxy-apply": [choice("start", "reload", "purge")], "website-proxy-stop": [],
        "website-proxy-rebind": [choice("start", "check")],
        "website-proxy-status": [], "website-egress-guard": [choice("on", "off")],
        "website-quota-set": [account, quota],
        "website-proxy-install-cache": [version, image, image, module], "website-cpu-limit": [account, cpu],
        "website-guard-ban": [ip, jail, bantime], "website-guard-ban-at": [ip, jail, stamp, bantime, choice("0", "1")],
        "website-guard-prolong": [ip, jail, stamp, bantime],
        "website-guard-unban": [ip, jail], "website-guard-flush": [jail],
        "website-guard-list": [seq], "website-guard-release": [ip], "website-guard-release-if": [ip, jails, sites],
    }
    return {verb: (checks, lambda a: [], None) for verb, checks in validators.items()}


# ── a managed host's helper (ssh_manager.websites_host) ─────────────────────────────────────────────
# The helper's folder and file there (its units and its jails' actions name this path), the websites' owner mark,
# the helper's WEB_MARK_DIR (one root-owned mark per website account it made), and what a panel's own install.sh
# leaves beside its helper (a host with one runs its own websites).
REMOTE_HELPER_DIR = "/usr/local/lib/linuxgsm-panel"
REMOTE_MARK_DIR = "/var/lib/linuxgsm-panel-websites"
REMOTE_OWN_PANEL_FILES = ("panel.conf", "install.sh")
_SHA_RE = re.compile(r"[0-9a-f]{64}\Z")
_OWNER_RE = re.compile(r"[0-9a-f]{32}\Z")


_INSTALLED = {"verbs": frozenset()}


def remote_verb_command(verb, args):
    """The command that runs website `verb` through the helper placed on a managed host (privileged.HELPER_PATH).

    Its arguments are validated by the privileged table (privileged.check_args) and shell-quoted, as helper_argv
    passes them. Any verb that is not a website verb raises ValueError, so nothing else ever reaches that helper; a
    verb's document goes on stdin, never here.
    """
    import shlex
    from panel.security import privileged as _priv
    if verb not in _INSTALLED["verbs"]:
        raise ValueError("not a website verb")
    return " ".join(shlex.quote(str(x)) for x in [_priv.HELPER_PATH, verb] + list(_priv.check_args(verb, args)))


def remote_probe_sh():
    """The root shell that reads what a managed host needs to run websites: key=value lines, nothing else.

    system=<ID>:<VERSION_ID>, machine=, uid= (0 when the sign-in became root), python=1, systemd=1, own=1 (a panel of
    the host's own), helper=<sha256 of the helper there>, owner=<its websites owner mark>, marks=<website accounts>.
    """
    import shlex
    q, d = shlex.quote, REMOTE_HELPER_DIR
    own = " ".join(q(d + "/" + f) for f in REMOTE_OWN_PANEL_FILES)
    return ('. /etc/os-release 2>/dev/null; echo "system=${ID:-}:${VERSION_ID:-}"; echo "machine=$(uname -m)"; '
            'echo "uid=$(id -u)"; [ -x /usr/bin/python3 ] && echo python=1; [ -d /run/systemd/system ] && echo systemd=1; '
            'for f in %s; do [ -e "$f" ] && echo own=1; done; '
            'h=%s; [ -f "$h" ] && [ ! -L "$h" ] && echo "helper=$(sha256sum < "$h" | cut -c1-64)"; '
            'o=%s; [ -f "$o" ] && [ ! -L "$o" ] && echo "owner=$(head -c 64 "$o" | tr -cd 0-9a-f)"; '
            'echo "marks=$(find %s -mindepth 1 -maxdepth 1 -type f 2>/dev/null | wc -l)"; true'
            % (own, q(d + "/panel-helper"), q(d + "/websites-owner"), q(REMOTE_MARK_DIR)))


def remote_place_sh(sha, owner):
    """The root shell that places the helper read (base64) from stdin, only when its sha256 is `sha`.

    Refused (refused=own|link|folder|owner|sha, nothing placed, no stage file left) on a host with a panel of its
    own, a helper folder that is a link or not root's alone, another panel's owner mark, website accounts with no
    mark, or bytes that are not the ones sent. Else the helper is moved into place root:root 0755 (atomic), the
    owner mark written once (0644), and placed=<sha> printed.
    """
    import shlex
    if not _SHA_RE.match(str(sha)) or not _OWNER_RE.match(str(owner)):
        raise ValueError("not a sha256 and an owner mark")
    q = shlex.quote
    own = " ".join(q(f) for f in REMOTE_OWN_PANEL_FILES)
    return ("d=%s; m=%s; want=%s; who=%s; "
            'for f in %s; do [ ! -e "$d/$f" ] || { echo refused=own; exit 3; }; done; '
            '[ ! -L "$d" ] || { echo refused=link; exit 3; }; '
            'install -d -o root -g root -m 0755 /usr/local/lib "$d" || exit 1; '
            '[ "$(stat -c %%u:%%a "$d")" = 0:755 ] || { echo refused=folder; exit 3; }; '
            'if [ -f "$d/websites-owner" ]; then o=$(head -c 64 "$d/websites-owner" | tr -cd 0-9a-f); '
            '[ "$o" = "$who" ] || { echo refused=owner; exit 3; }; '
            'else n=$(find "$m" -mindepth 1 -maxdepth 1 -type f 2>/dev/null | wc -l); '
            '[ "$n" -eq 0 ] || { echo refused=owner; exit 3; }; fi; '
            't=$(mktemp "$d/.stage-helper.XXXXXX") || exit 1; trap \'rm -f "$t"\' EXIT; '
            'base64 -d > "$t" || exit 1; '
            '[ "$(sha256sum < "$t" | cut -c1-64)" = "$want" ] || { echo refused=sha; exit 4; }; '
            'chown root:root "$t" && chmod 0755 "$t" && mv -f "$t" "$d/panel-helper" || exit 1; trap - EXIT; '
            'if [ ! -f "$d/websites-owner" ]; then printf \'%%s\\n\' "$who" > "$d/.websites-owner.new" && '
            'chmod 0644 "$d/.websites-owner.new" && mv -f "$d/.websites-owner.new" "$d/websites-owner" || exit 1; fi; '
            'echo "placed=$want"'
            % (q(REMOTE_HELPER_DIR), q(REMOTE_MARK_DIR), q(sha), q(owner), own))


def install(table, error, choice):
    """Merge argv() into the privileged `table`; the website verbs, which are all local-only."""
    verbs = argv(error, choice)
    table.update(verbs)
    _INSTALLED["verbs"] = frozenset(verbs)
    return _INSTALLED["verbs"]
