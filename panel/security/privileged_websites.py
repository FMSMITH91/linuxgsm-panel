"""The website verbs of the panel's privileged table (privileged._ARGV), kept beside it.

The same shapes tools/panel-helper holds for its website-* verbs: a site account is ws<digits> or
the tunnel connector's own account; the web proxy's release is x.y.z with its sha256; the page cache build's images are pinned by
digest and its module by an exact version; a quota is MB, a CPU share thousandths.
Every one is performed by the helper itself (an empty argv) and is local-only: they write root-owned
units, nftables and the proxy's binary, which no shell form reproduces, and ssh_manager.websites
refuses a host without the helper in words, so none ever reaches the remote branch.
privileged.py merges them into its table (install) after VerbError and _choice exist.
"""
import re

ACCOUNT_RE = r"ws[1-9][0-9]{0,8}"
TUNNEL_ACCOUNT = "lgsmtunnel"
IMAGE_RE = r"[a-z0-9][a-z0-9.-]*(?::[0-9]+)?/[a-z0-9._/-]+@sha256:[0-9a-f]{64}"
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
    image = _matcher(lambda s: bool(re.fullmatch(IMAGE_RE, s)), "not an image pinned by digest", error)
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


def install(table, error, choice):
    """Merge argv() into the privileged `table`; the website verbs, which are all local-only."""
    verbs = argv(error, choice)
    table.update(verbs)
    return frozenset(verbs)
