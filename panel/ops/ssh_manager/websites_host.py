"""A managed host's side of the websites: the panel's root helper placed there, kept current, and asked.

WHY A MANAGED HOST GETS THE HELPER
    The website verbs (the web proxy's binary and units, its journal, the websites' fail2ban jails and deny list,
    the egress guard, website accounts with their subordinate ids) are performed by tools/panel-helper itself; no
    shell form reproduces them. The units and the jails' actions it writes name the helper by its one path
    (privileged.HELPER_PATH), so a managed host gets the same file at the same path. It needs only /usr/bin/python3, which every
    supported Ubuntu ships.

HOW IT GETS THERE, AND STAYS CURRENT
    ready_refusal(remote) asks the host once as root over the channel every remote privileged verb already uses
    (`sudo bash -c` over SSH): its system, architecture, python3, systemd, whether it runs a panel of its own, the
    sha256 of the helper there and the websites' owner mark. A host that cannot run websites gets the reason in
    words, with the fix. Otherwise, when the helper there is missing or is not this panel's (its sha256 differs),
    this panel's own copy is sent on STDIN, written to a root-only file in the root-owned folder, checked against its
    sha256 on the host and only then moved into place, root:root 0755. A ready answer is reused READY_FRESH seconds;
    a refusal never is, so a fix shows at once. The panel starts afresh after each update and the websites' guard
    tick asks every host with a web proxy every 30 minutes, so a managed host always runs the running panel's helper
    (install/update parity) without install.sh there.

ONE OWNER PER HOST
    The proxy's one configuration, ports 80 and 443 and the ws<id> account names are the host's, so one panel owns
    them: a host that runs its own panel is refused (that panel owns them), and the first panel to place the helper
    writes its owner mark (a random id kept in config.json); a host marked by another panel, or holding website
    accounts with no mark, is refused. Two panels on one host would remove each other's sites.

WHAT IS SENT
    helper_verb runs ONLY the website verbs (privileged_websites), each argument validated by privileged.check_args
    and shell-quoted as privileged.remote_command renders verbs; a verb's document (the proxy configuration with the
    sites' proxy tokens and operators' certificate keys) travels on stdin, never on a command line (OWASP Secrets
    Management Cheat Sheet, 2.8 "Transport Layer Security (TLS) Everywhere" and 5.1 "Injection of Secrets").

Not one of the package's _MODULES; import it by name. Its names differ from every other submodule's.
"""

import base64
import hashlib
import os
import re
import secrets as _secrets
import threading
import time

from panel import REPO_ROOT
from panel.ops.ssh_manager import _core
from panel.security import privileged_websites as _pws

SUPPORTED_SYSTEMS = ("ubuntu:22.04", "ubuntu:24.04", "ubuntu:26.04")
MACHINES = ("x86_64", "aarch64")
READY_FRESH = 600                                   # seconds a ready answer is reused per host
OWNER_KEY = "websites_host_owner"                   # config.json: this panel's owner mark
_HEX_RE = re.compile(r"[0-9a-f]{32}\Z")
_HELPER_SOURCE = os.path.join(str(REPO_ROOT), "tools", "panel-helper")

S_NO_ROOT = ("The panel's sign-in on this host cannot become root, which websites need. Give that account sudo "
             "without a password (or sign in as root) on the host's page, then try again.")
S_SYSTEM = ("Websites run on Ubuntu 22.04, 24.04 or 26.04, and this host runs {system}. Use a host with a supported "
            "Ubuntu.")
S_MACHINE = "Websites need a 64-bit Intel/AMD or ARM host, and this host is {machine}."
S_PYTHON = ("This host has no /usr/bin/python3, which the panel's helper needs. Install it on the host "
            "(sudo apt install python3), then try again.")
S_SYSTEMD = "This host does not run systemd, which websites need for their services."
S_OWN_PANEL = ("This host runs its own panel, which owns its web proxy, ports 80 and 443 and its website accounts. "
               "Add websites to it from that panel.")
S_OTHER_OWNER = ("Another panel already runs websites on this host. Only one panel may own a host's web proxy and "
                 "website accounts: remove them from that panel first.")
S_NOT_PLACED = ("The panel could not put its helper on this host, so nothing was changed. Check the host's disk and "
                "that it answers, then try again.")
S_UNREAD = "The host did not answer the panel's check. Check that it is online, then try again."
REFUSALS = frozenset({S_NO_ROOT, S_PYTHON, S_SYSTEMD, S_OWN_PANEL, S_OTHER_OWNER, S_NOT_PLACED, S_UNREAD})

_READY = {}                                         # (id, host, port, user) -> monotonic time it was found ready
_READY_LOCK = threading.Lock()
_SOURCE = {"sha": None, "b64": None, "mtime": None}


def _wh_host_key(remote):
    return (getattr(remote, "id", None), getattr(remote, "host", None), getattr(remote, "port", None),
            getattr(remote, "username", None))


def helper_source():
    """(sha256, base64 text) of this panel's tools/panel-helper, read again when the file changed."""
    mtime = os.stat(_HELPER_SOURCE).st_mtime_ns
    if _SOURCE["mtime"] != mtime:
        with open(_HELPER_SOURCE, "rb") as fh:
            data = fh.read()
        _SOURCE.update(sha=hashlib.sha256(data).hexdigest(), b64=base64.b64encode(data).decode("ascii"), mtime=mtime)
    return _SOURCE["sha"], _SOURCE["b64"]


def owner_mark():
    """The websites owner mark of this panel: 32 hex characters, made once and kept in config.json."""
    from panel.core import config as _cfg
    held = str(_cfg.config_value(OWNER_KEY, "") or "")
    if _HEX_RE.match(held):
        return held

    def _make(cfg):
        if not _HEX_RE.match(str(cfg.get(OWNER_KEY) or "")):
            cfg[OWNER_KEY] = _secrets.token_hex(16)
    return str(_cfg.update_config(_make)[OWNER_KEY])


def parse_facts(out):
    """The host check's key=value lines (privileged_websites.remote_probe_sh) as a dict."""
    got = {}
    for line in (out or "").splitlines():
        key, sep, value = line.strip().partition("=")
        if sep and key.isalpha():
            got[key] = value.strip()
    return got


# Each check of a host's facts in turn: (fact, the value it must have, the refusal when it has another).
_FACT_CHECKS = (("uid", ("0",), S_NO_ROOT), ("system", SUPPORTED_SYSTEMS, S_SYSTEM), ("machine", MACHINES, S_MACHINE),
                ("python", ("1",), S_PYTHON), ("systemd", ("1",), S_SYSTEMD))


def facts_refusal(facts, mine):
    """Why a host with these facts cannot run websites for the panel whose owner mark is `mine`, or None."""
    for key, allowed, refusal in _FACT_CHECKS:
        if facts.get(key) not in allowed:
            return _wh_sentence(refusal, **{key: _wh_printable(facts.get(key, "")) or "unknown"}) if "{" in refusal \
                else refusal
    if facts.get("own") == "1":
        return S_OWN_PANEL
    owner = facts.get("owner", "")
    if (owner and owner != mine) or (not owner and facts.get("marks", "0") not in ("", "0")):
        return S_OTHER_OWNER
    return None


def _wh_printable(text):
    return "".join(c for c in str(text) if c.isalnum() or c in ".:-_ ")[:40]


def _wh_sentence(template, **values):
    from panel.core import i18n
    return i18n.Sentence(template, **values)


def _wh_place(remote, sha, b64, mine):
    """Send the helper and place it: None when placed, else the refusal."""
    out, _err, rc = _core.run_command(remote, _pws.remote_place_sh(sha, mine), timeout=180, sudo=True,
                                      stdin_text=b64)
    if rc == 0 and ("placed=%s" % sha) in (out or "").split():
        return None
    words = (out or "").split()
    if "refused=own" in words:
        return S_OWN_PANEL
    if "refused=owner" in words:
        return S_OTHER_OWNER
    _core._log.warning("websites: the helper was not placed on host %s (rc %s)", getattr(remote, "id", "?"), rc)
    return S_NOT_PLACED


def _wh_fresh(key, now):
    """Whether host `key` was found ready less than READY_FRESH seconds ago."""
    with _READY_LOCK:
        at = _READY.get(key)
    return at is not None and now - at < READY_FRESH


def _wh_check(remote):
    """The host's check: its refusal, or None when it is ready once this panel's helper is in place there."""
    out, err, rc = _core.run_command(remote, _pws.remote_probe_sh(), timeout=60, sudo=True)
    facts = parse_facts(out)
    if rc != 0 and not facts:
        return S_NO_ROOT if "sudo" in "%s %s" % (out or "", err or "") else S_UNREAD
    mine = owner_mark()
    why = facts_refusal(facts, mine)
    if why:
        return why
    sha, b64 = helper_source()
    if facts.get("helper") == sha and facts.get("owner") == mine:
        return None
    return _wh_place(remote, sha, b64, mine)


def ready_refusal(remote, now=None):
    """Why `remote` (a managed host) cannot run websites now, or None once this panel's helper is in place there."""
    now = time.monotonic() if now is None else now
    key = _wh_host_key(remote)
    if _wh_fresh(key, now):
        return None
    why = _wh_check(remote)
    if why is None:
        with _READY_LOCK:
            _READY[key] = now
    return why


def forget_ready(remote=None):
    """Ask the host (or every host) again at its next website action."""
    with _READY_LOCK:
        if remote is None:
            _READY.clear()
        else:
            _READY.pop(_wh_host_key(remote), None)


def is_refusal(said):
    """Whether `said` is one of ready_refusal's sentences (passed on to the page as it is)."""
    return said in REFUSALS or getattr(said, "template", None) in (S_SYSTEM, S_MACHINE)


def helper_verb(remote, verb, args=(), timeout=120, doc=None):
    """(ok, output) of a website verb run by the helper on `remote`, its document (when any) on stdin.

    The caller has had ready_refusal answer None. Arguments are validated by the panel's own verb table first
    (privileged_websites.remote_verb_command); a verb that is not a website verb raises VerbError, and nothing is sent.
    """
    kw = {} if doc is None else {"stdin_text": doc}
    out, err, rc = _core.run_command(remote, _pws.remote_verb_command(verb, list(args)), timeout=timeout,
                                     sudo=True, **kw)
    return rc == 0, "\n".join(x for x in (out, err) if x).strip()
