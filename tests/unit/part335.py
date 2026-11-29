"""Part 335 of the unit suite: websites on the hosts the panel manages, not only its own.

1. Placing the helper (websites_host.place_text, in real bash over a scratch folder, root's tools stood in): the
   helper read from stdin is moved into place only when its sha256 is the one sent, with the owner mark written
   once; a wrong sha256, another panel's mark, website accounts with no mark and a host with its own panel are
   refused with nothing placed and no stage file left; a helper this panel placed before is replaced (an update).
2. The host check (websites_host.probe_text, real bash): its key=value lines carry the helper's sha256, the mark,
   the accounts' marks and a panel of the host's own.
3. Refusals (ssh_manager.websites.host_refusal through a stand-in managed host): a sign-in that cannot become root,
   an unsupported system or machine, no python3, no systemd, a panel of the host's own, another panel's mark,
   accounts with no mark; none is reused, a ready host is (READY_FRESH), and the helper is sent only when the
   host's is not this panel's.
4. Add website on a managed host (POST /websites/add): the helper is checked and placed on that host, its bytes on
   stdin only; a host running its own panel is refused with the reason before any row is made.
5. Every website verb (privileged_websites) on a managed host goes to the helper there, its arguments validated
   and quoted, as root; a verb's document on stdin, never on the command line; any other verb is refused unsent.
6. The web proxy per host (routes/websites.reconcile_proxy): a managed host's ports 80/443 are opened through its
   own labelled ufw rules and its proxy gets only its own sites, the proxy token on stdin; the last site there going
   offline stops its proxy and closes the ports; the panel's own host is not touched.
7. The host picker (GET /api/websites, POST /websites/add): a superadmin gets every host, the panel's own first; an
   administrator below one the hosts their ordinary group holds MANAGE_WEBSITES on (never the panel's own), and a
   host they can only see is refused, with no row made.
8. DNS per host (website_dns.check, records): a managed host's own public addresses are read from its interfaces
   (private and tailnet ones left out) and reused; a domain matches only the host its site runs on.
9. The guard tick (routes/websites_guard.tick): every host with a web proxy has its helper brought up to date, and
   one host that fails does not stop the next.

HOW IT RUNS. part12's app (its tripwire armed); ssh_manager._core.run_command is a stand-in managed host that
answers the panel's commands from its own state. The scripts of 1 and 2 run in bash over a scratch folder, with
`install`, `chown`, `stat` and `id` stood in by a PATH shim (they need root).
"""
import base64 as _b64_335
import hashlib as _hash335
import json as _json335
import os
import re as _re335
import shlex as _shlex335
import shutil as _shutil335
import sys as _sys335
import subprocess as _sp335  # nosec B404 - bash over the panel's own scripts, in a scratch folder
import tempfile as _tf335
from types import SimpleNamespace as _NS335

from flask import g as _g335

from unit.part01 import check, eq
from unit.part12 import _P9_TRIPPED, _p9, _p9_arm, _p9_client, _p9_json, _p9_patch, _p9_restore_all
from panel.core import config as _cfg335
from panel.db.models import (Group as _Grp335, RemoteServer as _Remote335, User as _User335, Website as _Site335,
                             WebsiteDomain as _Dom335, WebsiteProxy as _Proxy335, db as _db335)
from panel.ops.ssh_manager import _core as _core335, websites as _sw335, websites_host as _wh335
from panel.routes import websites as _w335, websites_guard as _wg335, websites_view as _wv335
from panel.security import privileged as _priv335, privileged_websites as _pws335
from panel.services import website_dns as _dns335

_TOKEN335 = "r" * 40
_READ_REMOTE_IP335 = _dns335._read_remote_ip     # the real reader (part12's tripwire answers it as not read)
_READY_REFUSAL335 = _wh335.ready_refusal          # the real check (part12's tripwire answers it as not answering)
_MINE335 = "ab" * 16
_ROWS335 = {"sites": [], "remotes": [], "users": [], "groups": []}
_SECTIONS335, _OUTSIDE335 = [], []


class _Client335:
    def __init__(self, uid):
        self.c = _p9_client(uid)

    def post(self, *a, **k):
        _g335.pop("_login_user", None)
        _g335.__dict__.pop("_websites_access_cache", None)
        k.setdefault("headers", {"X-Requested-With": "XMLHttpRequest"})
        return self.c.post(*a, **k)

    def get(self, *a, **k):
        _g335.pop("_login_user", None)
        _g335.__dict__.pop("_websites_access_cache", None)
        return self.c.get(*a, **k)


# ── the stand-in managed hosts ───────────────────────────────────────────────────────────────────
_UFW_LINE335 = "[ %d] %s/tcp                     ALLOW IN    Anywhere                   # lgsmpanel-websites"


class _Hosts335:
    """ssh_manager._core.run_command for managed hosts: each answers from its own state, every call recorded."""

    def __init__(self):
        self.state, self.calls = {}, []

    def host(self, remote, **facts):
        base = {"system": "ubuntu:24.04", "machine": "x86_64", "uid": "0", "python": "1", "systemd": "1", "marks": "0"}
        base.update(facts)
        self.state[remote.id] = {"facts": base, "rules": set(), "ip": "", "fail": False, "answers": {}}
        return self.state[remote.id]

    def of(self, remote):
        return [c for c in self.calls if c[0] == remote.id]

    def run_command(self, server, command, timeout=30, sudo=None, stdin_text=None):
        self.calls.append((server.id, command, sudo, stdin_text))
        st = self.state[server.id]
        if st["fail"]:
            raise ConnectionError("the host did not answer")
        if command == _pws335.remote_probe_sh():
            return "\n".join("%s=%s" % kv for kv in st["facts"].items() if kv[1] != ""), "", 0
        if command.startswith("d=%s;" % _pws335.REMOTE_HELPER_DIR):
            return self._place(st, command, stdin_text)
        if "ip -o addr show" in command:
            return st["ip"], "", 0
        if command.startswith(_priv335.HELPER_PATH + " "):
            return st["answers"].get(_shlex335.split(command)[1], ("", "", 0))
        return self._ufw(st, command)

    @staticmethod
    def _place(st, command, stdin_text):
        want = _re335.search(r"want=([0-9a-f]{64});", command).group(1)
        who = _re335.search(r"who=([0-9a-f]{32});", command).group(1)
        if _hash335.sha256(_b64_335.b64decode(stdin_text or "")).hexdigest() != want:
            return "refused=sha", "", 4
        st["facts"].update(helper=want, owner=who)
        return "placed=" + want, "", 0

    @staticmethod
    def _ufw(st, command):
        ordered = sorted(st["rules"])
        num = _re335.search(r"yes \| ufw delete (\d+)", command)      # ufw-delete-num-if: delete rule <n> by number
        if num:
            n = int(num.group(1))
            if 1 <= n <= len(ordered):
                st["rules"].discard(ordered[n - 1])
            return "", "", 0
        if "ufw status numbered" in command:
            return "Status: active\n" + "\n".join(_UFW_LINE335 % (i + 1, p) for i, p in enumerate(ordered)), "", 0
        added = _re335.search(r"ufw allow proto tcp to any port (\d+) comment lgsmpanel-websites", command)
        if added:
            st["rules"].add(added.group(1))
        return "", "", 0


def _stand_in335():
    hosts = _Hosts335()
    _p9_patch(_core335, "run_command", hosts.run_command)
    _p9_patch(_wh335, "ready_refusal", _READY_REFUSAL335)
    _p9_patch(_wh335, "owner_mark", lambda: _MINE335)
    _wh335.forget_ready()
    return hosts


def _verbs335(calls):
    return [_shlex335.split(c[1])[1] for c in calls if c[1].startswith(_priv335.HELPER_PATH + " ")]


def _placed335(calls):
    return [c for c in calls if c[1].startswith("d=%s;" % _pws335.REMOTE_HELPER_DIR)]


def _remote335(name, host, **kw):
    r = _Remote335(name=name, host=host, port=22, username="u", auth_method="key", auth_credential="",
                   is_local=kw.pop("is_local", False), **kw)
    _db335.session.add(r)
    _db335.session.commit()
    _ROWS335["remotes"].append(r.id)
    return r


def _site335(remote, name, enabled=False, domain=None):
    s = _Site335(remote_id=remote.id, name=name, kind="static", state="running", enabled=enabled,
                 proxy_secret=_cfg335.encrypt_secret(_TOKEN335))
    _db335.session.add(s)
    _db335.session.flush()
    s.account, s.port = "ws%d" % s.id, 20900 + s.id % 90
    if domain:
        _db335.session.add(_Dom335(website_id=s.id, domain=domain, is_primary=True, verified_at=_cfg335_now(),
                                   dns_state="matching", owner_proof="txt"))
    _db335.session.commit()
    _ROWS335["sites"].append(s.id)
    return s


def _cfg335_now():
    from panel.core.clock import utcnow
    return utcnow()


# ── 1. placing the helper, in real bash ──────────────────────────────────────────────────────────
_SHIM335 = {
    "install": '#!/bin/sh\nd=0\nwhile [ $# -gt 0 ]; do case "$1" in -o|-g|-m) shift 2;; -d) d=1; shift;; '
               '*) mkdir -p "$1" 2>/dev/null; shift;; esac; done\nexit 0\n',
    "chown": "#!/bin/sh\nexit 0\n",
    "stat": "#!/bin/sh\necho 0:755\n",
    "id": "#!/bin/sh\necho 0\n",
}


def _scratch335():
    tree = _tf335.mkdtemp(prefix="lgsm-unit-p335-")
    shim = os.path.join(tree, "bin")
    os.makedirs(shim)
    for name, text in _SHIM335.items():
        with open(os.path.join(shim, name), "w") as fh:
            fh.write(text)
        os.chmod(os.path.join(shim, name), 0o700)  # nosemgrep - a test's own PATH shim, run by this account only
    return tree, shim


def _bash335(shim, script, stdin=""):
    env = {"PATH": shim + ":/usr/bin:/bin", "LC_ALL": "C"}
    r = _sp335.run(["/bin/bash", "-c", script], input=stdin, capture_output=True, text=True, env=env,  # nosec B603
                   timeout=60)
    return r.stdout, r.returncode


def _with_paths335(tree, fn):
    """Run fn() with the managed host's helper folder and accounts' marks inside `tree`."""
    saved = (_pws335.REMOTE_HELPER_DIR, _pws335.REMOTE_MARK_DIR)
    d = os.path.join(tree, "lib")
    _pws335.REMOTE_HELPER_DIR, _pws335.REMOTE_MARK_DIR = d, os.path.join(tree, "marks")
    try:
        return fn(d)
    finally:
        _pws335.REMOTE_HELPER_DIR, _pws335.REMOTE_MARK_DIR = saved


def _read335(path):
    try:
        with open(path, "rb") as fh:
            return fh.read()
    except OSError:
        return None


def _place_cases335(shim, d, tree):
    data = b"#!/usr/bin/python3 -I\nprint('helper')\n"
    sha = _hash335.sha256(data).hexdigest()
    b64 = _b64_335.b64encode(data).decode()
    out, rc = _bash335(shim, _pws335.remote_place_sh(sha, _MINE335), b64)
    eq("1 (place): a fresh host gets the helper sent on stdin, byte for byte, and this panel's owner mark",
       (rc, "placed=" + sha in out.split(), _read335(d + "/panel-helper") == data,
        _read335(d + "/websites-owner"), sorted(os.listdir(d))),
       (0, True, True, (_MINE335 + "\n").encode(), ["panel-helper", "websites-owner"]))
    newer = data + b"# a newer release\n"
    out, rc = _bash335(shim, _pws335.remote_place_sh(_hash335.sha256(newer).hexdigest(), _MINE335),
                       _b64_335.b64encode(newer).decode())
    eq("1 (place) control: the helper this panel placed before is replaced by a newer one (an update)",
       (rc, _read335(d + "/panel-helper") == newer), (0, True))
    out, rc = _bash335(shim, _pws335.remote_place_sh("0" * 64, _MINE335), b64)
    eq("1 (place): bytes whose sha256 is not the one sent are refused, the helper left as it was and no stage file left",
       (rc, "refused=sha" in out.split(), _read335(d + "/panel-helper") == newer, sorted(os.listdir(d))),
       (4, True, True, ["panel-helper", "websites-owner"]))
    out, rc = _bash335(shim, _pws335.remote_place_sh(sha, "cd" * 16), b64)
    eq("1 (place): a host another panel marked as its own is refused and its helper is not touched",
       (rc, "refused=owner" in out.split(), _read335(d + "/panel-helper") == newer), (3, True, True))
    os.unlink(d + "/websites-owner")
    os.makedirs(os.path.join(tree, "marks"))
    with open(os.path.join(tree, "marks", "ws3"), "w"):
        pass
    out, rc = _bash335(shim, _pws335.remote_place_sh(sha, _MINE335), b64)
    eq("1 (place): website accounts with no owner mark (another panel's) are refused",
       (rc, "refused=owner" in out.split(), os.path.exists(d + "/websites-owner")), (3, True, False))
    os.unlink(os.path.join(tree, "marks", "ws3"))
    with open(d + "/panel.conf", "w"):
        pass
    out, rc = _bash335(shim, _pws335.remote_place_sh(sha, _MINE335), b64)
    eq("1 (place): a host that runs its own panel is refused and its helper is not replaced",
       (rc, "refused=own" in out.split(), _read335(d + "/panel-helper") == newer), (3, True, True))


def _s1_place():
    tree, shim = _scratch335()
    try:
        _with_paths335(tree, lambda d: _place_cases335(shim, d, tree))
    finally:
        _shutil335.rmtree(tree, ignore_errors=True)
    try:
        _pws335.remote_place_sh("not-a-sha", _MINE335)
        refused = False
    except ValueError:
        refused = True
    eq("1 (place): a sha256 or owner mark of the wrong shape never reaches a shell", refused, True)


def _probe_case335(shim, d, tree):
    os.makedirs(d)
    with open(d + "/panel-helper", "wb") as fh:
        fh.write(b"helper bytes")
    with open(d + "/websites-owner", "w") as fh:
        fh.write(_MINE335 + "\n")
    os.makedirs(os.path.join(tree, "marks"))
    for name in ("ws4", "ws5"):
        with open(os.path.join(tree, "marks", name), "w"):
            pass
    facts = _wh335.parse_facts(_bash335(shim, _pws335.remote_probe_sh())[0])
    eq("2 (probe): the host's check reads the helper's sha256, the owner mark, the accounts' marks and root",
       (facts.get("helper"), facts.get("owner"), facts.get("marks"), facts.get("uid"), "own" in facts,
        bool(facts.get("system")), bool(facts.get("machine"))),
       (_hash335.sha256(b"helper bytes").hexdigest(), _MINE335, "2", "0", False, True, True))
    with open(d + "/install.sh", "w"):
        pass
    eq("2 (probe): a panel of the host's own (its installer beside the helper) is seen",
       _wh335.parse_facts(_bash335(shim, _pws335.remote_probe_sh())[0]).get("own"), "1")


def _s2_probe():
    tree, shim = _scratch335()
    try:
        _with_paths335(tree, lambda d: _probe_case335(shim, d, tree))
    finally:
        _shutil335.rmtree(tree, ignore_errors=True)


_OUTSIDE335 += [_s1_place, _s2_probe]


# ── 3. refusals ──────────────────────────────────────────────────────────────────────────────────
def _fill335(template, **values):
    from panel.core import i18n
    return i18n.fill(template, **values)


_REFUSAL_CASES335 = (
    ("a sign-in that cannot become root", {"uid": "1000"}, _wh335.S_NO_ROOT),
    ("an unsupported system", {"system": "debian:12"}, _fill335(_wh335.S_SYSTEM, system="debian:12")),
    ("an unsupported machine", {"machine": "armv7l"}, _fill335(_wh335.S_MACHINE, machine="armv7l")),
    ("no python3", {"python": ""}, _wh335.S_PYTHON),
    ("no systemd", {"systemd": ""}, _wh335.S_SYSTEMD),
    ("a panel of its own", {"own": "1"}, _wh335.S_OWN_PANEL),
    ("another panel's mark", {"owner": "cd" * 16}, _wh335.S_OTHER_OWNER),
    ("website accounts with no mark", {"marks": "2"}, _wh335.S_OTHER_OWNER),
)


def _s3_refusals(st):
    for what, facts, want in _REFUSAL_CASES335:
        hosts = _stand_in335()
        hosts.host(st.managed, **facts)
        got = _sw335.host_refusal(st.managed)
        again = _sw335.host_refusal(st.managed)
        eq("3 (host_refusal): %s is refused in words, asked again each time (never reused), and nothing is sent"
           % what, (got, again == got, len([c for c in hosts.calls if c[1] == _pws335.remote_probe_sh()]),
                    _placed335(hosts.calls), _verbs335(hosts.calls)), (want, True, 2, [], []))
    hosts = _stand_in335()
    hosts.host(st.managed)
    first = _sw335.host_refusal(st.managed)
    placed = len(_placed335(hosts.calls))
    second = _sw335.host_refusal(st.managed)
    eq("3 (host_refusal) control: a ready host gets the helper once and the answer is reused (one check, one send)",
       (first, second, placed, len(hosts.calls)), (None, None, 1, 2))
    hosts = _stand_in335()
    hosts.host(st.managed, helper=_wh335.helper_source()[0], owner=_MINE335)
    eq("3 (host_refusal) control: a host already holding this panel's helper is not sent it again",
       (_sw335.host_refusal(st.managed), _placed335(hosts.calls)), (None, []))
    eq("3 (host_refusal): the panel's own host is never asked", (_sw335.host_refusal(st.local), len(hosts.calls)),
       (None, 1))


_SECTIONS335.append(_s3_refusals)


# ── 4. Add website on a managed host ─────────────────────────────────────────────────────────────
def _s4_add(st):
    _p9_patch(_w335, "start_install", lambda site: None)
    hosts = _stand_in335()
    hosts.host(st.managed)
    r = st.su.post("/websites/add", json={"name": "p335-far", "kind": "static", "host_id": st.managed.id})
    made = _Site335.query.filter_by(name="p335-far").first()
    if made is not None:
        _ROWS335["sites"].append(made.id)
    place = _placed335(hosts.calls)
    sha, b64 = _wh335.helper_source()
    eq("4 (POST /websites/add, a managed host): the site is added on that host, and the panel's helper is checked and "
       "placed there first, its bytes on stdin only, as root",
       (r.status_code, getattr(made, "remote_id", None), len(place), place[0][3] == b64 if place else None,
        place[0][2] if place else None, sha in (place[0][1] if place else ""),
        max(len(c[1]) for c in hosts.calls) < 4096),
       (200, st.managed.id, 1, True, True, True, True))
    hosts = _stand_in335()
    hosts.host(st.managed, own="1")
    r = st.su.post("/websites/add", json={"name": "p335-own", "kind": "static", "host_id": st.managed.id})
    eq("4 (POST /websites/add, a host running its own panel): refused with the reason before any row is made",
       (r.status_code, _p9_json(r).get("message"), _Site335.query.filter_by(name="p335-own").count(),
        _placed335(hosts.calls)), (409, _wh335.S_OWN_PANEL, 0, []))


_SECTIONS335.append(_s4_add)


# ── 5. every website verb ────────────────────────────────────────────────────────────────────────
_IMG335 = "docker.io/library/caddy@sha256:" + "c" * 64
_IP335 = "203.0.113.9"
_VERB_ARGS335 = {
    "website-account-create": ["ws7"], "website-account-remove": ["ws7"],
    "website-proxy-install": ["2.10.2", "amd64", "a" * 64], "website-proxy-apply": ["start"],
    "website-proxy-stop": [], "website-proxy-rebind": ["check"], "website-proxy-status": [],
    "website-egress-guard": ["on"], "website-quota-set": ["ws7", "2048"],
    "website-proxy-install-cache": ["2.10.2", _IMG335, _IMG335, "v0.16.0"], "website-cpu-limit": ["ws7", "1000"],
    "website-guard-ban": [_IP335, "lgsm-web-login", "600"],
    "website-guard-ban-at": [_IP335, "lgsm-web-login", "1700000000", "600", "0"],
    "website-guard-prolong": [_IP335, "lgsm-web-scan", "1700000000", "600"],
    "website-guard-unban": [_IP335, "lgsm-web-login"], "website-guard-flush": ["lgsm-web-scan"],
    "website-guard-list": ["0"], "website-guard-release": [_IP335],
    "website-guard-release-if": [_IP335, "lgsm-web-login,lgsm-web-scan", "example.org"],
}


def _verb_sent335(hosts, remote, verb, args):
    """Whether website `verb` ran the helper on `remote` as root, its arguments quoted, its document (if any) on stdin."""
    doc = '{"caddyfile": "token %s"}' % _TOKEN335 if verb == "website-proxy-apply" else None
    ok, _out = _sw335._helper(remote, verb, args, doc=doc)
    last = hosts.calls[-1] if hosts.calls else (None, "", None, None)
    want = " ".join(_shlex335.quote(x) for x in [_priv335.HELPER_PATH, verb] + args)
    return ok and last[1] == want and last[2] is True and last[3] == doc


_NAMES335 = ("near-p335.org", "far-p335.org")     # the panel host's site, the managed host's site


def _served335(caddyfile):
    """The domain names a proxy configuration names, as a set (never a substring test)."""
    return set(_re335.findall(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", caddyfile or ""))


def _s5_verbs(st):
    hosts = _stand_in335()
    hosts.host(st.managed)
    table = set(_pws335.argv(ValueError, lambda *c: str))
    eq("5: this part names every website verb of the helper's table", sorted(set(_VERB_ARGS335) ^ table), [])
    sent, wrong = [], []
    for verb, args in sorted(_VERB_ARGS335.items()):
        sent.append(verb)
        if not _verb_sent335(hosts, st.managed, verb, args):
            wrong.append(verb)
    eq("5 (_helper on a managed host): every website verb runs the helper there as root, its arguments validated and "
       "quoted, a document on stdin", (sorted(sent) == sorted(_VERB_ARGS335), wrong), (True, []))
    apply_cmd = [c for c in hosts.calls if " website-proxy-apply " in c[1]]
    eq("5: the proxy's document (its tokens) travels on stdin, never on the command line",
       (bool(apply_cmd), any(_TOKEN335 in c[1] for c in hosts.calls), _TOKEN335 in (apply_cmd or [[0] * 4])[0][3]),
       (True, False, True))
    before = len(hosts.calls)
    try:
        _wh335.helper_verb(st.managed, "ufw-status", ["numbered"])
        refused = False
    except ValueError:
        refused = True
    eq("5: any verb that is not a website verb is refused by the managed host's path and nothing is sent",
       (refused, len(hosts.calls) == before), (True, True))


_SECTIONS335.append(_s5_verbs)


# ── 6. the web proxy per host ────────────────────────────────────────────────────────────────────
def _s6_proxy(st):
    hosts = _stand_in335()
    state = hosts.host(st.managed)
    _site335(st.local, "p335-here", enabled=True, domain=_NAMES335[0])
    far = _site335(st.managed, "p335-there", enabled=True, domain=_NAMES335[1])
    ok, _said = _w335.reconcile_proxy(st.managed)
    apply_cmd = [c for c in hosts.calls if " website-proxy-apply " in c[1]]
    doc = _json335.loads(apply_cmd[0][3]) if apply_cmd else {}
    eq("6 (reconcile_proxy, a managed host with an online site): ports 80/443 opened by its own labelled rules, then "
       "its proxy applied with ITS site only, the token on stdin; the panel's own host untouched",
       (ok, sorted(state["rules"]), sorted(_served335(doc.get("caddyfile")) & set(_NAMES335)), _TOKEN335 in doc.get("caddyfile", ""),
        any(_TOKEN335 in c[1] for c in hosts.calls), {c[0] for c in hosts.calls}),
       (True, ["443", "80"], [_NAMES335[1]], True, False, {st.managed.id}))
    far.enabled = False
    _db335.session.commit()
    ok, _said = _w335.reconcile_proxy(st.managed)
    eq("6 (reconcile_proxy, the managed host's last site offline): its proxy stopped and its ports closed",
       (ok, "website-proxy-stop" in _verbs335(hosts.calls), sorted(state["rules"])), (True, True, []))
    _Site335.query.filter(_Site335.id.in_(_ROWS335["sites"])).update({"enabled": False}, synchronize_session=False)
    _db335.session.commit()


_SECTIONS335.append(_s6_proxy)


# ── 7. the host picker ───────────────────────────────────────────────────────────────────────────
def _member335(name, groups):
    u = _User335(username=name, password_hash=os.urandom(8).hex(), is_superadmin=False, is_active=True)
    made = []
    for perms, servers in groups:
        g = _Grp335(name="%s-g%d" % (name, len(made)), permissions=_json335.dumps(perms))
        g.servers = list(servers)
        made.append(g)
    u.groups = made
    _db335.session.add_all([u] + made)
    _db335.session.commit()
    _ROWS335["users"].append(u.id)
    _ROWS335["groups"] += [g.id for g in made]
    return u


def _s7_picker(st):
    _p9_patch(_w335, "start_install", lambda site: None)
    _p9_patch(_wv335, "database_missing", lambda remote: None)
    hosts = _stand_in335()
    hosts.host(st.managed)
    hosts.host(st.seen)
    got = [h.get("id") for h in _p9_json(st.su.get("/api/websites")).get("hosts") or []]
    first = _db335.session.get(_Remote335, got[0]) if got else None
    eq("7 (GET /api/websites, a superadmin): the add dialog lists every host, the panel's own first",
       (bool(first is not None and (first.is_local or first.auth_method == "local")), st.managed.id in got,
        st.seen.id in got, len(hosts.calls)), (True, True, True, 0))
    admin = _Client335(_member335("p335-admin", [(["manage_websites"], [st.managed, st.local]),
                                                 (["view_servers"], [st.seen])]).id)
    got = [h.get("id") for h in _p9_json(admin.get("/api/websites")).get("hosts") or []]
    eq("7 (GET /api/websites, an administrator below a superadmin): the hosts their group holds MANAGE_WEBSITES on, "
       "never the panel's own nor a host they can only see", got, [st.managed.id])
    r = admin.post("/websites/add", json={"name": "p335-seen", "kind": "static", "host_id": st.seen.id})
    eq("7 (POST /websites/add naming a host the administrator can only see): refused, no row made",
       (r.status_code, _Site335.query.filter_by(name="p335-seen").count()), (400, 0))
    r = admin.post("/websites/add", json={"name": "p335-mine", "kind": "static", "host_id": st.managed.id})
    made = _Site335.query.filter_by(name="p335-mine").first()
    if made is not None:
        _ROWS335["sites"].append(made.id)
    eq("7 control (their own managed host): added there", (r.status_code, getattr(made, "remote_id", None)),
       (200, st.managed.id))


_SECTIONS335.append(_s7_picker)


# ── 8. DNS per host ──────────────────────────────────────────────────────────────────────────────
_IP_ADDR335 = ("2: ens3    inet 11.22.33.70/24 brd 11.22.33.255 scope global ens3\\       valid_lft forever\n"
               "2: ens3    inet6 2a01:4f8:1:2::70/64 scope global \\       valid_lft forever preferred_lft forever\n"
               "3: ens4    inet 192.168.4.70/24 scope global ens4\\       valid_lft forever\n"
               "4: tailscale0    inet 100.101.102.70/32 scope global tailscale0\\       valid_lft forever\n")


def _lookup335(*answers):
    return lambda *a, **k: [(2, 1, 6, "", (ip, 0)) for ip in answers]


def _s8_dns(st):
    hosts = _stand_in335()
    hosts.host(st.managed)["ip"] = _IP_ADDR335
    _dns335._REMOTE.clear()
    _p9_patch(_dns335, "_read_remote_ip", _READ_REMOTE_IP335)
    _p9_patch(_dns335, "local_addresses", lambda now=None: {"11.22.33.10"})
    got = _dns335.check("far-p335.org", st.managed, lookup=_lookup335("11.22.33.70"))
    reads = len([c for c in hosts.calls if "ip -o addr show" in c[1]])
    eq("8 (website_dns.check, a managed host): a domain pointing at that host's own interface address matches; its "
       "private and tailnet addresses are left out", (got[0], sorted(got[2])),
       ("matching", ["11.22.33.70", "2a01:4f8:1:2::70"]))
    eq("8 (website_dns.check): a domain pointing at the panel's own host does not match a site on a managed host",
       _dns335.check("far-p335.org", st.managed, lookup=_lookup335("11.22.33.10"))[0], "mismatch")
    eq("8 (website_dns.records): the records to create name the managed host's addresses, read once and reused",
       (_dns335.records(st.managed), reads, len([c for c in hosts.calls if "ip -o addr show" in c[1]])),
       ([("A", "11.22.33.70"), ("AAAA", "2a01:4f8:1:2::70")], 1, 1))


_SECTIONS335.append(_s8_dns)


# ── 9. the guard tick ────────────────────────────────────────────────────────────────────────────
def _s9_tick(st):
    hosts = _stand_in335()
    hosts.host(st.seen)["fail"] = True
    hosts.host(st.managed)
    # The failing host's row first (made first, so read first): the next host must still be reached after it.
    _Proxy335.query.filter(_Proxy335.remote_id.in_([st.seen.id, st.managed.id])).delete(synchronize_session=False)
    _db335.session.commit()
    rows = []
    for remote in (st.seen, st.managed):
        row = _Proxy335(remote_id=remote.id, installed_version="2.10.2")
        _db335.session.add(row)
        _db335.session.commit()
        rows.append(row)
    _p9_patch(_wg335, "read", lambda remote: (True, []))
    logged = []
    _p9_patch(_p9.logger, "debug", lambda *a, **k: logged.append((a[0] if a else "", repr(_sys335.exc_info()[1]))))
    _wg335.tick(_p9)
    check("9 (websites_guard.tick): a host that fails is passed over and the next host's helper is still brought up "
          "to date", (bool(hosts.of(st.seen)), len(_placed335(hosts.of(st.managed)))) == (True, 1),
          "%r %r" % ((bool(hosts.of(st.seen)), len(_placed335(hosts.of(st.managed)))), logged))
    for row in rows:
        _db335.session.delete(row)
    _db335.session.commit()


_SECTIONS335.append(_s9_tick)


# ── owner mark ───────────────────────────────────────────────────────────────────────────────────
def _s10_owner(st):
    store = {}
    _p9_patch(_cfg335, "config_value", lambda name, default=None: store.get(name, default))

    def _update(mutator):
        mutator(store)
        return store
    _p9_patch(_cfg335, "update_config", _update)
    first, second = _wh335.owner_mark(), _wh335.owner_mark()
    eq("owner mark: made once (32 hex characters), kept in config.json and the same afterwards",
       (bool(_re335.fullmatch(r"[0-9a-f]{32}", first)), first == second, store.get(_wh335.OWNER_KEY) == first),
       (True, True, True))


_SECTIONS335.append(_s10_owner)


# ── running ──────────────────────────────────────────────────────────────────────────────────────
def _cleanup335():
    _db335.session.rollback()
    _Proxy335.query.filter(_Proxy335.remote_id.in_(_ROWS335["remotes"] or [0])).delete(synchronize_session=False)
    for model, ids in ((_Site335, _ROWS335["sites"]), (_Grp335, _ROWS335["groups"]), (_User335, _ROWS335["users"]),
                       (_Remote335, _ROWS335["remotes"])):
        for i in ids:
            row = _db335.session.get(model, i)
            if row is not None:
                _db335.session.delete(row)
    _db335.session.commit()
    _wh335.forget_ready()
    _dns335._REMOTE.clear()


def _ran335(step, *args):
    """Run one section: True when it ran to the end, else False (the traceback kept in _ran335.last)."""
    import traceback
    try:
        step(*args)
        _ran335.last = ""
        return True
    except Exception:  # noqa: BLE001 - a section that raises is reported by name and the rest still run
        from flask import has_app_context
        if has_app_context():
            _db335.session.rollback()
        _ran335.last = traceback.format_exc()[-1500:]
        return False


_ran335.last = ""
for _sec335 in _OUTSIDE335:
    check("part335: %s ran to the end" % _sec335.__name__, _ran335(_sec335), _ran335.last)
_trips335 = len(_P9_TRIPPED)
with _p9.app_context():
    try:
        _p9_arm(who="part335")
        _su335 = _User335(username="p335-super", password_hash=os.urandom(8).hex(), is_superadmin=True, is_active=True)
        _db335.session.add(_su335)
        _db335.session.commit()
        _ROWS335["users"].append(_su335.id)
        _st335 = _NS335(su=_Client335(_su335.id), local=_remote335("p335-local", "127.0.0.1", is_local=True),
                        managed=_remote335("p335-managed", "198.51.100.35"),
                        seen=_remote335("p335-seen", "198.51.100.36"))
        for _sec335 in _SECTIONS335:
            check("part335: %s ran to the end" % _sec335.__name__, _ran335(_sec335, _st335), _ran335.last)
            _p9_restore_all()
            _p9_arm(who="part335")
        eq("part335: nothing reached a host (part12's tripwire)", _P9_TRIPPED[_trips335:], [])
    finally:
        _p9_restore_all()
        _cleanup335()
