"""Part 337 of the unit suite: the firewall fixes of review 6 (ufw lock-outs and exposure).

1. The websites' ports 80/443 (ssh_manager.websites.ports_apply, through the Put online route and reconcile_proxy):
   a rule another rule already decides is left to it and never taken over, only the websites' own labelled rules
   are deleted, by number naming the rule, the read and the writes are one hold of the host's ufw lock, and 80/443
   are left alone where they are the panel's or SSH's, or where the panel sits behind a reverse proxy; sources
   compare as ufw stores them; with ufw off nothing changes and the answer says so (the Tunnel path too).
2. A Firewall-page rate limit (or lifting one) refuses the websites' own labelled rule, which it would replace.
3. A panel port move (POST /api/panel/change-port) opens the new port only as the current one is reached now:
   nothing public while the panel is served over Tailscale, only the families open to everyone, never over a rule
   that already decides the new port.
4. Prepare & Secure (remote_bootstrap_vps): no public SSH limit where SSH is not open to everyone (unless chosen),
   the panel's own session let in from its own source, and the Firewall page's enable guard before UFW goes on.

HOW IT RUNS. part12's app and its database. ufw is a stand-in (_Ufw337) that answers the panel's privileged ufw verbs
the way ufw 0.36 does what the project has measured: an add that differs from a rule only in comment or action
REPLACES it in place, a delete by spec removes the rule whatever its comment, and `ufw status numbered` lists the
IPv4 rules before the IPv6 ones. Nothing reaches a host (part12's tripwire is armed).
"""
import datetime as _dt337
import ipaddress as _ip337
import logging as _logging337
import os
import re as _re337
import threading as _thr337
from types import SimpleNamespace as _NS337

from flask import g as _g337

from unit.part01 import check, eq
from unit.part12 import (P9_ADMIN, _P9_TRIPPED, _p9, _p9_arm, _p9_client, _p9_json, _p9_patch, _p9_patch_sm,
                         _p9_restore_all, _p9_so)
from unit.part116 import _boot116, _saved116
from panel.core import config as _cfg337
from panel.core.config import encrypt_secret as _enc337
from panel.db.models import (RemoteServer as _Remote337, User as _User337, Website as _Site337,
                             WebsiteDomain as _Dom337, db as _db337)
from panel.ops.ssh_manager import _core as _core337
from panel.ops.ssh_manager import firewall as _fw337
from panel.ops.ssh_manager import ufweval as _ue337
from panel.ops.ssh_manager import hosts as _hosts337
from panel.ops.ssh_manager import websites as _sw337
from panel.routes import remote_bootstrap as _rb337
from panel.routes import remote_security as _rs337
from panel.routes import websites as _w337
from panel.routes import websites_domains as _wd337
from panel.routes import websites_proxy as _wpr337

_ROWS337 = {"remotes": [], "users": []}
_LABEL337 = "lgsmpanel-websites"


class _Lock337:
    """The host's ufw lock as a stand-in: re-entrant, counting how often it was taken."""

    def __init__(self):
        self.lock, self.depth, self.taken = _thr337.RLock(), 0, 0

    def __enter__(self):
        self.lock.acquire()
        self.depth += 1
        self.taken += 1
        return self

    def __exit__(self, *_exc):
        self.depth -= 1
        self.lock.release()
        return False


class _Ufw337:
    """ufw 0.36 as the panel's privileged verbs meet it, and the parts of ssh_manager._core the callers use.

    `rules`: [{"to", "action", "src", "comment", "v6"}] in each family's own order. `calls`: every verb
    sent with its arguments and whether the host's ufw lock was held at the time.
    """

    _log = _logging337.getLogger("part337")

    def __init__(self, rules=(), active=True, local=True):
        self.rules = [dict(r) for r in rules]
        self.active, self.local, self.calls = active, local, []
        self.lk = _Lock337()

    # ── ssh_manager._core's surface ──
    def is_local_server(self, _remote):
        return self.local

    def helper_present(self):
        return True

    def ufw_lock(self, _remote):
        return self.lk

    def run_privileged(self, _remote, verb, args=(), **_kw):
        args = [str(a) for a in args]
        self.calls.append((verb, args, self.lk.depth > 0))
        fn = getattr(self, "_v_" + verb.replace("-", "_"), None)
        return fn(*args) if fn else ("", "", 0)

    # ── what the stand-in lists ──
    def ordered(self):
        return [r for r in self.rules if not r["v6"]] + [r for r in self.rules if r["v6"]]

    @staticmethod
    def detail(r):
        to = r["to"] + (" (v6)" if r["v6"] and r["src"] == "Anywhere" else "")
        src = r["src"] + (" (v6)" if r["v6"] and r["src"] == "Anywhere" else "")
        return "%-26s %s IN    %-26s%s" % (to, r["action"], src, (" # " + r["comment"]) if r["comment"] else "")

    def listing(self):
        if not self.active:
            return "Status: inactive\n"
        body = "".join("[%2d] %s\n" % (i + 1, self.detail(r)) for i, r in enumerate(self.ordered()))
        return "Status: active\n\n     To                         Action      From\n     --                         ------      ----\n" + body

    def writes(self):
        """The verbs that change the rules, without whether the lock was held."""
        return [(v, a) for v, a, _held in self.calls if v.startswith("ufw-") and v not in ("ufw-status", "ufw-show-added",
                                                                                        "ufw-stored-rules")]

    # ── ufw's own matching ──
    @staticmethod
    def _src(text):
        try:
            net = _ip337.ip_network(text, strict=False)
        except ValueError:
            return text, False
        if net.prefixlen == 0:
            return "Anywhere", net.version == 6
        return (str(net.network_address) if net.num_addresses == 1 else str(net)), net.version == 6

    def _set(self, to, action, src, comment, fams):
        """Model ufw's set_rule: skip an identical rule, REPLACE one differing only in action or comment, else append."""
        for v6 in fams:
            same = [r for r in self.rules if (r["to"], r["src"], r["v6"]) == (to, src, v6)]
            if same:
                same[0].update(action=action, comment=comment)
            else:
                self.rules.append({"to": to, "action": action, "src": src, "comment": comment, "v6": v6})
        return "Rules updated", "", 0

    def _drop(self, pick):
        before = len(self.rules)
        self.rules = [r for r in self.rules if not pick(r)]
        return ("Rule deleted" if len(self.rules) < before else "Could not delete non-existent rule"), "", 0

    def _v_ufw_status(self, *_a):
        return self.listing(), "", 0

    def _v_ufw_allow_proto_port(self, proto, port, comment=""):
        return self._set("%s/%s" % (port, proto), "ALLOW", "Anywhere", comment, (False, True))

    def _v_ufw_allow_port(self, spec, comment=""):
        return self._set(spec, "ALLOW", "Anywhere", comment, (False, True))

    def _v_ufw_limit_port(self, spec):
        return self._set(spec, "LIMIT", "Anywhere", "", (False, True))

    def _v_ufw_allow_port_family(self, family, port, proto, comment=""):
        return self._set("%s/%s" % (port, proto), "ALLOW", "Anywhere", comment, {"v4": (False,), "v6": (True,)}[family])

    def _v_ufw_allow_from_port(self, src, port, proto, comment=""):
        src, v6 = self._src(src)
        return self._set("%s/%s" % (port, proto), "ALLOW", src, comment, (v6,))

    def _v_ufw_delete_allow_proto_port(self, proto, port):
        return self._drop(lambda r: (r["to"], r["src"], r["action"]) == ("%s/%s" % (port, proto), "Anywhere", "ALLOW"))

    def _v_ufw_delete_allow_from_port(self, src, port, proto):
        src, v6 = self._src(src)
        return self._drop(lambda r: (r["to"], r["src"], r["action"], r["v6"]) == ("%s/%s" % (port, proto), src, "ALLOW", v6))

    def _v_ufw_delete_num_if(self, num, text):
        rows = self.ordered()
        n = int(num)
        if not 1 <= n <= len(rows) or " ".join(self.detail(rows[n - 1]).split()) != text:
            return "", "the rule moved", 3
        gone = rows[n - 1]
        self.rules = [r for r in self.rules if r is not gone]
        return "Rule deleted", "", 0

    def _v_ufw_delete_num(self, num):
        rows = self.ordered()
        gone = rows[int(num) - 1]
        self.rules = [r for r in self.rules if r is not gone]
        return "Rule deleted", "", 0


def _r337(to, action="ALLOW", src="Anywhere", comment="", v6=False):
    return {"to": to, "action": action, "src": src, "comment": comment, "v6": v6}


def _both337(to, action="ALLOW", comment=""):
    """One rule as ufw writes it for both families."""
    return [_r337(to, action, comment=comment), _r337(to, action, comment=comment, v6=True)]


def _proxy337(mode="public", cidrs=()):
    return _NS337(exposure_mode=mode, cidrs=lambda: list(cidrs), presets=lambda: [], origin_pull_mtls=False,
                  tunnel_provider="", custom_trusted=False, url_nets=lambda: [])


def _host_facts337(protected=(22,), panel=(), trust_proxy=False):
    """The host facts ports_apply reads: SSH's and the panel's ports, and whether the panel sits behind a proxy."""
    _p9_patch(_hosts337, "protected_host_ports", lambda _r: set(protected))
    _p9_patch(_fw337, "_fwa_panel_ports", lambda _r: (set(panel), set()))
    _p9_patch(_fw337, "_config_unreadable", lambda: False)
    real = _cfg337.load_config
    _p9_patch(_cfg337, "load_config", lambda *a, **k: dict(real(*a, **k), trust_proxy=trust_proxy))


def _apply337(ufw, proxy, enabled):
    _p9_patch(_sw337, "_core", ufw)
    return _sw337.ports_apply(_NS337(id=0, is_local=True), proxy, enabled)


# ── 1. the websites' ports 80/443 ──────────────────────────────────────────────────────────────────


class _Client337:
    """A test client for `uid` that never reuses another request's signed-in user (part300's reason)."""

    def __init__(self, uid):
        self.c = _p9_client(uid)

    def post(self, *a, **k):
        _g337.pop("_login_user", None)
        return self.c.post(*a, **k)


def _state337():
    host = _Remote337(name="p337-host", host="198.51.100.37", port=22, username="u", auth_method="key",
                      auth_credential="", is_local=False, public_ip="11.22.33.37")
    _db337.session.add(host)
    _db337.session.commit()
    _ROWS337["remotes"].append(host.id)
    _w337.proxy_row(host.id).installed_version = "2.10.2"
    site = _Site337(remote_id=host.id, name="p337-site", kind="static", state="running", enabled=False)
    _db337.session.add(site)
    _db337.session.flush()
    site.account, site.port, site.proxy_secret = "ws%d" % site.id, 20000 + site.id % 900, _enc337("t" * 40)
    _db337.session.add(_Dom337(website_id=site.id, domain="p337.example.org", is_primary=True, dns_state="matching",
                               verified_at=_dt337.datetime(2026, 1, 1)))
    su = _User337(username="p337-super", password_hash=os.urandom(8).hex(), is_superadmin=True, is_active=True)
    _db337.session.add(su)
    _db337.session.commit()
    _ROWS337["users"].append(su.id)
    return _NS337(host=host, site=site, su=su)


def _route337(st, ufw, busy):
    """Put the site online through the route, the web proxy answering busy (or applied), with `ufw` as the host's."""
    _p9_patch(_sw337, "_core", ufw)
    _p9_patch(_wd337, "check_all", lambda site: None)
    _p9_patch(_sw337, "proxy_stop", lambda *a, **k: (True, _sw337.OK_PROXY_STOPPED))
    _p9_patch(_sw337, "proxy_status", lambda *a, **k: (True, ""))
    said = _sw337.PORT_BUSY.format(port=443, address="203.0.113.37", program="caddy")
    _p9_patch(_sw337, "proxy_apply", lambda *a, **k: (False, said) if busy else (True, _sw337.OK_APPLIED))
    r = _Client337(st.su.id).post("/websites/%d/enable" % st.site.id)
    _db337.session.expire_all()
    return r, _db337.session.get(_Site337, st.site.id).enabled


def _s1_takeover(st):
    _host_facts337()
    panel = _both337("443/tcp", comment="LinuxGSM Panel")
    ufw = _Ufw337(panel)
    r, online = _route337(st, ufw, busy=True)
    eq("websites G1: Put online with the web proxy refused (443 busy) leaves the panel's own 443/tcp rule as it was "
       "(comment and all) and sends no ufw write naming 443; the 80 rule it added is taken back by number",
       (r.status_code != 200 or not _p9_json(r).get("success"), online, ufw.rules,
        [w for w in ufw.writes() if "443" in " ".join(w[1])],
        [w[0] for w in ufw.writes()]),
       (True, False, panel, [], ["ufw-allow-proto-port", "ufw-delete-num-if", "ufw-delete-num-if"]))


def _s1_control(st):
    _host_facts337()
    ufw = _Ufw337()
    r, online = _route337(st, ufw, busy=False)
    added = sorted((x["to"], x["v6"]) for x in ufw.rules if x["comment"] == _LABEL337)
    off = _Client337(st.su.id).post("/websites/%d/disable" % st.site.id)
    eq("websites G1 (control): Put online on a firewall with no rule for 80/443 opens both, labelled, in both families; "
       "taking the site offline removes exactly those, by number",
       (r.status_code, online, added, off.status_code, ufw.rules,
        sorted({w[0] for w in ufw.writes()})),
       (200, True, [("443/tcp", False), ("443/tcp", True), ("80/tcp", False), ("80/tcp", True)], 200, [],
        ["ufw-allow-proto-port", "ufw-delete-num-if"]))


def _s1_deny_and_held(_st):
    _host_facts337()
    deny = _both337("443/tcp", "DENY") + _both337("80", comment="kept")
    ufw = _Ufw337(deny)
    ok, said = _apply337(ufw, _proxy337(), True)
    eq("websites G1: an operator's DENY on 443 (and a bare 80 ALLOW of someone else's) is left to decide: nothing is "
       "added or replaced, and the answer names the rules it was left to",
       (ok, ufw.rules, ufw.writes(), "443/tcp DENY" in str(said), "80 ALLOW from Anywhere # kept" in str(said)),
       (True, deny, [], True, True))
    _host_facts337(protected=(22, 443))
    ufw = _Ufw337(_both337("80/tcp", comment=_LABEL337) + _both337("443/tcp", comment=_LABEL337))
    ok, said = _apply337(ufw, _proxy337(), True)
    eq("websites G1: with SSH (or the panel) on 443, Put online's firewall step refuses before any write, naming 443",
       (ok, said, ufw.writes()), (False, _sw337.PORT_HELD.format(port="443"), []))
    ok, said = _apply337(ufw, _proxy337(), False)
    eq("websites G1: ...and the last site offline removes the websites' 80 rules but keeps their 443 rule, saying why",
       (ok, sorted({x["to"] for x in ufw.rules}), _sw337.PORT_HELD_KEPT.format(port="443") in str(said)),
       (True, ["443/tcp"], True))
    _host_facts337(trust_proxy=True)
    ufw = _Ufw337()
    ok, said = _apply337(ufw, _proxy337(), True)
    eq("websites G1: a panel behind a reverse proxy (trust_proxy) gets no websites rule on 80/443, and is told to open "
       "them itself if the sites need them (a tunnel in front of the panel still works)",
       (ok, ufw.writes(), _sw337.PORTS_PROXIED in str(said)), (True, [], True))


def _s1_lock(_st):
    _host_facts337()
    ufw = _Ufw337(_both337("80/tcp", comment=_LABEL337))
    _apply337(ufw, _proxy337("restricted", ["203.0.113.0/24"]), True)
    eq("websites G8: ports_apply reads and writes under ONE hold of the host's ufw lock (no other change lands between)",
       (ufw.lk.taken, all(held for _v, _a, held in ufw.calls), len(ufw.calls) > 2), (1, True, True))


def _s1_sources(_st):
    _host_facts337()
    listed = [_r337("80/tcp", src="203.0.113.7", comment=_LABEL337), _r337("443/tcp", src="203.0.113.7", comment=_LABEL337),
              _r337("80/tcp", src="2001:db8::7", comment=_LABEL337, v6=True),
              _r337("443/tcp", src="2001:db8::7", comment=_LABEL337, v6=True)]
    ufw = _Ufw337(listed)
    runs = [_apply337(ufw, _proxy337("restricted", ["203.0.113.7/32", "2001:db8::7/128"]), True)[0] for _ in range(3)]
    eq("websites G5: a single address on the Restricted list (stored as /32 or /128, listed by ufw bare) is the same "
       "rule: three applies in a row send no ufw write and the rules stay",
       (runs, ufw.writes(), ufw.rules), ([True] * 3, [], listed))
    ufw = _Ufw337()
    _apply337(ufw, _proxy337("restricted", ["198.51.100.0/24"]), True)
    _apply337(ufw, _proxy337("restricted", ["198.51.100.0/24"]), True)
    eq("websites G5 (control): a network on the list is added once, labelled, and a second apply changes nothing",
       ([w[0] for w in ufw.writes()], sorted(r["to"] for r in ufw.rules)),
       (["ufw-allow-from-port", "ufw-allow-from-port"], ["443/tcp", "80/tcp"]))


def _tunnel337(st, ufw):
    """The proxy settings' apply in tunnel mode with the connector refused, `ufw` as the host's: its answer."""
    _p9_patch(_sw337, "_core", ufw)
    _p9_patch(_sw337, "tunnel_apply", lambda *a, **k: (False, _sw337.TUNNEL_FAILED))
    row = _w337.proxy_row(st.host.id)
    row.exposure_mode, row.tunnel_provider = "tunnel", "cloudflare"
    try:
        return _wpr337._apply(st.host, row)
    finally:
        row.exposure_mode, row.tunnel_provider = "public", ""
        _db337.session.commit()


def _s1_ufw_off(st):
    _host_facts337()
    stored = _both337("80/tcp", comment=_LABEL337)
    ufw = _Ufw337(stored, active=False)
    got = [_apply337(ufw, _proxy337(), on) for on in (True, False)]
    eq("websites G6: with ufw off, Put online and the last site offline change no stored rule and say ufw is off "
       "and its stored rules were not changed (never 'ports set')",
       (got, ufw.writes(), ufw.rules), ([(True, _sw337.UFW_OFF)] * 2, [], stored))
    ok, said = _tunnel337(st, _Ufw337(stored, active=False))
    eq("websites G6: switching to Tunnel with ufw off (the connector refused) says the stored rules were not "
       "changed, not that 80 and 443 are closed",
       (ok, _sw337.UFW_OFF in str(said), _wpr337.S_TUNNEL_CLOSED in str(said)), (False, True, False))
    ufw = _Ufw337(stored)
    ok, said = _tunnel337(st, ufw)
    eq("websites G6 (control): with ufw on, Tunnel closes the websites' rules and says 80 and 443 are closed",
       (ok, _wpr337.S_TUNNEL_CLOSED in str(said), ufw.rules), (False, True, []))


def _groups337(ufw):
    """The sim's rules as firewall.remote_ufw_status groups them."""
    rows = [{"num": str(i + 1), "detail": _re337.sub(r"\s{2,}", "  ", ufw.detail(r).strip())}
            for i, r in enumerate(ufw.ordered())]
    return _fw337._group_ufw_rules(rows)


# ── 2. a rate limit on the websites' own rule ──────────────────────────────────────────────────────


def _s2_limit(_st):
    labelled = _both337("443/tcp", comment=_LABEL337)
    ufw = _Ufw337(labelled)
    _p9_patch(_hosts337, "_core", ufw)
    ok, said = _hosts337.remote_ufw_limit_port(_NS337(id=0), 443, "tcp")
    eq("websites G7: a rate limit on 443 held by the websites' labelled rule is refused, naming the rule; nothing is "
       "written, so the label the websites close by stays",
       (ok, "websites' own firewall rule" in str(said), ufw.writes(), ufw.rules), (False, True, [], labelled))
    ok, said = _hosts337.remote_ufw_limit_port(_NS337(id=0), 443, "tcp", limit=False)
    eq("websites G7: ...and so is lifting a rate limit there", (ok, "websites' own firewall rule" in str(said)),
       (False, True))
    ufw = _Ufw337(_both337("443/tcp", comment="nginx"))
    _p9_patch(_hosts337, "_core", ufw)
    ok, _said = _hosts337.remote_ufw_limit_port(_NS337(id=0), 443, "tcp")
    eq("websites G7 (control): a public 443 rule of anyone else's is rate limited as before",
       (ok, sorted({(r["to"], r["action"]) for r in ufw.rules})), (True, [("443/tcp", "LIMIT")]))


# ── 3. a panel port move ───────────────────────────────────────────────────────────────────────────

_ANY337 = "0.0.0.0"  # nosec B104 - a stored bind address the route is asked to accept, not a bind


def _move337(ufw, tailnet=False):
    """POST /api/panel/change-port 5000 -> 5055 on 0.0.0.0, `ufw` as the panel host's: (reply, saved port)."""
    _p9_patch(_hosts337, "_core", ufw)
    _p9_patch_sm("remote_ufw_status", lambda r: {"installed": True, "enabled": True, "groups": _groups337(ufw)})
    _p9_patch_sm("remote_ufw_default_allows_in", lambda r: False)    # the default incoming policy is deny
    _p9_patch(_rs337, "remote_ufw_close_port", lambda r, p, *a, **k: (True, "closed"))
    _p9_patch(_p9_so, "ensure_panel_fail2ban", lambda log, port, wl=None: (True, "j"))
    _p9_patch(_p9_so, "panel_fail2ban_status", lambda: {"installed": True})
    _p9_patch(_p9_so, "port_in_use", lambda port: False)
    _p9_patch(_p9_so, "host_has_ip", lambda ip: True)
    _p9_patch(_p9_so, "record_panel_port", lambda port: (True, ""))
    _p9_patch(_p9_so, "restart_panel", lambda *a, **k: (True, "p337"))
    try:
        _saved116(port=5000, bind_host=_ANY337, tailscale_setup_done=tailnet)
        with _boot116(BOOT_PORT=5000):
            body = _p9_json(_p9_client(P9_ADMIN).post("/api/panel/change-port", json={"port": 5055, "bind_host": _ANY337}))
        return body, _cfg337.load_config().get("port")
    finally:
        _saved116(port=5000, bind_host=_ANY337, tailscale_setup_done=False)


def _s3_move(_st):
    ufw = _Ufw337([_r337("Anywhere on tailscale0")])
    body, port = _move337(ufw, tailnet=True)
    eq("panel move G4: a panel served over Tailscale (its public port closed) moves without any public rule: the new "
       "port stays tailnet-only and the answer says so",
       (body.get("success"), port, ufw.writes(), "kept tailnet-only" in str(body.get("message"))), (True, 5055, [], True))
    deny = _both337("5055/tcp", "DENY")
    ufw = _Ufw337(_both337("5000/tcp", comment="LinuxGSM Panel") + deny)
    body, port = _move337(ufw)
    eq("panel move G4: an operator's DENY on the new port is never turned into an ALLOW: the move is refused, naming "
       "the rule, and nothing is saved",
       (body.get("success"), port, ufw.writes(), "5055/tcp DENY" in str(body.get("message"))), (False, 5000, [], True))
    ufw = _Ufw337([_r337("5000/tcp", comment="LinuxGSM Panel")])
    body, port = _move337(ufw)
    eq("panel move G4: a panel open to everyone over IPv4 only gets the new port over IPv4 only",
       (body.get("success"), port, ufw.writes()),
       (True, 5055, [("ufw-allow-port-family", ["v4", "5055", "tcp", "LinuxGSM Panel"])]))
    ufw = _Ufw337(_both337("5000/tcp", comment="LinuxGSM Panel"))
    body, port = _move337(ufw)
    eq("panel move G4 (control): a panel open to everyone in both families gets the new port opened in both",
       (body.get("success"), port, sorted((r["to"], r["v6"]) for r in ufw.rules if r["to"] == "5055/tcp")),
       (True, 5055, [("5055/tcp", False), ("5055/tcp", True)]))


# ── 4. Prepare & Secure ────────────────────────────────────────────────────────────────────────────


def _bootstrap337(ufw, public_ssh=False, refusal=None, session=True):
    """remote_bootstrap_vps with only its UFW step's facts real: (ok, message, log)."""
    for name, value in (("run_privileged", ufw.run_privileged), ("ufw_lock", ufw.ufw_lock),
                        ("run_command", lambda s, cmd, **k: ("NO\n", "", 0)),
                        ("write_root_file", lambda *a, **k: ("", "", 0)), ("is_local_server", lambda s: False),
                        ("_wait_for_dpkg_lock", lambda *a, **k: True), ("_restart_sshd", lambda *a, **k: ("", "", 0))):
        _p9_patch(_core337, name, value)
    for name, value in (("_bootstrap_node", lambda s: []), ("install_gamedig", lambda s, timeout=600: ("", 0)),
                        ("_write_node_tools_cron", lambda s: True), ("_bootstrap_ssh_ports", lambda s: ["22"]),
                        ("_r38a_session_conn", lambda s: _ue337.Conn(4, _ip337.ip_address("100.64.0.9"),
                                                                      _ip337.ip_address("100.64.0.2"), 22,
                                                                      "tailscale0", "ssh") if session else None)):
        _p9_patch(_hosts337, name, value)
    st = {"read_ok": True, "installed": True, "enabled": ufw.active, "ipv6": True, "incoming": "deny"}
    _p9_patch(_fw337, "_fwa_checked_settings", lambda s: (st, None))
    _p9_patch(_fw337, "_fwa_rule_groups", lambda s, st=None: _groups337(ufw))
    _p9_patch(_fw337, "_fwa_policy_refusal", lambda *a, **k: refusal)
    return _hosts337.remote_bootstrap_vps(_NS337(id=9337, host="203.0.113.37", auth_method="key", port=22),
                                          set_timezone="", enable_ufw="public" if public_ssh else True,
                                          install_lgsm_deps=False, install_fail2ban=False, do_reboot=False)


def _public337(ufw, port="22/tcp"):
    return sorted((r["v6"], r["action"]) for r in ufw.rules if r["to"] == port and r["src"] == "Anywhere")


def _s4_bootstrap(_st):
    ufw = _Ufw337([_r337("Anywhere on tailscale0")])
    ok, _msg, log = _bootstrap337(ufw)
    eq("bootstrap G2: on a host whose SSH is tailnet-only, Prepare & Secure adds no public SSH rule; the panel's own "
       "session gets a rule from its own address only, and the log says SSH was kept as it is reached",
       (ok, _public337(ufw), ("ufw-allow-from-port", ["100.64.0.9", "22", "tcp", "SSH panel"]) in ufw.writes(),
        "no public rule was added" in log, ("ufw-enable", []) in ufw.writes()),
       (True, [], True, True, True))
    ufw = _Ufw337(_both337("22/tcp"))
    _bootstrap337(ufw)
    eq("bootstrap G2 (control): SSH already open to everyone in both families is rate limited in place, as before",
       _public337(ufw), [(False, "LIMIT"), (True, "LIMIT")])
    ufw = _Ufw337([_r337("Anywhere on tailscale0")])
    _bootstrap337(ufw, public_ssh=True)
    eq("bootstrap G2: ...and public SSH (rate limited) is added only where the operator chose it",
       _public337(ufw), [(False, "LIMIT"), (True, "LIMIT")])


def _s4_route(st):
    seen = []
    _p9_patch(_rb337, "_begin_bootstrap", lambda app, rid, opts, uid: (seen.append(dict(opts)), (True, ""))[1])
    _p9_patch(_rb337, "log_action", lambda *a, **k: None)
    url = "/api/remote/%d/bootstrap" % st.host.id
    replies = [_Client337(st.su.id).post(url, json=body).status_code for body in (
        {"enable_ufw": True}, {"enable_ufw": True, "public_ssh": True}, {"enable_ufw": False, "public_ssh": True},
        {"public_ssh": "yes"})]
    eq("bootstrap G2 (route): public SSH is off unless asked; asked, the job gets enable_ufw 'public' (UFW off stays "
       "off), and a public_ssh that is not a JSON boolean is a 400",
       (replies, [o.get("enable_ufw") for o in seen], ["public_ssh" in o for o in seen]),
       ([200, 200, 200, 400], [True, "public", False], [False, False, False]))


def _s4_guard(_st):
    why = "Not changed, because this could lock the panel or SSH out of the host: p337 gap."
    ufw = _Ufw337(_both337("22", "DENY") + _both337("22/tcp"), active=False)
    ok, msg, log = _bootstrap337(ufw, refusal=why)
    eq("bootstrap G3: when the Firewall page's enable guard refuses (a stored DENY above the limit, IPv6 dropped "
       "whole), UFW's policy and switch are left as they were before the reboot, and the job says so",
       (ok, [w for w in ufw.writes() if w[0] in ("ufw-default", "ufw-enable")], why in log, "NOT enabled" in msg),
       (False, [], True, True))
    ufw = _Ufw337(_both337("22/tcp"), active=False)
    ok, _msg, _log = _bootstrap337(ufw)
    eq("bootstrap G3 (control): with the guard satisfied, the default deny and the switch go ahead",
       (ok, [w for w in ufw.writes() if w[0] in ("ufw-default", "ufw-enable")]),
       (True, [("ufw-default", ["deny", "incoming"]), ("ufw-default", ["allow", "outgoing"]), ("ufw-enable", [])]))


def _cleanup337():
    _db337.session.rollback()
    for model, ids in ((_User337, _ROWS337["users"]), (_Remote337, _ROWS337["remotes"])):
        for i in ids:
            row = _db337.session.get(model, i)
            if row is not None:
                _db337.session.delete(row)
    _db337.session.commit()


def _ran337(step, st):
    """Run one section: None when it ran to the end, else the traceback."""
    import traceback
    try:
        step(st)
        _ran337.last = ""
        return None
    except Exception:  # noqa: BLE001 - a section that raises is reported by name and the rest still run
        _db337.session.rollback()
        _ran337.last = traceback.format_exc()[-1500:]
        return _ran337.last
    finally:
        _p9_restore_all()


_ran337.last = ""
_trips337 = len(_P9_TRIPPED)
with _p9.app_context():
    try:
        _p9_arm(who="part337")
        _st337 = _state337()
        for _step337 in (_s1_takeover, _s1_control, _s1_deny_and_held, _s1_lock, _s1_sources, _s1_ufw_off,
                         _s2_limit, _s3_move, _s4_bootstrap, _s4_route, _s4_guard):
            check("part337: %s ran to the end" % _step337.__name__, _ran337(_step337, _st337) is None, _ran337.last)
            _p9_arm(who="part337")
        eq("part337: nothing reached a host (part12's tripwire)", _P9_TRIPPED[_trips337:], [])
    finally:
        _p9_restore_all()
        _cleanup337()
