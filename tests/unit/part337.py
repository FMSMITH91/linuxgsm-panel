"""Part 337 of the unit suite: the firewall fixes of review 6 (ufw lock-outs and exposure).

1. The websites' ports 80/443 (ssh_manager.websites.ports_apply, through the Put online route and reconcile_proxy):
   a rule another rule already decides is left to it and never taken over, only the websites' own labelled rules
   are deleted, by number naming the rule, the read and the writes are one hold of the host's ufw lock, and 80/443
   are left alone where they are the panel's or SSH's, or where the panel sits behind a reverse proxy; sources
   compare as ufw stores them; with ufw off nothing changes and the answer says so (the Tunnel path too).
2. A Firewall-page rate limit (or lifting one) refuses the websites' own labelled rule, which it would replace.

HOW IT RUNS. part12's app and its database. ufw is a stand-in (_Ufw337) that answers the panel's privileged ufw verbs
the way ufw 0.36 does what the project has measured: an add that differs from a rule only in comment or action
REPLACES it in place, a delete by spec removes the rule whatever its comment, and `ufw status numbered` lists the
IPv4 rules before the IPv6 ones. Nothing reaches a host (part12's tripwire is armed).
"""
import datetime as _dt337
import ipaddress as _ip337
import logging as _logging337
import os
import threading as _thr337
from types import SimpleNamespace as _NS337

from flask import g as _g337

from unit.part01 import check, eq
from unit.part12 import _P9_TRIPPED, _p9, _p9_arm, _p9_client, _p9_json, _p9_patch, _p9_restore_all
from panel.core import config as _cfg337
from panel.core.config import encrypt_secret as _enc337
from panel.db.models import (RemoteServer as _Remote337, User as _User337, Website as _Site337,
                             WebsiteDomain as _Dom337, db as _db337)
from panel.ops.ssh_manager import firewall as _fw337
from panel.ops.ssh_manager import hosts as _hosts337
from panel.ops.ssh_manager import websites as _sw337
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
        """ufw's set_rule: skip an identical rule, REPLACE one differing only in action or comment, else append."""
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
    said = _sw337.PORT_BUSY.format(port=443, address="0.0.0.0", program="caddy")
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
                         _s2_limit):
            check("part337: %s ran to the end" % _step337.__name__, _ran337(_step337, _st337) is None, _ran337.last)
            _p9_arm(who="part337")
        eq("part337: nothing reached a host (part12's tripwire)", _P9_TRIPPED[_trips337:], [])
    finally:
        _p9_restore_all()
        _cleanup337()
