"""Part 332 of the unit suite: one website tenant can neither take another's domain nor lift or cause its bans.

1. A domain is served only once it is shown to be its site's: a TXT record at _lgsm-verify.<domain> holding the
   site's own value, asked whenever DNS is not an exact match of the host's addresses (a CDN, a tunnel) and always
   for a customer. A customer's CDN-fronted domain is not served until then; an operator's site whose domain points
   exactly here needs no record. A customer cannot even hold a subdomain of a domain another site uses without the
   record. A superadmin may serve one without it, with a reason that is kept, shown and audited. Domains served
   before records existed keep being served (data migration 6). The TXT client reads a real UDP answer.
2. Unblock across tenants: a ban is credited to every site its counted lines asked for and a second ban adds to it;
   a customer lifts only a ban whose every site is theirs, and only if it is still the ban they saw (compared and
   removed under the deny list's lock); the helper lifts only that ban's jails; a lift is audited on every site.
3. One tenant never bans another's visitors: a site's own denied paths no longer feed the host-wide scan jail, and a
   scan path a browser was sent to by another site (Sec-Fetch-Site cross-site or same-site) is not counted.
4. Two tenants on one domain: a site of one customer in a folder of another's domain needs an explicit confirmation
   that names both; the same tenant needs none.
5. A name already taken in a website's files is a sentence, never the file layer's internal marker; only a superadmin
   gives a new website to a customer.

HOW IT RUNS. part12's app and database for the routes, every host call at its seam (part12's tripwire armed, so
nothing reaches a host); DNS answers and TXT records from tables here. The root helper is loaded by path and its
guard verbs run over a scratch folder, fail2ban answered by a stand-in that runs the action's own unban.
"""
import contextlib as _ctx332
import io as _io332
import json as _json332
import os
import shutil as _shutil332
import socket as _socket332
import struct as _struct332
import tempfile as _tf332
import threading as _thr332
import time as _time332
from datetime import datetime as _dt332, timezone as _tz332
from types import SimpleNamespace as _NS332

from flask import g as _g332

from unit.part01 import _root, check, eq
from unit.part12 import _P9_TRIPPED, _p9, _p9_arm, _p9_client, _p9_json, _p9_patch, _p9_restore_all
from panel.core import config as _cfg332
from panel.core.clock import utcnow as _utcnow332
from panel.db import models as _models332
from panel.db.models import (AuditLog as _Audit332, Group as _Group332, RemoteServer as _Remote332,
                             User as _User332, Website as _Site332, WebsiteDomain as _Dom332,
                             WebsiteProxy as _Proxy332, db as _db332)
from panel.ops.ssh_manager import files as _files332
from panel.ops.ssh_manager import websites as _sw332
from panel.routes import websites as _w332
from panel.security import auth as _auth332
from panel.services import website_dns as _dns332
from panel.services import website_txt as _txt332
from panel.services import websites_access as _wa332
from panel.services import websites_proxy as _wp332

_TOKEN332 = "q" * 40
_ROWS332 = {"sites": [], "remotes": [], "users": [], "groups": []}
_DNS332 = {}                      # domain -> the DNS state its check finds ("matching" when not named)
_TXT332 = {}                      # record name -> its TXT texts (None: no answer)
_APPLIED332 = []                  # remote ids reconcile_proxy was asked for


class _Client332:
    def __init__(self, uid):
        self.c = _p9_client(uid)

    def _fresh(self):
        _g332.pop("_login_user", None)
        _g332.__dict__.pop("_websites_access_cache", None)

    def post(self, *a, **k):
        self._fresh()
        return self.c.post(*a, **k)

    def get(self, *a, **k):
        self._fresh()
        return self.c.get(*a, **k)


def _rows332():
    r = _Remote332(name="p332-host", host="127.0.0.1", port=22, username="u", auth_method="key", auth_credential="",
                   is_local=True, public_ip="198.51.100.132")
    su = _User332(username="p332-super", password_hash=os.urandom(8).hex(), is_superadmin=True, is_active=True)
    _db332.session.add_all([r, su])
    _db332.session.commit()
    _ROWS332["remotes"].append(r.id)
    _ROWS332["users"].append(su.id)
    return _NS332(host=r, su=su)


def _site332(st, name, domain=True, remote=None, **kw):
    s = _Site332(remote_id=(remote or st.host).id, name=name, kind="static", state=kw.pop("state", "running"),
                 proxy_secret=_cfg332.encrypt_secret(_TOKEN332), **kw)
    _db332.session.add(s)
    _db332.session.flush()
    s.account, s.port = "ws%d" % s.id, 20500 + s.id % 400
    if domain:
        _db332.session.add(_Dom332(website_id=s.id, domain="%s.example.org" % name, is_primary=True,
                                   verified_at=_utcnow332(), dns_state="matching", owner_proof="host"))
    _db332.session.commit()
    _ROWS332["sites"].append(s.id)
    return s


def _user332(name, superadmin=False):
    u = _User332(username=name, password_hash=os.urandom(8).hex(), is_superadmin=superadmin, is_active=True)
    u.totp_enabled = True         # a customer must have 2FA (WEBSITES_CUSTOMER_2FA): these have
    _db332.session.add(u)
    _db332.session.commit()
    _ROWS332["users"].append(u.id)
    return u


def _customer332(label, sites):
    """A customer account in its own customer group holding the customer permissions on `sites`."""
    u = _user332("p332-%s" % label)
    grp = _wa332.make_customer_group(label, sites, sorted(_auth332.CUSTOMER_PERMS))
    u.groups = [grp]
    _db332.session.commit()
    _ROWS332["groups"].append(grp.id)
    return u, grp


def _seams332():
    """DNS answers, TXT records, the proxy's apply and a site's move into a folder, all at their seams."""
    _p9_patch(_dns332, "check", lambda domain, remote, lookup=None: (
        _DNS332.get(domain, "matching"), ["198.51.100.132"], ["198.51.100.132"]))
    _p9_patch(_dns332, "refresh_public_ip", lambda remote, now=None: False)
    _p9_patch(_dns332, "provider", lambda addrs, cdn_nets=None: "cloudflare")
    _p9_patch(_txt332, "lookup", lambda name, servers=None, port=53: _TXT332.get(name))
    _p9_patch(_w332, "reconcile_proxy", lambda remote: _APPLIED332.append(remote.id) or (True, "applied"))
    _p9_patch(_sw332, "install", lambda *a, **k: (True, ""))
    _p9_patch(_sw332, "site_probe", lambda *a, **k: (False, "not asked here"))
    _p9_patch(_sw332, "proxy_status", lambda *a, **k: (False, "not asked here"))


def _dom332(name):
    _db332.session.expire_all()
    return _Dom332.query.filter_by(domain=name).first()


def _api_domains332(client, site):
    got = _p9_json(client.get("/api/websites/%d" % site.id))
    doms = (got.get("site") or {}).get("domains") or got.get("domains") or []
    return {d.get("address") or d.get("domain"): d for d in doms}


# ── 1. A domain is served only once it is shown to be its site's ─────────────────────────────────────
def _s1_customer_cdn(st):
    site = _site332(st, "p332c", domain=False, enabled=True)
    cust, _grp = _customer332("p332ca", [site])
    c = _Client332(cust.id)
    name = "cf-victim.example.net"
    _DNS332[name] = "cdn"
    before = len(_APPLIED332)
    r = c.post("/websites/%d/domains/add" % site.id, json={"domain": name})
    body, row = _p9_json(r), _dom332(name)
    record = "_lgsm-verify." + name
    eq("domain ownership (POST /websites/<id>/domains/add by a customer, DNS through a CDN): the domain is added but "
       "not verified and not served (the proxy is not applied, the configuration does not name it), and the answer "
       "names the TXT record to create and the site's own value",
       (r.status_code, body.get("success"), row is not None and row.verified_at is None, row.owner_proof if row else None,
        len(_APPLIED332) - before, record in (body.get("message") or ""), site.domain_proof in (body.get("message") or ""),
        name in _wp332.site_domains(site)),
       (200, True, True, "", 0, True, True, False))
    tab = _api_domains332(c, site).get(name) or {}
    eq("domain ownership (the Domains tab's JSON): the domain's line names the record and the value to create",
       (record in (tab.get("owner_note") or ""), site.domain_proof in (tab.get("owner_note") or ""), tab.get("owner_proof")),
       (True, True, ""))
    _TXT332[record] = ["unrelated", site.domain_proof]
    r = c.post("/websites/%d/domains/check" % site.id, json={"domain": name})
    row = _dom332(name)
    eq("domain ownership (control: the record holds the site's value, Check again): verified, shown by its record, "
       "applied and served at once",
       (r.status_code, row.verified_at is not None, row.owner_proof, len(_APPLIED332) - before,
        name in _wp332.site_domains(_db332.session.get(_Site332, site.id))),
       (200, True, "txt", 1, True))
    name2 = "p332c-direct.example.net"
    c.post("/websites/%d/domains/add" % site.id, json={"domain": name2})
    row2 = _dom332(name2)
    eq("domain ownership (a customer's domain whose DNS points exactly at this host): still needs its record, so it "
       "is not verified", (row2.dns_state, row2.verified_at is None, row2.owner_proof), ("matching", True, ""))
    _TXT332["_lgsm-verify." + name2] = [_db332.session.get(_Site332, site.id).domain_proof + "x"]
    c.post("/websites/%d/domains/check" % site.id, json={"domain": name2})
    eq("domain ownership (a record holding another value, a site's value with more after it): not shown",
       (_dom332(name2).verified_at is None, _dom332(name2).owner_proof), (True, ""))
    return site, cust


def _s1_operator(st):
    site = _site332(st, "p332op", domain=False)
    su = _Client332(st.su.id)
    su.post("/websites/%d/domains/add" % site.id, json={"domain": "p332op-www.example.org"})
    row = _dom332("p332op-www.example.org")
    eq("domain ownership (control: an operator's site, added by a superadmin, DNS answering exactly this host's "
       "addresses): verified with no record (shown by its address)",
       (row.verified_at is not None, row.owner_proof), (True, "host"))
    _DNS332["p332op-cdn.example.org"] = "cdn"
    su.post("/websites/%d/domains/add" % site.id, json={"domain": "p332op-cdn.example.org"})
    row = _dom332("p332op-cdn.example.org")
    eq("domain ownership (an operator's site behind a CDN): a CDN's address says nothing about who owns the name, so "
       "even the operator's needs the record", (row.verified_at is None, row.owner_proof), (True, ""))
    return site


def _s1_related(st, cust):
    # Another site of the same customer (the first used its hourly room for new domains).
    cust_site = _site332(st, "p332c2", domain=False)
    grp = cust.groups[0]
    grp.websites.append(cust_site)
    _db332.session.commit()
    c = _Client332(cust.id)
    name = "shop.p332op-www.example.org"
    r = c.post("/websites/%d/domains/add" % cust_site.id, json={"domain": name})
    body = _p9_json(r)
    eq("domain ownership (a customer adds a subdomain of a domain the operator's site uses): refused before it is "
       "even held, the answer naming only the record to create (never which site holds the parent)",
       (r.status_code, _dom332(name) is None, "_lgsm-verify." + name in (body.get("message") or ""),
        "p332op" in (body.get("message") or "").replace(name, "").replace("_lgsm-verify.", "")),
       (409, True, True, False))
    parent = "p332op-www.example.org".split(".", 1)[1]
    r2 = c.post("/websites/%d/domains/add" % cust_site.id, json={"domain": "p332-other." + parent})
    eq("domain ownership (control: a customer adds an unrelated domain): it is added (then waits for its record)",
       (r2.status_code, _dom332("p332-other." + parent) is not None), (200, True))
    _TXT332["_lgsm-verify." + name] = [_db332.session.get(_Site332, cust_site.id).domain_proof]
    r3 = c.post("/websites/%d/domains/add" % cust_site.id, json={"domain": name})
    eq("domain ownership (control: the subdomain's record holds the customer site's value): added, and verified",
       (r3.status_code, _dom332(name) is not None and _dom332(name).owner_proof), (200, "txt"))


def _s1_override(st, cust_site, cust):
    name = "p332c-direct.example.net"
    row = _dom332(name)
    c, su = _Client332(cust.id), _Client332(st.su.id)
    r_c = c.post("/websites/%d/domains/override" % cust_site.id, json={"id": row.id, "reason": "mine"})
    r_none = su.post("/websites/%d/domains/override" % cust_site.id, json={"id": row.id, "reason": "  "})
    after_refusals = (_dom332(name).owner_proof, _dom332(name).verified_at is None)
    r = su.post("/websites/%d/domains/override" % cust_site.id,
                json={"id": row.id, "reason": "Registrar account checked by phone"})
    row = _dom332(name)
    tab = _api_domains332(su, cust_site).get(name) or {}
    audit = [a.detail for a in _Audit332.query.filter_by(action="website_domain_override", website_id=cust_site.id)]
    eq("domain ownership (POST .../domains/override): a customer gets 404 and a superadmin with no reason 400, and "
       "neither changes anything; with a reason the domain is served, the reason is kept, shown beside it and audited",
       (r_c.status_code, r_none.status_code, after_refusals, r.status_code, row.owner_proof, row.verified_at is not None,
        "Registrar account checked by phone" in (tab.get("owner_note") or ""),
        any("Registrar account checked by phone" in (d or "") for d in audit)),
       (404, 400, ("", True), 200, "override", True, True, True))


def _s1_tunnel_and_migration(st):
    tun = _Remote332(name="p332-tun", host="127.0.0.2", port=22, username="u", auth_method="key", auth_credential="",
                     is_local=False)
    _db332.session.add(tun)
    _db332.session.commit()
    _ROWS332["remotes"].append(tun.id)
    _db332.session.add(_Proxy332(remote_id=tun.id, exposure_mode="tunnel"))
    site = _site332(st, "p332t", domain=False, remote=tun)
    for name, proof in (("p332t-new.example.org", ""), ("p332t-shown.example.org", "txt"),
                        ("p332t-old.example.org", "old")):
        _db332.session.add(_Dom332(website_id=site.id, domain=name, owner_proof=proof))
    pub = _site332(st, "p332m", domain=False)
    pub.domain_proof = ""
    _db332.session.add(_Dom332(website_id=pub.id, domain="p332m-on.example.org", owner_proof="old",
                               verified_at=_utcnow332(), dns_state="matching"))
    _db332.session.add(_Dom332(website_id=pub.id, domain="p332m-off.example.org", owner_proof="old"))
    _db332.session.commit()
    served = _wp332.site_domains(_db332.session.get(_Site332, site.id), "tunnel")
    eq("domain ownership (tunnel mode, the proxy's render): a domain nobody showed is the site's is not served (it "
       "once was, checked or not); one shown by its record is",
       (sorted(served)), ["p332t-shown.example.org"])
    _models332.domains_verified_before_records()
    _db332.session.commit()
    first = {d: _dom332(d).owner_proof for d in ("p332m-on.example.org", "p332m-off.example.org",
                                                 "p332t-old.example.org")}
    value = _db332.session.get(_Site332, pub.id).domain_proof
    _models332.domains_verified_before_records()
    _db332.session.commit()
    again = {d: _dom332(d).owner_proof for d in first}
    eq("domain ownership (data migration 6): a domain verified before records existed, or on a tunnel host, keeps "
       "being served (legacy); an unverified one waits for its record; a site from before gets its value; running it "
       "again changes nothing",
       (first, len(value or ""), again == first, _db332.session.get(_Site332, pub.id).domain_proof == value,
        sorted(_wp332.site_domains(_db332.session.get(_Site332, site.id), "tunnel"))),
       ({"p332m-on.example.org": "legacy", "p332m-off.example.org": "", "p332t-old.example.org": "legacy"}, 32, True,
        True, ["p332t-old.example.org", "p332t-shown.example.org"]))
    eq("domain ownership (data migration 6 is listed, numbered after the ones before it)",
       [m.__name__ for m, _mark in _models332._DATA_MIGRATIONS][-1:] + [_models332._DATA_MIGRATIONS[-1][1]],
       ["domains_verified_before_records", "PRAGMA user_version = 6"])


def _dns_answer332(query, texts, rcode=0, tc=False, qid=None):
    """A DNS answer to wire `query`: its id (or `qid`) and question echoed, one TXT record per text, names compressed."""
    rid = _struct332.unpack(">H", query[:2])[0] if qid is None else qid
    flags = 0x8180 | rcode | (0x0200 if tc else 0)
    question = query[12:]
    out = _struct332.pack(">HHHHHH", rid, flags, 1, len(texts), 0, 0) + question
    for text in texts:
        parts = [text[i:i + 255].encode() for i in range(0, len(text), 255)] or [b""]
        rdata = b"".join(bytes([len(p)]) + p for p in parts)
        out += b"\xc0\x0c" + _struct332.pack(">HHIH", 16, 1, 60, len(rdata)) + rdata
    return out


def _udp_server332(answer):
    """A one-shot UDP name server on 127.0.0.1 answering with answer(query); -> (port, thread)."""
    s = _socket332.socket(_socket332.AF_INET, _socket332.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    s.settimeout(5)

    def run():
        try:
            data, peer = s.recvfrom(4096)
            s.sendto(answer(data), peer)
        except OSError:
            pass        # nobody asked within the timeout: the lookup under test reports no answer
        finally:
            s.close()
    t = _thr332.Thread(target=run, daemon=True)
    t.start()
    return s.getsockname()[1], t


def _s1_txt_wire():
    name = "_lgsm-verify.p332.example.org"
    long_text = "v" * 300                     # two character-strings, joined
    port, t = _udp_server332(lambda q: _dns_answer332(q, ["abc123", long_text]))
    got = _txt332.lookup(name, servers=["127.0.0.1"], port=port)
    t.join(5)
    port, t = _udp_server332(lambda q: _dns_answer332(q, ["abc123"], qid=(_struct332.unpack(">H", q[:2])[0] + 1) % 65536))
    wrong = _txt332.lookup(name, servers=["127.0.0.1"], port=port)
    t.join(5)
    port, t = _udp_server332(lambda q: _dns_answer332(q, [], rcode=3))
    nxdomain = _txt332.lookup(name, servers=["127.0.0.1"], port=port)
    t.join(5)
    eq("TXT records (website_txt.lookup over a real UDP answer from 127.0.0.1): the records' texts, a long one's "
       "strings joined; an answer with another id is no answer; no such name is no record",
       (got, wrong, nxdomain), (["abc123", long_text], None, []))
    q = _txt332.query("p332.example.org", 7)
    bad = []
    for msg in (_dns_answer332(q, ["x"])[:20], q[:2] + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + q[12:],
                b"\x00\x07\x81\x80\x00\x01\x00\x01" + b"\x00" * 4 + b"\xc0\x0c\x00\x10\x00\x01"):
        try:
            _txt332.parse(msg, 7, "p332.example.org")
            bad.append("parsed")
        except ValueError:
            bad.append("refused")
    eq("TXT records (website_txt.parse): a cut answer, one with no records where it says one, and a name that points "
       "at itself are refused, never read past their end", bad, ["refused", "refused", "refused"])


# ── 2. Unblock across tenants ────────────────────────────────────────────────────────────────────────
def _helper332():
    import importlib.machinery as _mach
    import importlib.util as _ilu
    spec = _ilu.spec_from_loader("panel_helper_p332", _mach.SourceFileLoader(
        "panel_helper_p332", os.path.join(_root, "tools", "panel-helper")))
    mod = _ilu.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_H332 = _helper332()
_GID332 = 4332


def _quiet332(fn, *a):
    out = _io332.StringIO()
    with _ctx332.redirect_stdout(out):
        rc = fn(*a)
    return rc, out.getvalue()


class _F2b332:
    """fail2ban as the helper's action sees it: unbanip runs the action's own unban (website-guard-unban)."""

    def __init__(self):
        self.banned = {"lgsm-web-login": set(), "lgsm-web-scan": set()}
        self.calls = []

    def __call__(self, argv, timeout=60, **k):
        argv = list(argv)
        if argv[1:2] == ["set"] and argv[3:4] == ["unbanip"]:
            self.calls.append(("unbanip", argv[2], argv[4]))
            if argv[4] in self.banned.get(argv[2], ()):
                self.banned[argv[2]].discard(argv[4])
                _H332.do_website_guard_unban([argv[4], argv[2]], "")
                return 0, "1"
            return 255, ""
        if argv[1:2] == ["get"] and argv[3:4] == ["banip"]:
            return 0, " ".join(sorted(self.banned.get(argv[2], ())))
        return 0, ""


class _Tree332:
    """The helper's guard paths in a scratch folder, its writes plain files, fail2ban the stand-in."""

    def __init__(self):
        self.d = _tf332.mkdtemp(prefix="lgsm-unit-p332-")
        self.f2b = _F2b332()
        paths = {"WEB_DENY_DIR": os.path.join(self.d, "deny"), "WEB_GUARD_NEVER": os.path.join(self.d, "never"),
                 "WEB_GUARD_EVENTS": os.path.join(self.d, "events"),
                 "WEB_SECURITY_LOG": os.path.join(self.d, "security.log"),
                 "WEB_GUARD_JAIL_FILE": os.path.join(self.d, "jail.conf")}
        os.makedirs(paths["WEB_DENY_DIR"])
        with open(paths["WEB_GUARD_NEVER"], "w", encoding="ascii") as fh:
            fh.write("127.0.0.0/8\n")
        with open(paths["WEB_GUARD_JAIL_FILE"], "w", encoding="ascii") as fh:
            fh.write("[lgsm-web-login]\nfindtime = 600\n\n[lgsm-web-scan]\nfindtime = 600\n")
        open(paths["WEB_SECURITY_LOG"], "w", encoding="utf-8").close()

        def write(path, data, mode, uid=0, gid=0):
            with open(path, "wb") as fh:
                fh.write(data)
        stubs = dict(paths, pwd=_NS332(getpwnam=lambda n: _NS332(pw_uid=os.getuid(), pw_gid=_GID332)),
                     _web_write=write, resolve=lambda name: name, _run_quiet=self.f2b)
        self.saved = {k: getattr(_H332, k) for k in stubs}
        for k, v in stubs.items():
            setattr(_H332, k, v)

    def line(self, ip, tag, host, age=0):
        when = _dt332.fromtimestamp(int(_time332.time()) - age, _tz332.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        with open(_H332.WEB_SECURITY_LOG, "a", encoding="utf-8") as fh:
            request = {"client_ip": ip, "method": "POST", "host": host}
            record = {"level": "info", "ts": when, "request": request, "status": 200, "lgsm": tag}
            fh.write(_json332.dumps(record, separators=(",", ":")) + "\n")

    def ban(self, ip, jail):
        self.f2b.banned[jail].add(ip)
        return _quiet332(_H332.do_website_guard_ban_at, [ip, jail, str(int(_time332.time())), "600", "0"], "")

    def entry(self, ip):
        try:
            with open(os.path.join(_H332.WEB_DENY_DIR, ip), encoding="ascii") as fh:
                return _H332.web_guard_entry(fh.read())
        except OSError:
            return None

    def close(self):
        for k, v in self.saved.items():
            setattr(_H332, k, v)
        _shutil332.rmtree(self.d, ignore_errors=True)


def _s2_helper():
    tree = _Tree332()
    try:
        a, b, c = "a.p332h.example.org", "b.p332h.example.org", "c.p332h.example.org"
        tree.line("198.51.100.30", "login", c, age=3600)      # an hour ago: outside the jail's findtime
        for _ in range(4):
            tree.line("198.51.100.30", "login", b)
        tree.line("198.51.100.30", "login", a)
        tree.ban("198.51.100.30", "lgsm-web-login")
        credited = tree.entry("198.51.100.30")
        tree.line("198.51.100.31", "login", b)
        tree.ban("198.51.100.31", "lgsm-web-login")
        tree.line("198.51.100.31", "scan", a)
        tree.ban("198.51.100.31", "lgsm-web-scan")
        merged = tree.entry("198.51.100.31")
        tree.line("198.51.100.32", "login", a)
        tree.ban("198.51.100.32", "lgsm-web-login")
        stale = _quiet332(_H332.do_website_guard_release_if, ["198.51.100.32", "lgsm-web-login", "%s,%s" % (a, b)], "")
        kept, calls_stale = tree.entry("198.51.100.32") is not None, list(tree.f2b.calls)
        same = _quiet332(_H332.do_website_guard_release_if, ["198.51.100.32", "lgsm-web-login", a], "")
        gone = tree.entry("198.51.100.32") is None
        tree.f2b.banned["lgsm-web-scan"].add("198.51.100.32")      # banned by the other jail meanwhile
        lifted = [cl for cl in tree.f2b.calls[len(calls_stale):]]
        listed = _quiet332(_H332.do_website_guard_list, ["0"], "")[1]
    finally:
        tree.close()
    eq("blocked visitors (helper website-guard-ban-at): a ban is credited to every site its counted lines asked for "
       "within the jail's findtime (newest first), never only the newest line's: one last failed sign-in on a site "
       "cannot file a ban under it alone; a line older than the window is not credited",
       ((credited or {}).get("hosts"), (credited or {}).get("jails")), ([a, b], ["lgsm-web-login"]))
    eq("blocked visitors (helper, a second ban of an address already banned): added to its entry (both jails, every "
       "site), never replacing it", ((merged or {}).get("jails"), (merged or {}).get("hosts")),
       (["lgsm-web-login", "lgsm-web-scan"], [b, a]))
    eq("blocked visitors (helper website-guard-release-if): an entry that no longer names what the panel checked is "
       "left alone and nothing is lifted (released=changed); the one checked is removed and only its own jail is "
       "told to lift the address",
       (stale, kept, calls_stale, (same[0], same[1].splitlines()[-1:]), gone, lifted),
       ((0, "released=changed\n"), True, [], (0, ["released=yes"]), True,
        [("unbanip", "lgsm-web-login", "198.51.100.32")]))
    eq("blocked visitors (helper website-guard-list): a ban credited to two sites lists both, comma-joined",
       "ban=198.51.100.31 lgsm-web-login,lgsm-web-scan " in listed and (" %s,%s\n" % (b, a)) in listed, True)


def _host_helper332(remote, verb, args=(), timeout=120, doc=None):
    """ssh_manager.websites' helper call answered by the helper's own verb, run here over the scratch tree."""
    rc, out = _quiet332(_H332.ACTIONS[verb], list(args), doc or "")
    return rc == 0, out


_SHARED332, _OWN332, _RACE332 = "198.51.100.40", "198.51.100.41", "198.51.100.42"


def _s2_bans(tree, a, b):
    """Three bans: one credited to both customers' sites, two to customer A's alone."""
    for host in (b, b, b, a):
        tree.line(_SHARED332, "login", host)
    tree.ban(_SHARED332, "lgsm-web-login")
    for ip in (_OWN332, _RACE332):
        tree.line(ip, "login", a)
        tree.ban(ip, "lgsm-web-login")


def _listed332(client, site):
    return {e["ip"]: e.get("others_too") for e in _p9_json(client.get("/websites/%d/blocked" % site.id))
            .get("entries") or []}


def _s2_unblocks(tree, sites, clients):
    """Each Unblock the routes check, through the real helper verbs: what each answered and left on the host."""
    site_a, b = sites[0], sites[1].domains[0].address
    ca, su = clients
    got = {"shared": ca.post("/websites/%d/blocked/unban" % site_a.id, json={"ip": _SHARED332})}
    got["shared_kept"], calls0 = tree.entry(_SHARED332) is not None, len(tree.f2b.calls)
    got["own"] = ca.post("/websites/%d/blocked/unban" % site_a.id, json={"ip": _OWN332})
    got["own_lifted"] = (tree.entry(_OWN332) is None, tree.f2b.calls[calls0:])

    def landing(remote, verb, args=(), timeout=120, doc=None):
        if verb == "website-guard-release-if":       # a ban for B's site lands between the check and the lift
            tree.line(_RACE332, "scan", b)
            tree.ban(_RACE332, "lgsm-web-scan")
        return _host_helper332(remote, verb, args, timeout, doc)
    _p9_patch(_sw332, "_helper", landing)
    got["race"] = ca.post("/websites/%d/blocked/unban" % site_a.id, json={"ip": _RACE332})
    got["race_entry"] = tree.entry(_RACE332) or {}
    _p9_patch(_sw332, "_helper", _host_helper332)
    got["su"] = su.post("/websites/%d/blocked/unban" % site_a.id, json={"ip": _SHARED332})
    got["audit_b"] = [x.detail or "" for x in _Audit332.query.filter_by(action="website_unban", website_id=sites[1].id)]
    return got


def _s2_routes(st):
    from panel.routes import websites_guard as _rg
    site_a, site_b = _site332(st, "p332ra"), _site332(st, "p332rb")
    cust_a, _ga = _customer332("p332ra", [site_a])
    cust_b, _gb = _customer332("p332rb", [site_b])
    a, b = site_a.domains[0].address, site_b.domains[0].address
    tree = _Tree332()
    try:
        _s2_bans(tree, a, b)
        _p9_patch(_sw332, "_helper", _host_helper332)
        _rg._set_cursor(st.host.id, 0)
        ca, cb = _Client332(cust_a.id), _Client332(cust_b.id)
        listed_a, listed_b = _listed332(ca, site_a), _listed332(cb, site_b)
        got = _s2_unblocks(tree, (site_a, site_b), (ca, _Client332(st.su.id)))
    finally:
        tree.close()
    eq("blocked visitors (GET /websites/<id>/blocked): a ban credited to two tenants' sites is on both lists; on a "
       "customer's it says only the administrator can lift it, a ban of their own site alone does not",
       (listed_a, _SHARED332 in listed_b), ({_SHARED332: True, _OWN332: False, _RACE332: False}, True))
    eq("blocked visitors (POST /websites/<id>/blocked/unban by a customer, a ban other tenants' sites were counted "
       "on too): refused with the reason, and the ban stays (it no longer cancels the other tenant's protection)",
       (got["shared"].status_code, _p9_json(got["shared"]).get("others_too"), got["shared_kept"]), (403, True, True))
    eq("blocked visitors (control: a customer lifts a ban of their own site alone): lifted, in its own jail only",
       (got["own"].status_code, got["own_lifted"]), (200, (True, [("unbanip", "lgsm-web-login", _OWN332)])))
    eq("blocked visitors (Unblock, a ban for another tenant's site lands between the list and the lift): nothing is "
       "lifted, the entry keeps both bans, and the answer says it changed",
       (got["race"].status_code, _p9_json(got["race"]).get("changed"), got["race_entry"].get("jails"),
        got["race_entry"].get("hosts")),
       (409, True, ["lgsm-web-login", "lgsm-web-scan"], [a, b]))
    eq("blocked visitors (a superadmin lifts the shared ban): lifted, and audited on the other site it named too",
       (got["su"].status_code, any(_SHARED332 in d and "asked on p332ra" in d for d in got["audit_b"])), (200, True))


# ── 3. One tenant never bans another's visitors ──────────────────────────────────────────────────────
def _s3_render(st):
    site = _site332(st, "p332g", enabled=True, custom_rules=_json332.dumps([{"type": "deny", "path": "/*"}]))
    row = _w332.proxy_row(st.host.id)
    row.exposure_mode, row.guard = "public", _json332.dumps({})
    _db332.session.commit()
    text = _wp332.render([site], row, {}, secret_of=lambda s: _TOKEN332)
    block = text.split("# site %d (" % site.id)[1].split("\n}\n")[0]
    scan = block.split("\t@lgsmscan {\n")[1].split("\t}\n")[0] if "\t@lgsmscan {\n" in block else ""
    quiet = block.split("\t@lgsmquiet {\n")[1].split("\tlog_")[0] if "\t@lgsmquiet {\n" in block else ""
    eq("guard (render, a site whose rule denies /*): its own rule is refused by that site alone (404) and never "
       "tagged for the host-wide scan jail, so one tenant's rule cannot ban its visitors from every other site",
       ("\t@deny0 path /*" in block and "\trespond @deny0 404" in block, "/*" in scan.split("\n")[0].split(),
        "/*" in quiet.split()),
       (True, False, False))
    eq("guard (render): a scan path is counted only when no other site sent the browser there (Sec-Fetch-Site "
       "cross-site or same-site are not counted); the fixed scanner paths still are",
       ("\t\tnot header Sec-Fetch-Site cross-site" in scan, "\t\tnot header Sec-Fetch-Site same-site" in scan,
        "/.env" in scan and "/.git/*" in scan, "\tlog_append @lgsmscan lgsm scan" in block),
       (True, True, True, True))
    site.enabled = False
    _db332.session.commit()


# ── 4. Two tenants on one domain ─────────────────────────────────────────────────────────────────────
def _s4_tenants(st):
    site_a = _site332(st, "p332ta")
    site_b = _site332(st, "p332tb", domain=False, state="creating")
    site_a2 = _site332(st, "p332ta2", domain=False, state="creating")
    _customer332("p332ta", [site_a, site_a2])
    _customer332("p332tb", [site_b])
    su = _Client332(st.su.id)
    domain = site_a.domains[0].domain
    r3 = su.post("/websites/%d/domains/add" % site_a2.id, json={"domain": domain, "folder": "blog"})
    r1 = su.post("/websites/%d/domains/add" % site_b.id, json={"domain": domain, "folder": "shop"})
    b1, held1 = _p9_json(r1), _Dom332.query.filter_by(domain=domain, path="/shop").first()
    r2 = su.post("/websites/%d/domains/add" % site_b.id, json={"domain": domain, "folder": "shop", "confirm_shared": True})
    held2 = _Dom332.query.filter_by(domain=domain, path="/shop").first()
    audit = [x.detail for x in _Audit332.query.filter_by(action="website_domain_add", website_id=site_b.id)]
    eq("two tenants (POST .../domains/add, a customer's site in a folder of another customer's domain): asked first, "
       "the sentence naming both customers and the shared sign-ins; nothing is added until it is confirmed",
       (r1.status_code, b1.get("confirm_shared"), "customer-p332ta" in (b1.get("message") or ""),
        "customer-p332tb" in (b1.get("message") or ""), "sign-ins" in (b1.get("message") or ""), held1 is None),
       (409, True, True, True, True, True))
    eq("two tenants (confirmed): added, and the audit row says it was confirmed",
       (r2.status_code, held2 is not None, any("confirmed" in (d or "") for d in audit)), (200, True, True))
    eq("two tenants (control: a site of the same customer in a folder of its own domain): no confirmation asked",
       (r3.status_code, _p9_json(r3).get("confirm_shared")), (200, None))


# ── 5. Internal markers, and only a superadmin gives a site to a customer ───────────────────────────
def _said332(resp):
    return _p9_json(resp).get("message") or ""


def _s5_markers(st):
    from panel.routes import websites_files as _wfr
    site = _site332(st, "p332f")
    _p9_patch(_wfr, "game_account_write_refusal", lambda *a, **k: "")
    answers = {"create": (False, _files332.CREATE_EXISTS), "rename": (False, _files332.RENAME_EXISTS)}
    _p9_patch(_files332, "create_path", lambda *a, **k: answers["create"])
    _p9_patch(_files332, "rename_path", lambda *a, **k: answers["rename"])
    su = _Client332(st.su.id)
    mk = su.post("/websites/%d/files/mkdir" % site.id, json={"path": "/", "name": "taken"})
    rn = su.post("/websites/%d/files/rename" % site.id, json={"path": "/a.txt", "new_name": "taken.txt"})
    answers["create"] = (True, "Created.")
    ok = su.post("/websites/%d/files/mkdir" % site.id, json={"path": "/", "name": "fresh"})
    eq("website files (POST .../files/mkdir and .../files/rename, the name is taken): a 409 with a sentence, never the "
       "file layer's internal marker",
       (mk.status_code, "__" in _said332(mk), "already exists" in _said332(mk), rn.status_code, "__" in _said332(rn),
        "Nothing was renamed" in _said332(rn)),
       (409, False, True, 409, False, True))
    eq("website files (control: a free name): created", (ok.status_code, _p9_json(ok).get("success")), (200, True))


def _s5_customer_group(st):
    import flask_login
    cust_site = _site332(st, "p332cg")
    _cu, grp = _customer332("p332cg", [cust_site])
    admin = _user332("p332-admin")
    staff = _Group332(name="p332-staff", description="", is_default=False, is_customer=False)
    staff.set_permissions([_auth332.MANAGE_WEBSITES])
    _db332.session.add(staff)
    admin.groups = [staff]
    _db332.session.commit()
    _ROWS332["groups"].append(staff.id)
    _p9_patch(_wa332, "can_create", lambda user: True)
    r = _Client332(admin.id).post("/websites/add", json={"name": "p332new", "kind": "static", "customer_id": grp.id})
    with _p9.test_request_context("/websites/add"):
        flask_login.login_user(_db332.session.get(_User332, st.su.id))
        got = _w332.add_target({"customer_id": grp.id})
    eq("new website (POST /websites/add by a group administrator naming a customer group): refused (403), not a "
       "site attached to another tenant", (r.status_code, "superadmin" in (_p9_json(r).get("message") or "")),
       (403, True))
    eq("new website (control: a superadmin names the customer group): the site joins it",
       (got[1].id if got[1] is not None else None, got[2]), (grp.id, None))


# ── running it ────────────────────────────────────────────────────────────────────────────────────
def _cleanup332():
    _db332.session.rollback()
    remotes = _ROWS332["remotes"] or [0]
    sites = set(_ROWS332["sites"]) | {s.id for s in _Site332.query.filter(_Site332.remote_id.in_(remotes)).all()}
    for d in _Dom332.query.filter(_Dom332.website_id.in_(sorted(sites) or [0])).all():
        _db332.session.delete(d)
    for p in _Proxy332.query.filter(_Proxy332.remote_id.in_(remotes)).all():
        _db332.session.delete(p)
    for model, ids in ((_Group332, _ROWS332["groups"]), (_Site332, sorted(sites)), (_User332, _ROWS332["users"]),
                       (_Remote332, _ROWS332["remotes"])):
        for i in ids:
            row = _db332.session.get(model, i)
            if row is not None:
                _db332.session.delete(row)
    _db332.session.commit()


def _ran332(step, *args):
    """Run one section: True when it ran to the end, else False (the traceback kept in _ran332.last)."""
    import traceback
    try:
        step(*args)
        _ran332.last = ""
        return True
    except Exception:  # noqa: BLE001 - a section that raises is reported by name and the rest still run
        from flask import has_app_context
        if has_app_context():
            _db332.session.rollback()
        _ran332.last = traceback.format_exc()[-1500:]
        return False


_ran332.last = ""
_trips332 = len(_P9_TRIPPED)
for _sec332 in (_s1_txt_wire, _s2_helper):
    check("part332: %s ran to the end" % _sec332.__name__, _ran332(_sec332), _ran332.last)
with _p9.app_context():
    try:
        _p9_arm(who="part332")
        _seams332()
        _st332 = _rows332()

        def _s1_all(st):
            site, cust = _s1_customer_cdn(st)
            _s1_operator(st)
            _s1_related(st, cust)
            _s1_override(st, site, cust)
        for _sec332 in (_s1_all, _s1_tunnel_and_migration, _s2_routes, _s3_render, _s4_tenants, _s5_markers,
                        _s5_customer_group):
            check("part332: %s ran to the end" % _sec332.__name__, _ran332(_sec332, _st332), _ran332.last)
        eq("part332: nothing reached a host (part12's tripwire)", _P9_TRIPPED[_trips332:], [])
    finally:
        _p9_restore_all()
        _w332._STATUS.clear()
        _cleanup332()
