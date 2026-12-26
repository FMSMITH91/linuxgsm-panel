"""Part 339 of the unit suite: Cloudflare DNS from the Websites page, against a stand-in Cloudflare API.

1. Connecting: the Global API Key and anything not shaped like a token are refused before anything is sent; a token
   Cloudflare does not take, one disabled, one that reaches no zone or cannot read DNS are refused; a user token and
   an account token are accepted. The token is kept encrypted, sent only in the Authorization header to
   api.cloudflare.com, never in a URL, an answer or an audit row; a token that may read its own policies and holds
   more than DNS gets a note. Step-up guards connect and disconnect; only a superadmin reaches any route.
2. The records: a dry run that changes nothing, A/AAAA records created (proxied by default), a record in the way
   never deleted unless ticked (with the password asked again), a domain outside the token's zones refused; the
   ownership TXT record created, proved and deleted once proven (the Domains tab says so), and the "you can delete
   it" note without Cloudflare; removing a domain or a site deletes only what the panel made, and keeps an address
   record another website still uses.
3. Safety: the Outside services switch off sends nothing; a 429 stops every call until Cloudflare's time has passed;
   a read is retried after a 5xx, a create never; TLS is checked and redirects refused; every sentence is in the es
   and fr catalogs.

HOW IT RUNS. part12's app and database; Cloudflare is a stand-in object put in place of the provider's opener
(cloudflare._OPENER), so every request the panel builds (its method, URL and headers) is seen and nothing leaves this
machine. DNS answers and TXT lookups come from tables here (the TXT lookup reads the stand-in's records).
"""
import io
import json
import os
import ssl
import time as _time339
import urllib.error
import urllib.parse
from types import SimpleNamespace as _NS339

from flask import g as _g339

from unit.part01 import check, eq
from unit.part12 import (_P9_CFG_PATH, _P9_TRIPPED, _p9, _p9_arm, _p9_cfg_put, _p9_client, _p9_json, _p9_patch,
                         _p9_restore_all)
from panel.core import config as _cfg339
from panel.core import outside_services as _out339
from panel.db.models import (AuditLog as _Audit339, Group as _Group339, RemoteServer as _Remote339,
                             User as _User339, Website as _Site339, WebsiteDomain as _Dom339, db as _db339)
from panel.db.website_models import WebsiteDnsRecord as _Rec339
from panel.ops.ssh_manager import websites as _sw339
from panel.routes import websites as _w339
from panel.security import auth as _auth339
from panel.services import dns_control as _dc339
from panel.services import website_dns as _dns339
from panel.services import website_ownership as _own339
from panel.services import website_txt as _txt339
from panel.services.dns_providers import cloudflare as _cf339

_TOKEN339 = "Tok_" + "a1B2c3D4e5" * 4                 # a user token's shape (44 characters)
_ACCT339 = "cfat_" + "Z9y8X7w6v5" * 4                 # an account-owned token
_GLOBAL339 = "0123456789abcdef0123456789abcdef01234"   # the Global API Key's shape: 37 hex
_ZONE339 = "a" * 32
_OTHER_ZONE339 = "b" * 32
_ACCOUNT339 = "c" * 32
_HOST_IP339 = "198.51.100.139"
_HOST_IP6339 = "2001:db8::139"
_ROWS339 = {"sites": [], "remotes": [], "users": [], "groups": []}
_DNS339 = {}
_CFG_BEFORE339 = _P9_CFG_PATH.read_bytes() if _P9_CFG_PATH.exists() else None


def _ok339(result, **more):
    """A successful API answer."""
    return 200, dict({"success": True, "errors": [], "result": result}, **more)


class _Resp339(io.BytesIO):
    """A 2xx answer as urllib gives it: a readable body with a status, usable in `with`."""

    def __init__(self, status, payload):
        super().__init__(json.dumps(payload).encode())
        self.status = status


class _Cloudflare339:
    """The stand-in API: tokens, zones and records in memory, every request recorded."""

    def __init__(self):
        self.requests = []
        self.tokens = {}
        self.zones = {_ZONE339: "example339.net", _OTHER_ZONE339: "other339.org"}
        self.records = {}                     # record id -> dict(zone, name, type, content, proxied)
        self.fail = []                        # (method or None, status) answered next, before the real answer
        self.retry_after = "120"
        self.n = 0

    def token(self, value, kind="user", status="active", zones=(_ZONE339,), dns=True, policies=None):
        self.tokens[value] = {"kind": kind, "status": status, "zones": list(zones), "dns": dns, "policies": policies}

    def add(self, zone, name, rtype, content, proxied=False):
        self.n += 1
        rid = "%032x" % (0xF00D0000 + self.n)
        self.records[rid] = {"zone": zone, "name": name, "type": rtype, "content": content, "proxied": proxied}
        return rid

    def at(self, name, rtype=None):
        return [dict(r, id=i) for i, r in self.records.items() if r["name"] == name and (rtype is None or r["type"] == rtype)]

    def open(self, req, timeout=None):
        url = req.full_url
        self.requests.append({"method": req.get_method(), "url": url, "auth": req.get_header("Authorization"),
                              "timeout": timeout, "body": req.data})
        if self.fail and self.fail[0][0] in (None, req.get_method()):
            status = self.fail.pop(0)[1]
            hdrs = {"retry-after": self.retry_after} if status == 429 else {}
            raise urllib.error.HTTPError(url, status, "x", hdrs, io.BytesIO(b"{}"))
        status, payload = self._answer(req)
        if status >= 400:
            raise urllib.error.HTTPError(url, status, "x", {}, io.BytesIO(json.dumps(payload).encode()))
        return _Resp339(status, payload)

    def _answer(self, req):
        p = urllib.parse.urlsplit(req.full_url)
        if p.hostname != "api.cloudflare.com":
            return 400, {"success": False}
        tok = self.tokens.get((req.get_header("Authorization") or "")[len("Bearer "):])
        if tok is None:
            return 401, {"success": False, "errors": [{"code": 1000, "message": "Invalid API Token"}]}
        parts = p.path.split("/")[3:]          # after /client/v4
        q = urllib.parse.parse_qs(p.query)
        return self._route(req.get_method(), parts, q, tok, req.data)

    def _route(self, method, parts, q, tok, data):
        got = self._tokens(parts, tok)
        if got is not None:
            return got
        if parts == ["zones"]:
            zs = [{"id": z, "name": self.zones[z], "account": {"id": _ACCOUNT339}} for z in tok["zones"]]
            return _ok339(zs, result_info={"total_pages": 1})
        if len(parts) >= 3 and parts[0] == "zones" and parts[2] == "dns_records":
            if parts[1] not in tok["zones"] or not tok["dns"]:
                return 403, {"success": False, "errors": [{"code": 10000, "message": "Authentication error"}]}
            return self._records(method, parts, q, data)
        return 404, {"success": False}

    def _tokens(self, parts, tok):
        """The token routes' answer, or None for another path."""
        if parts == ["user", "tokens", "verify"]:
            if tok["kind"] != "user":
                return 401, {"success": False, "errors": [{"code": 1000, "message": "Invalid API Token"}]}
            return _ok339({"id": "d" * 32, "status": tok["status"]})
        if parts == ["accounts", _ACCOUNT339, "tokens", "verify"]:
            return _ok339({"id": "e" * 32, "status": tok["status"]})
        if parts in (["user", "tokens", "d" * 32], ["accounts", _ACCOUNT339, "tokens", "e" * 32]):
            if tok["policies"] is None:
                return 403, {"success": False, "errors": [{"code": 9109, "message": "Unauthorized"}]}
            return _ok339({"policies": [{"permission_groups": [{"name": n} for n in tok["policies"]]}]})
        return None

    def _records(self, method, parts, q, data):
        ok = _ok339
        if method == "GET":
            name = (q.get("name.exact") or [None])[0]
            return ok([dict(r, id=i) for i, r in self.records.items() if r["zone"] == parts[1]
                       and (name is None or r["name"] == name)])
        if method == "POST":
            b = json.loads(data.decode())
            rid = self.add(parts[1], b["name"], b["type"], b["content"], b.get("proxied", False))
            return ok(dict(self.records[rid], id=rid))
        if method == "DELETE":
            return ok({"id": parts[3]}) if self.records.pop(parts[3], None) is not None else (404, {"success": False})
        return 405, {}


_CF339 = _Cloudflare339()


class _Client339:
    def __init__(self, uid):
        self.c = _p9_client(uid)
        self.fresh()

    def fresh(self):
        with self.c.session_transaction() as s:
            s["_auth_at"] = _time339.time()

    def age(self):
        with self.c.session_transaction() as s:
            s["_auth_at"] = _time339.time() - 6 * 3600

    def _clean(self):
        _g339.pop("_login_user", None)
        _g339.__dict__.pop("_websites_access_cache", None)

    def post(self, *a, **k):
        self._clean()
        k.setdefault("headers", {"X-Requested-With": "XMLHttpRequest"})     # as base.html's fetch wrapper sends
        return self.c.post(*a, **k)

    def get(self, *a, **k):
        self._clean()
        k.setdefault("headers", {"X-Requested-With": "XMLHttpRequest"})
        return self.c.get(*a, **k)


def _rows339():
    r = _Remote339(name="p339-host", host="127.0.0.1", port=22, username="u", auth_method="key", auth_credential="",
                   is_local=False, public_ip=_HOST_IP339)
    su = _User339(username="p339-super", password_hash=os.urandom(8).hex(), is_superadmin=True, is_active=True)
    _db339.session.add_all([r, su])
    _db339.session.commit()
    _ROWS339["remotes"].append(r.id)
    _ROWS339["users"].append(su.id)
    _w339.proxy_row(r.id).installed_version = "2.10.2"
    _db339.session.commit()
    g = _Group339(name="p339-cust", description="", is_default=False, is_customer=True)
    g.set_permissions(sorted(_auth339.CUSTOMER_PERMS))
    cu = _User339(username="p339-cust", password_hash=os.urandom(8).hex(), is_superadmin=False, is_active=True)
    cu.totp_enabled = True
    cu.groups.append(g)
    _db339.session.add_all([g, cu])
    _db339.session.commit()
    _ROWS339["users"].append(cu.id)
    _ROWS339["groups"].append(g.id)
    return _NS339(host=r, su=su, cust=cu, group=g)


def _site339(st, name, address=None, proof="", dns="mismatch", customer=False):
    s = _Site339(remote_id=st.host.id, name=name, kind="static", state="running",
                 proxy_secret=_cfg339.encrypt_secret("q" * 40))
    _db339.session.add(s)
    _db339.session.flush()
    s.account, s.port = "ws%d" % s.id, 20500 + s.id % 400
    if address:
        domain, _sl, folder = address.partition("/")
        _db339.session.add(_Dom339(website_id=s.id, domain=domain, path="/" + folder if folder else "", is_primary=True,
                                   dns_state=dns, owner_proof=proof))
    if customer:
        st.group.websites.append(s)
    _db339.session.commit()
    _ROWS339["sites"].append(s.id)
    return s


def _dom339(site_id, domain, path=""):
    _db339.session.expire_all()
    return _Dom339.query.filter_by(website_id=site_id, domain=domain, path=path).first()


def _seams339():
    _p9_patch(_cf339, "_OPENER", _CF339)
    _p9_patch(_cf339, "BACKOFF", (0.0, 0.0))
    _p9_patch(_dns339, "check", lambda domain, remote, lookup=None: (_DNS339.get(domain, "mismatch"), [], []))
    _p9_patch(_dns339, "refresh_public_ip", lambda remote, now=None: False)
    _p9_patch(_dns339, "records", lambda remote: [("A", _HOST_IP339), ("AAAA", _HOST_IP6339)])
    _p9_patch(_txt339, "lookup", lambda name, servers=None, port=53: [
        _cf339.txt_text(r["content"]) for r in _CF339.at(name, "TXT")] or None)
    _p9_patch(_w339, "reconcile_proxy", lambda remote: (True, "applied"))
    _p9_patch(_sw339, "remove", lambda *a, **k: (True, ""))


def _audit339(action, success=True):
    return [a.detail or "" for a in _Audit339.query.filter_by(action=action, success=success).order_by(_Audit339.id).all()]


def _connect339(client, token):
    return client.post("/websites/dns-provider/connect", json={"kind": "cloudflare", "credential": token})


# ── 1. Connecting ──────────────────────────────────────────────────────────────────────────────────
def _s1_refusals(st):
    su = _Client339(st.su.id)
    _CF339.token("x" * 40, status="disabled")
    _CF339.token("y" * 40, zones=())
    _CF339.token("w" * 40, dns=False)
    before = len(_CF339.requests)
    r = _connect339(su, _GLOBAL339)
    eq("cf connect (the Global API Key's shape): 400 naming it, and nothing sent to Cloudflare",
       (r.status_code, "Global API Key" in _p9_json(r).get("message", ""), len(_CF339.requests) - before), (400, True, 0))
    r = _connect339(su, "has spaces in it, not a token")
    eq("cf connect (not a token's shape): 400, nothing sent", (r.status_code, len(_CF339.requests) - before), (400, 0))
    got = [(_connect339(su, t).status_code, _p9_json(_connect339(su, t)).get("message", "")[:40])
           for t in ("z" * 40, "x" * 40, "y" * 40, "w" * 40)]
    eq("cf connect (a token Cloudflare refuses, one disabled, one reaching no zone, one that cannot read DNS): each 400 "
       "with its own reason, and nothing stored",
       ([c for c, _m in got], [m for _c, m in got], _dc339.connection()),
       ([400] * 4, [_cf339.S_INVALID[:40], _cf339.S_INACTIVE.format(status="disabled")[:40], _cf339.S_NO_ZONES[:40],
                    _cf339.S_NO_DNS[:40]], None))


def _s1_connect(st):
    su = _Client339(st.su.id)
    _CF339.token(_TOKEN339)
    before = len(_CF339.requests)
    r = _connect339(su, _TOKEN339)
    body = r.get_data(as_text=True)
    stored = (_cfg339.load_config().get("dns_provider") or {})
    raw = _P9_CFG_PATH.read_bytes().decode("utf-8", "replace")
    sent = _CF339.requests[before:]
    eq("cf connect (a user token with the Edit zone DNS template): 200, its zone listed, the token stored encrypted "
       "(not in config.json's text, not in the answer), every request to api.cloudflare.com over https with the token "
       "only in the Authorization header and a timeout",
       (r.status_code, (_p9_json(r).get("connection") or {}).get("zones"), str(stored.get("credential", "")).startswith("enc:"),
        _TOKEN339 in raw, _TOKEN339 in body,
        {urllib.parse.urlsplit(x["url"]).scheme + "://" + urllib.parse.urlsplit(x["url"]).hostname for x in sent},
        any(_TOKEN339 in x["url"] for x in sent), {x["auth"] for x in sent}, all(x["timeout"] for x in sent)),
       (200, ["example339.net"], True, False, False, {"https://api.cloudflare.com"}, False, {"Bearer " + _TOKEN339}, True))
    rows = _audit339("dns_provider_connect")
    eq("cf connect (audit): one row naming the zone and never the token",
       (len(rows), (rows[-1] if rows else "").rsplit(": ", 1)[-1], any(_TOKEN339 in x for x in rows)),
       (1, "example339.net", False))
    eq("cf connect (GET /websites/dns-provider): the connection without any credential field",
       sorted((_p9_json(su.get("/websites/dns-provider")).get("connection") or {}).keys()),
       ["at", "by", "expires", "kind", "label", "notes", "scope", "zones"])


def _s1_account_and_notes(st):
    su = _Client339(st.su.id)
    _CF339.token(_ACCT339, kind="account", policies=["DNS Write", "Zone Read", "Zone Settings Write"])
    r = _connect339(su, _ACCT339)
    conn = _p9_json(r).get("connection") or {}
    eq("cf connect (an account-owned token, which /user/tokens/verify refuses): checked under its account, accepted as "
       "a replacement (audited as one), with notes that it reads tokens and holds more than DNS",
       (r.status_code, conn.get("scope"), len(_audit339("dns_provider_replace")),
        any("can read API tokens" in n for n in conn.get("notes") or []),
        any("Zone Settings Write" in n for n in conn.get("notes") or [])),
       (200, "account", 1, True, True))
    _connect339(su, _TOKEN339)


def _s1_who(st):
    cust = _Client339(st.cust.id)
    su = _Client339(st.su.id)
    site = _site339(st, "p339cust", "shop339.example339.net", customer=True)
    row = _dom339(site.id, "shop339.example339.net")
    got = [cust.get("/websites/dns-provider").status_code, _connect339(cust, _TOKEN339).status_code,
           cust.post("/websites/dns-provider/disconnect").status_code,
           cust.get("/websites/%d/dns-provider" % site.id).status_code,
           cust.post("/websites/%d/dns-provider/plan" % site.id, json={"id": row.id, "kind": "ownership"}).status_code,
           cust.post("/websites/%d/dns-provider/apply" % site.id, json={"id": row.id, "kind": "ownership"}).status_code]
    eq("cf routes (a customer who manages the site): the connection's routes refuse them (403) and the site's are not "
       "there for them (404)", got, [403, 403, 403, 404, 404, 404])
    su.age()
    r = su.post("/websites/dns-provider/disconnect")
    r2 = _connect339(su, _TOKEN339)
    eq("cf step-up (a superadmin whose password proof is six hours old): disconnect and connect answer 403 "
       "reauth_required and the connection stays",
       (r.status_code, _p9_json(r).get("error"), r2.status_code, _dc339.connection() is not None),
       (403, "reauth_required", 403, True))


# ── 2. The records ───────────────────────────────────────────────────────────────────────────────
def _s2_address(st):
    su = _Client339(st.su.id)
    site = _site339(st, "p339addr", "www.example339.net")
    row = _dom339(site.id, "www.example339.net")
    n = len(_CF339.records)
    r = su.post("/websites/%d/dns-provider/plan" % site.id, json={"id": row.id, "kind": "address"})
    plan = _p9_json(r).get("plan") or {}
    eq("cf address plan (dry run): the A and AAAA records to the host's addresses, nothing in the way, nothing changed",
       (r.status_code, plan.get("zone"), plan.get("create"), plan.get("in_the_way"), len(_CF339.records) - n),
       (200, "example339.net", [{"type": "A", "content": _HOST_IP339}, {"type": "AAAA", "content": _HOST_IP6339}], [], 0))
    r = su.post("/websites/%d/dns-provider/apply" % site.id, json={"id": row.id, "kind": "address", "proxied": True})
    made = _CF339.at("www.example339.net")
    tracked = _Rec339.query.filter_by(website_id=site.id, removed_at=None).all()
    eq("cf address apply: both created proxied with the panel's comment, tracked by their ids, audited",
       (r.status_code, sorted((m["type"], m["content"], m["proxied"]) for m in made),
        sorted(t.record_ref for t in tracked) == sorted(m["id"] for m in made),
        any("created: A www.example339.net" in d for d in _audit339("website_dns_create"))),
       (200, [("A", _HOST_IP339, True), ("AAAA", _HOST_IP6339, True)], True, True))
    _p9_patch(_dns339, "records", lambda remote: [])
    view = _p9_json(su.get("/websites/%d/dns-provider" % site.id)).get("domains") or [{}]
    _p9_patch(_dns339, "records", lambda remote: [("A", _HOST_IP339), ("AAAA", _HOST_IP6339)])
    view2 = _p9_json(su.get("/websites/%d/dns-provider" % site.id)).get("domains") or [{}]
    eq("cf Domains tab (GET /websites/<id>/dns-provider): what Cloudflare has, marked as the panel's; no warning while "
       "the host's address is unknown, none once they point here",
       (sorted((x["type"], x["made"]) for x in view[0].get("records") or []), view[0].get("warning"), view2[0].get("warning")),
       ([("A", True), ("AAAA", True)], "", ""))
    r = su.post("/websites/%d/dns-provider/apply" % site.id, json={"id": row.id, "kind": "address", "proxied": True})
    eq("cf address apply again (control): nothing is created twice", (r.status_code, len(_CF339.at("www.example339.net"))),
       (200, 2))
    return site


def _s2_in_the_way(st):
    su = _Client339(st.su.id)
    site = _site339(st, "p339way", "blog339.example339.net")
    row = _dom339(site.id, "blog339.example339.net")
    theirs = _CF339.add(_ZONE339, "blog339.example339.net", "A", "203.0.113.9", True)
    r = su.post("/websites/%d/dns-provider/apply" % site.id, json={"id": row.id, "kind": "address"})
    way = _p9_json(r).get("plan", {}).get("in_the_way", [])
    eq("cf in the way (an A record the panel did not make points elsewhere, nothing ticked): 409 naming it, the plan "
       "lists it as not the panel's, and Cloudflare is unchanged",
       (r.status_code, [x["id"] for x in way], [x["made"] for x in way],
        sorted(x["content"] for x in _CF339.at("blog339.example339.net"))),
       (409, [theirs], [False], ["203.0.113.9"]))
    view = {d["domain"]: d for d in _p9_json(su.get("/websites/%d/dns-provider" % site.id)).get("domains") or []}
    eq("cf Domains tab (a record pointing elsewhere): the warning names the host's addresses",
       "do not point at this host" in view.get("blog339.example339.net", {}).get("warning", ""), True)
    r = su.post("/websites/%d/dns-provider/apply" % site.id,
                json={"id": row.id, "kind": "address", "delete": ["f" * 32]})
    eq("cf in the way (an id that is not in the way ticked): refused, nothing deleted",
       (r.status_code, len(_CF339.at("blog339.example339.net"))), (409, 1))
    su.age()
    r = su.post("/websites/%d/dns-provider/apply" % site.id, json={"id": row.id, "kind": "address", "delete": [theirs]})
    eq("cf in the way (ticked, password proof old): 403 reauth_required, the record stays",
       (r.status_code, len(_CF339.at("blog339.example339.net"))), (403, 1))
    su.fresh()
    r = su.post("/websites/%d/dns-provider/apply" % site.id, json={"id": row.id, "kind": "address", "delete": [theirs]})
    eq("cf in the way (ticked, fresh proof): it is deleted, the host's records created, the audit says it was "
       "confirmed and not the panel's",
       (r.status_code, sorted(x["content"] for x in _CF339.at("blog339.example339.net")),
        any("not made by the panel" in d and "203.0.113.9" in d for d in _audit339("website_dns_create"))),
       (200, sorted([_HOST_IP339, _HOST_IP6339]), True))
    other = _site339(st, "p339zone", "shop.nozone339.com")
    r = su.post("/websites/%d/dns-provider/plan" % other.id,
                json={"id": _dom339(other.id, "shop.nozone339.com").id, "kind": "address"})
    eq("cf zones (a domain in no zone the token reaches, even one Cloudflare has): 409 saying so",
       (r.status_code, "none of the zones" in _p9_json(r).get("message", "")), (409, True))


class _Cut339:
    """The stand-in, but the next request of `method` that names `what` is done and then gets no answer (a 502)."""

    def __init__(self, method, what, done=True):
        self.method, self.what, self.done = method, what, done

    def open(self, req, timeout=None):
        if self.method == req.get_method() and self.what in (req.full_url + (req.data or b"").decode()):
            self.what = "\0"
            if self.done:
                _CF339.open(req, timeout)
            raise urllib.error.HTTPError(req.full_url, 502, "x", {}, io.BytesIO(b"{}"))
        return _CF339.open(req, timeout)


def _cut_apply339(su, name, cut, body, st):
    """Apply an address plan for a new site named `name` through `cut`: (status, message, the site's id)."""
    site = _site339(st, "p339" + name, name + ".example339.net")
    row = _dom339(site.id, name + ".example339.net")
    _p9_patch(_cf339, "_OPENER", cut)
    r = su.post("/websites/%d/dns-provider/apply" % site.id, json=dict(body, id=row.id, kind="address"))
    _p9_patch(_cf339, "_OPENER", _CF339)
    return r.status_code, _p9_json(r).get("message", ""), site.id


def _s2_cut_off(st):
    su = _Client339(st.su.id)
    code, _said, sid = _cut_apply339(su, "cuta", _Cut339("POST", _HOST_IP339), {}, st)
    made = _CF339.at("cuta.example339.net")
    eq("cf address apply (a create that was made, its answer lost): it is found at the name and kept as the panel's, both "
       "records there once", (code, sorted(m["content"] for m in made), sorted(
           t.record_ref for t in _Rec339.query.filter_by(website_id=sid, removed_at=None)) == sorted(m["id"] for m in made)),
       (200, sorted([_HOST_IP339, _HOST_IP6339]), True))
    theirs = _CF339.add(_ZONE339, "cutb.example339.net", "A", "203.0.113.9")
    code, said, _sid = _cut_apply339(su, "cutb", _Cut339("POST", _HOST_IP339, done=False), {"delete": [theirs]}, st)
    audit = _audit339("website_dns_create", success=False)[-1]
    eq("cf address apply (the record in the way deleted, then a create that fails): 502 naming the deleted record, and so "
       "does the audit row", (code, "203.0.113.9" in said, "203.0.113.9" in audit, _CF339.at("cutb.example339.net")),
       (502, True, True, []))


def _s2_ownership(st):
    su = _Client339(st.su.id)
    name = "cdn339.example339.net"
    _DNS339[name] = "cdn"
    site = _site339(st, "p339own", name, dns="cdn")
    row = _dom339(site.id, name)
    r = su.post("/websites/%d/dns-provider/apply" % site.id, json={"id": row.id, "kind": "ownership"})
    value = _db339.session.get(_Site339, site.id).domain_proof
    txt = _CF339.at("_lgsm-verify." + name, "TXT")
    eq("cf ownership (POST .../apply kind ownership): the TXT record is created with the site's value (quoted, as "
       "Cloudflare keeps it), the domain is checked at once and proven by it",
       (r.status_code, [t["content"] for t in txt], (_p9_json(r).get("check") or {}).get("owner_proof"),
        _dom339(site.id, name).owner_proof),
       (200, ['"%s"' % value], "txt", "txt"))
    cust_note = _own339.note(_db339.session.get(_Site339, site.id), _dom339(site.id, name))
    r = su.get("/websites/%d/dns-provider" % site.id)
    view = {d["domain"]: d for d in _p9_json(r).get("domains") or []}
    note = _own339.note(_db339.session.get(_Site339, site.id), _dom339(site.id, name))
    eq("cf ownership (before the Domains tab is read, the record is still there: the note says it may be deleted; "
       "GET /websites/<id>/dns-provider then deletes the one the panel made, marks it removed and the note says so)",
       ("You can delete" in cust_note, r.status_code, (view.get(name) or {}).get("ownership_deleted"),
        _CF339.at("_lgsm-verify." + name, "TXT"),
        _Rec339.query.filter_by(website_id=site.id, purpose="ownership").first().removed_at is not None,
        "The panel deleted" in note, _dom339(site.id, name).owner_proof),
       (True, 200, True, [], True, True, "txt"))
    plain = _site339(st, "p339plain", "plain339.example339.net", proof="txt", dns="cdn")
    eq("cf ownership (a domain proven by a record the panel did not make, Cloudflare or not): the Domains tab says "
       "the _lgsm-verify record can be deleted now and is only needed again if the domain is added again",
       _own339.note(plain, _dom339(plain.id, "plain339.example339.net")),
       _own339.S_TXT_DONE.format(record="_lgsm-verify.plain339.example339.net"))


def _s2_check_route(st):
    su = _Client339(st.su.id)
    name = "chk339.example339.net"
    _DNS339[name] = "cdn"
    site = _site339(st, "p339chk", name, dns="cdn")
    row = _dom339(site.id, name)
    value = _own339.site_value(_db339.session.get(_Site339, site.id))
    rid = _CF339.add(_ZONE339, "_lgsm-verify." + name, "TXT", '"%s"' % value)
    _db339.session.add(_Rec339(website_id=site.id, domain=name, zone_ref=_ZONE339, zone_name="example339.net",
                               record_ref=rid, name="_lgsm-verify." + name, rtype="TXT", content=value,
                               purpose="ownership"))
    _db339.session.commit()
    cust = _Client339(st.cust.id)
    _db339.session.get(_Group339, st.group.id).websites.append(_db339.session.get(_Site339, site.id))
    _db339.session.commit()
    n = len(_CF339.requests)
    r = cust.post("/websites/%d/domains/check" % site.id, json={"id": row.id})
    eq("cf check (a customer presses Check again): proven, but no call reaches Cloudflare and the record stays",
       (r.status_code, _dom339(site.id, name).owner_proof, len(_CF339.requests) - n, len(_CF339.at("_lgsm-verify." + name))),
       (200, "txt", 0, 1))
    r = su.post("/websites/%d/domains/check" % site.id, json={"id": row.id})
    eq("cf check (a superadmin presses Check again): the ownership record the panel made is deleted and said",
       (r.status_code, len(_CF339.at("_lgsm-verify." + name)), "Deleted from Cloudflare" in _p9_json(r).get("dns_deleted", "")),
       (200, 0, True))


def _s2_removal(st, addr_site):
    su = _Client339(st.su.id)
    name = "www.example339.net"
    folder = _site339(st, "p339folder", name + "/forums")
    row = _dom339(addr_site.id, name)
    r = su.post("/websites/%d/domains/remove" % addr_site.id, json={"id": row.id, "dns_delete": True})
    eq("cf removal (a domain removed with its records ticked while another website still has a folder of it): the "
       "address records are kept and said to be kept",
       (r.status_code, len(_CF339.at(name)), "Kept in Cloudflare" in _p9_json(r).get("message", "")), (200, 2, True))
    _db339.session.add(_Dom339(website_id=addr_site.id, domain=name, path="/shop", is_primary=True))
    _db339.session.commit()
    r = su.post("/websites/%d/domains/remove" % folder.id, json={"id": _dom339(folder.id, name, "/forums").id})
    eq("cf removal (removed without ticking): nothing deleted in Cloudflare", (r.status_code, len(_CF339.at(name))), (200, 2))
    r = su.post("/websites/%d/delete" % addr_site.id, json={"confirm": "p339addr", "dns_delete": True})
    eq("cf removal (the site deleted with its records ticked, nothing else uses the domain): the records the panel "
       "made are deleted and marked removed, the record of the other domain kept",
       (r.status_code, _CF339.at(name), _Rec339.query.filter_by(website_id=addr_site.id, removed_at=None).count()),
       (200, [], 0))


# ── 3. Safety ────────────────────────────────────────────────────────────────────────────────────
def _s3_outside_off(st):
    su = _Client339(st.su.id)
    site = _site339(st, "p339off", "off339.example339.net")
    saved = _cfg339.load_config()
    _cfg339.set_config_keys(saved, **{_out339.CLOUDFLARE_DNS: False})
    try:
        n = len(_CF339.requests)
        r1 = su.post("/websites/%d/dns-provider/plan" % site.id,
                     json={"id": _dom339(site.id, "off339.example339.net").id, "kind": "address"})
        r2 = _connect339(su, _TOKEN339)
        eq("cf outside switch off: a plan and a connect are refused saying so, and not one request reaches Cloudflare",
           (r1.status_code, r2.status_code, "Outside services" in _p9_json(r1).get("message", ""), len(_CF339.requests) - n),
           (409, 400, True, 0))
    finally:
        _cfg339.set_config_keys(_cfg339.load_config(), **{_out339.CLOUDFLARE_DNS: True})


def _s3_rate_and_retry(st):
    su = _Client339(st.su.id)
    site = _site339(st, "p339rate", "rate339.example339.net")
    body = {"id": _dom339(site.id, "rate339.example339.net").id, "kind": "address"}
    _dc339._ZONES.update(at=_time339.monotonic(), zones=[_cf339.Zone(_ZONE339, "example339.net")])
    _CF339.fail = [(None, 429)]
    r1 = su.post("/websites/%d/dns-provider/plan" % site.id, json=body)
    n = len(_CF339.requests)
    r2 = su.post("/websites/%d/dns-provider/plan" % site.id, json=body)
    eq("cf rate limit (a 429 with retry-after 120): the panel says to wait, and the next call sends nothing until then",
       (r1.status_code, "wait" in _p9_json(r1).get("message", ""), r2.status_code, len(_CF339.requests) - n),
       (409, True, 409, 0))
    _cf339._STATE["until"] = 0.0
    _CF339.fail = [("GET", 503)]
    n = len(_CF339.requests)
    r = su.post("/websites/%d/dns-provider/plan" % site.id, json=body)
    eq("cf retry (a read that got a 503): asked again and answered", (r.status_code, len(_CF339.requests) - n), (200, 2))
    _CF339.fail = [("GET", 503)] * 3
    n = len(_CF339.requests)
    r = su.post("/websites/%d/dns-provider/apply" % site.id, json=body)
    eq("cf retry (a create): the plan's read is retried, the create itself is sent once only",
       (r.status_code, [x["method"] for x in _CF339.requests[n:]]), (502, ["GET", "GET", "GET"]))
    _CF339.fail = [("POST", 503)]
    n = len(_CF339.requests)
    r = su.post("/websites/%d/dns-provider/apply" % site.id, json=body)
    eq("cf retry (a create answered 503): sent once, never again; the name is read once to see whether it was made, and "
       "nothing is tracked",
       (r.status_code, [x["method"] for x in _CF339.requests[n:]], _Rec339.query.filter_by(website_id=site.id).count()),
       (502, ["GET", "POST", "GET"], 0))
    _CF339.fail = []


def _s3_transport(st):
    handler = next(h for h in _P9_REAL_OPENER339.handlers if h.__class__.__name__ == "HTTPSHandler")
    ctx = handler._context
    eq("cf transport: certificate and host name checked, redirects refused, only api.cloudflare.com",
       (ctx.verify_mode == ssl.CERT_REQUIRED, ctx.check_hostname,
        _cf339._NoRedirect().redirect_request(None, None, 302, "", {}, "https://evil.example/") is None,
        _cf339.BASE.startswith("https://api.cloudflare.com/")), (True, True, True, True))


def _catalog339(lang):
    cat = {}
    base = os.path.join(os.path.dirname(_cf339.__file__), "..", "..", "translations", lang)
    for f in sorted(os.listdir(base)):
        if f.endswith(".json"):
            with open(os.path.join(base, f), encoding="utf-8") as fh:
                cat.update(json.load(fh))
    return cat


def _texts339():
    """Every S_ sentence of the Cloudflare modules (not S_NOTE, a record comment kept in English) and the switch's row."""
    from panel.routes import websites_dns as _rd339
    texts = []
    for m in (_cf339, _dc339, _own339, _rd339):
        texts += [v for k, v in vars(m).items() if k.startswith("S_") and isinstance(v, str)]
    row = next(x for x in _out339.SERVICES if x["key"] == _out339.CLOUDFLARE_DNS)
    return [t for t in texts if t != _dc339.S_NOTE] + [row["label"], row["note"]]


def _s3_i18n(st):
    texts = _texts339()
    cats = {}
    for lang in ("es", "fr"):
        cat = _catalog339(lang)
        cats[lang] = [t for t in texts if t not in cat]
    eq("cf i18n: every sentence of the Cloudflare modules and its Outside services row is in the es and fr catalogs",
       cats, {"es": [], "fr": []})


def _s3_disconnect(st):
    su = _Client339(st.su.id)
    r = su.post("/websites/dns-provider/disconnect")
    site = _site339(st, "p339gone", "gone339.example339.net")
    r2 = su.post("/websites/%d/dns-provider/plan" % site.id,
                 json={"id": _dom339(site.id, "gone339.example339.net").id, "kind": "address"})
    eq("cf disconnect: the stored credential is gone, audited, and a plan says Cloudflare is not connected",
       (r.status_code, "dns_provider" in _cfg339.load_config(), len(_audit339("dns_provider_disconnect")),
        r2.status_code, "not connected" in _p9_json(r2).get("message", "")), (200, False, 1, 409, True))


def _ran339(step, *args):
    import traceback
    try:
        step(*args)
        _ran339.last = ""
        return True
    except Exception:  # noqa: BLE001 - a section that raises is reported by name and the rest still run
        _db339.session.rollback()
        _ran339.last = traceback.format_exc()[-1500:]
        return False


def _cleanup339():
    _db339.session.rollback()
    sites = sorted(set(_ROWS339["sites"]))
    for model, col in ((_Dom339, _Dom339.website_id), (_Rec339, _Rec339.website_id)):
        for row in model.query.filter(col.in_(sites or [0])).all():
            _db339.session.delete(row)
    for g in _Group339.query.filter(_Group339.id.in_(_ROWS339["groups"] or [0])).all():
        g.websites = []
    _db339.session.commit()
    for model, ids in ((_Group339, _ROWS339["groups"]), (_Site339, sites), (_User339, _ROWS339["users"]),
                       (_Remote339, _ROWS339["remotes"])):
        for i in ids:
            row = _db339.session.get(model, i)
            if row is not None:
                _db339.session.delete(row)
    _db339.session.commit()
    _dc339._ZONES.update(at=0.0, zones=[])
    _cf339._STATE["until"] = 0.0
    _p9_cfg_put(_CFG_BEFORE339)


def _s2_all(st):
    site = _s2_address(st)
    _s2_in_the_way(st)
    _s2_cut_off(st)
    _s2_ownership(st)
    _s2_check_route(st)
    _s2_removal(st, site)


_ran339.last = ""
_P9_REAL_OPENER339 = _cf339._OPENER
_trips339 = len(_P9_TRIPPED)
with _p9.app_context():
    try:
        _p9_arm(who="part339")
        _seams339()
        _st339 = _rows339()
        for _sec339 in (_s1_refusals, _s1_connect, _s1_account_and_notes, _s1_who, _s2_all, _s3_outside_off,
                        _s3_rate_and_retry, _s3_transport, _s3_i18n, _s3_disconnect):
            check("part339: %s ran to the end" % _sec339.__name__, _ran339(_sec339, _st339), _ran339.last)
        eq("part339: nothing reached a host (part12's tripwire)", _P9_TRIPPED[_trips339:], [])
    finally:
        _p9_restore_all()
        _cleanup339()
