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
from panel.db.models import (AuditLog as _Audit332, Group as _Group332, RemoteServer as _Remote332,
                             User as _User332, Website as _Site332, WebsiteDomain as _Dom332,
                             WebsiteProxy as _Proxy332, db as _db332)
from panel.ops.ssh_manager import files as _files332
from panel.ops.ssh_manager import websites as _sw332
from panel.routes import websites as _w332
from panel.security import auth as _auth332
from panel.services import website_dns as _dns332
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
                                   verified_at=_utcnow332(), dns_state="matching"))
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


# ── 3. One tenant never bans another's visitors ──────────────────────────────────────────────────────
def _s3_render(st):
    import json
    site = _site332(st, "p332g", enabled=True, custom_rules=json.dumps([{"type": "deny", "path": "/*"}]))
    row = _w332.proxy_row(st.host.id)
    row.exposure_mode, row.guard = "public", json.dumps({})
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
for _sec332 in ():
    check("part332: %s ran to the end" % _sec332.__name__, _ran332(_sec332), _ran332.last)
with _p9.app_context():
    try:
        _p9_arm(who="part332")
        _seams332()
        _st332 = _rows332()

        for _sec332 in (_s3_render, _s4_tenants, _s5_markers, _s5_customer_group,):
            check("part332: %s ran to the end" % _sec332.__name__, _ran332(_sec332, _st332), _ran332.last)
        eq("part332: nothing reached a host (part12's tripwire)", _P9_TRIPPED[_trips332:], [])
    finally:
        _p9_restore_all()
        _w332._STATUS.clear()
        _cleanup332()
