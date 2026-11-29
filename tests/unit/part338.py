"""Part 338 of the unit suite: a new folder site on a domain its owner already proved goes online, and says why not.

1. One record covers one owner: a website in a folder of a domain another website of the SAME tenant on the host
   has shown is theirs (by its record, its address, as a domain verified before records, or an override) is shown
   too ("inherited", the source named), and served; it stops being served when that row goes (its domain removed,
   its site deleted) or the two sites stop having one owner. Another tenant's folder still needs its own record.
2. Put it online refuses with the real reason, address by address: the exact TXT record (name and value, in the
   answer's problems for the page's Copy buttons) or the DNS state; a superadmin is told of the override. The same
   refusal comes from POST .../enable/check, which needs no password, so the reason is said before one is typed.
3. The install dialog: the step running is "running" with its time since progress, what it waits on and, with no
   progress for ten minutes, what to check; the site account's parts (account, image, container) are progress; a
   step not reached says "Not started yet". With "Put it online when it is installed" ticked the password is asked
   before Create, and Put it online asks the check before the password.
4. A reset of an account that is not an administrator of the app is the request's fault: 400, never 502. The
   record a domain still needs is given as data, shown in a box with a Copy button for its name and its value. A
   MyBB site's Overview says its health page's "not writable" warning is the panel keeping the file read-only.

HOW IT RUNS. part12's app and database for the routes, every host call at its seam (part12's tripwire armed, so
nothing reaches a host); DNS answers and TXT records from tables here. The pages' scripts run in part301's node
harness.
"""
import os
import time as _time338
from types import SimpleNamespace as _NS338

from flask import g as _g338

from unit.part01 import check, eq
from unit.part12 import _P9_TRIPPED, _p9, _p9_arm, _p9_client, _p9_json, _p9_patch, _p9_restore_all
from unit.part301 import _COMMON301, _list_sa301, _node301, _page301, _ran301
from panel.core import config as _cfg338
from panel.core.clock import utcnow as _utcnow338
from panel.db.models import (AuditLog as _Audit338, Group as _Group338, RemoteServer as _Remote338,
                             User as _User338, Website as _Site338, WebsiteDomain as _Dom338,
                             WebsiteProxy as _Proxy338, db as _db338)
from panel.ops.ssh_manager import websites as _sw338
from panel.routes import websites as _w338
from panel.routes import websites_apps as _apps338
from panel.security import auth as _auth338
from panel.services import website_dns as _dns338
from panel.services import website_progress as _prog338
from panel.services import website_txt as _txt338
from panel.services import websites as _svc338
from panel.services import websites_proxy as _wp338

_TOKEN338 = "q" * 40
_ROWS338 = {"sites": [], "remotes": [], "users": [], "groups": []}
_DNS338 = {}                      # domain -> the DNS state its check finds ("matching" when not named)
_TXT338 = {}                      # record name -> its TXT texts (None: no answer)
_APPLIED338 = []                  # remote ids reconcile_proxy was asked for
_WPCLI338 = {"out": ""}           # what the app's reset step prints


class _Client338:
    def __init__(self, uid):
        self.c = _p9_client(uid)

    def _fresh(self):
        _g338.pop("_login_user", None)
        _g338.__dict__.pop("_websites_access_cache", None)

    def post(self, *a, **k):
        self._fresh()
        return self.c.post(*a, **k)

    def get(self, *a, **k):
        self._fresh()
        return self.c.get(*a, **k)

    def age(self, seconds):
        """Make this sign-in's last password proof `seconds` old (step-up asks again past the window)."""
        with self.c.session_transaction() as s:
            s["_auth_at"] = _time338.time() - seconds


def _rows338():
    # Not the panel's own host: an administrator below superadmin manages websites only on other hosts.
    r = _Remote338(name="p338-host", host="127.0.0.1", port=22, username="u", auth_method="key", auth_credential="",
                   is_local=False, public_ip="198.51.100.138")
    su = _User338(username="p338-super", password_hash=os.urandom(8).hex(), is_superadmin=True, is_active=True)
    _db338.session.add_all([r, su])
    _db338.session.commit()
    _ROWS338["remotes"].append(r.id)
    _ROWS338["users"].append(su.id)
    _w338.proxy_row(r.id).installed_version = "2.10.2"       # a site goes online only where the web proxy is
    _db338.session.commit()
    return _NS338(host=r, su=su)


def _site338(st, name, address=None, proof="", dns="cdn", verified=False, **kw):
    """A site; with `address` ("example.org" or "example.org/forums") its one address row, proved as `proof`."""
    s = _Site338(remote_id=st.host.id, name=name, kind=kw.pop("kind", "static"), state=kw.pop("state", "running"),
                 proxy_secret=_cfg338.encrypt_secret(_TOKEN338), **kw)
    _db338.session.add(s)
    _db338.session.flush()
    s.account, s.port = "ws%d" % s.id, 20100 + s.id % 800
    if address:
        domain, _sl, folder = address.partition("/")
        _db338.session.add(_Dom338(website_id=s.id, domain=domain, path="/" + folder if folder else "", is_primary=True,
                                   verified_at=_utcnow338() if verified else None, dns_state=dns, owner_proof=proof))
    _db338.session.commit()
    _ROWS338["sites"].append(s.id)
    return s


def _user338(name, perms, sites=(), customer=False):
    """A user in a group of their own holding `perms` on `sites` (a customer group when `customer`)."""
    g = _Group338(name="p338-" + name, description="", is_default=False, is_customer=customer)
    g.set_permissions(list(perms))
    g.websites.extend(sites)
    u = _User338(username="p338-" + name, password_hash=os.urandom(8).hex(), is_superadmin=False, is_active=True)
    u.totp_enabled = True         # a customer must have 2FA (WEBSITES_CUSTOMER_2FA)
    u.groups.append(g)
    _db338.session.add_all([g, u])
    _db338.session.commit()
    _ROWS338["users"].append(u.id)
    _ROWS338["groups"].append(g.id)
    return u, g


def _seams338():
    """DNS answers, TXT records, the proxy's apply, installs and the app's reset step, all at their seams."""
    _p9_patch(_dns338, "check", lambda domain, remote, lookup=None: (
        _DNS338.get(domain, "matching"), ["198.51.100.138"], ["198.51.100.138"]))
    _p9_patch(_dns338, "refresh_public_ip", lambda remote, now=None: False)
    _p9_patch(_dns338, "provider", lambda addrs, cdn_nets=None: "cloudflare")
    _p9_patch(_txt338, "lookup", lambda name, servers=None, port=53: _TXT338.get(name))
    _p9_patch(_w338, "reconcile_proxy", lambda remote: _APPLIED338.append(remote.id) or (True, "applied"))
    _p9_patch(_sw338, "install", lambda *a, **k: (True, ""))
    _p9_patch(_sw338, "remove", lambda *a, **k: (True, ""))
    _p9_patch(_sw338, "site_probe", lambda *a, **k: (False, "not asked here"))
    _p9_patch(_sw338, "proxy_status", lambda *a, **k: (False, "not asked here"))
    _p9_patch(_sw338, "_wp_cli", lambda *a, **k: (True, _WPCLI338["out"]))


def _dom338(address):
    _db338.session.expire_all()
    domain, _sl, folder = address.partition("/")
    return _Dom338.query.filter_by(domain=domain, path="/" + folder if folder else "").first()


def _tab338(client, site):
    got = _p9_json(client.get("/api/websites/%d" % site.id))
    doms = (got.get("site") or {}).get("domains") or got.get("domains") or []
    return {d.get("address") or d.get("domain"): d for d in doms}


def _served338(site_id):
    _db338.session.expire_all()
    return _wp338.site_domains(_db338.session.get(_Site338, site_id))


# ── 1. One record covers one owner ────────────────────────────────────────────────────────────────
def _s1_inherited(st):
    domain = "lan338.example.net"
    _DNS338[domain] = "cdn"
    root = _site338(st, "p338root", domain, proof="legacy", verified=True, enabled=True)
    forum = _site338(st, "p338forum")
    su = _Client338(st.su.id)
    r = su.post("/websites/%d/domains/add" % forum.id, json={"domain": domain, "folder": "forums"})
    row = _dom338(domain + "/forums")
    eq("inherited proof (POST /websites/<id>/domains/add, an operator's folder on a domain another operator site "
       "verified before records, DNS through a CDN, no record of its own): shown by the root's row, verified and "
       "served, the source named in owner_note and audited",
       (r.status_code, row.owner_proof if row else None, row is not None and row.verified_at is not None,
        domain + "/forums" in _served338(forum.id), "%s (website p338root)" % domain in (row.owner_note or ""),
        _Audit338.query.filter_by(action="website_domain_inherited", website_id=forum.id).count()),
       (200, "inherited", True, True, True, 1))
    tab = _tab338(su, forum).get(domain + "/forums") or {}
    eq("inherited proof (the Domains tab's JSON): it says inherited and names the root's address and website, and "
       "the record it would need on its own",
       (tab.get("owner_proof"), domain in (tab.get("owner_note") or ""), "p338root" in (tab.get("owner_note") or ""),
        "_lgsm-verify." + domain in (tab.get("owner_note") or "")), ("inherited", True, True, True))
    r = su.post("/websites/%d/enable" % forum.id)
    eq("inherited proof (POST /websites/<id>/enable): the folder site goes online without a second record",
       (r.status_code, _db338.session.get(_Site338, forum.id).enabled), (200, True))
    return root, forum


def _s1_other_tenant(st, root):
    domain = root.domains[0].domain
    shop = _site338(st, "p338shop")
    _cust, grp = _user338("shopcust", sorted(_auth338.CUSTOMER_PERMS), [shop], customer=True)
    su = _Client338(st.su.id)
    r = su.post("/websites/%d/domains/add" % shop.id, json={"domain": domain, "folder": "shop", "confirm_shared": True})
    row = _dom338(domain + "/shop")
    eq("inherited proof (another tenant: a customer's site in a folder of the operator's proven domain): no proof is "
       "borrowed, it is not verified or served and waits for its own record",
       (r.status_code, row.owner_proof if row else None, row is not None and row.verified_at is None,
        domain + "/shop" in _served338(shop.id)), (200, "", True, False))
    _TXT338["_lgsm-verify." + domain] = [_db338.session.get(_Site338, shop.id).domain_proof]
    su.post("/websites/%d/domains/check" % shop.id, json={"id": row.id})
    eq("inherited proof (control: the customer creates its own record): shown by it, verified",
       (_dom338(domain + "/shop").owner_proof, _dom338(domain + "/shop").verified_at is not None), ("txt", True))
    _TXT338.pop("_lgsm-verify." + domain, None)
    return shop, grp


def _s1_source_gone(st, root, forum):
    su = _Client338(st.su.id)
    domain = root.domains[0].domain
    grp = _Group338(name="p338-moved", description="", is_default=False, is_customer=True)
    _db338.session.add(grp)
    _db338.session.commit()
    _ROWS338["groups"].append(grp.id)
    grp.websites.append(_db338.session.get(_Site338, root.id))
    _db338.session.commit()
    moved = (domain + "/forums" in _served338(forum.id),
             (_tab338(su, forum).get(domain + "/forums") or {}).get("owner_proof"))
    grp.websites.remove(_db338.session.get(_Site338, root.id))
    _db338.session.commit()
    back = domain + "/forums" in _served338(forum.id)
    eq("inherited proof (the root's site given to a customer, no check run): the proxy's render no longer serves the "
       "folder and the Domains tab no longer calls it shown; back with the operator, it is served again (control)",
       (moved, back), ((False, ""), True))
    before = len(_APPLIED338)
    root_row = _dom338(domain)
    r = su.post("/websites/%d/domains/remove" % root.id, json={"id": root_row.id})
    row = _dom338(domain + "/forums")
    eq("inherited proof (POST .../domains/remove of the root's row, the folder site online): the folder is unverified "
       "at once, the proxy written again and the folder no longer served",
       (r.status_code, row.verified_at is None, len(_APPLIED338) > before, domain + "/forums" in _served338(forum.id)),
       (200, True, True, False))
    su.post("/websites/%d/domains/check" % forum.id, json={"id": row.id})
    eq("inherited proof (Check again once the source is gone): it asks for its own record",
       (_dom338(domain + "/forums").owner_proof, _dom338(domain + "/forums").owner_note), ("", ""))


def _s1_site_deleted(st):
    domain = "del338.example.net"
    _DNS338[domain] = "cdn"
    root = _site338(st, "p338delroot", domain, proof="txt", verified=True)
    folder = _site338(st, "p338delfolder", domain + "/blog", proof="inherited", verified=True, enabled=True)
    su = _Client338(st.su.id)
    before = len(_APPLIED338)
    r = su.post("/websites/%d/delete" % root.id, json={"confirm": "p338delroot"})
    eq("inherited proof (POST /websites/<id>/delete of an offline root site): the folder site of the same owner that "
       "borrowed its proof is unverified and the proxy written again, so it is no longer served",
       (r.status_code, _dom338(domain + "/blog").verified_at is None, len(_APPLIED338) > before,
        domain + "/blog" in _served338(folder.id)), (200, True, True, False))


# ── 2. Put it online says the real reason ─────────────────────────────────────────────────────────
def _s2_refusal(st):
    domain = "rec338.example.net"
    _DNS338[domain] = "cdn"
    site = _site338(st, "p338rec", domain, dns="cdn")
    su = _Client338(st.su.id)
    r = su.post("/websites/%d/enable" % site.id)
    body = _p9_json(r)
    msg = body.get("message") or ""
    value = _db338.session.get(_Site338, site.id).domain_proof
    probs = body.get("problems") or []
    eq("honest refusal (POST /websites/<id>/enable, a domain through a CDN without its record): 409, the message names "
       "the exact TXT record and value (not the old DNS text), a superadmin is told of the override, and problems "
       "carry the record for the Copy buttons",
       (r.status_code, "_lgsm-verify." + domain in msg, value in msg, "would be served" in msg,
        "Serve without the record" in msg, body.get("fix"),
        [(p.get("kind"), p.get("address"), p.get("record"), p.get("value")) for p in probs]),
       (409, True, True, False, True, "domains", [("record", domain, "_lgsm-verify." + domain, value)]))
    admin, _g = _user338("admin", [_auth338.VIEW_WEBSITES, _auth338.MANAGE_WEBSITE, _auth338.MANAGE_WEBSITES], [site])
    adm = _Client338(admin.id)
    r = adm.post("/websites/%d/enable" % site.id)
    msg = _p9_json(r).get("message") or ""
    eq("honest refusal (an administrator below superadmin): the record named, the override not offered",
       (r.status_code, "_lgsm-verify." + domain in msg, "Serve without the record" in msg), (409, True, False))
    _DNS338[domain] = "mismatch"
    r = adm.post("/websites/%d/enable" % site.id)
    body = _p9_json(r)
    eq("honest refusal (DNS pointing elsewhere): the address and what is wrong with its DNS, including a CDN whose "
       "networks the panel does not know",
       (r.status_code, domain in (body.get("message") or ""),
        "not through a CDN whose networks the panel knows" in (body.get("message") or ""),
        [(p.get("kind"), p.get("dns_state")) for p in body.get("problems") or []]),
       (409, True, True, [("dns", "mismatch")]))
    _DNS338[domain] = "cdn"
    return site, su


def _s2_check_before_password(st, site, su):
    stale = _Client338(st.su.id)
    stale.age(86400)
    r_enable = stale.post("/websites/%d/enable" % site.id)
    r_check = stale.post("/websites/%d/enable/check" % site.id)
    body = _p9_json(r_check)
    eq("check before the password (a sign-in a day old): Put it online itself asks for the password, and "
       "POST .../enable/check answers the real refusal without one, naming the record",
       (r_enable.status_code in (302, 403), r_check.status_code, "_lgsm-verify." + site.domains[0].domain in (body.get("message") or ""),
        body.get("fix")), (True, 409, True, "domains"))
    _TXT338["_lgsm-verify." + site.domains[0].domain] = [_db338.session.get(_Site338, site.id).domain_proof]
    r_ok = stale.post("/websites/%d/enable/check" % site.id)
    r_fresh = su.post("/websites/%d/enable/check" % site.id)
    eq("check before the password (control: the record in place): ready, it says the password will be asked for the "
       "stale sign-in and not for a fresh one, and the site is still offline (the check puts nothing online)",
       (r_ok.status_code, _p9_json(r_ok).get("ready"), _p9_json(r_ok).get("step_up"), _p9_json(r_fresh).get("step_up"),
        _db338.session.get(_Site338, site.id).enabled), (200, True, True, False, False))


# ── 3. The install dialog's steps ─────────────────────────────────────────────────────────────────
_RECIPE338 = [{"name": "create-database-0", "type": "create-database"},
              {"name": "drive-web-installer-1", "type": "drive-web-installer"}]


def _s3_steps_json(st):
    _p9_patch(_svc338, "recipe_steps", lambda name: [dict(s) for s in _RECIPE338])
    site = _site338(st, "p338app", "app338.example.net", state="creating", app_recipe="phpbb",
                    install_step="account", install_steps_done='["account"]')
    su = _Client338(st.su.id)
    _apps338._job(site.id, state="running", step="account", part="image", at=_time338.time() - 65)
    steps = (_p9_json(su.get("/api/websites/%d" % site.id)).get("install") or {}).get("steps") or []
    first = steps[0] if steps else {}
    eq("install steps (GET /api/websites/<id> while the site account's image is built): the account step is running "
       "(not done, though marked done first so a part-made one is undone), with its time since progress and what it "
       "is doing; the next steps are pending",
       (first.get("state"), 60 <= (first.get("elapsed") or 0) < 120, first.get("detail"), first.get("stalled"),
        [s.get("state") for s in steps[1:]]),
       ("running", True, _prog338.DETAILS["image"], None, ["pending", "pending"]))
    _s3_stalled(site, su)


def _s3_stalled(site, su):
    _apps338._job(site.id, step="create-database-0", part="create-database", at=_time338.time() - 11 * 60)
    _apps338._mark(_db338.session.get(_Site338, site.id), "create-database-0", False)
    steps = (_p9_json(su.get("/api/websites/%d" % site.id)).get("install") or {}).get("steps") or []
    db_step = steps[1] if len(steps) > 1 else {}
    eq("install steps (the database step, no progress for eleven minutes): done account, running database step "
       "waiting for the database server, stalled, with what to check",
       ([s.get("state") for s in steps], db_step.get("detail"), db_step.get("stalled"),
        "Databases page" in (db_step.get("hint") or "")),
       (["done", "running", "pending"], _prog338.DETAILS["create-database"], True, True))
    eq("install steps (the stall line is ten minutes, the panel's choice written down)", _prog338.STALL_MINUTES, 10)
    _apps338._JOBS.pop(site.id, None)


def _s3_progress_wiring(st):
    _p9_patch(_svc338, "recipe_steps", lambda name: [])
    site = _site338(st, "p338wire", "wire338.example.net", state="creating", app_recipe="phpbb", install_steps_done="[]")
    seen = {}

    def install(remote, s, db=None, start_it=True, restart=True, progress=None):
        if progress is not None:
            progress("image")
        seen["job"] = dict(_apps338._JOBS.get(s.id) or {})
        return True, ""
    _p9_patch(_sw338, "install", install)
    t0 = _time338.time()
    ok = _apps338._install(_db338.session.get(_Site338, site.id), {})[0]
    _p9_patch(_sw338, "install", lambda *a, **k: (True, ""))
    job = seen.get("job") or {}
    eq("install steps (the app install job's site account setup): each part it reports is recorded as progress (the "
       "image part, with the time it began), so the dialog says what the account step is doing",
       (ok, job.get("step"), job.get("part"), (job.get("at") or 0) >= t0), (True, "account", "image", True))
    _apps338._JOBS.pop(site.id, None)


def _s3_plain_progress(st):
    site = _site338(st, "p338plain", "plain338.example.net", state="creating")
    _w338._plain(site.id, "image", "running")
    _w338.PLAIN[site.id]["at"] = _time338.time() - 30
    _w338._plain(site.id, "image", "running")          # the same part again keeps its start
    steps = _apps338._plain_json(_db338.session.get(_Site338, site.id))["steps"]
    run = [s for s in steps if s.get("state") == "running"]
    eq("install steps (a plain site's setup): the running part keeps the time it began across reports, and says what "
       "it is doing", ([s.get("key") for s in run], 25 <= (run[0].get("elapsed") if run else 0) < 90,
                       run[0].get("detail") if run else None), (["image"], True, _prog338.DETAILS["image"]))
    _w338.PLAIN.pop(site.id, None)


# ── 4. A reset of an account that is not an administrator ─────────────────────────────────────────
def _s4_app_admin(st):
    site = _site338(st, "p338wp", "wp338.example.net", kind="wordpress")
    su = _Client338(st.su.id)
    got = {}
    for label, out in (("not admin", "WPADMIN_NO_SUCH\n"), ("email taken", "WPADMIN_EMAIL_TAKEN\n"),
                       ("no answer", "something else\n"), ("done", "WPADMIN_DONE\n")):
        _WPCLI338["out"] = out
        r = su.post("/websites/%d/app-admin/reset" % site.id, json={"user": "nobody338"} if label != "email taken"
                    else {"user": "nobody338", "email": "taken@example.org"})
        got[label] = (r.status_code, bool(_p9_json(r).get("message")))
    eq("app admin reset (POST /websites/<id>/app-admin/reset): an account that is not an administrator is a 400 with "
       "its sentence and an address another account has a 409, never a 502; a host that did not answer is still a 502 "
       "and a done reset a 200 (controls)",
       got, {"not admin": (400, True), "email taken": (409, True), "no answer": (502, True), "done": (200, True)})


# ── 4b. The record in a box, and a read-only settings file explained ─────────────────────────────
def _s4_record_and_config(st):
    domain = "box338.example.net"
    _DNS338[domain] = "cdn"
    site = _site338(st, "p338box", domain)
    su = _Client338(st.su.id)
    tab = _tab338(su, site).get(domain) or {}
    value = _db338.session.get(_Site338, site.id).domain_proof
    proven = _site338(st, "p338boxok", "boxok338.example.net", proof="txt", verified=True)
    eq("record box (the Domains tab's JSON): a domain still waiting for its record carries the record's name and "
       "value as fields for their Copy buttons, not only inside the sentence; a proven one carries none (control)",
       (tab.get("owner_record"), (_tab338(su, proven).get("boxok338.example.net") or {}).get("owner_record")),
       ({"name": "_lgsm-verify." + domain, "value": value}, None))
    locked = [{"name": "set-permissions-3", "type": "set-permissions", "readonly": ["inc/config.php"]}]
    _p9_patch(_svc338, "recipe_steps", lambda name: [dict(x) for x in locked])
    mybb = _site338(st, "p338mybb", "mybb338.example.net", app_recipe="mybb")
    note = (_p9_json(su.get("/api/websites/%d" % mybb.id)).get("site") or {}).get("config_note") or ""
    locked[0]["readonly"] = ["somewhere-else.php"]
    unlocked = (_p9_json(su.get("/api/websites/%d" % mybb.id)).get("site") or {}).get("config_note")
    locked[0]["readonly"] = ["config.php"]
    phpbb = _site338(st, "p338phpbb", "phpbb338.example.net", app_recipe="phpbb")
    other = (_p9_json(su.get("/api/websites/%d" % phpbb.id)).get("site") or {}).get("config_note")
    eq("read-only settings file (GET /api/websites/<id> of a MyBB site whose recipe makes inc/config.php read-only): "
       "the Overview says MyBB's System Health warning is the panel's doing and not to CHMOD it 777; none when the "
       "recipe does not lock that file, and none for phpBB (its own page warns the other way) (controls)",
       ("inc/config.php" in note, "777" in note, "read-only" in note, unlocked, other), (True, True, True, "", ""))


# ── 5. The pages' scripts ─────────────────────────────────────────────────────────────────────────
_SITE_API338 = {"success": True, "site": {"id": 7, "name": "shop", "kind": "php", "state": "running", "enabled": False}}
_REFUSED338 = {"success": False, "fix": "domains", "message": "None of this website's addresses can be served yet.",
               "problems": [{"kind": "record", "address": "lan.example.net/forums", "record": "_lgsm-verify.lan.example.net",
                             "value": "abc338"}]}


def _s5_put_online_js(_st):
    page = _page301("website.html", _st.su.id, site=_NS338(id=7, name="shop", kind="php"), can_manage=True,
                    can_files=False, site_admin=True)
    scenario = r"""
  const seen = {stepUp: 0};
  window.stepUpThen = function (go) { seen.stepUp += 1; go(); };
  WS.putOnline(7, 'ws-offline-msg', function (ok) { seen.then = ok; });
  for (let i = 0; i < 8; i++) await tick();
  const m = $('ws-offline-msg');
  return {stepUp: seen.stepUp, then: seen.then === undefined ? 'not run' : seen.then,
          posted: calls.filter(function (c) { return c[0] === 'POST'; }).map(function (c) { return c[1]; }),
          codes: m.querySelectorAll('code').map(function (c) { return c.textContent; }),
          copies: m.querySelectorAll('button').map(function (b) { return [b.getAttribute('data-action'), b.getAttribute('data-args')]; }),
          link: m.querySelector('a') ? m.querySelector('a').href : null};
"""
    no = _ran301("put online refused", _node301(page, _COMMON301 + ["website_site.js"], scenario, routes={
        "/api/websites/7": _SITE_API338, "/websites/7/enable/check": _REFUSED338}))
    eq("node: Put it online asks the check first; refused, no password is asked and nothing is enabled, and the "
       "record's name and value are shown each with a Copy button, with the Domains tab link",
       no, {"stepUp": 0, "then": False, "posted": ["/m/websites/7/enable/check"],
            "codes": ["_lgsm-verify.lan.example.net", "abc338"],
            "copies": [["wsCopyText", '["_lgsm-verify.lan.example.net"]'], ["wsCopyText", '["abc338"]']],
            "link": "/m/websites/7?tab=domains"})
    yes = _ran301("put online ready", _node301(page, _COMMON301 + ["website_site.js"], scenario, routes={
        "/api/websites/7": _SITE_API338, "/websites/7/enable/check": {"success": True, "ready": True, "step_up": True},
        "/websites/7/enable": {"success": True, "message": "The website is online."}}))
    eq("node: Put it online (control: the check says ready): then the password, then the change",
       (yes.get("stepUp"), yes.get("then"), yes.get("posted")),
       (1, True, ["/m/websites/7/enable/check", "/m/websites/7/enable"]))


def _s5_record_box_js(_st):
    page = _page301("website.html", _st.su.id, site=_NS338(id=7, name="shop", kind="php"), can_manage=True,
                    can_files=False, site_admin=True)
    dom = {"id": 1, "domain": "lan.example.net", "address": "lan.example.net", "is_primary": True, "dns_state": "cdn",
           "cdn_name": "Cloudflare", "cert_state": "pending", "cert_mode": "acme", "records": [], "owner_proof": "",
           "owner_note": "Show this domain is yours.",
           "owner_record": {"name": "_lgsm-verify.lan.example.net", "value": "0abc338"}}
    api = dict(_SITE_API338, domains=[dom])
    api["site"] = dict(api["site"], config_note="MyBB's System Health says inc/config.php is not writable.")
    got = _ran301("record box", _node301(page, _COMMON301 + ["website_site.js"], r"""
  for (let i = 0; i < 6; i++) await tick();
  const box = $('wd-list').querySelector('.ws-record');
  const note = $('ws-ov-config-note');
  return {codes: box ? box.querySelectorAll('code').map(function (c) { return c.textContent; }) : null,
          copies: box ? box.querySelectorAll('button').map(function (b) { return b.getAttribute('data-args'); }) : null,
          note: note ? [note.hidden, note.textContent] : null};
""", routes={"/api/websites/7": api}))
    eq("node: the Domains tab shows the record still needed in a box, its name and its value (a leading 0 kept) each "
       "with a Copy button; the Overview shows the read-only settings file line",
       got, {"codes": ["_lgsm-verify.lan.example.net", "0abc338"],
             "copies": ['["_lgsm-verify.lan.example.net"]', '["0abc338"]'],
             "note": [False, "MyBB's System Health says inc/config.php is not writable."]})


def _s5_add_dialog_js(_st):
    scenario = r"""
  const seen = {stepUpAt: null};
  window.stepUpThen = function (go) { if (seen.stepUpAt === null) seen.stepUpAt = calls.filter(function (c) { return c[0] === 'POST'; }).length; go(); };
  window.wsOpenAdd();
  $('ws-add-name').value = 'blog'; $('ws-add-domain').value = 'blog.example.org';
  $('ws-add-online').checked = @AUTO@;
  window.wsAddSubmit({preventDefault: function () {}});
  for (let i = 0; i < 10; i++) await tick();
  return {stepUpAt: seen.stepUpAt, posted: calls.filter(function (c) { return c[0] === 'POST'; }).map(function (c) { return c[1]; }),
          msg: $('ws-result-msg') ? $('ws-result-msg').textContent : null};
"""
    api = {"success": True, "site": {"id": 5, "state": "running", "enabled": False},
           "install": {"state": "done", "steps": []}, "can": {"admin": True, "manage": True}}
    routes = {"/api/websites": {"success": True, "sites": [], "missing": [], "hosts": [{"id": 1, "name": "h"}]},
              "/websites/add": {"success": True, "id": 5}, "/api/websites/5": api,
              "/websites/5/enable/check": {"success": True, "ready": True, "step_up": True},
              "/websites/5/enable": {"success": True, "message": "The website is online."}}
    auto = _ran301("add auto online", _node301(_list_sa301, _COMMON301 + ["websites.js"], scenario.replace("@AUTO@", "true"),
                                                routes=routes))
    eq("node: with Put it online when it is installed ticked, the password is asked before Create (no request sent "
       "yet), and at the end the check runs before Put it online",
       (auto.get("stepUpAt"), auto.get("posted")),
       (0, ["/m/websites/add", "/m/websites/5/enable/check", "/m/websites/5/enable"]))
    manual = _ran301("add manual online", _node301(_list_sa301, _COMMON301 + ["websites.js"],
                                                   scenario.replace("@AUTO@", "false"), routes=routes))
    eq("node: unticked (control): no password at Create; when the install is done the dialog checks at once and says "
       "Put it online will ask for the password, before the button is pressed",
       (manual.get("stepUpAt"), manual.get("posted"), "asks for your password first" in (manual.get("msg") or "")),
       (None, ["/m/websites/add", "/m/websites/5/enable/check"], True))


def _s5_steps_js(_st):
    got = _ran301("steps", _node301(_list_sa301, _COMMON301 + ["websites.js"], r"""
  const box = $('ws-progress');
  WS.renderSteps(box, {steps: [{key: 'account', state: 'running', elapsed: 65, detail: 'Building the image',
                                stalled: true, hint: 'No progress for 10 minutes.'},
                               {key: 'create-database', state: 'pending'}]});
  const li = box.querySelectorAll('li');
  return {first: li[0].textContent, spin: li[0].querySelector('i').className, second: li[1].textContent,
          raw: li[0].querySelector('.ws-step-detail').hasAttribute('data-no-i18n')};
""", routes={"/api/websites": {"success": True, "sites": [], "missing": [], "hosts": []}}))
    first = got.get("first") or ""
    eq("node: the running step says Running with a spinner, its time since progress, what it is doing and, stalled, "
       "what to check; a step not reached says Not started yet (not Waiting)",
       ("Running" in first, "1 min 05 s" in first, "Building the image" in first, "No progress for 10 minutes." in first,
        "ws-spin" in (got.get("spin") or ""), "Not started yet" in (got.get("second") or ""),
        "Waiting" in (got.get("second") or ""), got.get("raw")),
       (True, True, True, True, True, True, False, True))


# ── running it ────────────────────────────────────────────────────────────────────────────────────
def _cleanup338():
    _db338.session.rollback()
    remotes = _ROWS338["remotes"] or [0]
    sites = set(_ROWS338["sites"]) | {s.id for s in _Site338.query.filter(_Site338.remote_id.in_(remotes)).all()}
    for d in _Dom338.query.filter(_Dom338.website_id.in_(sorted(sites) or [0])).all():
        _db338.session.delete(d)
    for p in _Proxy338.query.filter(_Proxy338.remote_id.in_(remotes)).all():
        _db338.session.delete(p)
    for model, ids in ((_Group338, _ROWS338["groups"]), (_Site338, sorted(sites)), (_User338, _ROWS338["users"]),
                       (_Remote338, _ROWS338["remotes"])):
        for i in ids:
            row = _db338.session.get(model, i)
            if row is not None:
                _db338.session.delete(row)
    _db338.session.commit()
    for sid in sites:
        _apps338._JOBS.pop(sid, None)
        _w338.PLAIN.pop(sid, None)


def _ran338(step, *args):
    """Run one section: True when it ran to the end, else False (the traceback kept in _ran338.last)."""
    import traceback
    try:
        step(*args)
        _ran338.last = ""
        return True
    except Exception:  # noqa: BLE001 - a section that raises is reported by name and the rest still run
        from flask import has_app_context
        if has_app_context():
            _db338.session.rollback()
        _ran338.last = traceback.format_exc()[-1500:]
        return False


def _s1_all(st):
    root, forum = _s1_inherited(st)
    _s1_other_tenant(st, root)
    _s1_source_gone(st, root, forum)
    _s1_site_deleted(st)


def _s2_all(st):
    site, su = _s2_refusal(st)
    _s2_check_before_password(st, site, su)


_ran338.last = ""
_trips338 = len(_P9_TRIPPED)
with _p9.app_context():
    try:
        _p9_arm(who="part338")
        _seams338()
        _st338 = _rows338()
        for _sec338 in (_s1_all, _s2_all, _s3_steps_json, _s3_progress_wiring, _s3_plain_progress, _s4_app_admin,
                        _s4_record_and_config, _s5_put_online_js, _s5_record_box_js, _s5_add_dialog_js, _s5_steps_js):
            check("part338: %s ran to the end" % _sec338.__name__, _ran338(_sec338, _st338), _ran338.last)
        eq("part338: nothing reached a host (part12's tripwire)", _P9_TRIPPED[_trips338:], [])
    finally:
        _p9_restore_all()
        _w338._STATUS.clear()
        _cleanup338()
