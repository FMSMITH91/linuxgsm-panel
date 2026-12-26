"""A superadmin's DNS provider connection, and the records the panel creates there for its websites' domains.

THE CONNECTION (config.json "dns_provider"): the provider's kind, its credential encrypted with encrypt_secret (the
panel's key ring, re-encrypted with the other config.json secrets by at_rest; never returned by any route, never in
a log line, an audit row or an error), the zones it reached when it was checked, when it expires and who connected
it. OWASP Secrets Management Cheat Sheet: "2.3 Access Control" (a superadmin sets it, nobody reads it back), "2.6
Auditing" (connect, replace and disconnect are audited without the value), "2.7.2 Rotation" and "2.7.3 Revocation"
(Replace takes a new token, Disconnect forgets it; the page says to revoke the old one in Cloudflare), "7.1
Encryption Types to Use" (AES-256-GCM).

THE RECORDS. Every change is shown first (address_plan / ownership_plan, a dry run that changes nothing) and made
only when the superadmin confirms it (apply_plan). The panel never edits a record: it creates the ones it needs and keeps
each one's id (WebsiteDnsRecord), so it deletes only what it made; a record already at the name that points
elsewhere is "in the way" and is deleted only when the superadmin ticks that record. An ownership TXT record the
panel made is deleted once its domain is shown to be the site's, and an address record once no website uses its
domain any more (when the superadmin asks, removing the domain or the site).

Customers never reach any of this: the routes are a superadmin's (routes/websites_dns); a customer's domain still
proves itself with its TXT record, created by whoever controls the domain's DNS.
"""
import time

from panel.core import i18n
from panel.core.clock import utcnow
from panel.core.config import decrypt_secret, encrypt_secret, load_config, update_config
from panel.db.models import Website, WebsiteDomain, db
from panel.db.website_models import WebsiteDnsRecord
from panel.services import dns_providers as _dp
from panel.services import website_dns as _dns
from panel.services import website_ownership as _own
from panel.services.dns_providers import DnsError

CONFIG_KEY = "dns_provider"
ZONES_FRESH = 300             # seconds the zone list is reused
CREDENTIAL_MAX = 4096
_ZONES = {"at": 0.0, "zones": []}

S_NOT_CONNECTED = "Cloudflare is not connected. A superadmin connects it on the Websites page."
S_UNKNOWN = "Choose a DNS provider the panel knows."
S_NO_ZONE = "{domain} is in none of the zones this API token reaches. Add its zone to the token in Cloudflare."
S_NO_ADDRESS = "This host's public address is not known yet, so there is nothing to point the domain at."
S_TUNNEL = ("This host is reached through a tunnel: Cloudflare sends visitors to it from the tunnel's Public "
            "Hostnames, so no A or AAAA record is created.")
S_IN_THE_WAY = ("{name} already has records that point somewhere else. Tick each one to delete, or leave them and "
                "nothing is created.")
S_NOT_IN_THE_WAY = "Only a record listed as in the way of this one can be deleted here."
S_CREATED = "Created in Cloudflare: {records}."
S_NOTHING = "Cloudflare already has these records, so nothing was created."
S_DELETED = "Deleted from Cloudflare: {records}."
S_UNSURE = "Cloudflare did not say whether these were deleted: {records}."
S_KEPT = "Kept in Cloudflare (another website still uses {domain}): {records}."
S_NOT_HERE = "Cloudflare's records for {name} do not point at this host ({want})."
S_NO_RECORD = "Cloudflare has no A, AAAA or CNAME record for {name}."
S_CNAME = "Cloudflare sends {name} to {target} (a CNAME record), not to this host."
S_NOTE = "Made by the panel for website %s"


class InTheWay(DnsError):
    """Records at the name are in the way and were not all ticked (or an id ticked is not one of them): `plan` says."""

    def __init__(self, sentence, plan, **values):
        """The sentence, and the plan the page shows again with the records to tick."""
        super().__init__(sentence, **values)
        self.plan = plan


# ── the connection ──────────────────────────────────────────────────────────────────────────────
def _stored(cfg=None):
    """The stored connection dict (with its encrypted credential), or None."""
    got = (load_config() if cfg is None else cfg).get(CONFIG_KEY)
    if not isinstance(got, dict) or not _dp.known(got.get("kind")) or not got.get("credential"):
        return None
    return got


def connection(cfg=None):
    """The connection as the page sees it (no credential): kind, label, zones, expiry, notes, when and who; or None."""
    got = _stored(cfg)
    if got is None:
        return None
    return {"kind": got["kind"], "label": _dp.label(got["kind"]), "zones": list(got.get("zones") or [])[:200],
            "expires": str(got.get("expires") or ""), "notes": list(got.get("notes") or [])[:4],
            "scope": str(got.get("scope") or ""), "at": str(got.get("at") or ""), "by": str(got.get("by") or "")}


def client():
    """A provider client holding the stored credential, or None when nothing (readable) is connected."""
    got = _stored()
    if got is None:
        return None
    plain = decrypt_secret(got["credential"]) or ""
    return _dp.client(got["kind"], plain) if plain else None


def _need():
    """client(), else DnsError (not connected)."""
    cli = client()
    if cli is None:
        raise DnsError(S_NOT_CONNECTED)
    return cli


def _stored_record(kind, text, info, username):
    """What config.json keeps for a connection: the credential encrypted, and what the page shows."""
    return {"kind": kind, "credential": encrypt_secret(text), "zones": [z.name for z in info["zones"]][:200],
            "expires": info.get("expires") or "", "notes": [str(n) for n in info.get("notes") or []],
            "scope": info.get("scope") or "", "at": utcnow().replace(microsecond=0).isoformat() + "Z",
            "by": (username or "")[:80]}


def connect(kind, credential, username):
    """Check `credential` at `kind`'s provider and keep it encrypted: (True, info) or (False, the sentence why not).

    Nothing is stored unless the provider accepted it; a credential replaced is overwritten in one write.
    """
    if not _dp.known(kind):
        return False, S_UNKNOWN
    # The provider checks the shape first (one line, its own characters and length) before anything is sent.
    text = credential.strip()[:CREDENTIAL_MAX] if isinstance(credential, str) else ""
    try:
        info = _dp.client(kind, text).verify()
    except DnsError as e:
        return False, e.sentence
    record = _stored_record(kind, text, info, username)

    def _put(cfg):
        cfg[CONFIG_KEY] = record
    update_config(_put)
    _ZONES.update(at=time.monotonic(), zones=list(info["zones"]))
    return True, info


def disconnect():
    """Forget the stored credential (the records the panel made stay listed, to be deleted by hand later)."""
    def _drop(cfg):
        cfg.pop(CONFIG_KEY, None)
    update_config(_drop)
    _ZONES.update(at=0.0, zones=[])


def _zones(cli):
    """The zones the credential reaches, asked at most every ZONES_FRESH seconds."""
    if _ZONES["zones"] and time.monotonic() - _ZONES["at"] < ZONES_FRESH:
        return _ZONES["zones"]
    zones = cli.zones()
    _ZONES.update(at=time.monotonic(), zones=list(zones))
    return zones


def zone_for(cli, domain):
    """The zone `domain` belongs to (the longest zone name it is, or ends with), else DnsError (no zone)."""
    best = None
    for z in _zones(cli):
        if (domain == z.name or domain.endswith("." + z.name)) and (best is None or len(z.name) > len(best.name)):
            best = z
    if best is None:
        raise DnsError(S_NO_ZONE, domain=domain)
    return best


# ── what a change would do (a dry run) ──────────────────────────────────────────────────────────
def _rec(r, made=()):
    """A record as the page shows it."""
    return {"id": r.ref, "type": r.rtype, "name": r.name, "content": r.content, "proxied": bool(r.proxied),
            "made": r.ref in made}


def _made_refs(domain=None):
    """The ids of the records the panel made and has not deleted (for one domain's names when given)."""
    q = WebsiteDnsRecord.query.filter(WebsiteDnsRecord.removed_at.is_(None))
    if domain:
        q = q.filter(WebsiteDnsRecord.domain == domain)
    return {r.record_ref for r in q.all()}


def _wanted(site):
    """The host's [(type, address)] a domain of `site` points at; DnsError in tunnel mode or with none known."""
    if _tunnel(site):
        raise DnsError(S_TUNNEL)
    wanted = _dns.records(site.remote)
    if not wanted:
        raise DnsError(S_NO_ADDRESS)
    return wanted


def _in_the_way(r, wanted):
    """Whether record `r` stands where the host's records go and is not one of them (an A, AAAA or CNAME)."""
    return r.rtype in ("A", "AAAA", "CNAME") and (r.rtype, r.content) not in wanted


def address_plan(site, row):
    """The A/AAAA records `row`'s domain needs at the provider: what to create, what is there, what is in the way."""
    wanted = _wanted(site)
    cli = _need()
    zone = zone_for(cli, row.domain)
    have = cli.records(zone, row.domain)
    made = _made_refs(row.domain)
    there = {(r.rtype, r.content) for r in have}
    return {"kind": "address", "zone": zone.name, "name": row.domain,
            "create": [{"type": t, "content": a} for t, a in wanted if (t, a) not in there],
            "present": [_rec(r, made) for r in have if (r.rtype, r.content) in wanted],
            "in_the_way": [_rec(r, made) for r in have if _in_the_way(r, wanted)]}


def ownership_plan(site, row):
    """The ownership TXT record `row`'s domain needs: created unless it is there (other TXT records are left alone)."""
    cli = _need()
    zone = zone_for(cli, row.domain)
    name, value = _own.record_name(row.domain), _own.site_value(site)
    from panel.services.dns_providers.cloudflare import txt_text
    have = [r for r in cli.records(zone, name) if r.rtype == "TXT"]
    made = _made_refs(row.domain)
    present = [r for r in have if txt_text(r.content) == value]
    return {"kind": "ownership", "zone": zone.name, "name": name,
            "create": [] if present else [{"type": "TXT", "content": value}],
            "present": [_rec(r, made) for r in present], "in_the_way": []}


def plan(site, row, kind):
    """address_plan or ownership_plan by `kind`."""
    return ownership_plan(site, row) if kind == "ownership" else address_plan(site, row)


# ── making it ───────────────────────────────────────────────────────────────────────────────────
def said_records(recs):
    """Records as one line, like A example.org 203.0.113.5 (proxied), for a sentence or an audit row."""
    return ", ".join("%s %s %s%s" % (r["type"], r["name"], r["content"], " (proxied)" if r.get("proxied") else "")
                     for r in recs)


def apply_plan(site, row, kind, proxied, delete_ids, username):
    """Make the plan: delete the ticked records in the way, create the missing ones. -> (sentence, plan, done).

    `done` lists what changed, for the audit row. Records in the way that were not ticked stop it before anything
    is changed (DnsError naming them); an id that is not in the way is refused the same way. A call that fails part
    way raises its DnsError with `done` holding what had been deleted and created by then, and in `unsure` a record
    whose delete got no answer: nothing else remembers a deleted record that the panel had not made.
    """
    got = plan(site, row, kind)
    in_the_way = {r["id"]: r for r in got["in_the_way"]}
    ticked = _ticked(got, in_the_way, delete_ids)
    cli = _need()
    zone = zone_for(cli, row.domain)
    deleted, made, unsure = [], [], []
    ctx = {"site": site, "domain": row.domain, "kind": kind, "name": got["name"], "proxied": proxied, "by": username}
    try:
        for ref in ticked:
            unsure = [in_the_way[ref]]
            cli.delete(zone, ref)
            deleted, unsure = deleted + unsure, []
        for want in got["create"]:
            made.append(_create(cli, zone, want, ctx))
    except DnsError as e:
        e.done = {"created": made, "deleted": deleted, "unsure": unsure if e.unanswered else []}
        raise
    said = i18n.Sentences(i18n.Sentence(S_DELETED, records=said_records(deleted)) if deleted else "",
                          i18n.Sentence(S_CREATED, records=said_records(made)) if made else S_NOTHING)
    return said, got, {"created": made, "deleted": deleted}


def _ticked(got, in_the_way, delete_ids):
    """The ids ticked to delete, once each is in the way and every record in the way is ticked; else InTheWay."""
    ticked = [i for i in delete_ids if isinstance(i, str)]
    if any(i not in in_the_way for i in ticked):
        raise InTheWay(S_NOT_IN_THE_WAY, got)
    if set(in_the_way) - set(ticked):
        raise InTheWay(S_IN_THE_WAY, got, name=got["name"])
    return ticked


def said_done(done):
    """What a plan that stopped part way had done, for the page: sentences, or "" when nothing was."""
    parts = [i18n.Sentence(s, records=said_records(done[k])) for k, s in (
        ("deleted", S_DELETED), ("unsure", S_UNSURE), ("created", S_CREATED)) if done and done[k]]
    return i18n.Sentences(*parts) if parts else ""


def _created_after_all(cli, zone, want, name):
    """The record `want` at `name` when a create that got no answer had made it (the name read again), else None."""
    from panel.services.dns_providers.cloudflare import txt_text
    try:
        there = cli.records(zone, name)
    except DnsError:
        return None
    return next((r for r in there if r.rtype == want["type"]
                 and (txt_text(r.content) if r.rtype == "TXT" else r.content) == want["content"]), None)


def _create(cli, zone, want, ctx):
    """Create one record of the plan and keep its id (committed at once): the record as said back.

    A create is never sent twice. One that got no answer is looked for at the name, where the plan had just found
    no such record: there, it was made, and it is kept as the panel's own.

    `ctx`: the site, its domain, the plan's kind and record name, proxied or not, and who asked.
    """
    name, site = ctx["name"], ctx["site"]
    try:
        rec = cli.create(zone, want["type"], name, want["content"], ctx["proxied"] and want["type"] != "TXT",
                         S_NOTE % site.name)
    except DnsError as e:
        rec = _created_after_all(cli, zone, want, name) if e.unanswered else None
        if rec is None:
            raise
    db.session.add(WebsiteDnsRecord(website_id=site.id, domain=ctx["domain"], provider=cli.kind, zone_ref=zone.ref,
                                    zone_name=zone.name, record_ref=rec.ref, name=name, rtype=want["type"],
                                    content=want["content"][:300], proxied=rec.proxied, purpose=ctx["kind"],
                                    created_by=(ctx["by"] or "")[:80]))
    db.session.commit()
    return {"type": want["type"], "name": name, "content": want["content"], "proxied": rec.proxied}


def _delete_rows(cli, rows):
    """Delete each tracked record at the provider and mark it removed: the ones deleted (a failure stops there)."""
    gone = []
    for r in rows:
        cli.delete(_dp.Zone(r.zone_ref, r.zone_name), r.record_ref)
        r.removed_at = utcnow()
        db.session.commit()
        gone.append({"type": r.rtype, "name": r.name, "content": r.content, "proxied": r.proxied})
    return gone


def _open_rows(**by):
    return WebsiteDnsRecord.query.filter_by(removed_at=None, **by).order_by(WebsiteDnsRecord.id).all()


def drop_ownership(site, row):
    """Delete the ownership TXT records the panel made for `row` once it is shown without one. -> the ones deleted.

    Shown by its record, its address, as verified before records or by an override: a proof that is kept (an
    inherited one is asked again at every check, so its record stays). Nothing is asked of the provider when there
    is nothing to delete.
    """
    if (row.owner_proof or "") not in _own.OWN:
        return []
    rows = _open_rows(website_id=site.id, domain=row.domain, purpose="ownership")
    if not rows:
        return []
    return _delete_rows(_need(), rows)


def _still_used(domain, site_id):
    """Whether a website still has `domain`: by any site for its address record, by `site_id` for its TXT one."""
    return (WebsiteDomain.query.filter_by(domain=domain).first() is not None,
            WebsiteDomain.query.filter_by(domain=domain, website_id=site_id).first() is not None)


def drop_made(site_id, domains):
    """After a domain (or a whole site) went: delete what the panel made for `domains` that nothing uses now.

    -> (sentence or "", what was deleted). An address record stays while another website (a folder of the domain,
    say) still uses the domain, and is named as kept.
    """
    drop, kept = [], []
    for domain in sorted(set(domains)):
        used = _still_used(domain, site_id)
        for r in _open_rows(website_id=site_id, domain=domain):
            (kept if used[r.purpose == "ownership"] else drop).append(r)
    gone = _delete_rows(_need(), drop) if drop else []
    return i18n.Sentences(i18n.Sentence(S_DELETED, records=said_records(gone)) if gone else "", _kept_sentence(kept)), gone


def _kept_sentence(kept):
    """The sentence naming the records kept because another website still uses their domain ("" for none)."""
    if not kept:
        return ""
    recs = [{"type": r.rtype, "name": r.name, "content": r.content, "proxied": r.proxied} for r in kept]
    return i18n.Sentence(S_KEPT, domain=", ".join(sorted({r.domain for r in kept})), records=said_records(recs))


def made_count(site_id, domains=None):
    """{domain: how many records the panel made and has not deleted} for `site_id` (only `domains` when given)."""
    out = {}
    for r in _open_rows(website_id=site_id):
        if domains is None or r.domain in domains:
            out[r.domain] = out.get(r.domain, 0) + 1
    return out


def made_list():
    """Every record the panel made and has not deleted, for the connection card: newest first."""
    rows = WebsiteDnsRecord.query.filter_by(removed_at=None).order_by(WebsiteDnsRecord.id.desc()).limit(200).all()
    names = {s.id: s.name for s in Website.query.filter(Website.id.in_({r.website_id for r in rows} or {0})).all()}
    return [{"id": r.id, "type": r.rtype, "name": r.name, "content": r.content, "proxied": bool(r.proxied),
             "zone": r.zone_name, "purpose": r.purpose, "site": names.get(r.website_id, ""),
             "site_id": r.website_id if r.website_id in names else None} for r in rows]


def delete_one(row_id):
    """Delete one record the panel made, by its row id: (the record deleted, or None when there is no such row)."""
    row = db.session.get(WebsiteDnsRecord, row_id)
    if row is None or row.removed_at is not None:
        return None
    return _delete_rows(_need(), [row])[0]


# ── what the provider has, for the Domains tab ──────────────────────────────────────────────────
def _points(recs, wanted, name):
    """The warning for a domain's address records ("" when one of them points at this host, or its address is unknown)."""
    want = {a for _t, a in wanted}
    addresses = [r.content for r in recs if r.rtype in ("A", "AAAA")]
    if not want or want & set(addresses):
        return ""                       # it points here, or there is nothing to compare with (Create says why)
    cname = next((r for r in recs if r.rtype == "CNAME"), None)
    if cname is not None:
        return i18n.Sentence(S_CNAME, name=name, target=cname.content)
    if not addresses:
        return i18n.Sentence(S_NO_RECORD, name=name)
    return i18n.Sentence(S_NOT_HERE, name=name, want=", ".join(sorted(want)))


def view(site):
    """Per domain of `site`: its zone, the provider's records at its name and at its ownership name, and a warning.

    Each domain shown to be the site's has the ownership record the panel made for it deleted first (drop_ownership).
    A domain the provider cannot answer for carries the reason instead.
    """
    cli = _need()
    wanted = _dns.records(site.remote)
    out, seen = [], set()
    for row in site.domains or []:
        if row.domain in seen:
            continue
        seen.add(row.domain)
        out.append(_domain_view(cli, site, row, wanted))
    return out


def _domain_view(cli, site, row, wanted):
    """One domain of view()."""
    try:
        dropped = drop_ownership(site, row)
        zone = zone_for(cli, row.domain)
        made = _made_refs(row.domain)
        recs = cli.records(zone, row.domain)
        txt = [r for r in cli.records(zone, _own.record_name(row.domain)) if r.rtype == "TXT"]
    except DnsError as e:
        return {"domain": row.domain, "error": i18n.tr(e.sentence)}
    warn = "" if _tunnel(site) else _points(recs, wanted, row.domain)
    return {"domain": row.domain, "zone": zone.name, "records": [_rec(r, made) for r in recs + txt],
            "warning": i18n.tr(warn) if warn else "", "made": sum(1 for r in recs + txt if r.ref in made),
            "ownership_deleted": bool(dropped)}


def _tunnel(site):
    from panel.routes import websites as _w
    return _w.tunnel_mode(site.remote_id)
