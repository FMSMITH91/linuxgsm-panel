"""Whether a website's domain is shown to be its owner's before the web proxy serves it.

WHY. A domain's DNS pointing at this host, or at a CDN in front of it, says nothing about who owns the name: millions
of unrelated domains resolve into Cloudflare's ranges, and a wildcard record points every subdomain here. Before, a
customer could attach a domain another tenant, or the operator, routes through a CDN (or any subdomain of one) and it
was served for their site at once, and the real owner was refused as "already used". OWASP Subdomain Takeover
Prevention Cheat Sheet, "Prevention Strategies", "Use Domain Verification Where Available": a TXT record ties a custom
domain to one account, so no other account can associate it with theirs; "Restrict Wildcard DNS Records": a wildcard
answers for every name, so an answer pointing here proves nothing.

THE RECORD. Each site has its own value (Website.domain_proof, random, made the first time it is needed; it is
published in DNS, so it is not a secret). A domain is shown to be the site's when the TXT record at
_lgsm-verify.<domain> holds that value, read from the host's own resolver (services/website_txt). The value is
per site, so a domain one site gives up cannot be picked up by another without a new record.

WHEN IT IS ASKED (WebsiteDomain.owner_proof records how a domain was shown to be the site's)
    txt       the record was found.
    host      no record was needed: an operator's site (in no customer group) whose domain answers exactly this
              host's own A/AAAA addresses (dns_state matching), added by somebody who is not a customer.
    legacy    verified before this check existed (data migration 6): it keeps being served, and the record is asked
              for at its next change (a domain is changed by removing and adding it again).
    override  a superadmin served it without the record, with the reason they gave (owner_note), shown beside it.
    inherited the same domain is already shown, by one of the ways above, for another site of the SAME owner (both
              the operator's own sites, in no customer group, or both of the same customer groups) on the same host:
              a folder beside a proven root, or a root beside a proven folder. owner_note names the row it came from
              when it was granted, and it holds only while that row still has its own proof and both sites still
              have one owner (inherited_from, asked again by every check, the Domains tab and the proxy's render).
              OWASP Subdomain Takeover Prevention Cheat Sheet, "Prevention Strategies", "4. Use Domain
              Verification Where Available": the record ties the name to one account, so the same account needs no
              second record; another tenant (another customer, or a customer beside the operator) still does.
    ""        not shown yet: never served, whatever its DNS says.
    The record is needed whenever the answer is not an exact A/AAAA match (a CDN, a tunnel), and ALWAYS for a
    customer's site or a customer signed in. A customer adding a domain related to one a site they do not manage
    holds (a subdomain of it, or its parent) is refused outright until the record is there, so they cannot even
    hold the name (related_refusal).
"""
import secrets

from panel.core import i18n

RECORD_LABEL = "_lgsm-verify"
# The proofs a domain holds on its own; "inherited" (borrowed from another row of the same owner) is asked live.
OWN = ("txt", "host", "legacy", "override")
NOTE_MAX = 200

S_NEEDED = ("Show this domain is yours: create a TXT record named {record} with the value {value}, then press "
            "Check again.")
S_LEGACY = ("Checked before ownership records existed, so it stays online. If it is ever added again it needs a "
            "TXT record named {record} with the value {value}.")
S_OVERRIDE = "Served without an ownership record, by a superadmin: {reason}"
S_RELATED = ("Before this domain can be added, show it is yours: create a TXT record named {record} with the value "
             "{value}, then add it again.")
S_REASON = "Say why this domain is served without its ownership record."
S_INHERITED = ("Shown to be yours by {address} (the website {site}, which has the same owner), so it needs no "
               "record of its own. If that one is removed or changes owner, this one needs a TXT record named "
               "{record} with the value {value}.")
INHERITED_NOTE = "from %s (website %s)"
# A domain shown by its record keeps being served without it: the record may go (services/dns_control deletes one the
# panel made in Cloudflare itself).
S_TXT_DONE = ("Proven. You can delete the {record} TXT record now; it is only needed again if this domain is added "
              "again.")
S_TXT_DELETED = ("Proven. The panel deleted the {record} TXT record it had created in Cloudflare; it is only needed "
                 "again if this domain is added again.")


def record_name(domain):
    """The name of the TXT record that shows `domain` is a site's."""
    return "%s.%s" % (RECORD_LABEL, domain)


def site_value(site):
    """The value `site`'s ownership records hold, made and committed the first time it is asked (never changes)."""
    if not site.domain_proof:
        from panel.db.models import db
        site.domain_proof = secrets.token_hex(16)
        db.session.commit()
    return site.domain_proof


def customer_site(site):
    """Whether `site` belongs to a customer (it is granted to a customer group)."""
    return any(g.is_customer for g in (site.groups or []))


def _customer(user):
    from panel.services import websites_access as _wa
    return user is not None and _wa.is_customer(user)


def needs_record(site, state, user=None):
    """Whether a domain of `site` in DNS state `state` needs its TXT record (WHEN IT IS ASKED)."""
    return state != "matching" or customer_site(site) or _customer(user)


def record_found(site, domain, lookup=None):
    """Whether the TXT record at record_name(`domain`) holds `site`'s value (`lookup`: website_txt.lookup's shape)."""
    if lookup is None:
        from panel.services import website_txt
        lookup = website_txt.lookup
    want = site_value(site)
    return want in [t.strip() for t in (lookup(record_name(domain)) or [])]


def prove(site, row, state, user=None, lookup=None):
    """The owner_proof `row` has after a check that found DNS state `state`: kept when shown, else found or not.

    A domain already shown keeps how it was ("host" while its DNS still answers this host exactly). One that needs no
    record is "host"; one whose record holds the site's value is "txt"; else one whose domain another site of the
    same owner has shown is "inherited" (asked again at every check, so it goes when its source does); any other
    stays "" (not served).
    """
    if row.owner_proof in OWN and row.owner_proof != "host":
        return row.owner_proof
    if row.owner_proof == "host" and state == "matching":
        # Shown by a non-customer while it answers exactly this host, as it still does: a site given to a customer
        # later keeps it, as a domain verified before ownership records keeps being served (W-M1). One whose DNS
        # moved away needs its record like any other.
        return "host"
    if not needs_record(site, state, user):
        return "host"
    if record_found(site, row.domain, lookup):
        return "txt"
    return "inherited" if inherited_from(site, row) is not None else ""


def inherited_from(site, row):
    """The row `row` borrows its proof from (inherited), or None: the same domain on another site of the same owner.

    That row must hold a proof of its own (OWN, never one borrowed in turn) and its site must be on the same host and
    belong to the same tenant (website_folders.tenant: the same customer groups, or none for both).
    """
    from panel.db.models import WebsiteDomain
    from panel.services import website_folders as _wf
    if site is None or not row.domain:
        return None
    mine = _wf.tenant(site)
    for other in (WebsiteDomain.query.filter(WebsiteDomain.domain == row.domain, WebsiteDomain.website_id != site.id,
                                             WebsiteDomain.owner_proof.in_(OWN))
                  .order_by(WebsiteDomain.id)):
        holder = other.website
        if holder is not None and holder.remote_id == site.remote_id and _wf.tenant(holder) == mine:
            return other
    return None


def source_note(row):
    """owner_note for a proof inherited from `row`: its address and its site's name, at most NOTE_MAX characters."""
    return (INHERITED_NOTE % (row.address, getattr(row.website, "name", "?")))[:NOTE_MAX]


def proven(row):
    """Whether `row` (a WebsiteDomain) is shown to be its site's (an inherited proof: while its source still holds)."""
    proof = getattr(row, "owner_proof", "") or ""
    if proof == "inherited":
        return inherited_from(getattr(row, "website", None), row) is not None
    return proof in OWN


def shown(row):
    """`row`'s owner_proof as the page shows it: "" for an inherited proof whose source no longer holds."""
    proof = row.owner_proof or ""
    return proof if proof != "inherited" or proven(row) else ""


def note(site, row):
    """The Domains tab's ownership line for `row` (in the viewer's language), or ""."""
    proof = row.owner_proof or ""
    if proof == "override":
        return i18n.tr(S_OVERRIDE, reason=row.owner_note or "-")
    if proof == "legacy":
        return i18n.tr(S_LEGACY, record=record_name(row.domain), value=site_value(site))
    source = inherited_from(site, row) if proof == "inherited" else None
    if source is not None:
        return i18n.tr(S_INHERITED, address=source.address, site=source.website.name, record=record_name(row.domain),
                       value=site_value(site))
    if proof == "txt":
        return i18n.tr(S_TXT_DELETED if _panel_deleted(site, row) else S_TXT_DONE, record=record_name(row.domain))
    if proof in OWN:
        return ""
    return i18n.tr(S_NEEDED, record=record_name(row.domain), value=site_value(site))


def _panel_deleted(site, row):
    """Whether the panel deleted the ownership record it had made for `row`'s domain (services/dns_control)."""
    from panel.db.website_models import WebsiteDnsRecord
    return WebsiteDnsRecord.query.filter(WebsiteDnsRecord.website_id == site.id, WebsiteDnsRecord.domain == row.domain,
                                         WebsiteDnsRecord.purpose == "ownership",
                                         WebsiteDnsRecord.removed_at.isnot(None)).first() is not None


def record(site, row):
    """{name, value} of the TXT record `row` still needs, for the page's Copy buttons; None once it is shown."""
    if shown(row):
        return None
    return {"name": record_name(row.domain), "value": site_value(site)}


def orphans(domain):
    """The rows on `domain` whose inherited proof no longer holds (their source was removed or changed owner).

    Each is unverified (verified_at cleared, not committed), so neither the proxy nor the page treats it as served.
    """
    from panel.db.models import WebsiteDomain
    out = []
    for row in WebsiteDomain.query.filter_by(domain=domain, owner_proof="inherited"):
        if not proven(row):
            row.verified_at = None
            out.append(row)
    return out


def _related_names(domain):
    """The names a domain is related to: each parent of it below its last label (shop.example.org: example.org)."""
    labels = domain.split(".")
    return [".".join(labels[i:]) for i in range(1, len(labels) - 1)]


def related_refusal(user, site, domain, lookup=None):
    """(409, sentence) refusing a customer `domain` related to one a site they do not manage holds, until its record.

    Related: the same domain, a parent of it (example.org for shop.example.org) or a subdomain of it. The sentence
    is the same whichever site holds it, and names only the record to create, so it tells nobody which domains other
    sites use (OWASP Insecure Direct Object Reference Prevention Cheat Sheet, "Mitigation"). None when it may be
    added (not a customer, nothing related elsewhere, or the record holds the site's value).
    """
    if not _customer(user):
        return None
    from panel.db.models import Website, WebsiteDomain, db
    from panel.services import website_folders as _wf
    rows = (WebsiteDomain.query.join(Website, WebsiteDomain.website_id == Website.id)
            .filter(Website.id != site.id,
                    db.or_(WebsiteDomain.domain == domain, WebsiteDomain.domain.in_(_related_names(domain)),
                           WebsiteDomain.domain.like("%." + domain)))
            .with_entities(WebsiteDomain.website_id).all())
    others = {sid for (sid,) in rows}
    if not others or not others - _wf._managed(user, others):
        return None
    if record_found(site, domain, lookup):
        return None
    return 409, i18n.Sentence(S_RELATED, record=record_name(domain), value=site_value(site))


def override_reason(text):
    """A superadmin's reason, printable and at most NOTE_MAX characters; "" when none was given."""
    clean = "".join(ch for ch in str(text or "") if ch.isprintable()).strip()
    return clean[:NOTE_MAX]
