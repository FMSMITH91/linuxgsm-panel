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
    ""        not shown yet: never served, whatever its DNS says.
    The record is needed whenever the answer is not an exact A/AAAA match (a CDN, a tunnel), and ALWAYS for a
    customer's site or a customer signed in. A customer adding a domain related to one a site they do not manage
    holds (a subdomain of it, or its parent) is refused outright until the record is there, so they cannot even
    hold the name (related_refusal).
"""
import secrets

from panel.core import i18n

RECORD_LABEL = "_lgsm-verify"
PROVEN = ("txt", "host", "legacy", "override")
NOTE_MAX = 200

S_NEEDED = ("Show this domain is yours: create a TXT record named {record} with the value {value}, then press "
            "Check again.")
S_LEGACY = ("Checked before ownership records existed, so it stays online. If it is ever added again it needs a "
            "TXT record named {record} with the value {value}.")
S_OVERRIDE = "Served without an ownership record, by a superadmin: {reason}"
S_RELATED = ("Before this domain can be added, show it is yours: create a TXT record named {record} with the value "
             "{value}, then add it again.")
S_REASON = "Say why this domain is served without its ownership record."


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
    record is "host"; one whose record holds the site's value is "txt"; any other stays "" (not served).
    """
    if row.owner_proof in PROVEN and row.owner_proof != "host":
        return row.owner_proof
    if row.owner_proof == "host" and state == "matching":
        # Shown by a non-customer while it answers exactly this host, as it still does: a site given to a customer
        # later keeps it, as a domain verified before ownership records keeps being served (W-M1). One whose DNS
        # moved away needs its record like any other.
        return "host"
    if not needs_record(site, state, user):
        return "host"
    return "txt" if record_found(site, row.domain, lookup) else ""


def proven(row):
    """Whether `row` (a WebsiteDomain) is shown to be its site's."""
    return (getattr(row, "owner_proof", "") or "") in PROVEN


def note(site, row):
    """The Domains tab's ownership line for `row` (in the viewer's language), or ""."""
    proof = row.owner_proof or ""
    if proof == "override":
        return i18n.tr(S_OVERRIDE, reason=row.owner_note or "-")
    if proof == "legacy":
        return i18n.tr(S_LEGACY, record=record_name(row.domain), value=site_value(site))
    if proof in PROVEN:
        return ""
    return i18n.tr(S_NEEDED, record=record_name(row.domain), value=site_value(site))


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
