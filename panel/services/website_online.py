"""Why a website's addresses are not served yet, address by address, for Put it online and its check before it.

A site goes online only when the web proxy would serve it on at least one address (routes.websites.online_refusal).
When it would not, the refusal names, for each address, the one thing that stops it, in the order the proxy asks:

    dns      its DNS does not answer this host or a CDN the panel knows (website_dns: mismatch, failed, private,
             or not checked yet), said with the state's own sentence. A CDN whose networks are not in the panel's
             lists answers as "somewhere else", so the sentence says both.
    record   DNS is fine (or the host is in tunnel mode) but the domain is not shown to be the site's
             (website_ownership): the exact TXT record name and value, which the page offers to copy. A superadmin is
             also told that the Domains tab can serve it without the record (an audited override).

problems() is the data (for the page's Copy buttons); sentence() the same in words, in the viewer's language.
"""
from panel.core import i18n

S_NONE = "None of this website's addresses can be served yet."
S_SOME = "It does not answer on every address yet."
S_DNS_FIRST = "Every domain of this website must point at its host first."
S_RECORD = ("{address}: show the domain is yours with a TXT record named {record} holding {value}, then try again "
            "(the Domains tab checks it).")
S_OVERRIDE = ("As a superadmin you can also serve a domain without its record: Serve without the record, on the "
              "Domains tab (it is audited with your reason).")
DNS_WORDS = {
    "mismatch": "{address}: its DNS points somewhere else, not at this host and not through a CDN whose networks "
                "the panel knows. Create the A (and AAAA) record shown on the Domains tab.",
    "failed": "{address}: it has no A or AAAA record yet. Create the record shown on the Domains tab.",
    "private": "{address}: it points at a private or internal address, so it cannot be a public website.",
    "unchecked": "{address}: its DNS has not been checked yet. Press Check again on the Domains tab.",
}


def _dns_ok(row, mode):
    """Whether `row`'s DNS lets it be served under exposure `mode` (a tunnel needs none: it is the way in)."""
    from panel.services import website_dns
    return mode == "tunnel" or (row.dns_state or "unchecked") in website_dns.VERIFIED


def problem(site, row, mode):
    """{address, kind, ...} saying why `row` is not served under `mode`: kind "dns" (with its state) or "record"."""
    from panel.services import website_ownership as _own
    if not _dns_ok(row, mode):
        state = row.dns_state if row.dns_state in DNS_WORDS else "unchecked"
        return {"address": row.address, "kind": "dns", "dns_state": state}
    return {"address": row.address, "kind": "record", "record": _own.record_name(row.domain),
            "value": _own.site_value(site)}


def problems(site, mode, rows=None):
    """problem() for each of `rows` (default: every address of `site` the proxy would not serve under `mode`)."""
    if rows is None:
        from panel.services import websites_proxy as _wp
        served = {d.id for d in _wp._served(site, mode)}
        rows = [d for d in site.domains or [] if d.id not in served]
    return [problem(site, d, mode) for d in rows]


def _line(p):
    if p["kind"] == "dns":
        return i18n.Sentence(DNS_WORDS[p["dns_state"]], address=p["address"])
    return i18n.Sentence(S_RECORD, address=p["address"], record=p["record"], value=p["value"])


def sentence(head, found, superadmin=False):
    """`head` and one sentence per problem in `found`; a superadmin is told of the override when a record is needed."""
    parts = [i18n.Sentence(head)] + [_line(p) for p in found]
    if superadmin and any(p["kind"] == "record" for p in found):
        parts.append(i18n.Sentence(S_OVERRIDE))
    return i18n.Sentences(*parts)
