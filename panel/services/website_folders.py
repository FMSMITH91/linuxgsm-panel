"""Websites in a folder of a domain (example.org/forums) beside the one at its root: who may add which address.

THE ADDRESS
    A site's address is a domain and a folder ("" for the whole domain; validation.website_folder for its shape).
    (domain, folder) is unique across every host (the table's constraint is the backstop). A domain may be held by
    several sites of ONE host, since the host's web proxy routes its folders: at most one at its root, the others
    each in a folder that is not another's and holds none of the others' ("/forums" and "/forums/old" never both).
    Every address of a site has the same folder: its app is told one base path (its URLs, its cookie path).

WHO MAY PUT A SITE IN A FOLDER OF A DOMAIN
    Only someone who may manage a site that already holds the domain on the same host (websites_access.site_for's
    rule, per site): a folder goes on "a domain you already have". Otherwise one customer could put a site under
    another customer's domain and serve pages, or a sign-in form, on it. A domain nobody of the user's holds gets
    the same answer as one that does not exist anywhere, so the refusal tells nobody which domains other sites use
    (OWASP Insecure Direct Object Reference Prevention Cheat Sheet, "Mitigation").

THE SHARED ORIGIN (never a block; the Domains tab says it beside the folder form and on each folder address)
    Sites in folders of one domain are ONE origin to a browser: a script one of them serves can read the other's
    pages and storage, and set cookies for the other's paths. OWASP recommends a separate subdomain per app (HTML5
    Security Cheat Sheet, "Local Storage": "Avoid hosting multiple applications on the same origin"; Session
    Management Cheat Sheet, "Domain and Path Attributes": it is highly recommended not to run different apps on one
    host). Each app's cookie path is set to its folder (websites_recipes), as that cheat sheet asks (Path as narrow
    as possible), and the panel never claims it isolates: RFC 6265 section 8.5 says a path gives no integrity
    protection from another path of the same host.

TWO TENANTS ON ONE DOMAIN (a confirmation, never a block)
    A site whose customers differ from those of the domain's other sites (the operator's own sites, in no customer
    group, count as one tenant) would share their origin with another tenant: each could read the other's sign-ins.
    Adding such an address needs an explicit confirmation (`confirmed`) whose sentence names both tenants and that
    risk (S_TWO_TENANTS; OWASP Multi-Tenant Security Cheat Sheet, "Key Risks": cross-tenant access), and the audit
    row says it was confirmed.

MOVING A SITE INTO OR OUT OF A FOLDER
    A static, PHP or runtime site moves when its first address goes on: its own server is written again with the
    folder (refusal's `moves`), as its files are the operator's and need nothing else. WordPress moves the same
    way, into a folder, out of one or to another domain, with its own address rewritten in its database after the
    site's backup (`wp_moves`, services.website_wp_move). The other one-click apps keep the address they were
    installed with in their own settings, so their folder is chosen at install only.
"""
from panel.core import i18n
from panel.core.validation import folders_overlap
from panel.db.models import Website, WebsiteDomain

S_TAKEN = "That address is already used by a website."
S_DOMAIN_TAKEN = "That domain is already used by a website."     # a whole domain, as before folders
S_NOT_YOURS = "Add the domain to one of your websites first: a folder goes on a domain one of your websites has."
S_OTHER_HOST = "That domain is served by a website on another host. Sites in folders of a domain share one host."
S_OVERLAP = "Another website on {domain} is in {folder}: a folder may not hold, or be inside, another website's folder."
S_ONE_FOLDER = "Every address of a website is in the same folder. This website's addresses are at {where}."
S_APP_FOLDER = ("This app keeps the address it was installed with in its own settings, so it does not move into a "
                "folder. Choose the folder when you install an app.")
WHERE_ROOT = "the root of their domains"
# The one line under each folder address (the Domains tab); the folder form says OWASP's recommendation itself. It
# says the same whoever the other sites on the domain belong to.
SHARED_NOTE = ("Shares {domain} with the other websites on it: browsers do not keep their sign-ins apart, so each can "
               "read the others'. A subdomain ({sub}) does.")
S_TWO_TENANTS = ("{domain} is used by {others}, and this website belongs to {mine}. On one domain both are one origin "
                 "to browsers: each can read the other's sign-ins and act for its visitors. A subdomain keeps them "
                 "apart. Confirm only if both are the same people.")
OPERATOR = "the panel's own websites (no customer)"


def _where(path):
    return path if path else i18n.Sentence(WHERE_ROOT)


def shared_note(row):
    """The one line under a folder address: it shares its domain's origin; a subdomain would not. "" at a root."""
    if not row.path:
        return ""
    label = row.path.rsplit("/", 1)[-1]
    return i18n.tr(SHARED_NOTE, domain=row.domain, sub="%s.%s" % (label, row.domain))


def _managed(user, site_ids):
    """The ids among `site_ids` that `user` may manage, in two queries however many there are.

    site_for's rule for either permission routes.websites.manage_perm names: MANAGE_WEBSITES to an administrator of
    the site, else MANAGE_WEBSITE.
    """
    from panel.security.auth import MANAGE_WEBSITE, MANAGE_WEBSITES
    from panel.services import websites_access as _wa
    ids = sorted(set(site_ids))
    got = set()
    for perm in (MANAGE_WEBSITES, MANAGE_WEBSITE) if ids else ():
        got |= {sid for (sid,) in _wa.visible_sites(user, perm).filter(Website.id.in_(ids)).with_entities(Website.id)}
    return got


def _domain_refusal(user, site, domain, path, held):
    """The refusal from the other sites holding `domain` (`held`, its rows), or None."""
    return (_holder_refusal(user, site, path, held) or _host_refusal(site, held)
            or _overlap_refusal(domain, path, held))


def _holder_refusal(user, site, path, held):
    """A folder needs a domain the user's sites hold; a root needs the folders' sites to be the user's too.

    Asked first, so a domain the user holds nowhere is answered alike wherever it is used.
    """
    needed = bool(path) or any(r.website_id != site.id for r in held)
    if needed and not _managed(user, [r.website_id for r in held]):
        return 409, S_NOT_YOURS if path else S_DOMAIN_TAKEN
    return None


def _host_refusal(site, held):
    if any(r.website is not None and r.website.remote_id != site.remote_id for r in held):
        return 409, S_OTHER_HOST
    return None


def _overlap_refusal(domain, path, held):
    for r in held:
        if folders_overlap(r.path, path):
            return 409, i18n.Sentence(S_OVERLAP, domain=domain, folder=r.path)
    return None


def _site_refusal(site, path):
    """The refusal from the site's own addresses and app (one folder per site; an app's is chosen at install)."""
    own = {d.path or "" for d in site.domains or []}
    if own and own != {path}:
        return 409, i18n.Sentence(S_ONE_FOLDER, where=_where(sorted(own)[0]))
    return (409, S_APP_FOLDER) if not own and path and _keeps_address(site) else None


def _keeps_address(site):
    """Whether `site` is an installed one-click app that keeps its address (every app but WordPress, wp_moves)."""
    return bool(site.app_recipe) and site.app_recipe != "wordpress" and site.state != "creating"


def tenant(site):
    """The tenant `site` belongs to: the names of its customer groups ((), the operator's own, when none)."""
    return tuple(sorted(g.name for g in (site.groups or []) if g.is_customer))


def _tenant_name(names):
    return ", ".join(names) if names else i18n.Sentence(OPERATOR)


def tenants_refusal(site, domain, held, confirmed=False):
    """(409, sentence, {"confirm_shared": True}) when `site` and another site on `domain` belong to different tenants.

    None when they are one tenant or the confirmation was given (`confirmed`): never a block (TWO TENANTS ON ONE
    DOMAIN).
    """
    mine = tenant(site)
    others = sorted({tenant(r.website) for r in held if r.website is not None and r.website_id != site.id} - {mine})
    if not others or confirmed:
        return None
    named = ", ".join(i18n.tr(_tenant_name(o)) for o in others)
    return 409, i18n.Sentence(S_TWO_TENANTS, domain=domain, others=named, mine=_tenant_name(mine)), {"confirm_shared": True}


def refusal(user, site, domain, path, confirmed=False):
    """(status, sentence[, extra]) refusing address (`domain`, `path`) on `site` for `user`, or None when it may be added.

    The domain's own shape, the panel's name and the site's quota are the caller's checks
    (websites_domains.domain_refusal). `confirmed` is the confirmation two tenants on one domain need
    (tenants_refusal), whose refusal carries {"confirm_shared": True} for the page to ask it.
    """
    held = WebsiteDomain.query.filter_by(domain=domain).all()
    refused = _holder_refusal(user, site, path, held) if path else None
    if refused:
        return refused      # before "taken": a folder address on a domain the user holds nowhere says nothing more
    if any((r.path or "") == path for r in held):
        return 409, S_TAKEN if path else S_DOMAIN_TAKEN
    if path == "" and not held:
        return _site_refusal(site, path)
    return _held_refusal(user, site, domain, path, held, confirmed)


def _held_refusal(user, site, domain, path, held, confirmed):
    """The refusal of an address on a domain other sites hold (`held`): theirs, the site's own, then two tenants."""
    return (_domain_refusal(user, site, domain, path, held) or _site_refusal(site, path)
            or tenants_refusal(site, domain, held, confirmed))


def moves(site, path):
    """Whether adding an address in `path` moves an existing site into a folder: its own server is written again."""
    return bool(path) and not site.domains and site.state != "creating" and not site.app_recipe


def wp_moves(site):
    """Whether a site's first address moves its WordPress (into a folder, out of one, or to another address).

    WordPress keeps its address in its database, so the move rewrites it there (services.website_wp_move), after
    the site's own backup. Only an installed WordPress with no address left: a site's addresses share one folder.
    """
    return site.app_recipe == "wordpress" and not site.domains and site.state not in ("creating", "failed")


def host_domains(user, site):
    """The domains a folder can go on for `site`: those held by sites `user` manages on the same host, sorted.

    Three queries whatever the number of sites (the page's query budget).
    """
    rows = (WebsiteDomain.query.join(Website, WebsiteDomain.website_id == Website.id)
            .filter(Website.remote_id == site.remote_id).with_entities(WebsiteDomain.domain, WebsiteDomain.website_id)
            .all())
    mine = _managed(user, [sid for _d, sid in rows])
    return sorted({d for d, sid in rows if sid in mine})
