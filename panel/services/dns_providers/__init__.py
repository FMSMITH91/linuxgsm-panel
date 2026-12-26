"""DNS providers the panel can create records at for its websites: one small interface, Cloudflare first.

A provider is reached with an operator's scoped credential (services/dns_control keeps it encrypted) and does
five things: verify the credential, list the zones it reaches, list the records at one name, create one record
and delete one record by its id. Nothing here changes a record in place: the panel never overwrites a record, it
creates new ones and deletes the ones it made (or one the operator confirmed by its id). Another provider is a
module beside cloudflare.py with a class of this shape, named in PROVIDERS.

Every failure is a DnsError carrying a sentence for the page, never the credential, a URL or a provider's raw
answer (OWASP Secrets Management Cheat Sheet, "8.3 Detection lifecycle": secrets never in logs; Error Handling
Cheat Sheet, "Approach": a generic message to the user).
"""
import collections

from panel.core import i18n

# One zone the credential reaches, and one record in it, as the panel uses them.
Zone = collections.namedtuple("Zone", "ref name")
Record = collections.namedtuple("Record", "ref name rtype content proxied")

# kind -> the name shown for it.
PROVIDERS = {"cloudflare": "Cloudflare"}


class DnsError(Exception):
    """A provider call that did not do what was asked: `sentence` says why, for the page.

    `unanswered`: no answer came, so whether it was done is not known. `done` (services/dns_control.apply_plan): what
    of a plan was made before it stopped, {"deleted", "created", "unsure"}, for the page and the audit row.
    """

    unanswered = False
    done = None

    def __init__(self, sentence, **values):
        """Keep the reason as a sentence (with its values), translated when it is shown."""
        self.sentence = i18n.Sentence(sentence, **values) if values else sentence
        super().__init__(str(self.sentence))


class DnsProvider:
    """The interface: each method calls the provider once or a few times, and raises DnsError on any failure."""

    kind = ""
    label = ""

    def __init__(self, credential):
        """A client for `credential` (plain text, held only in memory for the call)."""
        self._credential = credential

    def verify(self):
        """Check the credential: {"zones": [Zone], "expires": "", "notes": [sentences], "scope": ""}."""
        raise NotImplementedError

    def zones(self):
        """Every zone the credential reaches: [Zone]."""
        raise NotImplementedError

    def records(self, zone, name):
        """The records named exactly `name` in `zone`: [Record]."""
        raise NotImplementedError

    def create(self, zone, rtype, name, content, proxied=False, note=""):
        """Create one record in `zone`: the Record made."""
        raise NotImplementedError

    def delete(self, zone, ref):
        """Delete the record `ref` from `zone` (one already gone counts as deleted)."""
        raise NotImplementedError


def known(kind):
    """Whether `kind` names a provider the panel has."""
    return kind in PROVIDERS


def label(kind):
    """The provider's name for the page ("" for an unknown kind)."""
    return PROVIDERS.get(kind, "")


def client(kind, credential):
    """A DnsProvider for `kind` holding `credential`, or None for an unknown kind."""
    if kind == "cloudflare":
        from panel.services.dns_providers import cloudflare
        return cloudflare.Cloudflare(credential)
    return None
