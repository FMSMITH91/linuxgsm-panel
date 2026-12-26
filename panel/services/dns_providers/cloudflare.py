"""Cloudflare's DNS API v4 (https://api.cloudflare.com/client/v4), the first DNS provider.

THE CREDENTIAL is a scoped API token sent as `Authorization: Bearer`, never the Global API Key (which reaches the
whole account and is sent in X-Auth-Key): a value shaped like that key (37 hexadecimal characters) is refused before
anything is sent, and any other value must pass Cloudflare's own token check. OWASP Secrets Management Cheat Sheet,
"2.3 Access Control" and "2.7.1 Creation": a secret holds only the privileges its use needs, so the operator creates
one with the "Edit zone DNS" template, limited to their zones.

ENDPOINTS USED (Cloudflare API reference, read 2026-11-29):
    GET    /user/tokens/verify                       a user token's status (active, disabled, expired)
    GET    /accounts/{account_id}/tokens/verify      the same for an account-owned token
    GET    /user/tokens/{id}, /accounts/{a}/tokens/{id}   the token's own policies, only when it may read them
    GET    /zones?per_page=50&page=N                 the zones the token reaches (Zone Read)
    GET    /zones/{zone_id}/dns_records?name.exact=  the records at one name (DNS Read)
    POST   /zones/{zone_id}/dns_records              create one record (DNS Write): ttl 1 is automatic
    DELETE /zones/{zone_id}/dns_records/{id}         delete one record (DNS Write)
Zone and record ids are 32 hexadecimal characters; anything else is refused before it is put in a path.

THE REQUEST. Only https://api.cloudflare.com, on its default port, with certificate and host name checking
(ssl.create_default_context), no redirect followed, a timeout per read and a deadline and size cap for the whole
answer (core/http_read). Nothing is sent while Settings -> Outside services has Cloudflare DNS off. The token is in
a header only: never in a URL, a log line, an error or an audit row.

RATE LIMITS (Cloudflare's "Rate limits" page: 1,200 requests per five minutes per token; over it, HTTP 429 with
retry-after, and calls blocked for the next five minutes). A 429 stops every call from this panel until the time
Cloudflare named has passed (five minutes when it named none), so the panel never adds to the block. A failure that
is not an answer (no connection, a 5xx) is retried twice with a growing pause, for reads and deletes only: a create
is never sent twice.
"""
import json
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from panel.core import i18n
from panel.core import outside_services as _outside
from panel.core.http_read import read_capped
from panel.services.dns_providers import DnsError, DnsProvider, Record, Zone

API_HOST = "api.cloudflare.com"
BASE = "https://" + API_HOST + "/client/v4"
TIMEOUT = 10                  # seconds a read may wait
DEADLINE = 30                 # seconds a whole answer may take
CAP = 2 * 1024 * 1024         # bytes an answer may hold
PAGE = 50                     # zones per page (Cloudflare's maximum)
MAX_PAGES = 20                # 1,000 zones at most
RECORDS_PAGE = 100
BACKOFF = (1.0, 3.0)          # seconds before the second and third try of a read or a delete
BLOCK_DEFAULT = 300           # seconds Cloudflare blocks calls after a 429 that named no wait
BLOCK_MAX = 3600
NOTE_MAX = 100                # characters of a record's comment (Cloudflare's limit on its free plan)
TYPES = ("A", "AAAA", "CNAME", "TXT")
_ID = re.compile(r"^[0-9a-f]{32}\Z")
_GLOBAL_KEY = re.compile(r"^[0-9a-f]{37}\Z")
# Cloudflare's codes for a credential it does not take: 1000 invalid token, 6003/6111 a header it cannot read (a
# Global API Key sent as a token), 9109 unauthorised, 10000 authentication error.
_NOT_TAKEN = (1000, 6003, 6111, 9109, 10000)
_TOKEN_SHAPE = re.compile(r"^[A-Za-z0-9_-]{20,200}\Z")
# The permissions an "Edit zone DNS" token holds; any other is more than the panel needs.
NEEDED = ("DNS Write", "DNS Read", "Zone Read")
_STATE = {"until": 0.0}       # monotonic time before which nothing is sent (after a 429)

S_OFF = "Cloudflare DNS is turned off in Settings → Outside services, so nothing was sent to Cloudflare."
S_GLOBAL_KEY = ("That is Cloudflare's Global API Key, which can change everything in your Cloudflare account. The "
                "panel only takes an API token limited to your zones' DNS: create one as shown below.")
S_SHAPE = "Paste the API token Cloudflare showed you: letters, digits, - and _ only, as one line."
S_INVALID = "Cloudflare did not accept this API token. Check that you copied all of it, then try again."
S_INACTIVE = "Cloudflare says this API token is {status}. Create a new one, or turn it back on in Cloudflare."
S_NO_ZONES = ("This API token reaches no zone. Under Zone Resources choose Include, Specific zone and your domain, "
              "then try again.")
S_NO_DNS = "This API token cannot read your zones' DNS records. Create it with the Edit zone DNS template."
S_WAIT = "Cloudflare asked the panel to wait before calling again. Try again in {seconds} seconds."
S_UNREACHABLE = "Cloudflare could not be reached. Try again in a minute."
S_REFUSED = "Cloudflare refused the change: {why}"
S_DENIED = "This API token is not allowed to do that in this zone. Give it the Edit zone DNS permission for the zone."
S_MORE = ("This API token can do more than DNS ({names}). The panel needs only {needed}: a token with no more is "
          "safer if it is ever leaked.")
S_READS_TOKENS = ("This API token can read API tokens, which the panel does not need. A token made with the Edit "
                  "zone DNS template cannot.")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect: the request goes to api.cloudflare.com and nowhere it points next."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        """Return None, which makes urllib raise the 3xx as an HTTPError."""
        return None


def _tls():
    """A TLS context that checks the certificate and the host name (Python's default, said here on purpose)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


_OPENER = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=_tls()))


def shape_refusal(credential):
    """Why `credential` is refused before anything is sent (the Global API Key, or not a token's shape), else None."""
    text = credential if isinstance(credential, str) else ""
    if _GLOBAL_KEY.match(text):
        return S_GLOBAL_KEY
    if not _TOKEN_SHAPE.match(text):
        return S_SHAPE
    return None


def _blocked_for():
    """Seconds left before a call may be sent after Cloudflare's 429 (0 when none)."""
    left = _STATE["until"] - time.monotonic()
    return int(left) + 1 if left > 0 else 0


def _block(retry_after):
    """Send nothing for the time Cloudflare named in retry-after (BLOCK_DEFAULT when it named none)."""
    try:
        wait = int(str(retry_after or "").strip())
    except ValueError:
        wait = BLOCK_DEFAULT
    _STATE["until"] = time.monotonic() + min(max(wait, 1), BLOCK_MAX)


def _url(path, params=None):
    """The API URL of `path` (made of checked parts) with `params`, refused off api.cloudflare.com."""
    url = BASE + path + ("?" + urllib.parse.urlencode(params) if params else "")
    p = urllib.parse.urlsplit(url)
    if p.scheme != "https" or p.hostname != API_HOST or p.port not in (None, 443) or p.username or p.password:
        raise DnsError(S_UNREACHABLE)
    return url


def _payload(raw):
    """A JSON object from an answer's bytes, else {}."""
    try:
        got = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return {}
    return got if isinstance(got, dict) else {}


def _send(method, url, credential, body=None):
    """(HTTP status, JSON object, retry-after) of one request; status 0 when no answer came. Never raises."""
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Authorization": "Bearer " + credential, "Accept": "application/json", "User-Agent": "linuxgsm-panel"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
        with _OPENER.open(req, timeout=TIMEOUT) as resp:  # nosec B310 - https api.cloudflare.com only (_url)
            return getattr(resp, "status", 200), _payload(read_capped(resp, CAP, DEADLINE)), ""
    except urllib.error.HTTPError as e:
        try:
            raw = read_capped(e, CAP, DEADLINE)
        except Exception:  # noqa: BLE001 - an error body that cannot be read is an empty one
            raw = b""
        return int(e.code or 0), _payload(raw), (e.headers or {}).get("retry-after", "")
    except Exception:  # noqa: BLE001 - no answer (DNS, connection, TLS, timeout): "could not be reached"
        return 0, {}, ""


def _codes(payload):
    """The error codes of an answer (ints)."""
    out = []
    for err in payload.get("errors") or []:
        try:
            out.append(int(err.get("code")))
        except (AttributeError, TypeError, ValueError):
            continue
    return out


def _why(payload, credential):
    """Cloudflare's first error message, printable, short and never holding the credential."""
    for err in payload.get("errors") or []:
        text = str(err.get("message") or "") if isinstance(err, dict) else ""
        text = "".join(ch for ch in text if ch.isprintable()).replace(credential, "")[:200].strip()
        if text:
            return text
    return "-"


def _dicts(got):
    """The objects of a list answer (anything else in it, or an answer that is no list, is dropped)."""
    return [x for x in got if isinstance(x, dict)] if isinstance(got, list) else []


def _text(obj, key):
    """`obj[key]` as a string ("" when missing or empty)."""
    return str(obj.get(key) or "")


def _zone_of(z):
    """A Zone from one entry of GET /zones, or None for one without a usable id and name."""
    ref, name = _text(z, "id"), _text(z, "name").lower()
    return Zone(ref, name) if _ID.match(ref) and name else None


def _record_of(r, name):
    """A Record from one entry of GET .../dns_records named exactly `name` and of a type the panel reads, else None."""
    ref, rname, rtype = _text(r, "id"), _text(r, "name").lower(), _text(r, "type")
    if not (_ID.match(ref) and rname == name and rtype in TYPES):
        return None
    return Record(ref, rname, rtype, _text(r, "content")[:300], bool(r.get("proxied")))


def _permission_names(got):
    """The permission group names a token's own policies hold."""
    policies = _dicts((got if isinstance(got, dict) else {}).get("policies"))
    return sorted({_text(g, "name") for p in policies for g in _dicts(p.get("permission_groups"))} - {""})


def _pages(info):
    """How many pages a list answer has (1 when it does not say)."""
    try:
        return int((info if isinstance(info, dict) else {}).get("total_pages") or 1)
    except (TypeError, ValueError):
        return 1


def _not_taken(status, payload):
    """Whether an answer says the credential is not accepted (or not allowed): 401, 403 or one of _NOT_TAKEN."""
    return status in (401, 403) or bool(set(_codes(payload)) & set(_NOT_TAKEN))


def _ids(*values):
    """Refuse any zone, record or account id that is not Cloudflare's 32 hexadecimal characters."""
    for v in values:
        if not isinstance(v, str) or not _ID.match(v):
            raise DnsError(S_REFUSED, why="not a Cloudflare id")


class Cloudflare(DnsProvider):
    """Cloudflare, through a scoped API token."""

    kind = "cloudflare"
    label = "Cloudflare"

    def _call(self, method, path, params=None, body=None):
        """The answer's `result` and `result_info` for one call, else DnsError (see the module's RATE LIMITS)."""
        if not _outside.enabled(_outside.CLOUDFLARE_DNS):
            raise DnsError(S_OFF)
        url = _url(path, params)
        tries = len(BACKOFF) + 1 if method in ("GET", "DELETE") else 1
        for attempt in range(tries):
            wait = _blocked_for()
            if wait:
                raise DnsError(S_WAIT, seconds=wait)
            status, payload, retry_after = _send(method, url, self._credential, body)
            if status == 429:
                _block(retry_after)
                raise DnsError(S_WAIT, seconds=_blocked_for())
            if (status == 0 or status >= 500) and attempt + 1 < tries:
                time.sleep(BACKOFF[attempt])
                continue
            return self._outcome(method, status, payload)
        raise DnsError(S_UNREACHABLE)

    def _outcome(self, method, status, payload):
        """(result, result_info) of a successful answer; DnsError naming why for any other."""
        if status == 0 or status >= 500:
            e = DnsError(S_UNREACHABLE)
            e.unanswered = True
            raise e
        if method == "DELETE" and status == 404:
            return {}, {}                           # already gone
        if _not_taken(status, payload):
            raise DnsError(S_DENIED if status == 403 else S_INVALID)
        if not (payload.get("success") and status < 400):
            raise DnsError(S_REFUSED, why=_why(payload, self._credential))
        return payload.get("result"), payload.get("result_info") or {}

    def _verified(self):
        """(token id, account id or "", expires) once Cloudflare says the token is active; else DnsError."""
        account = ""
        try:
            got, _info = self._call("GET", "/user/tokens/verify")
        except DnsError as e:
            if e.sentence not in (S_INVALID, S_DENIED):
                raise
            # An account-owned token is checked under its account, which its zones name.
            account = self._account()
            got, _info = self._call("GET", "/accounts/%s/tokens/verify" % account)
        got = got if isinstance(got, dict) else {}
        status = str(got.get("status") or "")
        if status != "active":
            raise DnsError(S_INACTIVE, status=status or "-")
        return str(got.get("id") or ""), account, str(got.get("expires_on") or "")

    def _account(self):
        """The account id of the first zone the token reaches; DnsError (not accepted) when it reaches none."""
        try:
            got, _info = self._call("GET", "/zones", {"per_page": 5})
        except DnsError:
            raise DnsError(S_INVALID) from None
        for z in _dicts(got):
            acct = _text(z.get("account") if isinstance(z.get("account"), dict) else {}, "id")
            if _ID.match(acct):
                return acct
        raise DnsError(S_INVALID)

    def _policy_notes(self, token_id, account):
        """Notes when the token may read its own policies and they hold more than DNS (never a refusal)."""
        if not _ID.match(token_id or ""):
            return []
        path = ("/accounts/%s/tokens/%s" % (account, token_id)) if account else "/user/tokens/%s" % token_id
        try:
            got, _info = self._call("GET", path)
        except DnsError:
            return []                               # it cannot read tokens: as an Edit zone DNS token
        more = [n for n in _permission_names(got) if n not in NEEDED]
        notes = [S_READS_TOKENS]
        if more:
            notes.append(i18n.Sentence(S_MORE, names=", ".join(more[:8]), needed=", ".join(NEEDED)))
        return notes

    def verify(self):
        """The token checked: active, reaching at least one zone, able to read its DNS records."""
        refused = shape_refusal(self._credential)
        if refused:
            raise DnsError(refused)
        token_id, account, expires = self._verified()
        zones = self.zones()
        if not zones:
            raise DnsError(S_NO_ZONES)
        try:
            self._call("GET", "/zones/%s/dns_records" % zones[0].ref, {"per_page": 5})
        except DnsError as e:
            raise DnsError(S_NO_DNS) if e.sentence in (S_DENIED, S_INVALID) else e
        return {"zones": zones, "expires": expires[:40], "notes": self._policy_notes(token_id, account),
                "scope": "account" if account else "user"}

    def zones(self):
        """Every zone the token reaches, by page (at most MAX_PAGES pages)."""
        out = []
        for page in range(1, MAX_PAGES + 1):
            got, info = self._call("GET", "/zones", {"per_page": PAGE, "page": page})
            out += [z for z in map(_zone_of, _dicts(got)) if z is not None]
            if page >= _pages(info):
                break
        return out

    def records(self, zone, name):
        """The A, AAAA, CNAME and TXT records named exactly `name` in `zone` (others are not the panel's)."""
        _ids(zone.ref)
        got, _info = self._call("GET", "/zones/%s/dns_records" % zone.ref, {"name.exact": name, "per_page": RECORDS_PAGE})
        return [r for r in (_record_of(x, name) for x in _dicts(got)) if r is not None]

    def create(self, zone, rtype, name, content, proxied=False, note=""):
        """Create one record (ttl automatic; TXT content quoted, as Cloudflare stores it)."""
        _ids(zone.ref)
        if rtype not in TYPES:
            raise DnsError(S_REFUSED, why=rtype)
        body = {"type": rtype, "name": name, "ttl": 1, "content": '"%s"' % content if rtype == "TXT" else content,
                "comment": str(note or "")[:NOTE_MAX]}
        if rtype in ("A", "AAAA", "CNAME"):
            body["proxied"] = bool(proxied)
        got, _info = self._call("POST", "/zones/%s/dns_records" % zone.ref, body=body)
        got = got if isinstance(got, dict) else {}
        ref = str(got.get("id") or "")
        _ids(ref)
        return Record(ref, name, rtype, content, bool(got.get("proxied")))

    def delete(self, zone, ref):
        """Delete one record by its id (one already gone is deleted)."""
        _ids(zone.ref, ref)
        self._call("DELETE", "/zones/%s/dns_records/%s" % (zone.ref, ref))


def txt_text(content):
    """A TXT record's text without the quotes Cloudflare keeps around it."""
    text = str(content or "").strip()
    return text[1:-1] if len(text) >= 2 and text[0] == text[-1] == '"' else text
