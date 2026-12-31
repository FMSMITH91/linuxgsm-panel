"""The catalog's upstream tracks: where each pin's newer release comes from, and how one is found and checked.

Every third-party pin in the add-on catalog (an image digest, a release tag and its checksum, a web app's
archive) names in the catalog's `upstream` section what it follows: an image's tag ("images": pin path ->
tag), or a release source ("releases": id -> its GitHub repository, or a web app's own release source).
A panel resolves them itself (services/upstream_versions.py, once a day), so a new upstream release reaches
it with no change to this repository; CI resolves them the same way to check the sources still answer
(.github/scripts/site_app_versions.py) and to scan what panels would take (addon-images.yml). This module
needs nothing but the standard library, so both load it by path.

WHAT IS TAKEN
    An image's tag is followed by digest; a release keeps the series of the pin it replaces (PHP 8.3 stays
    on 8.3, Node.js 22 on 22, Caddy 2 on 2, npm and wp-cli on their major; Drupal 11, phpBB 3.3, MyBB 1.8
    and SMF 2.1 as their finders read). A release that ships a file carries the checksum its publisher
    publishes (GitHub's recorded asset digest, phpBB's .sha256 file, the SHA-256 on Drupal's release page):
    one without (SMF's tag archives) is refused, and that app stays on the signed catalog.

THE RULES (resolve() starts from the pins in use, not from the catalog's, and moves each one or leaves it)
    1. A pin in use is never replaced by an older one: versions are compared, and a digest is taken only when
       the tag held it after the one in use.
    2. A value is taken only while its source still offers it, once it has been out the minimum release age.
       An image: the tag's digest now, when it has been that for the whole age without a break. A digest the
       tag has left is never taken, however long ago it was first seen: a registry does not say whether it was
       superseded or withdrawn, and one that held the tag for the age was taken then. So a tag that moves more
       often than the age is followed only when one of its digests stays that long. A release: one its source
       lists in this pass, dated by its publisher (its newest file's date when that is later), else by the time
       this resolver first saw it; a release whose files changed since, or that its source took off its list and
       lists again, starts its age again.
    3. A release moves with everything its version names (its archive, checksums and images, as this pass finds
       them) or not at all; one whose image is not out yet waits.
    4. A source that fails changes nothing: every pin it moves stays the one in use.

HOW IT IS REACHED (OWASP Server-Side Request Forgery Prevention Cheat Sheet, Case 1, application layer)
    Only the fixed https hosts in HOSTS, each URL built here from parts checked by fullmatch (never a URL
    read from a response, except a redirect to another host of HOSTS, checked again: a registry's blob or a
    GitHub download). Each host name is resolved here and the request is bound to the address checked (curl
    --resolve), and an address that is not a public one is refused, so an allow-listed name cannot be
    pointed inside. Every body is size-capped and every request times out. No XML parser is used: the two
    XML sources are read field by field and one carrying a DTD is refused (OWASP XML External Entity
    Prevention Cheat Sheet). An image's digest is read with HEAD, which Docker Hub does not count as a pull.
"""
import collections
import ipaddress
import json
import os
import re
import shutil
import socket
import tempfile
import time
import urllib.parse
from datetime import datetime, timezone

# Every host a resolve or CI's check may reach: the registries and their token services, GitHub's API and
# download hosts, the web apps' release sources and archive hosts.
HOSTS = frozenset({
    "registry-1.docker.io", "auth.docker.io", "ghcr.io", "mcr.microsoft.com",
    "api.github.com", "github.com", "codeload.github.com", "release-assets.githubusercontent.com",
    "objects.githubusercontent.com", "api.wordpress.org", "version.phpbb.com", "download.phpbb.com",
    "updates.drupal.org", "classic.drupal.org", "ftp.drupal.org", "mybb.com"})
META_MAX = 4 * 1024 * 1024
# A GitHub release list: ten releases, each with its assets (Caddy's list is about 3 MB).
LIST_MAX = 12 * 1024 * 1024
# Where an image's registry answers, and its anonymous pull token's service (none for MCR).
REGISTRIES = {
    "docker.io": ("registry-1.docker.io", "https://auth.docker.io/token?service=registry.docker.io&scope=repository:%s:pull"),
    "ghcr.io": ("ghcr.io", "https://ghcr.io/token?scope=repository:%s:pull"),
    "mcr.microsoft.com": ("mcr.microsoft.com", ""),
}
INDEX = ("application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, "
         "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json")
WP_CHECK = "https://api.wordpress.org/core/version-check/1.7/"
DRUPAL_HISTORY = "https://updates.drupal.org/release-history/drupal/current"
CADDY_URL = "https://github.com/caddyserver/caddy/releases/download/v{v}/caddy_{v}_linux_{a}.tar.gz"
# How many of a release source's newest releases are looked at, and how many digests an image track remembers
# (the catalog's, the one in use and the tag's own are never the ones dropped).
NEWEST = 3
SEEN_MAX = 32
DAY = 86400

_REPO = r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}"
_IMAGE = r"(?:docker\.io|ghcr\.io|mcr\.microsoft\.com)(?:/[a-z0-9][a-z0-9._-]{0,63}){1,3}"
_TAG = r"[A-Za-z0-9_][A-Za-z0-9._-]{0,127}"
_PATH = r"(?:addons|sites)(?:/[A-Za-z0-9_.-]{1,40}){1,6}"
_PLACE = re.compile(r"\{([A-Za-z0-9_./-]{1,120})\}")
_SHA = r"[0-9a-f]{64}"

Release = collections.namedtuple("Release", "version url checks note at", defaults=(None,))
# A release a track may take: its version, the pins it sets ([(path, value)], a path a tuple of keys), the
# epoch its publisher dates it (None: the time it is first seen counts) and its release notes' link.
Candidate = collections.namedtuple("Candidate", "version sets at note")


class Refused(Exception):
    """A release source, image or archive that did not pass; its pins are left as they are."""


# ── fetching ────────────────────────────────────────────────────────────────────────────────────
def allowed(url):
    """`url` when it is https on one of HOSTS with no port, user or fragment; Refused otherwise."""
    parts = urllib.parse.urlsplit(url)
    if (parts.scheme != "https" or parts.hostname not in HOSTS or parts.port is not None or parts.username
            or parts.password or parts.fragment):
        raise Refused("not an allowed https URL: %s" % url[:120])
    return url


def public_address(host, resolve=socket.getaddrinfo):
    """The first address `host` resolves to, when every one is a public (global) address; Refused otherwise.

    The request is then bound to it (curl --resolve), keeping the name for SNI and the certificate check:
    OWASP SSRF Prevention Cheat Sheet, Case 1, "Domain name".
    """
    try:
        infos = resolve(host, 443, 0, socket.SOCK_STREAM)
    except (OSError, UnicodeError) as exc:
        raise Refused("%s does not resolve (%s)" % (host, exc)) from None
    addrs = [ipaddress.ip_address(i[4][0].split("%", 1)[0]) for i in infos]
    if not addrs or not all(a.is_global for a in addrs):
        raise Refused("%s resolves to an address that is not public" % host)
    return str(addrs[0])


def _request_headers(path, headers):
    """Write `headers` for curl's --header @file, readable by this user alone."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write("".join("%s: %s\n" % kv for kv in (headers or {}).items()))


def _response_headers(path):
    """{name: value} of the last response curl's --dump-header wrote to `path`."""
    with open(path, encoding="latin-1") as fh:
        lines = fh.read().splitlines()
    starts = [i for i, ln in enumerate(lines) if ln.startswith("HTTP/")] or [0]
    pairs = (ln.partition(":") for ln in lines[starts[-1] + 1:])
    return {k.strip().lower(): v.strip() for k, sep, v in pairs if sep}


def _curl(ctx, url, limit, headers, method):
    """(status, {header: value}, body path) of one request to `url`, bound to its checked address, no redirect followed.

    The request headers go to curl in a file, never on its command line (a registry's token is one).
    """
    hin, hout, out = (os.path.join(ctx["tmp"], n) for n in ("request-headers", "response-headers", "body"))
    _request_headers(hin, headers)
    host = urllib.parse.urlsplit(url).hostname
    addr = public_address(host, ctx["resolve"])
    pin = "%s:443:%s" % (host, "[%s]" % addr if ":" in addr else addr)
    # A HEAD's Content-Length is the size of what a GET would send, so its size cap is the caller's own check.
    size = ["--head"] if method == "HEAD" else ["--max-filesize", str(max(limit, 1))]
    argv = [ctx["curl"], "--silent", "--show-error", "--proto", "=https", "--max-redirs", "0", "--max-time", "120",
            "--resolve", pin, "--header", "@" + hin, "--dump-header", hout, "--output", out,
            "--write-out", "%{http_code}"] + size + ["--", url]
    try:
        run = ctx["run"](argv, capture_output=True, text=True, timeout=150, check=False)  # nosec B603 - fixed argv, allowed() URL
    except Exception as exc:   # noqa: BLE001 - a timeout or a missing program is a refusal of this source, never a crash
        raise Refused("%s: curl did not finish (%s)" % (url[:120], type(exc).__name__)) from None
    if run.returncode != 0 or not run.stdout.isdecimal():
        raise Refused("%s: curl failed (%s)" % (url[:120], run.stderr.strip()[:200]))
    return int(run.stdout), _response_headers(hout), out


def fetch(url, limit=META_MAX, headers=None, method="GET", run=None, resolve=socket.getaddrinfo):  # noqa: PLR0913
    """(body, {header: value}) of `url`, at most `limit` bytes; a 404 gives (None, {}).

    Fetched by curl (a server that turns away other clients serves it), https only, with each redirect
    followed only to another allowed URL and the request's own headers dropped when the host changes. `run`
    is subprocess.run (the panel passes its green one, CI the standard one; this module imports no subprocess),
    `resolve` getaddrinfo.
    """
    curl = shutil.which("curl")
    if curl is None or run is None:
        raise Refused("curl is not installed" if curl is None else "no program runner was given")
    with tempfile.TemporaryDirectory(prefix="upstream-") as tmp:
        ctx = {"tmp": tmp, "curl": curl, "run": run, "resolve": resolve}
        url, status, got, out = _follow(ctx, url, limit, headers, method)
        if status == 404:
            return None, {}
        if status != 200:
            raise Refused("%s answered %s" % (url[:120], status))
        body = _read_body(out, limit) if method != "HEAD" else b""
    if len(body) > limit:
        raise Refused("larger than expected: %s" % url[:120])
    return body, got


def _follow(ctx, url, limit, headers, method):
    """(final url, status, headers, body path): up to six requests, each redirect only to an allowed URL."""
    for _hop in range(6):
        status, got, out = _curl(ctx, allowed(url), limit, headers, method)
        nxt = urllib.parse.urljoin(url, got.get("location", "")) if status in (301, 302, 303, 307, 308) else ""
        if not nxt:
            return url, status, got, out
        if urllib.parse.urlsplit(nxt).hostname != urllib.parse.urlsplit(url).hostname:
            headers = None      # the request's own headers (a registry token) never go to another host
        url = nxt
    raise Refused("too many redirects: %s" % url[:120])


def _read_body(path, limit):
    with open(path, "rb") as fh:
        return fh.read(limit + 1)


def _body(get, url, limit=META_MAX):
    body = get(url, limit)[0]
    if body is None:
        raise Refused("not found: %s" % url[:120])
    return body


def _get_json(get, url, headers=None):
    body = get(url, META_MAX, headers)[0] if headers else _body(get, url)
    if body is None:
        raise Refused("not found: %s" % url[:120])
    return json.loads(body.decode("utf-8"))


def _text(get, url):
    text = _body(get, url).decode("utf-8", "replace")
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise Refused("a DTD in %s" % url[:120])
    return text


def _dated(rel, *names):
    """The epoch GitHub release `rel` counts from: when it was published, or its newest file of `names` when later.

    A file can be replaced on an old release; its age is then the file's, not the release's.
    """
    files = [a.get("updated_at") for a in rel.get("assets") or [] if isinstance(a, dict) and a.get("name") in names]
    return max((t for t in map(_epoch, [rel.get("published_at")] + files) if t is not None), default=None)


def _tag(text, name):
    """The text of the first <name>...</name> in `text`, or ""."""
    m = re.search(r"<%s>([^<]{0,400})</%s>" % (name, name), text)
    return m.group(1).strip() if m else ""


def _version(value, shape):
    if not isinstance(value, str) or re.fullmatch(shape, value) is None:
        raise Refused("not a release version of the supported branch: %r" % str(value)[:40])
    return value


def key(version):
    """A version as a tuple of numbers, for comparing ("2026.2.4.1-prerelease" and "v2.0.2" too)."""
    return tuple(int(p) for p in re.findall(r"[0-9]+", str(version).lstrip("v").split("-", 1)[0]))


def _note(url, host, fallback):
    """`url` when it is a plain https link on `host`, else `fallback`."""
    pat = r"https://%s/[A-Za-z0-9._~/?=&%%+-]{0,200}" % re.escape(host)
    return url if isinstance(url, str) and re.fullmatch(pat, url) else fallback


def _epoch(text):
    """The epoch of an ISO time ("2026-11-19T21:13:40Z"), or None."""
    if not isinstance(text, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", text):
        return None
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()


# ── the web apps' release sources ───────────────────────────────────────────────────────────────
def phpbb(get):
    """The newest phpBB 3.3: the version phpBB's own update check offers, with the .sha256 file beside the archive."""
    entry = _get_json(get, "https://version.phpbb.com/phpbb/versions.json")["stable"]["3.3"]
    v = _version(entry.get("current"), r"3\.3\.[0-9]{1,3}")
    url = "https://download.phpbb.com/pub/release/3.3/%s/phpBB-%s.zip" % (v, v)
    words = _body(get, url + ".sha256").decode("ascii").split()
    if len(words) != 2 or words[1] != "phpBB-%s.zip" % v or not re.fullmatch(_SHA, words[0]):
        raise Refused("phpBB's .sha256 file does not name the archive")
    note = _note(entry.get("announcement"), "www.phpbb.com", "https://www.phpbb.com/downloads/")
    return Release(v, url, {"sha256": words[0]}, note)


def _drupal_release(block, branches):
    """The Release of one <release> of Drupal's history when it is a covered 11.x.y release, else None."""
    v = _tag(block, "version")
    if (re.fullmatch(r"11\.[0-9]{1,3}\.[0-9]{1,3}", v) is None or _tag(block, "status") != "published"
            or not any(b and v.startswith(b) for b in branches)):
        return None
    if '<security covered="1">' not in block or "<value>Insecure</value>" in block:
        return None
    return _drupal_file(block, v)


def _drupal_file(block, v):
    """The Release of Drupal `v` from its <release> `block` when it names the archive and its page, else None."""
    url = "https://ftp.drupal.org/files/projects/drupal-%s.tar.gz" % v
    m = re.search(r"<file><url>%s</url><archive_type>tar\.gz</archive_type><md5>([0-9a-f]{32})</md5>"
                  r"<size>([0-9]{1,10})</size>" % re.escape(url), block)
    page = "https://classic.drupal.org/project/drupal/releases/%s" % v
    if m is None or _tag(block, "release_link") != page:
        return None
    date = _tag(block, "date")
    return Release(v, url, {"md5": m.group(1), "size": int(m.group(2))}, page,
                   float(date) if re.fullmatch(r"[0-9]{9,11}", date) else None)


def _blocks(text, tag):
    """What each <tag>...</tag> in `text` holds, up to the first one with no end: one pass, however many never end."""
    out, at = [], 0
    while True:
        start = text.find("<%s>" % tag, at)
        end = text.find("</%s>" % tag, start) if start >= 0 else -1
        if end < 0:
            return out
        out.append(text[start + len(tag) + 2:end])
        at = end + len(tag) + 3


def drupal(get):
    """Drupal 11: the newest release on a supported 11.x branch that Drupal's security advisories cover."""
    text = _text(get, DRUPAL_HISTORY)
    branches = [b.strip() for b in _tag(text, "supported_branches").split(",")]
    found = [r for r in (_drupal_release(b, branches) for b in _blocks(text, "release"))
             if r is not None]
    if not found:
        raise Refused("no covered Drupal 11 release in the release history")
    best = max(found, key=lambda r: key(r.version))
    page = _body(get, best.note).decode("utf-8", "replace")
    at = page.find('href="%s"' % best.url)
    m = re.search(r'release-file-sha256">.{0,300}?class="field-content hash">([0-9a-f]{64})<',
                  page[at:at + 4000], re.S) if at >= 0 else None
    if m is None:
        raise Refused("no SHA-256 for %s on its release page" % best.url)
    return best._replace(checks=dict(best.checks, sha256=m.group(1)))


def _asset_sha(rel, name, url=None):
    """The sha256 GitHub records for release `rel`'s asset `name` (at `url`, when given), or ""."""
    hits = [a for a in rel.get("assets") or [] if isinstance(a, dict) and a.get("name") == name
            and (url is None or a.get("browser_download_url") == url)]
    digest = str(hits[0].get("digest")) if len(hits) == 1 else ""
    return digest[len("sha256:"):] if re.fullmatch(r"sha256:" + _SHA, digest) else ""


def mybb(get):
    """The newest MyBB 1.8: the version mybb.com's version check names, and the asset of that GitHub release."""
    text = _text(get, "https://mybb.com/version_check.php")
    v = _version(_tag(text, "latest_version"), r"1\.8\.[0-9]{1,2}")
    code = "18%02d" % int(v.split(".")[2])
    if _tag(text, "version_code") != code:
        raise Refused("mybb.com's version code %r is not %s's" % (_tag(text, "version_code")[:10], v))
    rel = _get_json(get, "https://api.github.com/repos/mybb/mybb/releases/tags/mybb_%s" % code)
    name = "mybb_%s.zip" % code
    url = "https://github.com/mybb/mybb/releases/download/mybb_%s/%s" % (code, name)
    sha = _asset_sha(rel, name, url)
    if rel.get("draft") or rel.get("prerelease") or not sha:
        raise Refused("MyBB's release mybb_%s has no published asset %s with its sha256" % (code, name))
    note = _note(rel.get("html_url"), "github.com", "https://github.com/mybb/mybb/releases/tag/mybb_%s" % code)
    return Release(v, url, {"sha256": sha}, note, _dated(rel, name))


def smf(get):
    """SMF 2.1: the newest published (not pre-release) v2.1.x release of SimpleMachines/SMF."""
    rels = _get_json(get, "https://api.github.com/repos/SimpleMachines/SMF/releases?per_page=50")
    found = [(str(r.get("tag_name"))[1:], r) for r in rels if isinstance(r, dict) and not r.get("draft")
             and not r.get("prerelease") and re.fullmatch(r"v2\.1\.[0-9]{1,3}", str(r.get("tag_name")))]
    if not found:
        raise Refused("no published SMF 2.1 release")
    v, rel = max(found, key=lambda f: key(f[0]))
    return Release(v, "https://github.com/SimpleMachines/SMF/archive/refs/tags/v%s.tar.gz" % v, {},
                   "https://github.com/SimpleMachines/SMF/releases/tag/v%s" % v, _epoch(rel.get("published_at")))


FINDERS = (("drupal", "Drupal", drupal), ("mybb", "MyBB", mybb), ("phpbb", "phpBB", phpbb), ("smf", "SMF", smf))


def strip_for(recipe, version):
    """(the download step's index, its strip folder for `version`): the catalog's own, with its version moved."""
    steps = [i for i, s in enumerate(recipe["steps"]) if s.get("type") == "download-verify-unpack"]
    if len(steps) != 1 or not recipe["steps"][steps[0]].get("strip"):
        raise Refused("the recipe has no one download step with a strip folder")
    return steps[0], recipe["steps"][steps[0]]["strip"].replace(recipe["version"], version)


def wordpress_version(get):
    """The newest WordPress release WordPress's own version check names."""
    offer = (_get_json(get, WP_CHECK).get("offers") or [{}])[0]
    if offer.get("response") not in ("upgrade", "latest"):
        raise Refused("WordPress's version check offers no release")
    return _version(offer.get("current"), r"[0-9]{1,2}\.[0-9]{1,2}(?:\.[0-9]{1,3})?")


# ── images ──────────────────────────────────────────────────────────────────────────────────────
def _token(get, registry, repo, auth, tokens):
    """The registry's anonymous pull token for `repo` (kept in `tokens` for the rest of the pass)."""
    if repo not in tokens:
        token = _get_json(get, auth % repo).get("token")
        if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9._~+/=-]{20,8192}", token):
            raise Refused("%s gave no pull token" % registry)
        tokens[repo] = token
    return tokens[repo]


def image_digest(get, image, tag, tokens=None):
    """`image`@<digest> of `image`'s tag `tag` (read with HEAD), or None when the registry has no such tag."""
    if not re.fullmatch(_IMAGE, image) or not re.fullmatch(_TAG, tag):
        raise Refused("not an image and tag this resolver follows: %s:%s" % (image[:80], tag[:40]))
    registry, repo = image.split("/", 1)
    host, auth = REGISTRIES[registry]
    headers = {"Accept": INDEX}
    if auth:
        headers["Authorization"] = "Bearer " + _token(get, registry, repo, auth, {} if tokens is None else tokens)
    found, hdrs = get("https://%s/v2/%s/manifests/%s" % (host, repo, tag), 0, headers, "HEAD")
    digest = hdrs.get("docker-content-digest", "")
    if found is None and not digest:
        return None
    if not re.fullmatch(r"sha256:" + _SHA, digest):
        raise Refused("%s gave no digest for %s:%s" % (registry, repo, tag))
    return image + "@" + digest


# ── the release tracks ──────────────────────────────────────────────────────────────────────────
def get_path(doc, path):
    """The value at `path` (a tuple of keys) in `doc`; KeyError when there is none."""
    node = doc
    for part in path:
        node = node[part]
    return node


def set_path(doc, path, value):
    """Set the value at `path` in `doc` (every key but the last must exist)."""
    get_path(doc, path[:-1])[path[-1]] = value


def _gh_releases(get, repo):
    rels = json.loads(_body(get, "https://api.github.com/repos/%s/releases?per_page=10" % repo, LIST_MAX).decode("utf-8"))
    if not isinstance(rels, list):
        raise Refused("%s: GitHub's release list is not a list" % repo)
    return [r for r in rels if isinstance(r, dict) and not r.get("draft")]


def _gh_newer(get, repo, shape, current, prerelease=False):
    """[(version, release)] of `repo`'s releases newer than `current` whose tag fullmatches `shape`, newest first.

    The version is the shape's first group. A pre-release counts only with `prerelease`.
    """
    out = []
    for rel in _gh_releases(get, repo):
        m = re.fullmatch(shape, str(rel.get("tag_name")))
        if m and (prerelease or not rel.get("prerelease")) and key(m.group(1)) > key(current):
            out.append((m.group(1), rel))
    return sorted(out, key=lambda vr: key(vr[0]), reverse=True)[:NEWEST]


def _major(version):
    return re.escape(str(version).lstrip("v").split(".", 1)[0])


def _caddy(get, repo, doc):
    cur = doc["sites"]["caddy"]
    out = []
    for v, rel in _gh_newer(get, repo, r"v(%s\.[0-9]{1,3}\.[0-9]{1,3})" % _major(cur["version"]), cur["version"]):
        sets: list = [(("sites", "caddy", "version"), v), (("sites", "caddy_cache", "caddy"), v)]
        for arch in sorted(cur["assets"]):
            url = CADDY_URL.format(v=v, a=arch)
            sha = _asset_sha(rel, url.rsplit("/", 1)[1], url)
            if not sha:
                break
            sets.append((("sites", "caddy", "assets", arch), {"url": url, "sha256": sha}))
        else:
            files = [value["url"].rsplit("/", 1)[1] for _path, value in sets[2:]]
            out.append(Candidate(v, sets, _dated(rel, *files), rel.get("html_url")))
    return out


def _version_only(path, shape, prefix=""):
    """A release source that moves the one version at `path`, the release tag fullmatching `shape` (its series)."""
    def source(get, repo, doc):
        cur = get_path(doc, path)
        return [Candidate(v, [(path, prefix + v)], _epoch(rel.get("published_at")), rel.get("html_url"))
                for v, rel in _gh_newer(get, repo, shape % _major(cur), cur.lstrip("v"))]
    return source


def _iw4madmin(get, repo, doc):
    cur = doc["addons"]["iw4madmin"]["tag"]
    out = []
    for v, rel in _gh_newer(get, repo, r"([0-9]{1,5}(?:\.[0-9]{1,5}){1,3}(?:-prerelease)?)", cur, prerelease=True):
        name = "IW4MAdmin-%s.zip" % v.split("-", 1)[0]
        sha = _asset_sha(rel, name)
        if sha:
            out.append(Candidate(v, [(("addons", "iw4madmin", "tag"), v), (("addons", "iw4madmin", "sha256"), sha)],
                                 _dated(rel, name), rel.get("html_url")))
    return out


def _b3(get, repo, doc):
    cur = doc["addons"]["b3"]["tag"]
    out = []
    for v, rel in _gh_newer(get, repo, r"(v%s\.[0-9]{1,4}\.[0-9]{1,4})" % _major(cur), cur):
        sha = str(_get_json(get, "https://api.github.com/repos/%s/commits/%s" % (repo, v)).get("sha"))
        if re.fullmatch(r"[0-9a-f]{40}", sha):
            out.append(Candidate(v, [(("addons", "b3", "tag"), v), (("addons", "b3", "commit"), sha)],
                                 _epoch(rel.get("published_at")), rel.get("html_url")))
    return out


def _app(name, finder):
    """A web app's release source: its finder's newest release, with the publisher's checksum (refused without)."""
    def source(get, _repo, doc):
        recipe = doc["sites"]["recipes"][name]
        rel = finder(get)
        if key(rel.version) <= key(recipe["version"]):
            return []
        if "sha256" not in rel.checks:
            raise Refused("%s publishes no checksum for its release archive, so it is not followed" % name)
        allowed(rel.url)
        i, strip = strip_for(recipe, rel.version)
        base = ("sites", "recipes", name)
        return [Candidate(rel.version, [(base + ("version",), rel.version), (base + ("url",), rel.url),
                                        (base + ("sha256",), rel.checks["sha256"]),
                                        (base + ("steps", i, "strip"), strip)], rel.at, rel.note)]
    return source


def _wordpress(get, _repo, doc):
    v = wordpress_version(get)
    cur = doc["sites"]["wordpress"]["version"]
    if key(v) <= key(cur) or key(v) <= key(doc["sites"]["recipes"]["wordpress"]["version"]):
        return []
    return [Candidate(v, [(("sites", "wordpress", "version"), v), (("sites", "recipes", "wordpress", "version"), v)],
                      None, "https://wordpress.org/documentation/wordpress-version/version-%s/" % v.replace(".", "-"))]


# id -> (its source, whether its value is a GitHub repository, whether it is this project's own: no age wait).
RELEASES = {
    "b3": (_b3, True, True),
    "caddy": (_caddy, True, False),
    "caddy_cache": (_version_only(("sites", "caddy_cache", "version"), r"v(%s\.[0-9]{1,3}\.[0-9]{1,3})", "v"), True, False),
    "cloudflared": (_version_only(("sites", "tunnel", "cloudflare", "version"),
                                  r"((?:%s|[0-9]{4})\.[0-9]{1,2}\.[0-9]{1,3})"), True, False),
    "iw4madmin": (_iw4madmin, True, False),
    "npm": (_version_only(("sites", "runtimes", "node", "npm"), r"v(%s\.[0-9]{1,3}\.[0-9]{1,3})"), True, False),
    "wpcli": (_version_only(("sites", "wpcli", "version"), r"v(%s\.[0-9]{1,3}\.[0-9]{1,3})"), True, False),
    "wordpress": (_wordpress, False, False),
}
RELEASES.update({app: (_app(app, finder), False, False) for app, _name, finder in FINDERS})
# The versions an image tag may name ({path}): the ones a release source moves.
VERSION_PATHS = frozenset({"sites/caddy/version", "sites/tunnel/cloudflare/version", "sites/wordpress/version",
                           "sites/wpcli/version"})


# ── checking the catalog's `upstream` section ───────────────────────────────────────────────────
def _image_track_problems(path, tag, doc):
    if not (isinstance(path, str) and re.fullmatch(_PATH, path)):
        return ["upstream.images: %r is not a pin path" % str(path)[:80]]
    names = _PLACE.findall(tag) if isinstance(tag, str) else []
    if not isinstance(tag, str) or not re.fullmatch(_TAG, _PLACE.sub("0", tag)) or not set(names) <= VERSION_PATHS:
        return ["upstream.images.%s: a tag, naming at most the versions %s" % (path, ", ".join(sorted(VERSION_PATHS)))]
    return _pin_problems(path, doc) if doc is not None else []


def _pin_problems(path, doc):
    try:
        pin = get_path(doc, tuple(path.split("/")))
    except (KeyError, TypeError, IndexError):
        return ["upstream.images.%s: the catalog has no such pin" % path]
    if not (isinstance(pin, str) and re.fullmatch(_IMAGE + r"@sha256:" + _SHA, pin)):
        return ["upstream.images.%s: not an image pinned by digest on a registry followed" % path]
    return []


def upstream_problems(section, doc=None):
    """Why `section` (the catalog's `upstream`) is not one a resolver follows; [] when it is.

    With `doc` (the catalog: addons and sites), every image track must name a pin there. A release id this
    resolver does not know is skipped, not refused: a catalog that adds one must not stop older panels.
    """
    if not (isinstance(section, dict) and set(section) == {"images", "releases"}
            and all(isinstance(section[k], dict) for k in ("images", "releases"))):
        return ["upstream: exactly images and releases"]
    out = [p for path, tag in sorted(section["images"].items(), key=lambda kv: str(kv[0]))
           for p in _image_track_problems(path, tag, doc)]
    return out + [p for rid, value in sorted(section["releases"].items(), key=lambda kv: str(kv[0]))
                  for p in _release_track_problems(rid, value)]


def _release_track_problems(rid, value):
    """Why release track `rid` -> `value` is refused; [] when it passes or `rid` is one this resolver does not know."""
    spec = RELEASES.get(rid)
    if spec is None or (isinstance(value, str) and re.fullmatch(_REPO if spec[1] else re.escape(rid), value)):
        return []
    return ["upstream.releases.%s: %s" % (rid, "a GitHub owner/repository" if spec[1] else "its own name")]


# ── resolving ───────────────────────────────────────────────────────────────────────────────────
_ERRORS = (Refused, OSError, ValueError, KeyError, TypeError, IndexError, AttributeError, RecursionError)


def render(tag, doc):
    """`tag` with each {path} replaced by that version in `doc`."""
    return _PLACE.sub(lambda m: str(get_path(doc, tuple(m.group(1).split("/")))), tag)


def _applied(doc, sets):
    out = json.loads(json.dumps(doc))
    for path, value in sets:
        set_path(out, path, value)
    return out


# The version each release track moves (a web app's: its recipe's).
_VERSION_OF = {"b3": ("addons", "b3", "tag"), "caddy": ("sites", "caddy", "version"),
               "caddy_cache": ("sites", "caddy_cache", "version"), "cloudflared": ("sites", "tunnel", "cloudflare", "version"),
               "iw4madmin": ("addons", "iw4madmin", "tag"), "npm": ("sites", "runtimes", "node", "npm"),
               "wpcli": ("sites", "wpcli", "version"), "wordpress": ("sites", "wordpress", "version")}


def version_path(rid):
    """The path of the version release track `rid` moves."""
    return _VERSION_OF.get(rid, ("sites", "recipes", rid, "version"))


# ── the pins in use: what earlier passes took, over the catalog ─────────────────────────────────
# `taken` ({track: group}) is what the passes so far took: a release's {"v": version, "repo": where from, "sets":
# [[path, value]]} and an image's {"tag": the tag followed, "v": image@digest}. A release's images are groups of
# their own, and the release counts only while each of them follows the tag its version names.
def _within(upstream, doc):
    """({release id: repo}, {image path: tag}) of the tracks this resolver knows whose pins are in `doc`."""
    return ({r: repo for r, repo in upstream["releases"].items() if r in RELEASES and version_path(r)[0] in doc},
            {p: tag for p, tag in upstream["images"].items() if p.split("/", 1)[0] in doc})


def _image_group(ctx, doc, path):
    """Image `path`'s taken group when it still follows the tag and image `doc` names, else None."""
    group = ctx["taken"].get("image:" + path)
    if group is None or group["tag"] != render(ctx["images"][path], doc):
        return None
    same = group["v"].split("@", 1)[0] == get_path(doc, tuple(path.split("/"))).split("@", 1)[0]
    return group if same else None


def _named_by(images, sets):
    """The image paths whose tag names a version among `sets`."""
    moved = {"/".join(map(str, p)) for p, _v in sets}
    return [p for p, tag in sorted(images.items()) if set(_PLACE.findall(tag)) & moved]


def _newer_group(ctx, doc, rid):
    """Release `rid`'s taken group when it is from the same repository and newer than `doc`'s own version, else None."""
    group = ctx["taken"].get("release:" + rid)
    if group is None or group["repo"] != ctx["releases"][rid]:
        return None
    return group if key(group["v"]) > key(get_path(doc, version_path(rid))) else None


def _lay_release(ctx, doc, rid, kept):
    """Lay release `rid`'s taken group and its images over `doc` when all of them stand (recorded in `kept`)."""
    group = _newer_group(ctx, doc, rid)
    if group is None:
        return
    sets = [(tuple(p), v) for p, v in group["sets"]]
    for path, _value in sets:
        get_path(doc, path)                     # a recipe the new catalog changed may have no such step
    trial = _applied(doc, sets)
    images = {p: _image_group(ctx, trial, p) for p in _named_by(ctx["images"], sets)}
    if None in images.values():
        return
    kept["release:" + rid] = group
    kept.update({"image:" + p: g for p, g in images.items()})
    for path, value in sets + [(tuple(p.split("/")), g["v"]) for p, g in images.items()]:
        set_path(doc, path, value)


def _lay_image(ctx, doc, path, kept):
    """Lay image `path`'s taken digest over `doc` when this panel saw it on the tag after the catalog's own."""
    group = _image_group(ctx, doc, path)
    if group is None or "image:" + path in kept:
        return
    pin = tuple(path.split("/"))
    seen = [e["v"] for e in ctx["seen"].get("image:%s:%s" % (path, group["tag"]), [])]
    own = get_path(doc, pin)
    if own in seen and group["v"] in seen and seen.index(own) < seen.index(group["v"]):
        kept["image:" + path] = group
        set_path(doc, pin, group["v"])


def in_use(doc, upstream, seen, taken):
    """(`doc` with the pins earlier passes took laid over it, the groups of `taken` that still stand).

    `doc` is the catalog's own pins, all of them or one root's, maybe a newer catalog than the one a group was
    taken over: a group stands while it is newer than the catalog's pin and its track is followed as before.
    """
    out, kept = json.loads(json.dumps(doc)), {}
    releases, images = _within(upstream, doc)
    ctx = {"seen": seen, "taken": taken, "releases": releases, "images": images}
    for lay, ids in ((_lay_release, releases), (_lay_image, images)):
        for name in sorted(ids):
            try:
                lay(ctx, out, name, kept)
            except _ERRORS:
                continue                        # a group this catalog has no place for: the catalog's own pin
    return out, kept


def group_sets(kept):
    """[(path, value)] of the groups `kept`: what to lay over the catalog."""
    out = [(tuple(p), v) for track, g in sorted(kept.items()) if track.startswith("release:") for p, v in g["sets"]]
    return out + [(tuple(track[len("image:"):].split("/")), g["v"]) for track, g in sorted(kept.items())
                  if track.startswith("image:")]


def adopt(doc, upstream, seen, sets):
    """The `taken` groups of a result kept before groups were (release 2026.12.19 and earlier): its `sets` and `seen`.

    A release's group is the one it was seen with; its image is the one in `sets` when that is one of the
    version's own (a pass that could not reach the release once put the older version's image back).
    """
    over = {tuple(p): v for p, v in sets}
    releases, images = _within(upstream, doc)
    taken = {}
    for rid, repo in sorted(releases.items()):
        entry = next((e for e in seen.get("release:" + rid, [])
                      if [list(version_path(rid)), over.get(version_path(rid))] in e.get("sets", [])), None)
        if entry is not None:
            _adopt_release(taken, (doc, images, seen, over), rid, dict(entry, repo=repo))
    for path, tag in images.items():
        value = over.get(tuple(path.split("/")))
        if value is not None and "image:" + path not in taken:
            taken["image:" + path] = {"tag": render(tag, doc), "v": value}
    return taken


def _adopt_release(taken, old, rid, entry):
    doc, images, seen, over = old
    pins = {tuple(p.split("/")): p for p in images}
    own = [[p, v] for p, v in entry["sets"] if tuple(p) not in pins]
    after = _applied(doc, own)
    taken["release:" + rid] = {"v": entry["v"], "repo": entry["repo"], "sets": own}
    for p, first in entry["sets"]:
        path = pins.get(tuple(p))
        if path is not None:
            tag = render(images[path], after)
            known = [e["v"] for e in seen.get("image:%s:%s" % (path, tag), [])]
            taken["image:" + path] = {"tag": tag, "v": over[tuple(p)] if over.get(tuple(p)) in known else first}


# ── one track's step ────────────────────────────────────────────────────────────────────────────
def _take(ctx, doc, sets, groups):
    """Move `doc` to `sets` ([(path, value)]) and record `groups`, all at once; Refused when the result fails the check."""
    bad = ctx["check"](_applied(doc, sets))
    if bad:
        raise Refused("the catalog's own check refuses it: %s" % (bad,))
    for path, value in sets:
        set_path(doc, path, value)
    ctx["taken"].update(groups)


def _dependents(ctx, doc, cand):
    """The images `cand` brings with it ([(path, tag, image@digest)]), or None while one of their tags is not out yet.

    An image whose tag names a version `cand` moves (Caddy's builder, WordPress's images) is the one of that
    release: it comes with it, at the release's age.
    """
    after = _applied(doc, cand.sets)
    out = []
    for path in _named_by(ctx["images"], cand.sets):
        tag = render(ctx["images"][path], after)
        got = image_digest(ctx["get"], get_path(doc, tuple(path.split("/"))).split("@", 1)[0], tag, ctx["tokens"])
        if got is None:
            return None
        out.append((path, tag, got))
    return out


def _sighted(ctx, before, cand):
    """The seen entry of release `cand`: `before`'s own, or a new one (first seen now, or at its publisher's date).

    One seen before with other files (another checksum, commit or address), or that was off its source's list
    since ("gone"), starts its age again.
    """
    own = [[list(p), v] for p, v in cand.sets]
    dated = None if cand.at is None else min(cand.at, ctx["now"])
    old = next((e for e in before if e["v"] == cand.version), None)
    if old is None:
        at = ctx["now"] if dated is None else dated
    elif old.get("gone") or _files_changed(old, own):
        at = ctx["now"]
    else:
        at = max(old["at"], dated or 0)
    return {"v": cand.version, "at": at, "own": own}


def _files_changed(old, own):
    """Whether the seen entry `old` had another value for one of `own` (its images are not looked at)."""
    # An entry of release 2026.12.19 or earlier has its images among its "sets".
    was = {json.dumps(p): v for p, v in old.get("own") or old.get("sets") or []}
    return any(was.get(json.dumps(p), v) != v for p, v in own)


def _sight_all(ctx, rid, listed):
    """[(release, its images, when its age starts)] of the `listed` ones that are complete, all of them put in seen.

    One the source no longer lists is remembered as gone, so its age starts again if it comes back; so is one
    whose images are not out yet, whose age starts when they are.
    """
    before = ctx["seen"].get("release:" + rid, [])
    out = [(cand, deps, _sighted(ctx, before, cand)) for cand, deps in listed]
    there = [dict(entry, gone=True) if deps is None else entry for _cand, deps, entry in out]
    names = {e["v"] for e in there}
    gone = [dict(e, gone=True) for e in before if e["v"] not in names]
    ctx["seen"]["release:" + rid] = gone[-SEEN_MAX:] + there
    return [(cand, deps, entry["at"]) for cand, deps, entry in out if deps is not None]


def _aged(ctx, since):
    return ctx["now"] - since >= ctx["min_age"]


def _release_step(ctx, doc, rid):
    """Take the newest release of `rid` its source lists now that is ready and old enough, with its images."""
    source, _gh, own = RELEASES[rid]
    repo = ctx["releases"][rid]
    listed = [(cand, _dependents(ctx, doc, cand)) for cand in source(ctx["get"], repo, doc)]
    ready = [(cand, deps) for cand, deps, at in _sight_all(ctx, rid, listed) if own or _aged(ctx, at)]
    if not ready:
        return
    cand, deps = max(ready, key=lambda cd: key(cd[0].version))
    groups = {"image:" + path: {"tag": tag, "v": got} for path, tag, got in deps}
    groups["release:" + rid] = {"v": cand.version, "repo": repo, "sets": [[list(p), v] for p, v in cand.sets]}
    _take(ctx, doc, list(cand.sets) + [(tuple(path.split("/")), got) for path, _tag_, got in deps], groups)


def _entry(ctx, seen, value):
    """The entry of digest `value` in `seen`, added at its end (first seen now) when new."""
    entry = next((e for e in seen if e["v"] == value), None)
    if entry is None:
        entry = {"v": value, "at": ctx["now"]}
        seen.append(entry)
    return entry


def _held_since(ctx, seen, head):
    """When `head` last became the tag's digest; the entries of `seen` carry it as "since", on that one alone."""
    marked = any("since" in e for e in seen)
    if "since" not in head:
        # A list kept before "since" was: its last digest was the tag's from when it was first seen.
        head["since"] = head["at"] if not marked and head is seen[-1] else ctx["now"]
    for entry in seen:
        if entry is not head:
            entry.pop("since", None)
    return head["since"]


def _trim(seen, keep):
    """Drop the oldest entries of `seen` past SEEN_MAX, never one of the digests `keep`."""
    for entry in [e for e in seen if e["v"] not in keep][:max(0, len(seen) - SEEN_MAX)]:
        seen.remove(entry)


def _image_step(ctx, doc, path):
    """Take the digest image `path`'s tag has now when it is newer than the one in use and has been the tag's long enough."""
    pin, tag = tuple(path.split("/")), render(ctx["images"][path], doc)
    cur = get_path(doc, pin)
    head = image_digest(ctx["get"], cur.split("@", 1)[0], tag, ctx["tokens"])
    if head is None:
        raise Refused("%s:%s is not in its registry" % (cur.split("@", 1)[0], tag))
    track = "image:%s:%s" % (path, tag)
    seen = ctx["seen"].setdefault(track, [])
    mine = _entry(ctx, seen, cur)
    since = _held_since(ctx, seen, _entry(ctx, seen, head))
    order = [e["v"] for e in seen]
    _trim(seen, (cur, head, get_path(ctx["catalog"], pin)))
    for old in [t for t in ctx["seen"] if t.startswith("image:%s:" % path) and t != track]:
        del ctx["seen"][old]                    # the tag of a version no longer in use
    if order.index(head) > order.index(mine["v"]) and _aged(ctx, since):
        _take(ctx, doc, [(pin, head)], {"image:" + path: {"tag": tag, "v": head}})


def resolve(doc, upstream, get, now=None, min_age_days=7, seen=None, taken=None, check=None):  # noqa: PLR0913
    """([(path, value)], [(track, why)]): the pins to lay over `doc` ({"addons", "sites"}, the catalog's), and what failed.

    `upstream` is the catalog's checked `upstream` section; `seen` ({track: [entries]}) is the resolver's
    memory of what it saw and when, and `taken` ({track: group}) what earlier passes took, both updated in place
    (new when None). Release tracks run first, so an image whose tag names a version follows the version
    taken. A track that fails is named in the second list and leaves its pins as they are in use; nothing here
    raises for one. `check` (a document -> why it is refused, falsy when it passes) is asked before each move.
    """
    seen, taken = {} if seen is None else seen, {} if taken is None else taken
    cand, kept = in_use(doc, upstream, seen, taken)
    taken.clear()
    taken.update(kept)
    releases, images = _within(upstream, doc)
    ctx = {"get": get, "now": time.time() if now is None else now, "min_age": max(0, int(min_age_days)) * DAY,
           "seen": seen, "taken": taken, "tokens": {}, "catalog": doc, "releases": releases, "images": images,
           "check": check or (lambda _doc: None)}
    refused = []
    steps = [("release:" + rid, _release_step, rid) for rid in sorted(releases)]
    steps += [("image:" + path, _image_step, path) for path in sorted(images)]
    for track, step, name in steps:
        try:
            step(ctx, cand, name)
        except _ERRORS as exc:
            refused.append((track, str(exc)[:300] or type(exc).__name__))
    return group_sets(taken), refused
