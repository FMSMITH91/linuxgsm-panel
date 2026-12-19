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
    one without (SMF's tag archives) is refused, and that app stays on the signed catalog. A release is
    taken only after it has been out the minimum release age (its publisher's date where it gives one, else
    the time this resolver first saw it); an image digest after it has been the tag's digest that long. A
    found release is never older than the pin it replaces: versions are compared, and a digest is taken only
    when it was first seen after the one in use.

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
# How many of a release source's newest releases are looked at, and how many seen values a track keeps.
NEWEST = 3
SEEN_MAX = 8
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


def drupal(get):
    """Drupal 11: the newest release on a supported 11.x branch that Drupal's security advisories cover."""
    text = _text(get, DRUPAL_HISTORY)
    branches = [b.strip() for b in _tag(text, "supported_branches").split(",")]
    found = [r for r in (_drupal_release(b, branches) for b in re.findall(r"<release>(.*?)</release>", text, re.S))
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
    return Release(v, url, {"sha256": sha}, note, _epoch(rel.get("published_at")))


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
            out.append(Candidate(v, sets, _epoch(rel.get("published_at")), rel.get("html_url")))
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
                                 _epoch(rel.get("published_at")), rel.get("html_url")))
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
def render(tag, doc):
    """`tag` with each {path} replaced by that version in `doc`."""
    return _PLACE.sub(lambda m: str(get_path(doc, tuple(m.group(1).split("/")))), tag)


def _applied(doc, sets):
    out = json.loads(json.dumps(doc))
    for path, value in sets:
        set_path(out, path, value)
    return out


def _dependents(ctx, doc, cand):
    """The image pins `cand` brings with it ([(path, image@digest)]), or None while one of their tags is not out yet.

    An image whose tag names a version `cand` moves (Caddy's builder, WordPress's images) is the one of that
    release: it comes with it, at the release's age.
    """
    moved = {"/".join(map(str, p)) for p, _v in cand.sets}
    after = _applied(doc, cand.sets)
    out = []
    for path, tag in sorted(ctx["upstream"]["images"].items()):
        if not set(_PLACE.findall(tag)) & moved:
            continue
        pin = tuple(path.split("/"))
        got = image_digest(ctx["get"], get_path(doc, pin).split("@", 1)[0], render(tag, after), ctx["tokens"])
        if got is None:
            return None
        out.append((pin, got))
    return out


def _seen_list(ctx, track):
    return ctx["seen"].setdefault(track, [])


def _remember(ctx, track, value, at, sets=None):
    """The seen entry of `value` on `track`, added (first seen now, or at its publisher's date) when new."""
    seen = _seen_list(ctx, track)
    for entry in seen:
        if entry["v"] == value:
            return entry
    entry = {"v": value, "at": min(at, ctx["now"]) if at is not None else ctx["now"]}
    if sets is not None:
        entry["sets"] = [[list(p), v] for p, v in sets]
    seen.append(entry)
    del seen[:-SEEN_MAX]
    return entry


def _aged(ctx, entry, own=False):
    return own or ctx["now"] - entry["at"] >= ctx["min_age"]


def _release_step(ctx, doc, rid, repo):
    """The sets of the newest release of `rid` that is ready and old enough, or []."""
    source, _gh, own = RELEASES[rid]
    for cand in source(ctx["get"], repo, doc):
        deps = _dependents(ctx, doc, cand)
        if deps is not None:
            _remember(ctx, "release:" + rid, cand.version, cand.at, list(cand.sets) + deps)
    current = get_path(doc, version_path(rid))
    ready = [e for e in _seen_list(ctx, "release:" + rid)
             if key(e["v"]) > key(current) and _aged(ctx, e, own) and "sets" in e]
    if not ready:
        return []
    best = max(ready, key=lambda e: key(e["v"]))
    return [(tuple(p), v) for p, v in best["sets"]]


# The version each release track moves (a web app's: its recipe's).
_VERSION_OF = {"b3": ("addons", "b3", "tag"), "caddy": ("sites", "caddy", "version"),
               "caddy_cache": ("sites", "caddy_cache", "version"), "cloudflared": ("sites", "tunnel", "cloudflare", "version"),
               "iw4madmin": ("addons", "iw4madmin", "tag"), "npm": ("sites", "runtimes", "node", "npm"),
               "wpcli": ("sites", "wpcli", "version"), "wordpress": ("sites", "wordpress", "version")}


def version_path(rid):
    """The path of the version release track `rid` moves."""
    return _VERSION_OF.get(rid, ("sites", "recipes", rid, "version"))


def _image_step(ctx, doc, path, tag):
    """[(path, image@digest)] when the tag's digest has moved and the newer one is old enough, else []."""
    pin = tuple(path.split("/"))
    cur = get_path(doc, pin)
    rendered = render(tag, doc)
    head = image_digest(ctx["get"], cur.split("@", 1)[0], rendered, ctx["tokens"])
    if head is None:
        raise Refused("%s:%s is not in its registry" % (cur.split("@", 1)[0], rendered))
    track = "image:%s:%s" % (path, rendered)
    _remember(ctx, track, cur, None)
    _remember(ctx, track, head, None)
    seen = _seen_list(ctx, track)
    at = [e["v"] for e in seen].index(cur)
    later = [e for e in seen[at + 1:] if _aged(ctx, e)]
    return [(pin, later[-1]["v"])] if later else []


_ERRORS = (Refused, OSError, ValueError, KeyError, TypeError, IndexError, AttributeError)


def resolve(doc, upstream, get, now=None, min_age_days=7, seen=None):
    """([(path, value)], [(track, why)]): the newer pins `doc` ({"addons", "sites"}) takes from upstream, and what failed.

    `upstream` is the catalog's checked `upstream` section; `seen` ({track: [entries]}) is the resolver's
    memory of what it saw and when, updated in place (a new dict when None). Release tracks run first, so an
    image whose tag names a version follows the version taken. A track that fails is named in the second
    list and leaves its pins as they are; nothing here raises for one.
    """
    ctx = {"get": get, "now": time.time() if now is None else now, "min_age": max(0, int(min_age_days)) * DAY,
           "seen": {} if seen is None else seen, "tokens": {}, "upstream": upstream}
    cand = json.loads(json.dumps(doc))
    sets, refused = [], []
    steps = [("release:" + rid, lambda r=rid, repo=repo: _release_step(ctx, cand, r, repo))
             for rid, repo in sorted(upstream["releases"].items()) if rid in RELEASES]
    steps += [("image:" + path, lambda p=path, t=tag: _image_step(ctx, cand, p, t))
              for path, tag in sorted(upstream["images"].items())]
    for track, step in steps:
        try:
            got = step()
        except _ERRORS as exc:
            refused.append((track, str(exc)[:300] or type(exc).__name__))
            continue
        for path, value in got:
            set_path(cand, path, value)
        sets += got
    return sets, refused
