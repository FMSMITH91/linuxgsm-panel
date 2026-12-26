#!/usr/bin/env python3
"""Check that every upstream track in the add-on catalog still resolves, and each newer web-app archive checks out.

Panels follow third-party releases themselves (panel/services/upstream_versions.py): the catalog's `upstream`
section names what each pin follows, and panel/services/upstream_sources.py (loaded here by path, the panels'
own code) finds and checks a newer release. Nothing here writes to the repository, opens an issue or a pull
request: a new upstream release needs no change here.

    site_app_versions.py check             resolve every track (no release age), and download each web app's
                                           newer archive to check its size, its publisher's checksums and the
                                           folder its recipe unpacks; print what panels would take and every
                                           refusal; exit 1 when a track is refused (a release source that moved
                                           or broke, so panels stop following it until it is fixed)
    site_app_versions.py apply CATALOG     write what `check` resolves into CATALOG, a path inside the folder it
                                           runs in (the workspace copy the daily image scan scans); exit 0

Run daily by .github/workflows/site-app-versions.yml (check) and .github/workflows/addon-images.yml (apply).
The hosts reached are upstream_sources.HOSTS, https only, each redirect only to another of them (OWASP
SSRF Prevention Cheat Sheet, Case 1); no XML parser is used (OWASP XXE Prevention Cheat Sheet).
"""
import hashlib
import importlib.util
import io
import json
import os
import subprocess  # nosec B404 - curl, with a fixed argument list (upstream_sources.fetch)
import sys
import tarfile
import urllib.parse
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CATALOG = os.path.join(ROOT, "panel", "addon_images", "catalog.json")
_SPEC = importlib.util.spec_from_file_location(
    "upstream_sources_for_ci", os.path.join(ROOT, "panel", "services", "upstream_sources.py"))
SRC = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(SRC)
Refused = SRC.Refused


def fetch(url, limit=SRC.META_MAX, headers=None, method="GET"):
    """upstream_sources.fetch with the standard subprocess runner (the panel passes its own)."""
    return SRC.fetch(url, limit, _api_headers(url, headers), method, run=subprocess.run)


def _api_headers(url, headers):
    """`headers`, with the job's read-only token when `url` is on api.github.com and GITHUB_TOKEN is set.

    GitHub allows 60 unsigned API requests an hour per address, and hosted runners share addresses, so unsigned
    checks were refused (403) on some days. No other host is sent the token: it is added for this host alone,
    curl reads it from a file, and SRC.fetch drops it when a redirect leaves the host (OWASP CI/CD Security
    Cheat Sheet, "Secrets Management" and "Least Privilege").
    """
    token = os.environ.get("GITHUB_TOKEN", "")
    if not token or urllib.parse.urlsplit(url).hostname != "api.github.com":
        return headers
    return {**(headers or {}), "Authorization": "Bearer " + token}


ARCHIVE_MAX = 96 * 1024 * 1024
MEMBERS_MAX = 100000
APPS = tuple(app for app, _name, _f in SRC.FINDERS)


# ── checking an archive ─────────────────────────────────────────────────────────────────────────
def _names(body, url):
    """The member names of the zip or tar.gz archive `body` (nothing is unpacked)."""
    if url.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(body)) as zf:
            names = zf.namelist()
    else:
        names = []
        with tarfile.open(fileobj=io.BytesIO(body), mode="r:gz") as tf:
            for member in tf:
                names.append(member.name)
                if len(names) > MEMBERS_MAX:
                    break
    if len(names) > MEMBERS_MAX:
        raise Refused("too many files in %s" % url[:120])
    return names


def verified(get, url, sha256, strip):
    """`url`'s archive once it matches the publisher's `sha256` and holds the folder `strip` its recipe unpacks."""
    body = get(url, ARCHIVE_MAX)[0]
    if body is None:
        raise Refused("not found: %s" % url[:120])
    if hashlib.sha256(body).hexdigest() != sha256:
        raise Refused("%s does not match its publisher's SHA-256" % url)
    try:
        names = _names(body, url)
    except (zipfile.BadZipFile, tarfile.TarError, EOFError, OSError) as exc:
        raise Refused("%s is not a readable archive (%s)" % (url, exc)) from None
    if not any(n.startswith(strip + "/") for n in names):
        raise Refused("%s has no %s/ folder for the recipe to unpack" % (url, strip))
    return body


# ── the commands ────────────────────────────────────────────────────────────────────────────────
def _site_problems(sites):
    """The panel's own check of a `sites` section (panel/services/websites_catalog.py, loaded by path)."""
    spec = importlib.util.spec_from_file_location(
        "websites_catalog_for_site_app_versions", os.path.join(ROOT, "panel", "services", "websites_catalog.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.sites_problems(sites)


def _archive_refusals(doc, sets, get):
    """[(track, why)] for each web app whose newer archive in `sets` does not check out."""
    out = []
    for app in APPS:
        base = ("sites", "recipes", app)
        new = {p[-1]: v for p, v in sets if tuple(p[:3]) == base and len(p) == 4}
        if "url" not in new:
            continue
        old = doc["sites"]["recipes"][app]
        _i, strip = SRC.strip_for(old, new["version"])
        try:
            verified(get, new["url"], new["sha256"], strip)
        except (Refused, OSError, ValueError) as exc:
            out.append(("release:" + app, str(exc)[:300]))
    return out


def plan(doc, get):
    """([(path, value)], [(track, why)]): what panels would take from upstream today (no release age), and the refusals."""
    sets, refused = SRC.resolve({"addons": doc["addons"], "sites": doc["sites"]}, doc["upstream"], get, min_age_days=0)
    refused += _archive_refusals(doc, sets, get)
    bad = [t for t, _w in refused]
    sets = [(p, v) for p, v in sets if "release:" + str(p[2]) not in bad or p[:2] != ("sites", "recipes")]
    after = _applied(doc, sets)
    problems = _site_problems(after["sites"])
    if problems:
        refused.append(("catalog", "the resolved catalog fails the panel's check: %s" % problems[:3]))
    return sets, refused


def _applied(doc, sets):
    out = json.loads(json.dumps(doc))
    for path, value in sets:
        SRC.set_path(out, tuple(path), value)
    return out


def main(argv, get=fetch, catalog=CATALOG):
    """Run `check` or `apply CATALOG`; the exit status."""
    if not (argv[1:] == ["check"] or (len(argv) == 3 and argv[1] == "apply")):
        sys.stderr.write(__doc__)
        return 2
    try:
        target = inside(argv[2]) if argv[1] == "apply" else None
    except Refused as e:
        sys.stderr.write("site_app_versions: %s\n" % e)
        return 2
    with open(target or catalog, encoding="utf-8") as fh:
        doc = json.load(fh)
    problems = SRC.upstream_problems(doc.get("upstream"), doc)
    if problems:
        sys.stderr.write("site_app_versions: the catalog's upstream section is refused: %s\n" % problems[:3])
        return 1
    sets, refused = plan(doc, get)
    _say(sets, refused)
    if target:
        with open(target, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(_applied(doc, sets), indent=2, sort_keys=True) + "\n")
        return 0
    return 1 if refused else 0


def _say(sets, refused):
    """One line per pin found and per refused track, on stdout."""
    for path, value in sets:
        sys.stdout.write("%s: %s\n" % ("/".join(map(str, path)), json.dumps(value, sort_keys=True)))
    for track, why in refused:
        sys.stdout.write("%s: refused: %s\n" % (track, why))


def inside(path):
    """`path` resolved (links and `..` followed) when it is inside the folder the script runs in; Refused when not.

    OWASP Path Traversal Prevention Cheat Sheet, "Validate the Resolved Path": resolve it, compare its
    components with the base's, then use the path checked.
    """
    resolved, base = os.path.realpath(path), os.path.realpath(os.getcwd())
    if resolved == base or os.path.commonpath([resolved, base]) != base:
        raise Refused("%s is outside the folder site_app_versions.py runs in (%s)" % (path, base))
    return resolved


if __name__ == "__main__":
    sys.exit(main(sys.argv))
