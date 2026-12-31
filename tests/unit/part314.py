"""Part 314 of the unit suite: the web apps' new releases reach panels from their publishers, checked daily in CI.

1. The catalog's site recipes and images are whole: each download recipe has a version, an https url on the
   allowed hosts that names it and a 64-hex sha256, WordPress's recipe has the version of its image, and every
   image in `sites` is pinned by digest.
2. .github/scripts/site_app_versions.py (the panels' own resolver, panel/services/upstream_sources.py, loaded by
   path) against stand-in publishers: `check` prints each newer release whose publisher's checksum matches and
   whose archive holds the recipe's folder, writes nothing, and fails on a mismatched checksum, a missing folder
   or a source that stops answering; a release on another branch or not newer is not taken; SMF (no published
   checksum) is not followed; `apply` writes the resolved catalog only inside the folder it runs in; the fetch
   follows a redirect only to an allowed host.
3. .github/workflows/site-app-versions.yml: daily, a read-only token, blocked egress to exactly the resolver's
   hosts, and no branch, issue or pull request; the image scan's daily run scans what panels resolve, as a
   warning.

HOW IT RUNS. Pure functions over copies of the catalog in this part's scratch directory; the resolver's own
`fetch` runs a stand-in curl (a Python script first on PATH) with name lookups stubbed. No network, no git,
nothing outside the scratch directory.
"""
import copy as _copy314
import hashlib as _hash314
import importlib.util as _ilu314
import io as _io314
import json as _json314
import os
import re as _re314
import shutil as _sh314
import subprocess as _sp314  # nosec B404 - the stand-in curl this part writes
import sys as _sys314
import tarfile as _tar314
import tempfile as _tf314
import zipfile as _zip314

from unit.part01 import _root, eq
from unit.part29 import _code29, _job29, _name29, _steps29, _wf29
from unit.part223 import _egress223
from panel.services import websites_catalog as _wc314

_TMP314 = _tf314.mkdtemp(prefix="p314-")
_CATALOG314 = os.path.join(_root, "panel", "addon_images", "catalog.json")
with open(_CATALOG314, encoding="utf-8") as _fh314:
    _TEXT314 = _fh314.read()
_SPEC314 = _ilu314.spec_from_file_location("site_app_versions_p314",
                                           os.path.join(_root, ".github", "scripts", "site_app_versions.py"))
_SAV314 = _ilu314.module_from_spec(_SPEC314)
_SPEC314.loader.exec_module(_SAV314)
_SRC314 = _SAV314.SRC
_PIN314 = _re314.compile(r"[a-z0-9][a-z0-9._-]*(?:/[a-z0-9][a-z0-9._-]*)+@sha256:[0-9a-f]{64}")


def _walk314(node, path=()):
    """(path, value) of every string in a JSON tree."""
    if isinstance(node, dict):
        for k, v in node.items():
            yield from _walk314(v, path + (k,))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from _walk314(v, path + (i,))
    elif isinstance(node, str):
        yield path, node



# ── 1. the catalog's recipes and images are whole ───────────────────────────────────────────────
def _wordpress_bad314(name, r, sites):
    """The WordPress recipe's problems: its code is its image's, so it carries that image's version and no download."""
    if r.get("version") != sites["wordpress"]["version"] or "url" in r or "sha256" in r:
        return ["%s: WordPress's code is its image's: the recipe's version is sites.wordpress's" % name]
    return []


def _download_bad314(name, r):
    """A download recipe's version, https url on an allowed host that names it, and sha256."""
    url, version = str(r.get("url") or ""), str(r.get("version"))
    host = url[len("https://"):].split("/")[0] if url.startswith("https://") else ""
    named = version in url.replace(version.replace(".", ""), version)
    bad = []
    if not any(s.get("type") == "download-verify-unpack" for s in r.get("steps", [])):
        bad.append("%s: a download step and a version" % name)
    elif host not in _wc314.ALLOWED_HOSTS or not named:
        bad.append("%s: an https url on an allowed host that names its version" % name)
    if not _re314.fullmatch(r"[0-9a-f]{64}", str(r.get("sha256"))):
        bad.append("%s: a 64-hex sha256" % name)
    return bad


def _shape_bad314(sites):
    """What a catalog's sites section lacks for a new install to use its newest releases and images."""
    bad = []
    for name, r in sorted(sites["recipes"].items()):
        good_version = _re314.fullmatch(r"[0-9]+(?:\.[0-9]+){1,3}", str(r.get("version"))) is not None
        bad += ([] if good_version else ["%s: a download step and a version" % name]) + (
            _wordpress_bad314(name, r, sites) if r.get("kind") == "wordpress" else _download_bad314(name, r))
    images = {k: v for k, v in sites.items() if k not in ("recipes", "origin_pull", "presets")}
    bad += ["%s: not pinned by digest" % ".".join(map(str, path)) for path, value in _walk314(images)
            if path[-1] in ("image", "base", "builder", "certs") and not _PIN314.fullmatch(value)]
    return bad


def _s314_shape():
    eq("catalog: every site recipe that downloads has a version, an https url on the allowed hosts naming it and a "
       "64-hex sha256; WordPress's recipe has its image's version; every site image is pinned by digest",
       _shape_bad314(_json314.loads(_TEXT314)["sites"]), [])
    s = _copy314.deepcopy(_json314.loads(_TEXT314)["sites"])
    s["recipes"]["phpbb"]["url"] = s["recipes"]["phpbb"]["url"].replace("https://", "http://")
    del s["recipes"]["smf"]["sha256"]
    s["recipes"]["mybb"]["url"] = "https://example.org/mybb_1841.zip"
    s["recipes"]["drupal"]["url"] = s["recipes"]["drupal"]["url"].replace(s["recipes"]["drupal"]["version"], "11.0.0")
    s["static"]["image"] = "docker.io/nginx/nginx-unprivileged:1.30-alpine-slim"
    s["recipes"]["wordpress"]["version"] = "1.0"
    eq("catalog: (control) an http url, a missing sha256, a host off the list, a url naming another version, an image "
       "by tag and a WordPress recipe off its image's version are each named",
       _shape_bad314(s),
       ["drupal: an https url on an allowed host that names its version",
        "mybb: an https url on an allowed host that names its version",
        "phpbb: an https url on an allowed host that names its version", "smf: a 64-hex sha256",
        "wordpress: WordPress's code is its image's: the recipe's version is sites.wordpress's",
        "static.image: not pinned by digest"])


# ── 2. the script, against stand-in upstreams ───────────────────────────────────────────────────
def _zipped314(files):
    buf = _io314.BytesIO()
    with _zip314.ZipFile(buf, "w") as zf:
        for name in files:
            zf.writestr(name, "x")
    return buf.getvalue()


def _tarred314(files):
    buf = _io314.BytesIO()
    with _tar314.open(fileobj=buf, mode="w:gz") as tf:
        for name in files:
            info = _tar314.TarInfo(name)
            info.size = 1
            tf.addfile(info, _io314.BytesIO(b"x"))
    return buf.getvalue()


def _sha314(data):
    return _hash314.sha256(data).hexdigest()


def _upstream314(**over):
    """{url: body or (body, headers)}: one newer release of every app, and WordPress's image on every PHP series.

    Each release carries its publisher's checksum; `over` replaces entries (None: the url answers 404).
    """
    phpbb, drupal = _zipped314(["phpBB3/index.php"]), _tarred314(["drupal-11.4.15/index.php"])
    mybb, smf = _zipped314(["Upload/index.php", "Documentation/readme.html"]), _tarred314(["SMF-2.1.9/index.php"])
    d_url = "https://ftp.drupal.org/files/projects/drupal-11.4.15.tar.gz"
    rel = ("<release><name>drupal {v}</name><version>{v}</version><status>published</status><release_link>"
           "https://classic.drupal.org/project/drupal/releases/{v}</release_link><files><file><url>"
           "https://ftp.drupal.org/files/projects/drupal-{v}.tar.gz</url><archive_type>tar.gz</archive_type>"
           "<md5>{md5}</md5><size>{size}</size></file></files><terms><term><name>Release type</name><value>{t}</value>"
           "</term></terms><security covered=\"1\">Covered</security></release>")
    history = ("<project><supported_branches>10.6.,11.4.,11.5.,12.0.</supported_branches><releases>"
               + rel.format(v="12.0.1", md5="0" * 32, size=1, t="Bug fixes")
               + rel.format(v="11.5.0-beta1", md5="0" * 32, size=1, t="New features")
               + rel.format(v="11.4.15", md5=_hash314.md5(drupal, usedforsecurity=False).hexdigest(), size=len(drupal),
                            t="Security update")
               + rel.format(v="11.4.14", md5="0" * 32, size=1, t="Insecure") + "</releases></project>")
    page = ('<a href="%s" class="download">Download tar.gz</a><div class="views-field-field-release-file-sha256">'
            '<span class="views-label views-label-field-release-file-sha256">SHA-256: </span><span class="field-'
            'content hash">%s</span></div>' % (d_url, _sha314(drupal)))
    gh_asset = {"name": "mybb_1842.zip", "digest": "sha256:" + _sha314(mybb),
                "browser_download_url": "https://github.com/mybb/mybb/releases/download/mybb_1842/mybb_1842.zip"}
    wp = {"https://registry-1.docker.io/v2/library/wordpress/manifests/7.1.6-php%s-apache" % s:
          (b"", {"docker-content-digest": "sha256:" + _sha314(s.encode())}) for s in ("8.3", "8.4", "8.5")}
    up = {"https://version.phpbb.com/phpbb/versions.json": _json314.dumps({"stable": {"3.3": {
              "current": "3.3.20", "announcement": "https://www.phpbb.com/community/viewtopic.php?t=1"}}}).encode(),
          "https://download.phpbb.com/pub/release/3.3/3.3.20/phpBB-3.3.20.zip": phpbb,
          "https://download.phpbb.com/pub/release/3.3/3.3.20/phpBB-3.3.20.zip.sha256":
              ("%s  phpBB-3.3.20.zip\n" % _sha314(phpbb)).encode(),
          _SRC314.DRUPAL_HISTORY: history.encode(), d_url: drupal,
          "https://classic.drupal.org/project/drupal/releases/11.4.15": page.encode(),
          "https://mybb.com/version_check.php": b"<mybb><latest_version>1.8.42</latest_version>"
                                                b"<version_code>1842</version_code></mybb>",
          "https://api.github.com/repos/mybb/mybb/releases/tags/mybb_1842": _json314.dumps({
              "draft": False, "prerelease": False, "assets": [gh_asset],
              "html_url": "https://github.com/mybb/mybb/releases/tag/mybb_1842"}).encode(),
          gh_asset["browser_download_url"]: mybb,
          "https://api.github.com/repos/SimpleMachines/SMF/releases?per_page=50": _json314.dumps([
              {"tag_name": "v3.0.0", "prerelease": True}, {"tag_name": "v2.1.9"}, {"tag_name": "v2.1.8"}]).encode(),
          "https://github.com/SimpleMachines/SMF/archive/refs/tags/v2.1.9.tar.gz": smf,
          _SRC314.WP_CHECK: _json314.dumps({"offers": [{"response": "upgrade", "current": "7.1.6"}]}).encode(),
          "https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/wordpress:pull": _json314.dumps({"token": "t" * 40}).encode()}
    up.update(wp)
    up.update(over)
    return up


def _getter314(up):
    """A stand-in for the script's fetch over `up`: an unknown url is an error, None answers 404."""
    def get(url, limit=_SRC314.META_MAX, _headers=None, method="GET"):
        _SRC314.allowed(url)
        if url not in up:
            raise OSError("no stand-in for %s" % url)
        got = up[url]
        if got is None:
            return None, {}
        body, hdrs = got if isinstance(got, tuple) else (got, {})
        if len(body) > limit and method != "HEAD":
            raise _SRC314.Refused("larger than expected")
        return body, hdrs
    return get


def _apps_text314():
    """The catalog with only the web apps' tracks (and WordPress's images): the stand-ins answer for those alone."""
    doc = _json314.loads(_TEXT314)
    doc["upstream"] = {"images": {k: v for k, v in doc["upstream"]["images"].items() if k.startswith("sites/wordpress/")},
                       "releases": {k: k for k in ("drupal", "mybb", "phpbb", "wordpress")}}
    return _json314.dumps(doc, indent=2, sort_keys=True) + "\n"


_APPS314 = _apps_text314()


def _run314(argv_tail, up, catalog_text=None):
    """(exit status, stdout, the catalog after, the written file's text or None) of main() over a scratch catalog.

    main() runs in the scratch folder (CI runs it in the workspace); OUT in `argv_tail` is a file there.
    """
    d = _tf314.mkdtemp(prefix="run-", dir=_TMP314)
    path, written = os.path.join(d, "catalog.json"), os.path.join(d, "resolved.json")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(catalog_text or _APPS314)
    if "OUT" in argv_tail:
        with open(written, "w", encoding="utf-8") as fh:
            fh.write(catalog_text or _APPS314)
    argv = ["site_app_versions.py"] + [written if a == "OUT" else a for a in argv_tail]
    out, saved, cwd = _io314.StringIO(), (_sys314.stdout, _sys314.stderr), os.getcwd()
    _sys314.stdout, _sys314.stderr = out, _io314.StringIO()
    try:
        os.chdir(d)
        rc = _SAV314.main(argv, get=_getter314(up), catalog=path)
    finally:
        os.chdir(cwd)
        _sys314.stdout, _sys314.stderr = saved
    with open(path, encoding="utf-8") as fh:
        after = fh.read()
    text = open(written, encoding="utf-8").read() if "OUT" in argv_tail else None
    return rc, out.getvalue(), after, text


def _found314(out):
    """{path: value} of `check`'s found pins, and [the refused tracks]."""
    found, refused = {}, []
    for ln in out.splitlines():
        name, _sep, rest = ln.partition(": ")
        if rest.startswith("refused: "):
            refused.append(name)
        else:
            found[name] = _json314.loads(rest)
    return found, sorted(refused)


def _s314_check():
    rc, out, after, _t = _run314(["check"], _upstream314())
    found, refused = _found314(out)
    eq("site app versions (check): every app's newer stable release whose publisher's checksum matches and whose archive "
       "holds the recipe's folder is found (version, url, sha256, and the strip folder that names the version: "
       "Drupal's), WordPress's version with its image on each PHP series; SMF, with no published checksum, is not "
       "followed; the catalog is not written and the run passes",
       (rc, refused, sorted(found), [found.get("sites/recipes/%s/version" % a) for a in ("drupal", "mybb", "phpbb")],
        found.get("sites/recipes/drupal/steps/1/strip"), after == _APPS314),
       (0, [], sorted(["sites/recipes/%s/%s" % (a, k) for a in ("drupal", "mybb", "phpbb") for k in ("version", "url", "sha256")]
                      + ["sites/recipes/drupal/steps/1/strip", "sites/recipes/phpbb/steps/1/strip",
                         "sites/recipes/mybb/steps/1/strip", "sites/recipes/wordpress/version", "sites/wordpress/version"]
                      + ["sites/wordpress/php/%s/image" % v for v in ("8.3", "8.4", "8.5")]),
        ["11.4.15", "1.8.42", "3.3.20"], "drupal-11.4.15", True))
    doc = _json314.loads(_APPS314)
    doc["upstream"]["releases"]["smf"] = "smf"
    rc2, out2, _a2, _t2 = _run314(["check"], _upstream314(), _json314.dumps(doc, indent=2, sort_keys=True) + "\n")
    eq("site app versions (check): a track for SMF, whose archive has no published checksum, is refused by name and "
       "fails the run (panels do not follow it)",
       (rc2, _found314(out2)[1], "publishes no checksum" in out2), (1, ["release:smf"], True))


def _s314_apply():
    asked = []
    up = _upstream314()

    def get(url, *a, **k):
        asked.append(url)
        return _getter314(up)(url, *a, **k)
    d = _tf314.mkdtemp(prefix="run-", dir=_TMP314)
    path, cwd, saved = os.path.join(d, "catalog.json"), os.getcwd(), _sys314.stderr
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(_APPS314)
    try:
        os.chdir(d)
        _sys314.stderr = _io314.StringIO()
        outside = [_SAV314.main(["site_app_versions.py", "apply", n], get=get, catalog=path)
                   for n in (os.path.join(_TMP314, "outside.json"), "../climbed.json")]
    finally:
        _sys314.stderr = saved
        os.chdir(cwd)
    rc, _out, _after, written = _run314(["apply", "OUT"], up)
    new = _json314.loads(written)
    eq("site app versions (apply): a target outside the folder the script runs in is refused before anything is "
       "fetched; one inside gets the resolved catalog, which the panel's own check accepts (control)",
       (outside, asked, rc, new["sites"]["recipes"]["phpbb"]["version"], _wc314.sites_problems(new["sites"])),
       ([2, 2], [], 0, "3.3.20", []))


def _s314_refuses():
    up = _upstream314()
    tampered = _upstream314(**{
        "https://download.phpbb.com/pub/release/3.3/3.3.20/phpBB-3.3.20.zip.sha256": ("%s  phpBB-3.3.20.zip\n" % ("0" * 64)).encode(),
        "https://classic.drupal.org/project/drupal/releases/11.4.15":
            up["https://classic.drupal.org/project/drupal/releases/11.4.15"].replace(
                _sha314(up["https://ftp.drupal.org/files/projects/drupal-11.4.15.tar.gz"]).encode(), b"1" * 64),
        "https://github.com/mybb/mybb/releases/download/mybb_1842/mybb_1842.zip": _zipped314(["Other/index.php"])})
    rc, out, after, _t = _run314(["check"], tampered)
    eq("site app versions (check): an archive that does not match its publisher's SHA-256 (phpBB's .sha256 file, "
       "Drupal's release page) or lacks the recipe's folder (MyBB) is refused by name and fails the run; nothing is "
       "written",
       (rc, _found314(out)[1], after == _APPS314), (1, ["release:drupal", "release:mybb", "release:phpbb"], True))
    older = _upstream314(**{
        "https://version.phpbb.com/phpbb/versions.json": _json314.dumps({"stable": {"3.3": {"current": "4.0.0"}}}).encode(),
        "https://mybb.com/version_check.php": b"<mybb><latest_version>1.8.41</latest_version>"
                                              b"<version_code>1841</version_code></mybb>",
        "https://api.github.com/repos/mybb/mybb/releases/tags/mybb_1841": _json314.dumps({"assets": [{
            "name": "mybb_1841.zip", "digest": "sha256:" + "4" * 64,
            "browser_download_url": "https://github.com/mybb/mybb/releases/download/mybb_1841/mybb_1841.zip"}]}).encode(),
        _SRC314.DRUPAL_HISTORY: None,
        "https://registry-1.docker.io/v2/library/wordpress/manifests/7.1.6-php8.5-apache": None})
    wp = _json314.loads(_TEXT314)["sites"]["wordpress"]
    older.update({"https://registry-1.docker.io/v2/library/wordpress/manifests/%s-php%s-apache" % (wp["version"], s):
                  (b"", {"docker-content-digest": e["image"].split("@")[1]}) for s, e in wp["php"].items()})
    rc2, out2, _a2, _t2 = _run314(["check"], older)
    found, refused = _found314(out2)
    eq("site app versions (check): a release on another branch (phpBB 4) and a source that stops answering (Drupal's "
       "history) are refused by name; one not newer (MyBB's same) is not taken; WordPress waits while its image for "
       "one PHP series is not out",
       (rc2, refused, sorted(found)), (1, ["release:drupal", "release:phpbb"], []))


_FAKE_CURL314 = r'''
import json, os, sys
here = os.path.dirname(os.path.abspath(__file__))
args = sys.argv[1:]
url = args[args.index("--") + 1]
hin = args[args.index("--header") + 1][1:]
with open(os.path.join(here, "log.jsonl"), "a") as fh:
    fh.write(json.dumps([url, open(hin).read()]) + "\n")
status, headers, body = json.load(open(os.path.join(here, "responses.json"))).get(url, [404, {}, ""])
with open(args[args.index("--dump-header") + 1], "w") as fh:
    fh.write("HTTP/2 %d\r\n" % status + "".join("%s: %s\r\n" % kv for kv in headers.items()) + "\r\n")
with open(args[args.index("--output") + 1], "w") as fh:
    fh.write(body)
sys.stdout.write(str(status))
'''


def _curl_run314(responses, url, headers=None, limit=_SRC314.META_MAX):
    """(result or the refusal's text, [(url, request headers)] the stand-in curl saw) of the script's fetch."""
    d = _tf314.mkdtemp(prefix="curl-", dir=_TMP314)
    with open(os.path.join(d, "curl"), "w", encoding="utf-8") as fh:
        fh.write("#!%s -I\n%s" % (_sys314.executable, _FAKE_CURL314))
    # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- 0o700: an owner-only stand-in program this part runs
    os.chmod(os.path.join(d, "curl"), 0o700)  # nosec B103 - this part's own scratch directory
    with open(os.path.join(d, "responses.json"), "w", encoding="utf-8") as fh:
        _json314.dump(responses, fh)
    old = os.environ.get("PATH", "")
    os.environ["PATH"] = d + os.pathsep + old
    try:
        got = _SRC314.fetch(url, limit, headers, run=_sp314.run, resolve=lambda host, port, *a: [(2, 1, 6, "", ("93.184.216.34", port))])
    except _SRC314.Refused as exc:
        got = "refused: " + str(exc)
    finally:
        os.environ["PATH"] = old
    log = os.path.join(d, "log.jsonl")
    seen = [tuple(_json314.loads(ln)) for ln in open(log, encoding="utf-8")] if os.path.exists(log) else []
    return got, seen


def _s314_fetch():
    a, b = "https://github.com/o/r/releases/download/t/f.zip", "https://release-assets.githubusercontent.com/f?sig=1"
    ok, seen = _curl_run314({a: [302, {"location": b}, ""], b: [200, {"x-k": "v"}, "data"]}, a, {"Authorization": "Bearer x"})
    eq("site app versions (fetch): a redirect to another allowed host is followed by curl without the request's own "
       "headers, and the body comes back",
       (ok, seen), ((b"data", {"x-k": "v"}), [(a, "Authorization: Bearer x\n"), (b, "")]))
    evil, seen2 = _curl_run314({a: [302, {"location": "https://evil.example/f"}, ""]}, a)
    plain, seen3 = _curl_run314({}, "http://github.com/o/r")
    other = [_curl_run314({}, u)[0][:9] for u in ("https://example.org/x", "https://github.com:8443/x",
                                                  "https://user@github.com/x")]
    missing, _s4 = _curl_run314({}, "https://github.com/o/r/none")
    big, _s5 = _curl_run314({a: [200, {}, "x" * 20]}, a, limit=10)
    eq("site app versions (fetch): a redirect off the allowed hosts is refused and never requested, as is a plain "
       "http URL, another host, a port or a user part; a 404 is (None, {}); a body over the cap is refused",
       (evil[:9], [u for u, _h in seen2], plain[:9], seen3, other, missing, big[:9]),
       ("refused: ", [a], "refused: ", [], ["refused: "] * 3, (None, {}), "refused: "))


# ── 3. the workflows ────────────────────────────────────────────────────────────────────────────
def _sent314(token, url, headers=None):
    """The request headers site_app_versions.fetch hands the resolver's fetch for `url`, GITHUB_TOKEN set to `token`."""
    real, saved, got = _SAV314.SRC.fetch, os.environ.pop("GITHUB_TOKEN", None), []
    _SAV314.SRC.fetch = lambda _u, _limit, sent, _method, run=None: got.append(sent)
    try:
        if token:
            os.environ["GITHUB_TOKEN"] = token
        _SAV314.fetch(url, headers=headers)
    finally:
        _SAV314.SRC.fetch = real
        os.environ.pop("GITHUB_TOKEN", None)
        if saved is not None:
            os.environ["GITHUB_TOKEN"] = saved
    return got[0]


def _s314_token():
    api = "https://api.github.com/repos/o/r/releases"
    others = ["https://github.com/o/r", "https://api.github.com.evil.example/x", "https://auth.docker.io/token",
              "https://codeload.github.com/o/r"]
    eq("site app versions (token): the job's token goes to api.github.com, beside a request's own headers, and to no "
       "other host; without one, requests are sent as they were",
       (_sent314("t0", api), _sent314("t0", api, {"Accept": "a"}), [_sent314("t0", u) for u in others],
        _sent314("t0", others[2], {"Authorization": "Basic b"}), _sent314("", api)),
       ({"Authorization": "Bearer t0"}, {"Accept": "a", "Authorization": "Bearer t0"}, [None] * 4,
        {"Authorization": "Basic b"}, None))


def _s314_workflow():
    text = _wf29("site-app-versions.yml")
    code, job = _code29(text), _job29(text, "versions")
    steps = _steps29(job) + ["", "", ""]
    mode, hosts = _egress223(job)
    on = code[code.find("\non:"):code.find("\nconcurrency:")]
    eq("site app versions (workflow): daily and on demand only, no top-level grant, a read-only job token, "
       "Harden-Runner first in block mode with exactly the resolver's hosts, a checkout that keeps no credentials, "
       "the check run isolated, and no branch, issue, pull request or secret",
       (_re314.findall(r"^  ([a-z_]+):", on, _re314.M), "permissions: {}" in code,
        _re314.findall(r"^      ([a-z-]+): (read|write)", job, _re314.M), _name29(steps[0]), mode,
        sorted(hosts), "persist-credentials: false" in steps[1],
        "python3 -I .github/scripts/site_app_versions.py check" in steps[2],
        [w for w in ("gh issue", "gh pr", "git/refs", "contents/") if w in code],
        sorted(set(_re314.findall(r"secrets\.[A-Za-z0-9_]+", code))),
        "        env:\n          GITHUB_TOKEN: ${{ github.token }}\n" in steps[2], code.count("github.token")),
       (["schedule", "workflow_dispatch"], True, [("contents", "read")], "Harden Runner", "block",
        sorted(h + ":443" for h in _SRC314.HOSTS), True, True, [], [], True, 1))


def _s314_gate():
    scan = _code29(_wf29("addon-images.yml"))
    with open(os.path.join(_root, ".github", "required-checks.txt"), encoding="utf-8") as fh:
        required = fh.read()
    eq("image scan (gate): a required check that builds and scans a pull request changing the catalog; its daily run "
       "lays the releases panels resolve over the catalog before it scans, and warns only on a run of main (its steps' "
       "continue-on-error, never the job's: part353)",
       ("github-actions | Add-on images (Trivy, hadolint)" in required.splitlines(), "    name: Add-on images (Trivy, hadolint)"
        in scan, "              'panel/addon_images/**'" in scan,
        "      WARN_ONLY: ${{ github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && "
        "github.ref == 'refs/heads/main') }}\n" in scan,
        "if: steps.scope.outputs.run == 'true' && github.event_name == 'schedule'\n"
        "        id: apply\n        timeout-minutes: 6\n        continue-on-error: ${{ env.WARN_ONLY == 'true' }}\n"
        "        env:\n          GITHUB_TOKEN: ${{ github.token }}   # api.github.com only: its unsigned limit is per "
        "shared address\n"
        "        run: python3 -I .github/scripts/site_app_versions.py apply panel/addon_images/catalog.json" in scan),
       (True, True, True, True, True))


for _step314 in (_s314_shape, _s314_check, _s314_apply, _s314_refuses, _s314_fetch, _s314_token,
                 _s314_workflow, _s314_gate):
    _step314()
_sh314.rmtree(_TMP314, ignore_errors=True)
