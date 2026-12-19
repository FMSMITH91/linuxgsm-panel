"""Part 343 of the unit suite: panels follow third-party releases themselves, with no change to the repository.

1. The resolve through its callers (upstream_versions.run, then websites_catalog.pins / recipe and
   addons_catalog.current, which every reader of a pin goes through): an image's new digest is taken only once
   it has been the tag's digest for the minimum release age, never goes back to an older one, and moves again
   when the tag does; a Caddy release (GitHub's recorded sha256 of each archive) comes with the page cache's
   Caddy images of that version, and waits while it is younger than the age, while an archive has no recorded
   digest or while one of those images is not out; IW4MAdmin's release reaches the add-on in use with its
   source; phpBB's release with its publisher's checksum reaches the recipe; a failed pass keeps what an earlier
   one took; a new signed catalog sets the result aside; a result that fails the websites' check is not used;
   the switch off uses the catalog alone and fetches nothing; the result file is 0600.
2. Fetching: only the allow-listed https hosts, each name resolved and refused unless every address is public,
   the request bound to the address checked (curl --resolve), a redirect only to another listed host.
3. The catalog's `upstream` section: the floor's passes (every image pin of `sites` and the add-ons has a
   track), a bad one is refused by the panel's check and by the signer (tools/addon_catalog.py).
4. Settings: the minimum release age is shown with its recommendation, saved, audited, and a value under 7
   shows the note (never a refusal).

HOW IT RUNS. part12's app. Every fetch is a stand-in (a dict of URL -> answer); nothing reaches the network.
The result file is a scratch file of this part's own.
"""
import importlib.util as _ilu343
import json as _json343
import os
import tempfile as _tf343
import time as _time343

from unit.part01 import _root, check, eq
from unit.part12 import P9_ADMIN, _p9, _p9_client, _p9_patch, _p9_restore_all
from panel.core import outside_services as _os343
from panel.services import addons as _ad343
from panel.services import addons_catalog as _cat343
from panel.services import upstream_sources as _src343
from panel.services import upstream_versions as _up343
from panel.services import websites_catalog as _wc343

_SPEC343 = _ilu343.spec_from_file_location("addon_catalog_p343", os.path.join(_root, "tools", "addon_catalog.py"))
_SIGNER343 = _ilu343.module_from_spec(_SPEC343)
_SPEC343.loader.exec_module(_SIGNER343)
_TMP343 = _tf343.mkdtemp(prefix="p343-")
_DAY343 = 86400
_T0343 = 1_900_000_000.0
_FLOOR343 = _json343.load(open(_cat343.FLOOR_FILE, encoding="utf-8"))
_PHP83 = _FLOOR343["sites"]["php"]["8.3"]["image"]
_D1 = "sha256:" + "1" * 64
_D2 = "sha256:" + "2" * 64


def _iso343(epoch):
    return _time343.strftime("%Y-%m-%dT%H:%M:%SZ", _time343.gmtime(epoch))


def _token343(repo):
    return "https://auth.docker.io/token?service=registry.docker.io&scope=repository:%s:pull" % repo


def _head343(repo, tag, digest):
    return {"https://registry-1.docker.io/v2/%s/manifests/%s" % (repo, tag): (b"", {"docker-content-digest": digest})}


def _pubs343(extra=None):
    """The stand-in publishers: tokens for every Docker Hub repo, nothing else unless `extra` says so (a 404)."""
    up = {}
    for path in _FLOOR343["upstream"]["images"]:
        pin = _src343.get_path(_FLOOR343, tuple(path.split("/")))
        registry, _sep, repo = pin.split("@")[0].partition("/")
        if registry == "docker.io":
            up[_token343(repo)] = _json343.dumps({"token": "t" * 40}).encode()
    up.update(extra or {})
    return up


def _get343(up, asked=None):
    def get(url, limit=_src343.META_MAX, headers=None, method="GET"):
        _src343.allowed(url)
        if asked is not None:
            asked.append(url)
        got = up.get(url)
        if isinstance(got, Exception):
            raise got
        if got is None:
            return None, {}
        return got if isinstance(got, tuple) else (got, {})
    return get


def _fresh343():
    """A clean result file and state (the panel's other parts may have left one)."""
    path = os.path.join(_tf343.mkdtemp(prefix="store-", dir=_TMP343), "upstream-versions.json")
    _p9_patch(_up343, "STORE_FILE", path)
    _up343._state.update(loaded=False, data=None)
    _up343._state["version"] += 1
    return path


def _run343(up, now, age=7):
    _p9_patch(_up343, "age_days", lambda value=None: age)
    return _up343.run(get=_get343(up), now=now)


def _php83():
    return _wc343.pins("php")["8.3"]["image"]


# ── 1. through the callers ──────────────────────────────────────────────────────────────────────
def _s343_image_age():
    try:
        _fresh343()
        moved = _pubs343(_head343("library/php", "8.3-apache", _D1))
        _run343(moved, _T0343)
        young = _php83()
        _run343(moved, _T0343 + 6 * _DAY343)
        six = _php83()
        _run343(moved, _T0343 + 7 * _DAY343 + 1)
        aged = _php83()
        _run343(_pubs343(_head343("library/php", "8.3-apache", _PHP83.split("@")[1])), _T0343 + 30 * _DAY343)
        back = _php83()
        _run343(_pubs343(_head343("library/php", "8.3-apache", _D2)), _T0343 + 31 * _DAY343)
        _run343(_pubs343(_head343("library/php", "8.3-apache", _D2)), _T0343 + 38 * _DAY343 + 1)
        again = _php83()
    finally:
        _p9_restore_all()
        _up343._state.update(loaded=False, data=None)
    eq("upstream (websites.pins): PHP 8.3's tag moving to a new digest is offered only once that digest has been the "
       "tag's for 7 days (not at once, not at 6 days); the tag going back to the older digest changes nothing; "
       "its next digest is taken 7 days after it was first seen",
       [young == _PHP83, six == _PHP83, aged, back, again],
       [True, True, "docker.io/library/php@" + _D1, "docker.io/library/php@" + _D1, "docker.io/library/php@" + _D2])


def _caddy_rel343(version, published, digest=True):
    assets = []
    for arch in ("amd64", "arm64"):
        url = _src343.CADDY_URL.format(v=version, a=arch)
        a = {"name": url.rsplit("/", 1)[1], "browser_download_url": url}
        if digest:
            a["digest"] = "sha256:" + ("a" if arch == "amd64" else "b") * 64
        assets.append(a)
    return {"tag_name": "v" + version, "prerelease": False, "draft": False, "published_at": _iso343(published),
            "html_url": "https://github.com/caddyserver/caddy/releases/tag/v" + version, "assets": assets}


def _caddy_up343(published, digest=True, builder=True):
    rel = _caddy_rel343("2.11.99", published, digest)
    extra = {"https://api.github.com/repos/caddyserver/caddy/releases?per_page=10": _json343.dumps([rel]).encode()}
    extra.update(_head343("library/caddy", "2.11.99", _D1))
    if builder:
        extra.update(_head343("library/caddy", "2.11.99-builder", _D2))
    return _pubs343(extra)


def _caddy_state343():
    c, cc = _wc343.pins("caddy"), _wc343.pins("caddy_cache")
    return (c["version"], c["assets"]["amd64"]["sha256"], cc["caddy"], cc["base"].split("@sha256:")[1][:8],
            cc["builder"].split("@sha256:")[1][:8])


def _s343_caddy():
    floor = _caddy_state343()
    got = {}
    try:
        for label, up in (("aged", _caddy_up343(_T0343 - 10 * _DAY343)),
                          ("young", _caddy_up343(_T0343 - 2 * _DAY343)),
                          ("no digest", _caddy_up343(_T0343 - 10 * _DAY343, digest=False)),
                          ("no builder", _caddy_up343(_T0343 - 10 * _DAY343, builder=False))):
            _fresh343()
            _run343(up, _T0343)
            got[label] = _caddy_state343() != floor and _caddy_state343()
            _p9_restore_all()
    finally:
        _p9_restore_all()
        _up343._state.update(loaded=False, data=None)
    eq("upstream (websites.pins): a Caddy release out 10 days moves the proxy (with GitHub's recorded sha256 of its "
       "archive) and the page cache's Caddy version and images together; one out 2 days, one whose archive has no "
       "recorded digest, or one whose builder image is not out yet changes nothing",
       got, {"aged": ("2.11.99", "a" * 64, "2.11.99", "11111111", "22222222"), "young": False, "no digest": False,
             "no builder": False})


def _s343_addon_and_app():
    phpbb = {"stable": {"3.3": {"current": "3.3.99", "announcement": "https://www.phpbb.com/community/x"}}}
    url = "https://download.phpbb.com/pub/release/3.3/3.3.99/phpBB-3.3.99.zip"
    iw = {"tag_name": "2099.1.1.1-prerelease", "prerelease": True, "draft": False,
          "published_at": _iso343(_T0343 - 9 * _DAY343), "html_url": "https://github.com/RaidMax/IW4M-Admin/releases",
          "assets": [{"name": "IW4MAdmin-2099.1.1.1.zip", "digest": "sha256:" + "c" * 64}]}
    up = _pubs343({"https://version.phpbb.com/phpbb/versions.json": _json343.dumps(phpbb).encode(),
                 url + ".sha256": ("%s  phpBB-3.3.99.zip\n" % ("d" * 64)).encode(),
                 "https://api.github.com/repos/RaidMax/IW4M-Admin/releases?per_page=10": _json343.dumps([iw]).encode()})
    try:
        _fresh343()
        _run343(up, _T0343)
        first = (_wc343.recipe("phpbb")["version"], _ad343.PINS["iw4madmin"]["tag"])
        _run343(up, _T0343 + 8 * _DAY343)
        r = _wc343.recipe("phpbb")
        pins, sources = _cat343.current()
        got = (r["version"], r["url"], r["sha256"], pins["iw4madmin"]["tag"], pins["iw4madmin"]["sha256"],
               sources["iw4madmin"]["kind"], _ad343.PINS["iw4madmin"]["tag"], _cat343.source_words(sources["iw4madmin"])[0])
    finally:
        _p9_restore_all()
        _up343._state.update(loaded=False, data=None)
        _cat343.refresh_pins()
    eq("upstream (recipe, add-on in use): phpBB's release, first seen with no publisher date, reaches the recipe 7 days "
       "later with the sha256 phpBB publishes; IW4MAdmin's release out 9 days reaches the add-on's pins in use at once, "
       "with its archive's recorded sha256 and the card's source line",
       (first, got), ((_FLOOR343["sites"]["recipes"]["phpbb"]["version"], "2099.1.1.1-prerelease"),
                      ("3.3.99", url, "d" * 64, "2099.1.1.1-prerelease", "c" * 64, "upstream", "2099.1.1.1-prerelease",
                       "Version source: its publisher's newest release, checked {date}.")))


def _s343_keeps_and_sets_aside():
    moved = _pubs343(_head343("library/php", "8.3-apache", _D1))
    down = {k: OSError("unreachable") for k in moved}
    try:
        _fresh343()
        _run343(moved, _T0343)
        _run343(moved, _T0343 + 8 * _DAY343)
        _run343(down, _T0343 + 9 * _DAY343)
        kept = _php83()
        # A newer signed catalog (another PHP 8.3 digest): the result was resolved over the old one.
        signed = _json343.loads(_json343.dumps(_FLOOR343))
        signed["sites"]["php"]["8.3"]["image"] = "docker.io/library/php@" + _D2
        signed.update(seq=(_cat343.FLOOR_SEQ or 1) + 1000, issued=_iso343(_T0343), expires=_iso343(4_000_000_000))
        _p9_patch(_cat343, "_state", dict(_cat343._state, stored=signed, loaded=True))
        aside = _php83()
        due = _up343._due(_T0343 + 9 * _DAY343)
        # Its pin was never seen on the tag here: the older digest this panel took before must not come back.
        _run343(_pubs343(_head343("library/php", "8.3-apache", _D2)), _T0343 + 20 * _DAY343)
        after = _php83()
    finally:
        _p9_restore_all()
        _up343._state.update(loaded=False, data=None)
    eq("upstream (websites.pins): a pass where every source fails keeps the digest an earlier pass took; a newer "
       "signed catalog sets the result aside (its own pin is used) and makes the next pass due at once; that pass "
       "never brings back the older digest taken before",
       (kept, aside, due, after), ("docker.io/library/php@" + _D1, "docker.io/library/php@" + _D2, True,
                                   "docker.io/library/php@" + _D2))


def _s343_refused_and_off():
    try:
        path = _fresh343()
        _run343(_pubs343(_head343("library/php", "8.3-apache", _D1)), _T0343)
        with open(path, encoding="utf-8") as fh:
            saved = _json343.load(fh)
        saved["roots"]["sites"]["sets"] = [[["sites", "php", "8.3", "image"], "not-a-digest"]]
        with open(path, "w", encoding="utf-8") as fh:
            _json343.dump(saved, fh)
        _up343._state.update(loaded=False, data=None)
        _up343._state["version"] += 1
        refused = _php83()
        mode = os.stat(path).st_mode & 0o777
        # Off: the stored result is not used, and the daily pass fetches nothing.
        _fresh343()
        _run343(_pubs343(_head343("library/php", "8.3-apache", _D1)), _T0343)
        _run343(_pubs343(_head343("library/php", "8.3-apache", _D1)), _T0343 + 8 * _DAY343)
        on = _php83()
        _p9_patch(_os343, "config_value", lambda key, default=None: False if key == _os343.UPSTREAM_RELEASES else default)
        _up343._state["version"] += 1
        off = _php83()
        asked = []
        _p9_patch(_up343, "_get", lambda *a, **k: asked.append(a) or (None, {}))
        _p9_patch(_up343, "_due", lambda now: True)
        _up343.daily_tick()
    finally:
        _p9_restore_all()
        _up343._state.update(loaded=False, data=None)
        _up343._state["version"] += 1
    eq("upstream (websites.pins): a result that fails the websites' check is not used (the catalog's pin is); with "
       "\"App and add-on releases from their publishers\" off, a taken pin is no longer used and the daily pass "
       "fetches nothing; on, it is (control)",
       (refused, on, off, asked), (_PHP83, "docker.io/library/php@" + _D1, _PHP83, []))
    if os.geteuid() == 0:
        check("upstream: the result file is 0600 (skipped as root: CI's root ignores file modes)", True)
    else:
        eq("upstream: the result file is 0600, written whole", mode, 0o600)


# ── 2. fetching ─────────────────────────────────────────────────────────────────────────────────
def _curl_stub343(status, location=""):
    calls = []

    def run(argv, **_kw):
        calls.append(argv)
        hout, out = argv[argv.index("--dump-header") + 1], argv[argv.index("--output") + 1]
        with open(hout, "w", encoding="latin-1") as fh:
            fh.write("HTTP/1.1 %d X\r\n%s\r\n" % (status, ("Location: %s\r\n" % location) if location else ""))
        with open(out, "wb") as fh:
            fh.write(b"{}")

        class _R:
            returncode, stdout, stderr = 0, str(status), ""
        return _R()
    return run, calls


def _addr343(ip):
    return lambda host, port, *a: [(2, 1, 6, "", (ip, port))]


def _refusal343(fn):
    try:
        fn()
    except _src343.Refused as exc:
        return str(exc)[:40]
    return "no refusal"


def _s343_fetch():
    url = "https://registry-1.docker.io/v2/library/php/manifests/8.3-apache"
    run, calls = _curl_stub343(200)
    ok = _src343.fetch(url, run=run, resolve=_addr343("93.184.216.34"))[0]
    pin = calls[0][calls[0].index("--resolve") + 1]
    private = {}
    for ip in ("10.0.0.5", "127.0.0.1", "169.254.169.254", "fd00::1"):
        run2, calls2 = _curl_stub343(200)
        private[ip] = (_refusal343(lambda: _src343.fetch(url, run=run2, resolve=_addr343(ip))), len(calls2))
    run3, calls3 = _curl_stub343(302, "https://evil.example/x")
    redirect = _refusal343(lambda: _src343.fetch(url, run=run3, resolve=_addr343("93.184.216.34")))
    other = _refusal343(lambda: _src343.allowed("https://evil.example/v2/"))
    eq("upstream fetch: an allow-listed host whose address is public is fetched, bound to that address "
       "(curl --resolve); a name resolving to a private, loopback, link-local or unique-local address is refused "
       "before curl runs; a redirect off the list and a host off the list are refused",
       (ok, pin, private, redirect, len(calls3), other),
       (b"{}", "registry-1.docker.io:443:93.184.216.34",
        {ip: ("registry-1.docker.io resolves to an addr", 0) for ip in ("10.0.0.5", "127.0.0.1", "169.254.169.254", "fd00::1")},
        "not an allowed https URL: https://evil.e", 1, "not an allowed https URL: https://evil.e"))


# ── 3. the catalog's upstream section ───────────────────────────────────────────────────────────
def _digest_pins343(node, path=()):
    if isinstance(node, dict):
        for k, v in node.items():
            yield from _digest_pins343(v, path + (k,))
    elif isinstance(node, str) and "@sha256:" in node and path[0] in ("addons", "sites"):
        yield "/".join(path)


def _s343_section():
    signer = _SIGNER343
    up = _FLOOR343["upstream"]
    pins = sorted(_digest_pins343({"addons": _FLOOR343["addons"], "sites": _FLOOR343["sites"]}))
    bad = _json343.loads(_json343.dumps(_FLOOR343))
    bad["upstream"]["images"]["sites/caddy/version"] = "{sites/php/8.3/image}"
    bad["upstream"]["releases"]["caddy"] = "../../evil"
    eq("upstream section: the floor's passes the panel's check and the signer's, and every image pin of the add-ons "
       "and the websites has a track; a track on a pin that is not an image, a tag naming a value that is not a "
       "followed version, and a release repository that is not owner/name are refused by both",
       (_src343.upstream_problems(up, _FLOOR343), signer.source_problems(_FLOOR343),
        sorted(set(pins) - set(up["images"])), len(_src343.upstream_problems(bad["upstream"], bad)),
        len(signer.source_problems(bad)) > 0),
       ([], [], [], 2, True))


# ── 4. settings ─────────────────────────────────────────────────────────────────────────────────
def _note343(page):
    import re
    m = re.search(r'<div class="([^"]*)" id="s-upstream-age-note">', page)
    return bool(m) and "d-none" not in m.group(1)


def _s343_settings():
    saved, live = {}, _p9.config.get("SESSION_PROTECTION")
    try:
        import panel.routes.admin_notifications as _an343
        _p9_patch(_an343, "update_config", lambda mutate: mutate(saved))
        _p9_patch(_an343, "load_config", lambda: dict(saved))
        page = _p9_client(P9_ADMIN).get("/settings").get_data(as_text=True)
        logged = []
        _p9_patch(_an343, "log_action", lambda *a, **k: logged.append(k.get("detail", "")))
        _p9_client(P9_ADMIN).post("/settings/save", data={
            "outside_services_form": "1", "upstream_min_age_days": "3", "session_idle_minutes": "20",
            "session_absolute_hours": "8"})
        stored = (saved.get(_up343.AGE_KEY), saved.get(_os343.UPSTREAM_RELEASES))
        _p9.config.update(REQUIRE_2FA=False, SESSION_PROTECTION=live)   # what the save put in force for the next request
        short = _p9_client(P9_ADMIN).get("/settings").get_data(as_text=True)
        _p9_client(P9_ADMIN).post("/settings/save", data={"session_idle_minutes": "20", "session_absolute_hours": "8"})
        kept = saved.get(_up343.AGE_KEY)
    finally:
        _p9.config.update(REQUIRE_2FA=False, SESSION_PROTECTION=live)
        _p9_restore_all()
    eq("settings: the minimum release age (7 by default) sits under the switch with its recommendation and no note; "
       "saved as 3 (the switch left off in that post) it is stored, audited and the note shows; a post without the "
       "switches block keeps it",
       ['name="upstream_min_age_days"' in page, 'value="7"' in page,
        "OWASP gives no number; 7 days, as this panel's own dependencies wait." in page, _note343(page),
        'id="s-outside_upstream_releases"' in page, stored, any("Minimum release age: 3 days" in d for d in logged),
        _note343(short), kept],
       [True, True, True, False, True, (3, False), True, True, 3])


def _s343_age_parse():
    eq("settings: the age is a whole number 0..365; anything else is the default 7",
       [_up343.age_days(v) for v in ("0", "3", " 14 ", "365", "366", "-1", "x", None and 1, 2.5)],
       [0, 3, 14, 365, 7, 7, 7, 7, 7])


for _step343 in (_s343_image_age, _s343_caddy, _s343_addon_and_app, _s343_keeps_and_sets_aside, _s343_refused_and_off,
                 _s343_fetch, _s343_section, _s343_settings, _s343_age_parse):
    try:
        _step343()
    except Exception as _exc343:   # noqa: BLE001 - one step's crash is its own FAIL, not the part's
        check("part343: %s ran (%s: %s)" % (_step343.__name__, type(_exc343).__name__, _exc343), False)
_p9_restore_all()
_cat343.refresh_pins()
