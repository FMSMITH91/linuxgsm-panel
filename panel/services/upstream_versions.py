"""Newer third-party releases, resolved by the panel itself from their publishers, laid over the catalog.

The add-on catalog (services/addons_catalog.py: the floor, or the signed catalog) pins every image, release
and web-app archive the panel installs. Its `upstream` section names what each pin follows
(services/upstream_sources.py). Once a day, with the update check's thread, this module resolves every
track and keeps what it found in the data folder (upstream-versions.json, 0600, replaced atomically). The
add-on pins (addons_catalog.current) and the websites' section (websites_catalog.section) are read through
apply(), so every existing reader (the add-on card's Update, the nightly window, a site's install and
Update, the proxy, tunnel, PHP and Node.js images) sees the newer pin with no change of its own. Nothing is
installed here.

WHAT KEEPS IT SAFE
    The minimum release age (Settings -> Outside services, default DEFAULT_AGE_DAYS): a release is taken
    only while its source still offers it and after it has been out that long (upstream_sources, THE RULES).
    Pins stay pinned: an image by digest, a release by its tag and its publisher's checksum. Each resolve
    starts from the pins in use, kept as groups that move together ("taken" in the result file), and a pin in
    use is never replaced by an older one. The overlay is kept with a fingerprint of the catalog it was
    resolved over (basis()): over another catalog (a new signed one, a panel update) only the groups newer
    than that catalog's own pins stay, and the next pass resolves again. What a track found must pass the
    catalog's own checks (the add-ons' shapes, websites_catalog.sites_problems) before it is taken, and the
    whole overlay again when it is read, or the catalog's own pins are used. A source that fails leaves its
    pins as they are and logs one line.

WHEN IT IS OFF
    Settings -> Outside services, "App and add-on releases from their publishers": off, nothing is fetched
    and no overlay is applied: the signed catalog alone, as before.
"""
import hashlib
import json
import logging
import os
import threading
import time

from panel.services import upstream_sources as _src

_log = logging.getLogger("panel.upstream")

AGE_KEY = "upstream_min_age_days"
DEFAULT_AGE_DAYS = 7
AGE_MAX = 365
EVERY = 86400
# Where the result is kept: the data folder's upstream-versions.json (store_file()); set by tests.
STORE_FILE = None
STORE_MAX = 1024 * 1024
# The parts of `sites` no track sets and other jobs change (the CDN networks): left out of the fingerprint.
_UNTRACKED = ("cdn", "origin_pull", "presets")
ROOTS = ("addons", "sites")

_lock = threading.Lock()
_state = {"loaded": False, "data": None, "version": 0, "cache": {}}


# ── settings ────────────────────────────────────────────────────────────────────────────────────
def enabled():
    """Whether newer releases are followed (the Outside services switch; on unless saved off)."""
    from panel.core import outside_services as _outside
    return _outside.enabled(_outside.UPSTREAM_RELEASES)


def age_days(value=None):
    """The minimum release age in days: `value` (or the stored setting) as a whole number 0..AGE_MAX, else the default."""
    if value is None:
        from panel.core.config import config_value
        value = config_value(AGE_KEY, DEFAULT_AGE_DAYS)
    try:
        days = int(str(value).strip())
    except (TypeError, ValueError):
        return DEFAULT_AGE_DAYS
    return days if 0 <= days <= AGE_MAX else DEFAULT_AGE_DAYS


# ── the stored result ───────────────────────────────────────────────────────────────────────────
def store_file():
    """The result's path: STORE_FILE, else upstream-versions.json in the data folder."""
    if STORE_FILE:
        return STORE_FILE
    from panel.core import config as _config
    return str(_config.DATA_DIR / "upstream-versions.json")


def _write(data):
    path = store_file()
    tmp = os.path.join(os.path.dirname(path), ".upstream-versions.%d.tmp" % os.getpid())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        fh = os.fdopen(fd, "w", encoding="utf-8")
    except OSError:
        os.close(fd)
        raise
    with fh:
        json.dump(data, fh, sort_keys=True)
    os.replace(tmp, path)


def _read():
    try:
        with open(store_file(), "rb") as fh:
            data = json.loads(fh.read(STORE_MAX).decode("utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) and isinstance(data.get("roots"), dict) else None


def _data():
    if not _state["loaded"]:
        with _lock:
            if not _state["loaded"]:
                _state["data"], _state["loaded"] = _read(), True
    return _state["data"]


# ── the catalog's tracks and the fingerprint of what they were resolved over ────────────────────
def tracks():
    """The `upstream` section in use: the signed catalog's when it passes, else the floor's; None when neither does."""
    from panel.services import addons_catalog as _cat
    floor, stored, _source = _cat.section("upstream")
    for sec in (stored, floor):
        if sec is not None and not _src.upstream_problems(sec):
            return sec
    return None


def basis(root, part, upstream):
    """A fingerprint of the catalog's `root` part ("addons" or "sites") and the tracks: an overlay applies over it alone."""
    if root == "sites" and isinstance(part, dict):
        part = {k: v for k, v in part.items() if k not in _UNTRACKED}
    text = json.dumps([root, part, upstream], sort_keys=True)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _sets_for(root, part):
    """The sets to lay over `part`, the catalog's `root`: the stored ones, or those still newer than another catalog."""
    data = _data()
    if not data or not enabled():
        return []
    entry = data["roots"].get(root)
    upstream = tracks()
    if not isinstance(entry, dict) or upstream is None:
        return []
    if entry.get("basis") != basis(root, part, upstream):
        doc = {root: part}
        kept = _src.in_use(doc, upstream, _seen(data), _taken(data, doc, upstream))[1]
        return [[list(p), v] for p, v in _src.group_sets(kept)]
    sets = entry.get("sets")
    return sets if isinstance(sets, list) else []


def _seen(data):
    """What the resolver saw and when, a copy ({} before the first pass)."""
    seen = data.get("seen")
    return json.loads(json.dumps(seen)) if isinstance(seen, dict) else {}


def _taken(data, doc, upstream):
    """The groups the passes so far took, a copy; made from the plain sets of a result kept before there were groups."""
    taken = data.get("taken")
    if isinstance(taken, dict):
        return json.loads(json.dumps(taken))
    roots = data.get("roots") or {}
    sets = [s for root in ROOTS if root in doc for s in (roots.get(root) or {}).get("sets") or []]
    try:
        return _src.adopt(doc, upstream, _seen(data), sets)
    except Exception:   # noqa: BLE001 - an unreadable old result is none: the catalog's own pins are the start
        _log.warning("upstream releases: the last result could not be read; starting from the catalog", exc_info=True)
        return {}


def apply(root, part):
    """(`part` with the newer pins laid over it, a copy; the date they were resolved) or (None, None) when none apply.

    `root` is "addons" (the add-on pins) or "sites" (the websites' section); the caller checks the result
    with its own rules and keeps `part` when it fails them.
    """
    try:
        sets = _sets_for(root, part)
        if not sets:
            return None, None
        doc = {root: json.loads(json.dumps(part))}
        for path, value in sets:
            if isinstance(path, list) and path and path[0] == root:
                _src.set_path(doc, tuple(path), value)
        return doc[root], _data().get("at")
    except Exception:   # noqa: BLE001 - an unreadable overlay is no overlay: the catalog's own pins are used
        _log.debug("upstream overlay not applied", exc_info=True)
        return None, None


# ── resolving ───────────────────────────────────────────────────────────────────────────────────
def _base():
    """{"addons", "sites"}: the catalog's own pins (no overlay), what a resolve starts from."""
    from panel.services import addons_catalog as _cat
    from panel.services import websites_catalog as _wc
    pins, _sources = _cat.current(overlay=False)
    sites, _source = _wc.section(overlay=False)
    return {"addons": pins, "sites": sites}


def _problems(doc):
    """Why the panel would not use the pins `doc` ({"addons", "sites"}); "" when it would."""
    from panel.services import addons_catalog as _cat
    from panel.services import websites_catalog as _wc
    return _cat._check_addons(doc["addons"], strict=True) or "; ".join(_wc.sites_problems(doc["sites"])[:3])


def _get(url, limit=_src.META_MAX, headers=None, method="GET"):
    from panel.ops import system_ops as _so    # its subprocess: green under the panel, the one the tests shim
    return _src.fetch(url, limit, headers, method, run=_so.subprocess.run)


def _roots(base, upstream, sets):
    """The stored `sets` by catalog root, each with the fingerprint of what it was resolved over."""
    return {root: {"basis": basis(root, base[root], upstream), "sets": [[list(p), v] for p, v in sets if p[0] == root]}
            for root in ROOTS}


def run(get=None, now=None):
    """Resolve every track now and keep the result. Returns (number of newer pins, [(track, why)])."""
    upstream = tracks()
    if upstream is None:
        return 0, [("upstream", "the catalog has no usable upstream section")]
    now = time.time() if now is None else now
    base = _base()
    prev = _data() or {}
    seen, taken = _seen(prev), _taken(prev, base, upstream)
    sets, refused = _src.resolve(base, upstream, get or _get, now, age_days(), seen, taken, _problems)
    data = {"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)), "checked": now, "seen": seen, "taken": taken,
            "refused": [list(r) for r in refused], "roots": _roots(base, upstream, sets)}
    with _lock:
        _write(data)
        _state["data"], _state["loaded"] = data, True
        _state["version"] += 1
    if refused:
        _log.warning("upstream releases: %d track(s) not resolved, first: %s: %s", len(refused), *refused[0])
    _log.info("upstream releases resolved: %d newer pin(s)", len(sets))
    _put_in_use()
    return len(sets), refused


def _put_in_use():
    from panel.services import addons_catalog as _cat
    _cat.ensure_loaded()
    _cat.refresh_pins()


def _due(now):
    data = _data()
    if not data or now - float(data.get("checked") or 0) >= EVERY:
        return True
    upstream = tracks()
    if upstream is None:
        return False
    base = _base()
    roots = data.get("roots") or {}
    return any((roots.get(r) or {}).get("basis") != basis(r, base[r], upstream) for r in ROOTS)


def daily_tick():
    """The daily resolve, from the update-check thread: at the first pass, daily, and after the catalog changes. Never raises."""
    try:
        if enabled() and _due(time.time()):
            run()
    except Exception:   # noqa: BLE001 - background pass; the last good overlay stays and the next pass tries again
        _log.warning("upstream releases: resolve failed; the last result is kept", exc_info=True)


def version():
    """A number that changes whenever a new result is kept (for readers that cache what apply() gave)."""
    return _state["version"]
