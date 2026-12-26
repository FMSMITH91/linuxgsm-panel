"""Part 349 of the unit suite: lengths an add-on page sends, the upstream resolver's rules, SFTP in a website.

1. The add-on page proxy reads a length only when it is plain digits: a negative, signed, prefixed or
   underscored chunk size, or an odd Content-Length, ends the answer (it once looped for ever without a read,
   and every other request of the panel's one process waited); real chunked pages still come through. Deeply
   nested JSON from an add-on is an unreadable document, never an exception.
2. The upstream resolver: a pin in use never goes back, a withdrawn image or release is never taken, a release
   moves with its images or not at all, and a source that fails changes nothing (200 days of daily passes).
3. The file manager and SFTP in a website's folder, while its own code swaps a folder for a link between the
   check and the use: the host's kernel holds the command to the folder.
4. SFTP connections that have not signed in are counted by IPv6 /64.
5. The Advanced php.ini: a value that leaves a quote or bracket open is refused, and the panel's own lines stand
   before the site's as well as after them.
6. A backup of a site whose files change while they are read is kept; one tar could not finish is not.

HOW IT RUNS. Routes on part12's app with part289's link, host read and scripted tunnel. Nothing reaches a host,
the network or data/.
"""
import hashlib as _hl349
import io as _io349
import itertools as _it349
import json as _json349
import os as _os349
import random as _rnd349
import shutil as _shutil349
import subprocess as _sp349  # nosec B404 - argv lists: bash and this Python
import sys as _sys349
import tarfile as _tar_mod349
import tempfile as _tf349
import threading as _threading349
import types as _types349

from unit import part343 as _up343
from unit.part01 import check, eq
from unit.part12 import _p9_patch, _p9_restore_all
from unit.part279 import _open_answer279
from unit.part289 import _harness289, _teardown289
from panel.ops import folder_hold as _hold349
from panel.ops.ssh_manager import _core as _core349, files as _fi349
from panel.services import addon_web_http as _ht349, addons as _ad349, addons_catalog as _cat349
from panel.services import b3_control as _b3c349, b3_events as _b3e349
from panel.services import sftp_server as _srv349, website_backup as _wb349, website_files as _wf349, websites as _web349
from panel.services import upstream_sources as _src349, upstream_versions as _upv349, websites_catalog as _wc349


# ── 1. lengths the add-on sends ─────────────────────────────────────────────────────────────────
_CHUNKED349 = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n"
_SIZED349 = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
_LENGTHS349 = {
    "chunk -5": _CHUNKED349 + b"-5\r\nabc\r\n",
    "chunk +3": _CHUNKED349 + b"+3\r\nabc\r\n0\r\n\r\n",
    "chunk 0x3": _CHUNKED349 + b"0x3\r\nabc\r\n0\r\n\r\n",
    "chunk 0_3": _CHUNKED349 + b"0_3\r\nabc\r\n0\r\n\r\n",
    "chunk of nine digits": _CHUNKED349 + b"000000003\r\nabc\r\n0\r\n\r\n",
    "chunk longer than its size": _CHUNKED349 + b"3\r\nabcdef\r\n0\r\n\r\n",
    "endless trailer": _CHUNKED349 + b"3\r\nabc\r\n0\r\n" + b"T: 1\r\n" * 20000 + b"\r\n",
    "length +3": _SIZED349 + b"Content-Length: +3\r\n\r\nabc",
    "length of 5000 digits": _SIZED349 + b"Content-Length: " + b"9" * 5000 + b"\r\n\r\nabc",
    "two lengths": _SIZED349 + b"Content-Length: 3\r\nContent-Length: 5\r\n\r\nabcde",
}
_COUNTED349 = ("length +3", "length of 5000 digits", "two lengths")
_GOOD349 = {
    "chunks": _CHUNKED349 + b"3;x=1\r\nabc\r\n00A\r\n0123456789\r\n0\r\nT: 1\r\n\r\n",
    "length": _SIZED349 + b"Content-Length: 3\r\n\r\nabcEXTRA",
    "same length twice": _SIZED349 + b"Content-Length: 3\r\nContent-Length: 3\r\n\r\nabc",
}


def _page349(ctx, answer):
    """(status, what the browser got) of one GET answered by `answer`; at most 500 pieces are read."""
    # A refused answer makes the next request read the port again: its answer is queued.
    ctx["answers"].append(_open_answer279(ctx["sid"], ctx["port"]))
    ctx["page"][0] = answer
    try:
        r = ctx["fresh"].get(ctx["loc"], buffered=False)     # reads up to the body's first piece
    except _ht349.UpstreamError:
        return 200, "cut short"
    if r.status_code != 200:
        return r.status_code, "refused"
    got = []
    try:
        got.extend(_it349.islice(r.response, 500))
    except _ht349.UpstreamError:
        return 200, "cut short"
    finally:
        r.close()
    return 200, "no end" if len(got) == 500 else b"".join(got)


def _lengths349():
    res, ctx = {}, {"member": (0, 0), "sid": 0}
    try:
        ctx = _harness289("len", 49)
        for name, page in {**_LENGTHS349, **_GOOD349}.items():
            res[name] = _page349(ctx, page)
    finally:
        _teardown289(ctx)
    return res


_len349 = _lengths349()
eq("add-on page: a chunk size that is not one to eight hex digits (negative, signed, 0x, underscored), a chunk "
   "longer than its size and a trailer with no end stop the answer; nothing loops without reading",
   {k: _len349.get(k) for k in _LENGTHS349 if k not in _COUNTED349},
   {k: (200, "cut short") for k in _LENGTHS349 if k not in _COUNTED349})
eq("add-on page: a Content-Length that is not one plain number is refused before the browser's answer starts",
   {k: _len349.get(k) for k in _COUNTED349}, {k: (502, "refused") for k in _COUNTED349})
eq("add-on page: ordinary chunked and counted answers come through whole (control)",
   {k: _len349.get(k) for k in _GOOD349},
   {"chunks": (200, b"abc0123456789"), "length": (200, b"abc"), "same length twice": (200, b"abc")})


def _nested349():
    """Each reader of an add-on's own JSON given 200,000 open brackets: what it answered, or the exception."""
    deep = "[" * 200000 + "]" * 200000
    kv = {"b3health.b64": _ad349._b64(deep)}
    reads = {"health": lambda: _b3c349.parse_status(kv, _ad349._unb64)["health"],
             "events": lambda: _b3e349.penalties([deep.encode(), b'{"schema": 1, "event": "ban"}']),
             "command": lambda: _b3c349._last_json(deep),
             "reload": lambda: _b3c349.reload_answered(deep),
             "record": lambda: _ad349.parse_status("meta.b3=%s\n" % _ad349._b64(deep))["addons"]["b3"]["meta"]}
    out = {}
    for name, read in reads.items():
        try:
            out[name] = read()
        except RecursionError:
            out[name] = "RecursionError"
    return out


eq("add-on JSON nested too deep to read (health, events, a command's answer, the record) is no document, not an "
   "exception: an events line after it is still read",
   _nested349(), {"health": None, "events": [{"schema": 1, "event": "ban"}], "command": None, "reload": False,
                  "record": {}})


# ── 2. the upstream resolver: the pins in use only ever move forward ────────────────────────────
_FLOOR349 = _up343._FLOOR343
_PHP349 = "docker.io/library/php@"
_REG349 = "https://registry-1.docker.io/v2/library/%s/manifests/%s"
_WPAPI349 = _src349.WP_CHECK
_CADDY_API349 = "https://api.github.com/repos/caddyserver/caddy/releases?per_page=10"
_WPTAGS349 = ("php8.3-apache", "php8.4-apache", "php8.5-apache")


def _sha349(label):
    return "sha256:" + _hl349.sha256(label.encode()).hexdigest()


def _heads349(repo, tags):
    """The registry's answers for `repo`: {tag: label}, each label standing for one digest."""
    up = {}
    for tag, label in tags.items():
        up.update(_up343._head343("library/" + repo, tag, _sha349(label)))
    return up


def _wp349(version, build="1"):
    """The WordPress version check naming `version`, with that version's images on Docker Hub."""
    up = {_WPAPI349: _json349.dumps({"offers": [{"response": "upgrade", "current": version}]}).encode()}
    up.update(_heads349("wordpress", {"%s-%s" % (version, t): "wp %s %s b%s" % (version, t, build) for t in _WPTAGS349}))
    return up


def _day349(n, *ups, **kw):
    """One daily pass on day `n` with the publishers `ups` over nothing but tokens."""
    merged = {}
    for up in ups:
        merged.update(up)
    return _up343._run343(_up343._pubs343(merged), _up343._T0343 + n * _up343._DAY343, **kw)


def _php349():
    return _wc349.pins("php")["8.3"]["image"]


def _wpstate349():
    """(WordPress's version in use, its PHP 8.3 image's digest)."""
    w = _wc349.section()[0]["wordpress"]
    return w["version"], w["php"]["8.3"]["image"].split("@")[1]


def _signed349(change):
    """A newer signed catalog in use: the floor after `change(doc)`."""
    signed = _json349.loads(_json349.dumps(_FLOOR349))
    change(signed)
    signed.update(seq=(_cat349.FLOOR_SEQ or 1) + 1000, issued=_up343._iso343(_up343._T0343),
                  expires=_up343._iso343(4_000_000_000))
    _p9_patch(_cat349, "_state", dict(_cat349._state, stored=signed, loaded=True))


def _clean349(step):
    """Run `step` with a result file of its own, and leave no trace of it."""
    try:
        _up343._fresh343()
        return step()
    finally:
        _p9_restore_all()
        _upv349._state.update(loaded=False, data=None)
        _upv349._state["version"] += 1
        _cat349.refresh_pins()


def _php_up349(label):
    return _heads349("php", {"8.3-apache": label})


def _unrelated349(doc):
    doc["sites"]["static"]["image"] = doc["sites"]["static"]["image"].split("@")[0] + "@" + _sha349("another static")


def _s349_many_rebuilds():
    """Forty rebuilds of a tag, each held nine days: the pin after each pass, then over a changed catalog."""
    got, want = [], []
    for n in range(40):
        for day in (n * 9, n * 9 + 7):
            _day349(day, _php_up349("php %d" % n))
            got.append(_php349())
            taken = n if day % 9 else n - 1
            want.append(_PHP349 + _sha349("php %d" % taken) if taken >= 0 else _up343._PHP83)
    _signed349(_unrelated349)
    over = _php349()
    return got == want, over == _PHP349 + _sha349("php 39")


def _s349_withdrawn():
    """A digest withdrawn after a day, by going back or by a fixed one; the pin on every later day."""
    out = []
    for after in ("back", "fixed"):
        _up343._fresh343()
        _day349(0, _php_up349("good"))
        _day349(7, _php_up349("good"))
        _day349(20, _php_up349("bad"))
        used = []
        for day in range(21, 41):
            _day349(day, _php_up349("good" if after == "back" else "fixed"))
            used.append(_php349())
        out.append([used.count(_PHP349 + _sha349(x)) for x in ("good", "bad", "fixed")])
    return out


def _s349_returns():
    """A digest seen a day, gone ten days, back again: its week starts again."""
    _day349(0, _php_up349("good"))
    _day349(7, _php_up349("good"))
    _day349(8, _php_up349("new"))
    _day349(9, _php_up349("good"))
    out = []
    for day in (19, 25, 26):
        _day349(day, _php_up349("new"))
        out.append(_php349() == _PHP349 + _sha349("new"))
    return out


def _caddy_up349(version, published):
    up = {_CADDY_API349: _json349.dumps([_up343._caddy_rel343(version, published)] if version else []).encode()}
    if version:
        up.update(_heads349("caddy", {version: "caddy " + version, version + "-builder": "builder " + version}))
    return up


def _s349_release_gone():
    """A Caddy release listed for a day, then gone; one that stays (control)."""
    t0, out = _up343._T0343, []
    for later in ("", "2.11.98"):
        _up343._fresh343()
        _day349(1, _caddy_up349("2.11.98", t0 + _up343._DAY343))
        for day in (2, 8, 9):
            _day349(day, _caddy_up349(later, t0 + _up343._DAY343))
        out.append(_wc349.pins("caddy")["version"] == "2.11.98")
    return out


def _s349_source_down():
    """Release 99.1 of WordPress in use over the catalog's, then its version check down, then the registry, then both back."""
    _day349(0, _wp349("99.1"))
    first = _wpstate349()
    _day349(7, _wp349("99.1"))
    states = [first == _wpstate349(), _wpstate349()]
    old = {"%s-%s" % (_FLOOR349["sites"]["wordpress"]["version"], t): "old line, rebuilt " + t for t in _WPTAGS349}
    down = {**_wp349("99.1", "2"), **_heads349("wordpress", old), _WPAPI349: OSError("unreachable")}
    for day in range(8, 18):
        _day349(day, down)
        states.append(_wpstate349())
    registry = {k: OSError("unreachable") for k in _wp349("99.2") if k != _WPAPI349}
    _day349(18, {**registry, _WPAPI349: _wp349("99.2")[_WPAPI349]})
    states.append(_wpstate349())
    return states


def _s349_files_changed():
    """(IW4MAdmin's tag in use) for a release out a year whose file is 2 days old, and one whose file is as old."""
    out, old = [], _up343._T0343 - 365 * _up343._DAY343
    for file_age in (2, 365):
        _up343._fresh343()
        rel = {"tag_name": "2099.1.1.1", "prerelease": False, "draft": False, "published_at": _up343._iso343(old),
               "html_url": "", "assets": [{"name": "IW4MAdmin-2099.1.1.1.zip", "digest": "sha256:" + "c" * 64,
                                           "updated_at": _up343._iso343(_up343._T0343 - file_age * _up343._DAY343)}]}
        _day349(0, {"https://api.github.com/repos/RaidMax/IW4M-Admin/releases?per_page=10": _json349.dumps([rel]).encode()})
        out.append(_ad349.PINS["iw4madmin"]["tag"] == "2099.1.1.1")
    return out


def _s349_new_images():
    """An archive of phpBB replaced under the same version on day 5: when it is taken, and with which checksum."""
    url = "https://download.phpbb.com/pub/release/3.3/3.3.99/phpBB-3.3.99.zip"
    api = {"https://version.phpbb.com/phpbb/versions.json": _json349.dumps({"stable": {"3.3": {"current": "3.3.99"}}}).encode()}
    out = []
    for day, char in ((0, "d"), (5, "e"), (8, "e"), (12, "e")):
        _day349(day, {**api, url + ".sha256": ("%s  phpBB-3.3.99.zip\n" % (char * 64)).encode()})
        out.append(_wc349.recipe("phpbb")["sha256"][:1] if _wc349.recipe("phpbb")["version"] == "3.3.99" else "")
    return out


def _s349_wp_images_at_take():
    """The WordPress image rebuilt while the release waits: the release is taken with the digest its tag has then."""
    _day349(0, _wp349("99.1", "1"))
    _day349(6, _wp349("99.1", "2"))
    _day349(7, _wp349("99.1", "3"))
    return _wpstate349()


# A result kept by release 2026.12.19: plain sets by root, "seen" with a release's images among its sets.
def _legacy349(mixed):
    """Write that release's result file: PHP two digests on, WordPress 99.1 in use (`mixed`: with the old line's image)."""
    base = _upv349._base()
    upstream = _upv349.tracks()
    t0, day = _up343._T0343, _up343._DAY343
    own = [[["sites", "wordpress", "version"], "99.1"], [["sites", "recipes", "wordpress", "version"], "99.1"]]
    images = [[["sites", "wordpress", "php", t[3:6], "image"], "docker.io/library/wordpress@" + _sha349("wp 99.1 %s b1" % t)]
              for t in _WPTAGS349]
    php = [_up343._PHP83] + [_PHP349 + _sha349("php %d" % n) for n in range(3)]
    seen = {"release:wordpress": [{"v": "99.1", "at": t0 - 20 * day, "sets": own + images}],
            "image:sites/php/8.3/image:8.3-apache": [{"v": v, "at": t0 + (n * 8 - 27) * day} for n, v in enumerate(php)]}
    used = [[p, "docker.io/library/wordpress@" + _sha349("old line")] for p, _v in images] if mixed else images
    sets = own + used + [[["sites", "php", "8.3", "image"], php[2]]]
    roots = {r: {"basis": _upv349.basis(r, base[r], upstream), "sets": sets if r == "sites" else []} for r in ("addons", "sites")}
    with open(_upv349.STORE_FILE, "w", encoding="utf-8") as fh:
        _json349.dump({"at": "2026-12-23T00:00:00Z", "checked": t0 - day, "seen": seen, "refused": [], "roots": roots}, fh)
    _upv349._state.update(loaded=False, data=None)
    _upv349._state["version"] += 1


def _s349_migrated():
    """[pins read before a pass, over a changed catalog, after a pass, five days on] from that file, coherent and mixed."""
    out = []
    for mixed in (False, True):
        states = []
        _up343._fresh343()
        _legacy349(mixed)
        up = {**_php_up349("php 2"), **_wp349("99.1")}
        states.append((_php349(), _wpstate349()))
        _signed349(_unrelated349)
        states.append((_php349(), _wpstate349()))
        for day in (0, 3, 4):
            _day349(day, up)
            states.append((_php349(), _wpstate349()))
        _p9_restore_all()
        out.append(states)
    return out


# Two hundred days of daily passes: what each publisher holds on each day, with rebuilds, withdrawals and failures.
_DAYS349 = 200


def _php_days349(rnd):
    """The PHP tag on each day: rebuilt now and then, a bad build up for one, two or five days."""
    n, bad, out = 0, 0, []
    for day in range(_DAYS349):
        n += rnd.random() < 0.12
        bad = bad - 1 if bad else (rnd.choice((1, 2, 5)) if rnd.random() < 0.06 else 0)
        out.append("php %d" % n if not bad else "php bad" if bad == 1 else "php bad %d" % day)
    return out + ["php %d" % n] * 12


def _released349(fmt, bad, on, bad_on):
    """A project's newest version on each day: the next one from each day of `on`, `bad` listed on the days `bad_on`."""
    return [bad if day in bad_on else fmt % (1 + sum(day >= d for d in on)) for day in range(_DAYS349 + 12)]


def _world349():
    """[(PHP's label, WordPress's version, its image build, Caddy's version, what is down)] for each day."""
    rnd = _rnd349.Random(1224)  # nosec B311 - a seeded, reproducible history, not a secret
    php = _php_days349(rnd)
    wp = _released349("99.%d", "99.66", (30, 75, 76, 140), (50, 51, 110))
    caddy = _released349("2.50.%d", "2.66.0", (20, 90, 150, 153), (60, 61, 62, 120))
    build, out = 1, []
    for day, label in enumerate(php):
        noisy = day < _DAYS349
        build += noisy and rnd.random() < 0.10
        down = {s for s in ("hub", "wp", "github") if noisy and rnd.random() < 0.12}
        out.append((label, wp[day], build, caddy[day], down))
    return out


def _world_up349(world, day):
    """The publishers' answers on `day`; a source that is down raises."""
    php, wp, build, caddy, down = world[day]
    first = min(d for d in range(day + 1) if world[d][3] == caddy)
    up = {**_php_up349(php), **_wp349(wp, str(build)), **_caddy_up349(caddy, _up343._T0343 + first * _up343._DAY343)}
    for source, test in (("wp", lambda u: u == _WPAPI349), ("github", lambda u: "api.github.com" in u),
                         ("hub", lambda u: "registry-1.docker.io" in u)):
        if source in down:
            up.update({u: OSError("down") for u in up if test(u)})
    return up


def _simulate349():
    """(what broke a rule, how many times each pin moved, the pins at the end) of the two hundred days."""
    world, broke, moves = _world349(), [], {"php": 0, "wp": 0, "caddy": 0}
    labels = {_sha349(w[0]): w[0] for w in world}
    prev = (_php349(), _wpstate349(), _wc349.pins("caddy")["version"], _up343._caddy_state343())
    past_php = []
    for day in range(len(world)):
        _day349(day, _world_up349(world, day))
        now = (_php349(), _wpstate349(), _wc349.pins("caddy")["version"], _up343._caddy_state343())
        broke += _broken349(world, day, prev, now, (labels, past_php))
        for i, name in enumerate(("php", "wp", "caddy")):
            moves[name] += now[i] != prev[i]
        prev = now
    return broke, moves, (labels.get(prev[0].split("@")[1]), prev[1][0], prev[2]), world[-1]


def _broken_php349(world, day, label, past):
    """The rules PHP's move to `label` on `day` broke; `past` are the labels it had."""
    held = [world[d][0] for d in range(max(0, day - 7), day + 1) if "hub" not in world[d][4]]
    broke = {"%d php %s not the tag's for a week" % (day, label): day < 7 or set(held) != {label},
             "%d php back to %s" % (day, label): label in past,
             "%d php moved while its registry was down" % day: "hub" in world[day][4]}
    past.append(label)
    return [why for why, so in broke.items() if so]


def _broken349(world, day, prev, now, seen):
    """The rules `now` broke on `day`, coming from `prev`."""
    labels, past_php = seen
    down = world[day][4]
    out = _broken_php349(world, day, labels.get(now[0].split("@")[1]), past_php) if now[0] != prev[0] else []
    version, digest = now[1]
    built = {_sha349("wp %s php8.3-apache b%d" % (version, w[2])) for w in world}
    if version != _FLOOR349["sites"]["wordpress"]["version"] and digest not in built:
        out.append("%d WordPress %s with another version's image" % (day, version))
    for i, source in ((1, "wp"), (2, "github")):
        old, new = (prev[1][0], version) if i == 1 else (prev[2], now[2])
        out += ["%d %s back from %s to %s" % (day, source, old, new)] * (_src349.key(new) < _src349.key(old))
        out += ["%d %s moved while down" % (day, source)] * (new != old and source in down)
        out += ["%d %s took the withdrawn %s" % (day, source, new)] * (".66" in new)
    if now[2].startswith("2.50") and now[3][3:] != (_sha349("caddy " + now[2])[7:15], _sha349("builder " + now[2])[7:15]):
        out.append("%d Caddy %s with other images" % (day, now[2]))
    return out


_many349 = _clean349(_s349_many_rebuilds)
eq("resolver: a tag rebuilt forty times moves the pin forward each time, never back to the catalog's old digest, and a "
   "catalog changed elsewhere keeps the pin in use", _many349, (True, True))
eq("resolver: an image digest withdrawn after a day is never taken, whether the tag goes back or a fixed one replaces "
   "it, and the fixed one is taken only after its own week",
   _clean349(_s349_withdrawn), [[20, 0, 0], [7, 0, 13]])
eq("resolver: a digest that left the tag and came back counts its week from its return",
   _clean349(_s349_returns), [False, False, True])
eq("resolver: a release its source no longer lists is not taken a week later; one still listed is (control)",
   _clean349(_s349_release_gone), [False, True])
_down349 = _clean349(_s349_source_down)
_b1_349, _b2_349 = ("99.1", _sha349("wp 99.1 php8.3-apache b1")), ("99.1", _sha349("wp 99.1 php8.3-apache b2"))
eq("resolver: WordPress's version and image move together and stay together while its version check is down (its own "
   "image still followed, a week later) or while the registry is", _down349,
   [False, _b1_349] + [_b1_349] * 7 + [_b2_349] * 4)
eq("resolver: a release counts its age from its newest file (one replaced 2 days ago on a year-old release waits)",
   _clean349(_s349_files_changed), [False, True])
eq("resolver: an archive replaced under the same version starts its age again and is taken with its new checksum",
   _clean349(_s349_new_images), ["", "", "", "e"])
eq("resolver: a release is taken with the images its tags have on that day, not the ones first seen",
   _clean349(_s349_wp_images_at_take), ("99.1", _sha349("wp 99.1 php8.3-apache b3")))
_moved349 = _clean349(_s349_migrated)
_old349, _mix349 = _moved349[0], _moved349[1]
_was349 = (_PHP349 + _sha349("php 1"), _b1_349)
eq("resolver: a result kept by release 2026.12.19 is read on: no pin moves at the next pass or under a changed catalog, "
   "and the digest it was waiting for is taken when its week is over",
   _old349, [_was349] * 4 + [(_PHP349 + _sha349("php 2"), _b1_349)])
eq("resolver: one that kept the older version's image beside WordPress's new version gets that version's own image back",
   _mix349[2:], [_was349, _was349, (_PHP349 + _sha349("php 2"), _b1_349)])
_sim349 = _clean349(_simulate349)
eq("resolver: over 200 days of daily passes with rebuilds, withdrawals and sources down, no pin goes back, takes a "
   "withdrawn value, moves while its source is down or is split from its version's images", _sim349[0], [])
check("resolver: ...and every pin still moves (at least five PHP digests, every WordPress and Caddy release that "
      "stayed), ending on what its publisher holds",
      _sim349[1]["php"] >= 5 and _sim349[1]["wp"] >= 4 and _sim349[1]["caddy"] >= 3
      and _sim349[2] == (_sim349[3][0], _sim349[3][1], _sim349[3][3]), repr(_sim349[1:]))


# ── 3. a website's folder against links its own code swaps ──────────────────────────────────────
_TMP349 = _tf349.mkdtemp(prefix="p349-")
_USER349 = "ws349"
_UNIT349 = "the account's own unit"
# Between the host-side check of where a path resolves and its use, the check's own realpath and cd hand the folder
# to the swapper once: site349 becomes a link to a folder of the account the website cannot reach itself.
_RACE349 = {
    "BASH_FUNC__swap349%%": '() { case "$1" in *site349*) if mkdir "$P349/asked" 2>/dev/null; then : > "$P349/go"; '
                            'for i in $(seq 250); do [ -e "$P349/go" ] || break; sleep 0.02; done; fi ;; esac; }',
    "BASH_FUNC_realpath%%": '() { command realpath "$@"; local r=$?; _swap349 "$*"; return $r; }',
    "BASH_FUNC_cd%%": '() { _swap349 "$*"; builtin cd "$@"; }',
}
_SWAPPER349 = ('for i in $(seq 1500); do [ -e "$P349/go" ] && break; sleep 0.02; done; '
               'mv -T -- "$P349/site349" "$P349/site349-was" && ln -s -- "$O349" "$P349/site349"; rm -f -- "$P349/go"')


def _host349(root, race, extra=None):
    """shell_as_game_user in real bash, /home/ws349 being `root`; with `race` the folder is swapped under its check.

    `extra`: more of its environment.
    """
    docroot, outside = root + "/site/html", root + "/panel-websites"
    env = dict(_os349.environ, P349=docroot, O349=outside, **(_RACE349 if race else {}), **(extra or {}))

    def run(_server, user, sh, timeout=30, selfname=None, scope=False, stdin_text=None):
        del selfname, scope
        feed = b"" if stdin_text is None else stdin_text if isinstance(stdin_text, bytes) else stdin_text.encode() \
            if isinstance(stdin_text, str) else b"".join(c if isinstance(c, bytes) else c.encode() for c in stdin_text)
        swapper = _sp349.Popen(["bash", "-c", _SWAPPER349], env=env) if race else None  # nosec B603 B607
        # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit.dangerous-subprocess-use-audit
        p = _sp349.run(["bash", "-c", sh.replace("/home/%s" % user, root)], input=feed, env=env,  # nosec B603 B607
                       capture_output=True, timeout=timeout, check=False)
        if swapper is not None:
            swapper.kill()
            swapper.wait()
        return p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace"), p.returncode
    return run


def _tar349():
    """A clean tar of one file, as the archive check hands it to extract()."""
    out = _io349.BytesIO()
    with _tar_mod349.open(fileobj=out, mode="w") as tf:
        info = _tar_mod349.TarInfo("unpacked.php")
        info.size = 4
        tf.addfile(info, _io349.BytesIO(b"mine"))
    out.seek(0)
    return out


_DIR349 = "site/html/site349"
_OPS349 = {
    "upload": lambda: _fi349.upload_file(None, _USER349, _DIR349, "new.php", b"mine")[0],
    "save": lambda: _fi349.write_file(None, _USER349, _DIR349 + "/unit", "mine")[0],
    "new folder": lambda: _fi349.create_path(None, _USER349, _DIR349, "made", "folder")[0],
    "rename": lambda: _fi349.rename_path(None, _USER349, _DIR349 + "/unit", "other")[0],
    "delete": lambda: _fi349.delete_path(None, _USER349, _DIR349 + "/unit")[0],
    "unpack": lambda: _wf349.extract(None, _USER349, _DIR349 + "/deep", _tar349())[0],
    "read": lambda: _UNIT349 in (_fi349.read_file(None, _USER349, _DIR349 + "/unit")[0] or ""),
}


def _op349(name, race):
    """(whether operation `name` said it did it, whether the account's folder outside the website is as it was)."""
    root = _tf349.mkdtemp(prefix="home-", dir=_TMP349)
    outside, inside = root + "/panel-websites", root + "/" + _DIR349
    for folder, text in ((outside, _UNIT349), (inside, "the website's")):
        _os349.makedirs(folder + "/deep")
        with open(folder + "/unit", "w", encoding="ascii") as fh:
            fh.write(text)
    _p9_patch(_core349, "shell_as_game_user", _host349(root, race))
    with _fi349.confined_to("site/html"):
        did = _OPS349[name]()
    if race and not _os349.path.islink(inside):
        return "the folder was not swapped", _os349.listdir(inside)
    with open(outside + "/unit", encoding="ascii") if _os349.path.exists(outside + "/unit") else _io349.StringIO() as fh:
        left = sorted(_os349.listdir(outside)) + _os349.listdir(outside + "/deep")
        return bool(did), (left, fh.read()) == (["deep", "unit"], _UNIT349)


def _files349():
    """{operation: result} undisturbed, with the folder swapped, and swapped with one or both protections out.

    Third: no hold (the folder check alone). Fourth: no folder check (the kernel's hold alone). Last: neither.
    """
    out = [{name: _op349(name, race) for name in _OPS349} for race in (False, True)]
    _p9_patch(_fi349, "_held", lambda _user, sh: sh)
    out.append({name: _op349(name, True) for name in _OPS349})
    _p9_restore_all()
    _p9_patch(_fi349, "_inside_sh", lambda _user: ": ; ")
    _p9_patch(_fi349, "_confine_guard", lambda _user, _var: "")
    out.append({name: _op349(name, True) for name in _OPS349})
    _p9_patch(_fi349, "_held", lambda _user, sh: sh)
    out.append({name: _op349(name, True) for name in _OPS349})
    return out


def _through349(held):
    """Whether a shell that checks nothing writes through a link out of the website's folder."""
    root = _tf349.mkdtemp(prefix="link-", dir=_TMP349)
    docroot, outside = root + "/site/html", root + "/panel-websites"
    _os349.makedirs(docroot)
    _os349.makedirs(outside)
    _os349.symlink(outside, docroot + "/site349")
    sh = 'printf mine > "%s/plain"; printf mine > "%s/site349/planted"' % (docroot, docroot)
    _sp349.run(["bash", "-c", _hold349.held_sh(docroot, sh) if held else sh], capture_output=True,  # nosec B603 B607
               timeout=30, check=False)
    return _os349.path.exists(docroot + "/plain"), _os349.path.exists(outside + "/planted")


def _not_held349():
    """What a file operation answers on a host whose kernel has no hold: nothing run, FolderNotHeld."""
    ran = []

    def shell(_server, _user, sh, **_kw):
        ran.append(sh)
        return _hold349.NOT_HELD + "\n", "", 9
    _p9_patch(_core349, "shell_as_game_user", shell)
    try:
        with _fi349.confined_to("site/html"):
            _fi349.upload_file(None, _USER349, _DIR349, "new.php", b"mine")
    except _fi349.FolderNotHeld:
        return "refused", len(ran)
    return "went on", len(ran)


def _sftp349():
    """sftp_child349.py's results."""
    helper = _os349.path.join(_os349.path.dirname(_os349.path.abspath(__file__)), "sftp_child349.py")
    scratch = _tf349.mkdtemp(prefix="sftp-", dir=_TMP349)
    argv = [_sys349.executable, "-I", "-W", "ignore", helper, scratch]
    p = _sp349.run(argv, capture_output=True, text=True, timeout=120, check=False)  # nosec B603
    lines = [ln for ln in p.stdout.splitlines() if ln.startswith("{")]
    return _json349.loads(lines[-1]) if lines else {"error": p.stderr[-400:]}


try:
    _plain349, _raced349, _unheld349, _unchecked349, _bare349 = _files349()
    _p9_restore_all()
    eq("website files: upload, save, new folder, rename, delete and unpack work in the website's folder, and a read there "
       "gives the website's file", {k: v[0] for k, v in _plain349.items()}, {k: k != "read" for k in _OPS349})
    eq("website files: a folder the site's code swaps for a link between the check and the use leads nowhere (no "
       "operation reaches the account's own folder)", _raced349, {k: (False, True) for k in _OPS349})
    eq("website files: ...and the check of the folder a command has entered refuses that swap without the kernel's hold",
       _unheld349, {k: (False, True) for k in _OPS349})
    eq("website files: ...and with that check out, the kernel's hold alone keeps every operation in the folder",
       _unchecked349, {k: (False, True) for k in _OPS349})
    # A new folder and a rename still refuse there: each has a check of its own for a path through a linked folder.
    eq("website files: with neither, the operations reach the account's own folder (control)",
       {k: v[0] if k == "read" else not v[1] for k, v in _bare349.items()},
       {k: k not in ("new folder", "rename") for k in _OPS349})
    eq("website files: the kernel's hold alone keeps a command that checks nothing from writing through a link, and lets "
       "it write in the folder; without it the write lands outside (control)",
       [_through349(True), _through349(False)], [(True, False), (True, True)])
    eq("website files: a host whose kernel cannot hold the folder is refused, not used without it",
       _not_held349(), ("refused", 1))
    _p9_restore_all()
    _dav349 = _sftp349()
    _fine349 = {"put": True, "over": True, "get": "mine2", "mkdir": True, "rename": True, "chmod": True, "mode": "0o640",
                "remove": True, "rmdir": True}
    _site349 = _dav349.get("site", _dav349)
    eq("website sftp: uploads, reads, folders, renames, permissions and removals work in the website's folder",
       _site349.get("inside", _site349), _fine349)
    eq("website sftp: nothing is read, written, changed or removed through a folder swapped for a link",
       (_site349.get("through"), _site349.get("outside")),
       ({"put": False, "over": False, "get": None, "mkdir": False, "rename": False, "chmod": False, "remove": False},
        {n: "the account's own 600" for n in ("kept", "moved", "unit")}))
    eq("website sftp: a game server's session is started as before (control: its own link still leads where it did)",
       (_dav349.get("game", {}).get("inside"), _dav349.get("game", {}).get("through", {}).get("get")),
       (_fine349, "the account's own"))
finally:
    _p9_restore_all()
    _shutil349.rmtree(_TMP349, ignore_errors=True)


# ── 4. connections that have not signed in ──────────────────────────────────────────────────────
def _slots349(addresses):
    """How many of `addresses` the SFTP service lets in while none of them signs in, and what is left once all go."""
    svc = _srv349.Service.__new__(_srv349.Service)
    svc._lock, svc._conns, svc._unauth = _threading349.Lock(), 0, {}
    ins = [ip for ip in addresses if svc._admit(ip)]
    for ip in ins:
        svc._release(ip, True)
    return len(ins), (svc._conns, svc._unauth)


eq("sftp: one IPv6 /64 holds no more sign-in connections than one address may",
   _slots349(["2001:db8:1:2::%x" % n for n in range(1, 41)]), (_srv349.MAX_UNAUTH_PER_ADDRESS, (0, {})))
eq("sftp: clients of other networks are each let in (control)",
   _slots349(["2001:db8:1:%x::1" % n for n in range(1, 21)] + ["192.0.2.%d" % n for n in range(1, 21)]), (40, (0, {})))


# ── 5. the Advanced php.ini ─────────────────────────────────────────────────────────────────────
_OPEN349 = ['"abc', '"C:\\"', "'abc", 'a"b', "(1 | 2", '"a" "b']
_WHOLE349 = ["", "128M", '"my value"', '"a \\"word\\""', "'x'", "E_ALL & ~(E_NOTICE | E_STRICT)", '5 ; the "old" value', '"a" ; note']
eq("php.ini (Advanced): a value that leaves a quote or a bracket open at the end of its line is refused; whole ones, "
   "expressions and comments pass (control)",
   ([v for v in _OPEN349 if not _web349.php_ini_problems("default_charset = " + v)],
    [v for v in _WHOLE349 if _web349.php_ini_problems("default_charset = " + v)]), ([], []))


def _ini349(custom):
    """The php.ini lines of a PHP site whose Advanced text is `custom`."""
    site = _types349.SimpleNamespace(id=349, kind="php", app="", php_settings="{}", php_ini_custom=custom, opcache=False,
                                     full_outbound=False, php_version="8.3")
    _p9_patch(_web349, "uses_prepend", lambda _site: False)
    try:
        return _web349.php_ini(site).splitlines()
    finally:
        _p9_restore_all()


_forced349 = ["%s = %s" % kv for kv in _web349.PHP_FORCED]
_lines349 = _ini349("max_file_uploads = 5\n")
_at349 = _lines349.index("max_file_uploads = 5")
eq("php.ini: the panel's hardening stands before the site's Advanced lines and after them, so a line PHP cannot read "
   "removes none of it", ([ln for ln in _lines349[:_at349] if ln in _forced349], _lines349[-len(_forced349):]),
   (_forced349, _forced349))


# ── 6. a backup of a busy site ──────────────────────────────────────────────────────────────────
def _backup349(status):
    """(made, its files in ~/site/backups) of a backup whose tar writes its archive and ends with `status`."""
    top = _tf349.mkdtemp(prefix="p349-backup-")
    try:
        _os349.makedirs(top + "/site/html")
        with open(top + "/site/html/index.php", "w", encoding="ascii") as fh:
            fh.write("page")
        _p9_patch(_core349, "shell_as_game_user", _host349(top, False, {
            "BASH_FUNC_tar%%": '() { command tar "$@" && return %d; }' % status}))
        made, _said, name = _wb349.create(None, _USER349, 3)
        files = _os349.listdir(top + "/site/backups")
        return made, files == [name] if made else files
    finally:
        _p9_restore_all()
        _shutil349.rmtree(top, ignore_errors=True)


eq("website backup: one during which a file changed (tar's status 1) is kept; one tar could not finish (2) is removed "
   "and said to have failed; a quiet one is made (control)",
   [_backup349(status) for status in (1, 2, 0)], [(True, True), (False, []), (True, True)])
