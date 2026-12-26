"""Part 340 of the unit suite: PHP verifies TLS, a per-site allow_url_fopen switch, and each app's own update hosts.

1. TLS for PHP: the php.ini a PHP settings save writes names the image's CA bundle (openssl.cafile, curl.cainfo)
   after the site's own lines, and the Advanced editor refuses both keys (MyBB turned certificate checks off when
   PHP named no bundle, and accepted any certificate).
2. allow_url_fopen on the PHP tab: Off by default (OWASP's value), saved On from the form's switch and written in
   the php.ini, shown back by the site's answer, with a note naming MyBB's File Verification while it is on.
3. Each one-click PHP app reaches its own update hosts through the egress proxy (only WordPress did): the install
   writes the proxy's unit with that app's hosts only, forwards the proxy (3128) and its name service (53/udp),
   names the proxy in the container's environment for libcurl (never HTTP_PROXY) and prepends the stream-context
   file to the php.ini; a PHP settings save writes that file with the php.ini (a php.ini naming a missing prepend
   file stops every request). Full egress and a plain PHP site get none of it; WordPress keeps its own setup.
4. The proxy: its name service answers a listed host's addresses and REFUSES any other name; a tunnel to an
   address is let through only for an address it gave a listed host and a TLS hello naming that host; phpBB's
   plain-HTTP version check is fetched over HTTPS with the certificate checked; another host is refused.

HOW IT RUNS. part12's app and its database. ssh_manager.websites' install and PHP apply run for real down to the
account's shell, which is recorded (nothing reaches a host: part12's tripwire is armed). The proxy runs in this
process over socket pairs with its name lookups and connections stubbed, and as its own process on a free
loopback port, as its unit starts it, for what needs no lookup.
"""
import base64 as _b64340
import os
import re as _re340
import socket as _so340
import ssl as _ssl340
import struct as _st340
import subprocess as _sp340  # nosec B404 - python3 -I over the egress proxy the bundle carries, on 127.0.0.1
import sys
import tempfile as _tmp340
import threading as _th340
import time as _time340

from flask import g as _g340

from unit.part01 import check, eq
from unit.part12 import _P9_TRIPPED, _p9, _p9_arm, _p9_client, _p9_json, _p9_patch, _p9_restore_all
from unit.part301 import _COMMON301, _node301, _page301
from panel.core import config as _cfg340
from panel.db.models import RemoteServer as _Remote340, User as _User340, Website as _Site340, db as _db340
from panel.ops.ssh_manager import websites as _sw340
from panel.services import websites as _ws340
from panel.services import websites_catalog as _wc340
from panel.services import websites_egress as _eg340

_TOKEN340 = "r" * 40
_ROWS340 = {"sites": [], "remotes": [], "users": []}
_SH340 = []
# The image's CA bundle, and each app's own update hosts, pinned as literals (read from the projects' source).
_CA340 = "/etc/ssl/certs/ca-certificates.crt"
_HOSTS340 = {"mybb": ["mybb.com"], "phpbb": ["version.phpbb.com"], "drupal": ["updates.drupal.org"]}
_PREPEND340 = "/run/panel/egress-streams.php"
_PROBE340 = {"uid": 1006, "gid": 1006, "splice": True, "cpu_delegated": True, "os": "26.04",
             "podman": "podman version 5.7.0"}


def _post340(uid, path, body=None):
    _g340.pop("_login_user", None)
    return _p9_client(uid).post(path, json=body or {})


def _rows340():
    r = _Remote340(name="p340-host", host="127.0.0.1", port=22, username="u", auth_method="key", auth_credential="",
                   is_local=True, public_ip="198.51.100.80")
    su = _User340(username="p340-super", password_hash=os.urandom(8).hex(), is_superadmin=True, is_active=True)
    _db340.session.add_all([r, su])
    _db340.session.commit()
    _ROWS340["remotes"].append(r.id)
    _ROWS340["users"].append(su.id)
    return r, su


def _site340(host, name, kind="php", **kw):
    s = _Site340(remote_id=host.id, name=name, kind=kind, state="running", php_version="8.4",
                 proxy_secret=_cfg340.encrypt_secret(_TOKEN340), **kw)
    _db340.session.add(s)
    _db340.session.flush()
    s.account, s.port = "ws%d" % s.id, 20000 + s.id % 900
    _db340.session.commit()
    _ROWS340["sites"].append(s.id)
    return s


def _as_site340(remote, account, sh, timeout=120, stdin_text=None):
    """The account's shell, recorded; it answers as a host where each step worked."""
    _SH340.append((account, sh, stdin_text or ""))
    return True, ""


def _seams340():
    _p9_patch(_sw340, "_as_site", _as_site340)
    _p9_patch(_sw340, "_ids", lambda remote, site: ((1006, 1006), dict(_PROBE340)))
    _p9_patch(_sw340, "runtime_ready", lambda remote: "")
    _p9_patch(_sw340, "_helper", lambda remote, verb, args=(), timeout=120, doc=None: (True, "account=exists"))
    _p9_patch(_sw340, "quota_set", lambda *a, **k: (True, "quota"))
    _p9_patch(_sw340, "cpu_limit", lambda *a, **k: (True, "container"))
    _p9_patch(_sw340, "proxy_status", lambda remote, proxy=None: (True, "installed=yes\n"))
    _p9_patch(_sw340, "site_probe", lambda remote, site: (False, "The website's host did not answer."))
    _p9_patch(_sw340, "site_logs", lambda remote, site: (True, ""))


def _file340(stdin, path):
    """The file at `path` (relative to the account's home) in a bundle, or None when it is not in it."""
    for line in stdin.splitlines():
        p, _sp, data = line.partition(" ")
        if p == path:
            return _b64340.b64decode(data).decode("utf-8")
    return None


def _install340(su, site):
    """(status, install shell, its bundle, start shell) of POST /websites/<id>/update-image."""
    del _SH340[:]
    r = _post340(su.id, "/websites/%d/update-image" % site.id)
    inst = [(sh, stdin) for _a, sh, stdin in _SH340 if "SITE_FILES_REFUSED" in sh]
    starts = [sh for _a, sh, _i in _SH340 if "reset-failed" in sh]
    sh, stdin = inst[-1] if inst else ("", "")
    return r.status_code, sh, stdin, starts[-1] if starts else ""


def _php_save340(su, site, body):
    """(status, the bundle the PHP apply wrote) of POST /websites/<id>/php."""
    del _SH340[:]
    r = _post340(su.id, "/websites/%d/php" % site.id, body)
    stdins = [stdin for _a, _sh, stdin in _SH340 if stdin]
    return r.status_code, stdins[-1] if stdins else ""


def _ini340(stdin):
    return _file340(stdin, _ws340.CONF + "/php.ini") or ""


def _last340(ini, key):
    """The value PHP reads for `key` in a php.ini text (its last line), None when it is not set."""
    got = None
    for ln in ini.splitlines():
        k, sep, v = ln.partition("=")
        if sep and k.strip() == key:
            got = v.strip()
    return got


# ── 1. TLS for PHP ────────────────────────────────────────────────────────────────────────────────
def _s1_tls(host, su):
    site = _site340(host, "p340-tls")
    code, stdin = _php_save340(su, site, {"settings": {"memory_limit": "128M"}, "custom": "max_file_uploads = 5"})
    ini = _ini340(stdin)
    lines = [ln.strip() for ln in ini.splitlines()]
    after = lines.index("max_file_uploads = 5") if "max_file_uploads = 5" in lines else len(lines)
    eq("TLS (POST /websites/<id>/php): the php.ini names the image's CA bundle for openssl and curl, after the site's "
       "own lines, so an app that asks PHP for its bundle verifies certificates (MyBB accepted any certificate); "
       "the hardening lines before them stay (control)",
       (code, _last340(ini, "openssl.cafile"), _last340(ini, "curl.cainfo"),
        all(len(lines) - 1 - lines[::-1].index(k) > after for k in ("openssl.cafile = " + _CA340, "curl.cainfo = " + _CA340) if k in lines),
        _last340(ini, "allow_url_include"), _last340(ini, "expose_php")),
       (200, _CA340, _CA340, True, "Off", "Off"))
    refused = [_php_save340(su, site, {"custom": text})[0] for text in ("openssl.cafile =", "curl.cainfo = /tmp/x.pem")]
    eq("TLS (POST /websites/<id>/php, the Advanced editor): a line setting openssl.cafile or curl.cainfo is refused "
       "(it could turn the check off); another line is saved (control)",
       (refused, _php_save340(su, site, {"custom": "max_file_uploads = 6"})[0]), ([400, 400], 200))


# ── 2. allow_url_fopen ────────────────────────────────────────────────────────────────────────────
def _answer340(su, site):
    _g340.pop("_login_user", None)
    return _p9_json(_p9_client(su.id).get("/api/websites/%d" % site.id))


def _s2_fopen(host, su):
    site = _site340(host, "p340-fopen", app_recipe="mybb")
    before = ((_answer340(su, site).get("php") or {}).get("settings") or {}).get("allow_url_fopen")
    code, stdin = _php_save340(su, site, {"settings": {"allow_url_fopen": True}})
    on = _last340(_ini340(stdin), "allow_url_fopen")
    shown = ((_answer340(su, site).get("php") or {}).get("settings") or {}).get("allow_url_fopen")
    off = _last340(_ini340(_php_save340(su, site, {"settings": {"allow_url_fopen": False}})[1]), "allow_url_fopen")
    bad = _php_save340(su, site, {"settings": {"allow_url_fopen": "maybe"}})[0]
    eq("allow_url_fopen (GET /api/websites/<id>, POST /websites/<id>/php): Off for a site that never set it, the "
       "form's switch saves On and the php.ini PHP reads says On, the page is told On, switching it back writes Off, "
       "and a value that is not On or Off is refused",
       (before, code, on, shown, off, bad), ("Off", 200, "On", "On", "Off", 400))
    fresh = _site340(host, "p340-fresh")
    eq("allow_url_fopen control: a new site's php.ini leaves it Off (OWASP PHP Configuration Cheat Sheet, \"PHP general "
       "settings\"), and allow_url_include stays forced Off after the site's own lines whatever is chosen",
       (_last340(_ws340.php_ini(fresh), "allow_url_fopen"), _last340(_ini340(stdin), "allow_url_include")), ("Off", "Off"))
    _s2_note()


def _s2_note():
    """The PHP tab's note while the switch is on (js/website_tuning.js), through the page's own scripts."""
    from types import SimpleNamespace
    from unit.part12 import P9_ADMIN
    page = _page301("website.html", P9_ADMIN, site=SimpleNamespace(id=7, name="board", kind="php"), can_manage=True,
                    can_files=True, site_admin=True)
    data = {"success": True, "site": {"id": 7, "name": "board", "kind": "php", "state": "running", "enabled": True,
                                      "limits": {"mem_mb": 512, "disk_mb": 2048}},
            "logs": [], "domains": [], "dns": {},
            "php": {"versions": [{"version": "8.4"}], "version": "8.4", "custom": "",
                    "settings": {"memory_limit": "40M", "display_errors": "Off", "allow_url_fopen": "@ON@"}}}
    scenario = r"""
  for (let i = 0; i < 4; i++) await tick();
  const sw = $('wphp-allow_url_fopen');
  return {checked: !!(sw && sw.checked), notes: WS.phpNotes()};
"""
    got = {}
    for state in ("On", "Off", "mybb"):
        answer = _replace340(data, "@ON@", "Off" if state == "mybb" else state)
        if state == "mybb":
            answer["site"]["app"] = "mybb"
        got[state] = _node301(page, _COMMON301 + ["website_site.js", "website_tuning.js"], scenario,
                              routes={"/api/websites/7": answer})
    note = ("allow_url_fopen is on: PHP code can open web addresses as files. OWASP recommends Off. MyBB's File "
            "Verification needs it on. It is still saved.")
    hint = "MyBB's File Verification needs allow_url_fopen on. Off is OWASP's value: turn it on only if you use File Verification."
    eq("allow_url_fopen (the PHP tab, js/website_tuning.js): the switch shows the saved On, and a note says OWASP "
       "recommends Off and names MyBB's File Verification (a note, the value is still saved); Off shows no note; Off on "
       "a MyBB site says its File Verification needs it on (it only says 'a problem communicating with the MyBB server')",
       (got["On"], got["Off"], got["mybb"]),
       ({"checked": True, "notes": [note]}, {"checked": False, "notes": []}, {"checked": False, "notes": [hint]}))


def _replace340(obj, old, new):
    if isinstance(obj, dict):
        return {k: _replace340(v, old, new) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_replace340(v, old, new) for v in obj]
    return new if obj == old else obj


# ── 3. each app's own hosts ───────────────────────────────────────────────────────────────────────
def _unit_argv340(stdin):
    unit = _file340(stdin, "%s/%s.service" % (_ws340.USER_UNIT_DIR, _ws340.EGRESS_UNIT)) or ""
    m = _re340.search(r"^ExecStart=/usr/bin/python3 -I %h/\S+/egress_proxy\.py (\d+) (.+)$", unit, _re340.M)
    return (int(m.group(1)), m.group(2).split()) if m else (None, [])


def _quadlet340(stdin):
    return _file340(stdin, "%s/%s.container" % (_ws340.QUADLET_DIR, _ws340.UNIT)) or ""


def _forwards340(quadlet):
    """{(proto, inner port): host port} of the pasta forwards in a unit's Network= line."""
    net = next((ln for ln in quadlet.splitlines() if ln.startswith("Network=")), "")
    return {("tcp" if f == "-T" else "udp", int(a)): int(b)
            for f, a, b in _re340.findall(r"(?:^|,)(-[TU]),(\d+):(\d+)(?=,|$)", net[len("Network="):])}


def _env340(quadlet):
    return sorted(ln[len("Environment="):] for ln in quadlet.splitlines() if ln.startswith("Environment="))


def _egress_view340(stdin, start):
    """What one install gave the site's way out: hosts, forwards, environment, prepend line and file, unit started."""
    port, hosts = _unit_argv340(stdin)
    quadlet = _quadlet340(stdin)
    fw = _forwards340(quadlet)
    return {"hosts": hosts, "proxy": fw.get(("tcp", 3128)) == port and port is not None,
            "names": fw.get(("udp", 53)) == port and port is not None, "env": _env340(quadlet),
            "prepend": _last340(_ini340(stdin), "auto_prepend_file"),
            "file": _file340(stdin, _ws340.PREPEND_FILE), "started": "enable %s.service" % _ws340.EGRESS_UNIT in start}


_URL340 = "http://127.0.0.1:3128"
_ENV340 = sorted(["https_proxy=" + _URL340, "HTTPS_PROXY=" + _URL340, "http_proxy=" + _URL340,
                  "no_proxy=localhost,127.0.0.1", "NO_PROXY=localhost,127.0.0.1"])


def _s3_apps(host, su):
    got, want = {}, {}
    for app, hosts in sorted(_HOSTS340.items()):
        code, _sh, stdin, start = _install340(su, _site340(host, "p340-" + app, app_recipe=app))
        view = _egress_view340(stdin, start)
        got[app] = (code, view["hosts"], view["proxy"], view["names"], view["env"], view["prepend"], view["started"])
        want[app] = (200, hosts, True, True, _ENV340, _PREPEND340, True)
    eq("apps (POST /websites/<id>/update-image, MyBB, phpBB and Drupal): each gets the egress proxy with its own "
       "project's update hosts only, the container's 3128 and 53/udp forwarded to the proxy's port, the proxy named "
       "for libcurl (never HTTP_PROXY: httpoxy), the stream-context file prepended, and the unit started with the site",
       got, want)
    code, _sh, stdin, _start = _install340(su, _site340(host, "p340-mybb2", app_recipe="mybb"))
    text = _file340(stdin, _ws340.PREPEND_FILE) or ""
    eq("apps (MyBB's install): the prepend file is in the bundle where the php.ini names it (mounted read-only at "
       "/run/panel), and it sets PHP's default stream context to the proxy, so file_get_contents of an https address "
       "(File Verification) goes through it",
       (code, text.startswith("<?php\n"), "stream_context_set_default(['http' => ['proxy' => 'tcp://127.0.0.1:3128']]);"
        in text, "?>" in text, "Volume=/home/%s/%s:%s:ro" % ("ws%d" % _ROWS340["sites"][-1], _ws340.RUN_DIR,
                                                                _ws340.RUN_IN) in _quadlet340(stdin).splitlines()),
       (200, True, True, False, True))
    _s3_controls(host, su)
    _s3_old_catalog(host, su)
    _s3_php_save(host, su)


def _s3_controls(host, su):
    plain = _egress_view340(*_install340(su, _site340(host, "p340-plain"))[2:4])
    smf = _egress_view340(*_install340(su, _site340(host, "p340-smf", app_recipe="smf"))[2:4])
    keys = ("hosts", "proxy", "names", "env", "prepend", "file")
    eq("apps control (SMF): no proxy, forward, environment or prepend, like a plain PHP site; its fetcher refuses any "
       "answer whose primary_ip is not the host's own (a proxy's 127.0.0.1), so a list would only widen its reach",
       ({k: smf[k] for k in keys}, "smf" in _ws340.APP_EGRESS_HOSTS, list(_wc340.EGRESS_HOSTS).count("www.simplemachines.org")),
       ({"hosts": [], "proxy": False, "names": False, "env": [], "prepend": None, "file": None}, False, 0))
    full_site = _site340(host, "p340-full", app_recipe="mybb", full_egress=True)
    _code, full_sh, full_stdin, full_start = _install340(su, full_site)
    full = _egress_view340(full_stdin, full_start)
    wp = _egress_view340(*_install340(su, _site340(host, "p340-wp", kind="wordpress", app_recipe="wordpress"))[2:4])
    eq("apps, controls: a plain PHP site gets no proxy, forward, environment or prepend; a MyBB site with full egress "
       "none either, its old unit stopped and its old prepend file removed; WordPress keeps its own hosts and setup "
       "(its wp-config names the proxy: no environment, no prepend) and gains the name service",
       ({k: plain[k] for k in ("hosts", "proxy", "names", "env", "prepend", "file")},
        {k: full[k] for k in ("hosts", "proxy", "names", "env", "prepend", "file")},
        "systemctl --user disable --now %s.service 2>/dev/null; rm -f %s %s; " % (
            _ws340.EGRESS_UNIT, _ws340.EGRESS_HOSTS_FILE, _ws340.PREPEND_FILE) in full_sh,
        (wp["hosts"], wp["proxy"], wp["names"], wp["env"], wp["prepend"], wp["file"])),
       ({"hosts": [], "proxy": False, "names": False, "env": [], "prepend": None, "file": None},
        {"hosts": [], "proxy": False, "names": False, "env": [], "prepend": None, "file": None}, True,
        (sorted(_ws340.WP_EGRESS_HOSTS), True, True, [], None, None)))


def _s3_old_catalog(host, su):
    """A signed catalog published before the apps' hosts (its recipes list none) still gives each its own."""
    real = _wc340.recipe
    _p9_patch(_wc340, "recipe", lambda name: {k: v for k, v in (real(name) or {}).items() if k != "egress"})
    try:
        _code, _sh, stdin, _start = _install340(su, _site340(host, "p340-oldcat", app_recipe="phpbb"))
    finally:
        _p9_patch(_wc340, "recipe", real)
    listed = {n: sorted(real(n).get("egress") or []) for n in _HOSTS340}
    eq("apps (a signed catalog whose phpBB recipe lists no hosts): the proxy still reaches phpBB's own; and the "
       "catalog's own recipes list each app's hosts, every one on the catalog's allow list (control)",
       (_unit_argv340(stdin)[1], listed, all(h in _wc340.EGRESS_HOSTS for hs in _HOSTS340.values() for h in hs)),
       (["version.phpbb.com"], _HOSTS340, True))
    bad = dict(real("mybb"), egress=["example.com"])
    eq("apps control: a recipe naming a host off the catalog's allow list is refused (no wildcards, no other host)",
       bool(_wc340.recipe_problems("mybb", bad)), True)


def _s3_php_save(host, su):
    site = _site340(host, "p340-save", app_recipe="drupal")
    code, stdin = _php_save340(su, site, {"settings": {"memory_limit": "128M"}})
    plain = _site340(host, "p340-save-plain")
    _c, plain_stdin = _php_save340(su, plain, {"settings": {"memory_limit": "128M"}})
    eq("apps (POST /websites/<id>/php, a Drupal site): the PHP apply writes the prepend file with the php.ini that names "
       "it (a site installed before, saving its PHP settings, got a php.ini naming a file it did not have: every "
       "request failed); a plain PHP site's save writes its php.ini alone (control)",
       (code, _last340(_ini340(stdin), "auto_prepend_file"), _file340(stdin, _ws340.PREPEND_FILE) is not None,
        sorted(p.split(" ")[0] for p in plain_stdin.splitlines())),
       (200, _PREPEND340, True, [_ws340.CONF + "/php.ini"]))
    before = site.php_settings
    code, stdin = _php_save340(su, site, {"allow_url_fopen": True, "settings": {"memory_limit": "256M"}})
    eq("apps (POST /websites/<id>/php with a field outside settings, as {\"allow_url_fopen\": true}): 400 naming it, "
       "nothing stored and nothing written to the host (it answered \"written and restarted\" and changed nothing)",
       (code, stdin, site.php_settings == before, len(_SH340)), (400, "", True, 0))


# ── 4. the proxy ──────────────────────────────────────────────────────────────────────────────────
def _query340(name, qtype=1, qid=0x2a40):
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.split("."))
    return _st340.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + labels + b"\0" + _st340.pack("!HH", qtype, 1)


def _reply340(data):
    """(rcode, [addresses]) of a DNS reply, (None, []) for none."""
    if len(data) < 12:
        return None, []
    _qid, flags, _qd, count = _st340.unpack("!HHHH", data[:8])
    at = 12
    while data[at]:
        at += 1 + data[at]
    at += 5
    out = []
    for _i in range(count):
        rtype, _cls, _ttl, size = _st340.unpack("!HHIH", data[at + 2:at + 12])
        raw = data[at + 12:at + 12 + size]
        out.append(_so340.inet_ntop(_so340.AF_INET if rtype == 1 else _so340.AF_INET6, raw))
        at += 12 + size
    return flags & 0xF, out


def _ask_dns340(port, query):
    s = _so340.socket(_so340.AF_INET, _so340.SOCK_DGRAM)
    s.settimeout(5)
    try:
        s.sendto(query, ("127.0.0.1", port))
        return _reply340(s.recvfrom(1500)[0])
    except OSError:
        return None, []
    finally:
        s.close()


def _hello340(name):
    """A real TLS ClientHello record asking for `name` (SNI)."""
    inc, out = _ssl340.MemoryBIO(), _ssl340.MemoryBIO()
    obj = _ssl340.create_default_context().wrap_bio(inc, out, server_hostname=name)
    try:
        obj.do_handshake()
    except _ssl340.SSLWantReadError:
        pass  # the hello is written and the handshake waits for the server's answer: the hello is all we need
    return out.read()


def _recv340(sock, n=65536):
    try:
        return sock.recv(n)
    except OSError:
        return b""


def _drain340(sock):
    got = b""
    while True:
        chunk = _recv340(sock)
        if not chunk:
            return got
        got += chunk


_ADDR340 = "104.24.31.89"


def _s4_names(_host, _su):
    """The name service, in this process: the listed host's addresses (lookup stubbed), REFUSED for another name."""
    _p9_patch(_eg340, "resolve", lambda host, port, getaddrinfo=None: [_ADDR340, "2606:4700:20::681a:1f59"]
              if host == "mybb.com" else [])
    udp = _so340.socket(_so340.AF_INET, _so340.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0))
    port = udp.getsockname()[1]
    askers = []
    try:
        for q in (("mybb.com", 1), ("MyBB.com", 28), ("evil.example", 1), ("mybb.com", 16)):
            s = _so340.socket(_so340.AF_INET, _so340.SOCK_DGRAM)
            s.settimeout(5)
            s.sendto(_query340(*q), ("127.0.0.1", port))
            askers.append(s)
        # The queries wait in the socket; the service answers them, then returns when no more come (its socket's
        # timeout, an OSError, is how it ends: no thread is left behind).
        udp.settimeout(0.5)
        _eg340.serve_dns(udp, frozenset(["mybb.com"]))
        got = [_reply340(_recv340(s, 1500)) for s in askers]
    finally:
        udp.close()
        for s in askers:
            s.close()
    eq("names (websites_egress.serve_dns): a listed host's A and AAAA questions get its checked addresses (any case), "
       "another name is REFUSED (nothing is looked up, so nothing leaves through a lookup), another type of the listed "
       "host gets an empty answer",
       got, [(0, [_ADDR340]), (0, ["2606:4700:20::681a:1f59"]), (5, []), (0, [])])
    _s4_tunnels()


def _tunnel340(request, upstream_wanted=True):
    """(the client's first answer, what reached the upstream, connect() called) of one request to handle()."""
    client, proxy_side = _so340.socketpair()
    upstream, far = _so340.socketpair()
    called = []
    _p9_patch(_eg340, "connect", lambda addrs, port=443: called.append(list(addrs)) or upstream)
    slots = _th340.BoundedSemaphore(1)
    slots.acquire()
    t = _th340.Thread(target=_eg340.handle, args=(proxy_side, frozenset(["mybb.com"]), slots), daemon=True)
    t.start()
    for s in (client, far):
        s.settimeout(5)
    client.sendall(request)
    reply = _recv340(client, 64)
    early = _recv340(far) if called and upstream_wanted else b""
    client.close()
    far.close()
    t.join(5)
    upstream.close()
    return reply, early, called


def _s4_tunnels():
    _p9_patch(_eg340, "say", lambda text: None)
    hello = _hello340("mybb.com")
    _eg340.remember("mybb.com", [_ADDR340])
    ok = _tunnel340(b"CONNECT %s:443 HTTP/1.1\r\n\r\n" % _ADDR340.encode() + hello)
    evil = _tunnel340(b"CONNECT %s:443 HTTP/1.1\r\n\r\n" % _ADDR340.encode() + _hello340("evil.example"))
    other = _tunnel340(b"CONNECT 104.24.31.90:443 HTTP/1.1\r\n\r\n" + hello)
    eq("tunnels (websites_egress.handle, a CONNECT to an address: MyBB asks for the address it looked up): let through "
       "for an address the name service gave mybb.com and a TLS hello naming mybb.com, the hello passed on; closed "
       "unconnected for a hello naming another host (a CDN's shared address); refused 403 for an address it never gave",
       ((ok[0], ok[1] == hello, ok[2]), (evil[0], evil[2]), (other[0][:12], other[2])),
       ((b"HTTP/1.1 200 Connection established\r\n\r\n", True, [[_ADDR340]]),
        (b"HTTP/1.1 200 Connection established\r\n\r\n", []), (b"HTTP/1.1 403", [])))
    eq("tunnels control: a CONNECT by name to a listed host still goes through (the address is the stub's)",
       _tunnel340(b"CONNECT mybb.com:443 HTTP/1.1\r\n\r\nHELLO")[:2],
       (b"HTTP/1.1 200 Connection established\r\n\r\n", b"HELLO"))


def _fetch340(request, wrap):
    """(the whole answer to the client, the request the HTTPS side got, the name TLS checked) of one plain request."""
    client, proxy_side = _so340.socketpair()
    upstream, far = _so340.socketpair()
    seen = {}

    def tls(raw, host):
        seen["host"] = host
        return wrap(raw, host)
    _p9_patch(_eg340, "resolve", lambda host, port, getaddrinfo=None: [_ADDR340])
    _p9_patch(_eg340, "connect", lambda addrs, port=443: upstream)
    _p9_patch(_eg340, "_tls", tls)
    slots = _th340.BoundedSemaphore(1)
    slots.acquire()
    allowed = frozenset(["version.phpbb.com", "mybb.com"])
    t = _th340.Thread(target=_eg340.handle, args=(proxy_side, allowed, slots), daemon=True)
    t.start()
    for s in (client, far):
        s.settimeout(5)
    client.sendall(request)
    asked = b""
    if wrap is not None:
        while b"\r\n\r\n" not in asked:
            chunk = _recv340(far)
            if not chunk:
                break
            asked += chunk
        far.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
        far.close()
    answer = _drain340(client)
    client.close()
    t.join(5)
    upstream.close()
    return answer, asked, seen.get("host")


def _s4_upgrade(_host, _su):
    _p9_patch(_eg340, "say", lambda text: None)
    req = (b"GET http://version.phpbb.com/phpbb/versions.json HTTP/1.1\r\nHost: version.phpbb.com\r\n"
           b"User-Agent: phpBB/3.3.19\r\nProxy-Authorization: Basic c2VjcmV0\r\nAccept: */*\r\n\r\n")
    answer, asked, name = _fetch340(req, lambda raw, host: raw)
    lines = asked.decode("ascii", "replace").split("\r\n")
    eq("plain HTTP (websites_egress.handle, phpBB's version check: GET http://version.phpbb.com/...): fetched over "
       "HTTPS with the certificate checked for that name, the request rebuilt with its path, its Host, its User-Agent "
       "and Accept and no proxy header, and the answer passed back",
       (name, lines[0], "Host: version.phpbb.com" in lines, "User-Agent: phpBB/3.3.19" in lines,
        any("Proxy-Authorization" in ln or "c2VjcmV0" in ln for ln in lines), "Connection: close" in lines,
        answer.endswith(b"\r\n\r\n{}")),
       ("version.phpbb.com", "GET /phpbb/versions.json HTTP/1.1", True, True, False, True, True))
    path_form = _fetch340(b"GET /phpbb/versions.json HTTP/1.1\r\nHost: version.phpbb.com\r\n\r\n", lambda raw, h: raw)
    refused = [_fetch340(r, None)[0][:12] for r in (b"GET http://mybb.com/ HTTP/1.1\r\n\r\n",
                                                    b"GET http://version.phpbb.com:8080/x HTTP/1.1\r\n\r\n",
                                                    b"POST http://version.phpbb.com/x HTTP/1.1\r\n\r\n",
                                                    b"GET http://example.com/ HTTP/1.1\r\n\r\n")]
    eq("plain HTTP: PHP's own streams' form (a path and a Host header) is fetched the same way; a listed host not "
       "upgraded (mybb.com), another port, a POST and another host are refused 403 (port 80 never opens)",
       (path_form[2], refused), ("version.phpbb.com", [b"HTTP/1.1 403"] * 4))
    _s4_cert()


def _s4_cert():
    """The real TLS step against a local server whose certificate no trusted authority signed: refused, 502."""
    real = _P9_REAL340["_tls"]
    srv = _so340.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    srv.settimeout(8)
    port = srv.getsockname()[1]
    ctx = _ssl340.SSLContext(_ssl340.PROTOCOL_TLS_SERVER)
    d = _tmp340.mkdtemp(prefix="p340-cert-")
    try:
        cert, key = _selfsigned340(d)
        ctx.load_cert_chain(cert, key)

        def serve():
            try:
                conn, _a = srv.accept()
                with ctx.wrap_socket(conn, server_side=True) as tls:
                    tls.recv(1024)
            except (OSError, _ssl340.SSLError):
                pass  # the client refused the certificate: the handshake fails here too
        t = _th340.Thread(target=serve, daemon=True)
        t.start()
        _p9_patch(_eg340, "_tls", real)
        _p9_patch(_eg340, "resolve", lambda host, p, getaddrinfo=None: [_ADDR340])
        _p9_patch(_eg340, "connect", lambda addrs, p=443: _so340.create_connection(("127.0.0.1", port), timeout=5))
        client, proxy_side = _so340.socketpair()
        slots = _th340.BoundedSemaphore(1)
        slots.acquire()
        h = _th340.Thread(target=_eg340.handle, args=(proxy_side, frozenset(["version.phpbb.com"]), slots), daemon=True)
        h.start()
        client.settimeout(10)
        client.sendall(b"GET http://version.phpbb.com/phpbb/versions.json HTTP/1.1\r\n\r\n")
        answer = _drain340(client)
        client.close()
        h.join(10)
        t.join(5)
    finally:
        srv.close()
        for f in os.listdir(d):
            os.remove(os.path.join(d, f))
        os.rmdir(d)
    eq("plain HTTP (the real TLS step): a server whose certificate no trusted authority signed is refused (502), its "
       "answer never passed back", answer[:24], b"HTTP/1.1 502 Bad Gateway")


def _selfsigned340(d):
    """(cert, key) paths of a self-signed certificate for version.phpbb.com, made with the cryptography library."""
    import datetime
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    k = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "version.phpbb.com")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("version.phpbb.com")]), critical=False)
            .sign(k, hashes.SHA256()))
    cp, kp = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
    with open(cp, "wb") as fh:
        fh.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(kp, "wb") as fh:
        fh.write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption()))
    return cp, kp


def _free_port340():
    s = _so340.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _ask340(port, line):
    deadline = _time340.monotonic() + 10
    while True:
        try:
            c = _so340.create_connection(("127.0.0.1", port), timeout=5)
            break
        except OSError:
            if _time340.monotonic() > deadline:
                return b""
            _time340.sleep(0.05)
    try:
        c.sendall(line.encode("ascii") + b"\r\n\r\n")
        return c.recv(64).split(b"\r\n", 1)[0]
    except OSError:
        return b""
    finally:
        c.close()


def _s4_process(host, su):
    """The proxy the bundle carries, started as its unit starts it (only the port is a free one)."""
    _code, _sh, stdin, _start = _install340(su, _site340(host, "p340-proc", app_recipe="mybb"))
    src = _file340(stdin, _ws340.HOME_DIR + "/egress_proxy.py") or ""
    _port, hosts = _unit_argv340(stdin)
    d = _tmp340.mkdtemp(prefix="p340-egress-")
    path = os.path.join(d, "egress_proxy.py")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(src)
    port = _free_port340()
    # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit.dangerous-subprocess-use-audit
    proc = _sp340.Popen([sys.executable, "-I", path, str(port)] + hosts,  # nosec B603 - fixed argv, own file
                        stdout=_sp340.DEVNULL, stderr=_sp340.PIPE)
    try:
        tunnel = _ask340(port, "CONNECT 104.24.31.89:443 HTTP/1.1")
        other = _ask340(port, "CONNECT example.com:443 HTTP/1.1")
        name = _ask_dns340(port, _query340("example.com"))
    finally:
        proc.terminate()
        err = proc.communicate(timeout=10)[1].decode("utf-8", "replace")
        os.remove(path)
        os.rmdir(d)
    eq("the proxy process (MyBB's unit's own command): its name service on the same port number (UDP) REFUSES a "
       "name not listed, a CONNECT to an address its name service never gave and to another host are refused 403, "
       "and its journal says why",
       (hosts, name, tunnel, other, "not an address this proxy's name service gave for an allowed host" in err),
       (["mybb.com"], (5, []), b"HTTP/1.1 403 Forbidden", b"HTTP/1.1 403 Forbidden", True))


def _cleanup340():
    _db340.session.rollback()
    for model, ids in ((_Site340, _ROWS340["sites"]), (_User340, _ROWS340["users"]), (_Remote340, _ROWS340["remotes"])):
        for i in ids:
            row = _db340.session.get(model, i)
            if row is not None:
                _db340.session.delete(row)
    _db340.session.commit()


def _ran340(step, *args):
    """Run one section: True when it ran to the end, else False (the traceback kept in _ran340.last)."""
    import traceback
    try:
        step(*args)
        _ran340.last = ""
        return True
    except Exception:  # noqa: BLE001 - a section that raises is reported by name and the rest still run
        _db340.session.rollback()
        _ran340.last = traceback.format_exc()[-1500:]
        return False


_ran340.last = ""
_P9_REAL340 = {"_tls": _eg340._tls}
_trips340 = len(_P9_TRIPPED)
with _p9.app_context():
    try:
        _p9_arm(who="part340")
        _seams340()
        _host340, _su340 = _rows340()
        for _sec340 in (_s1_tls, _s2_fopen, _s3_apps, _s4_names, _s4_upgrade, _s4_process):
            check("part340: %s ran to the end" % _sec340.__name__, _ran340(_sec340, _host340, _su340), _ran340.last)
        eq("part340: nothing reached a host (part12's tripwire)", _P9_TRIPPED[_trips340:], [])
    finally:
        _p9_restore_all()
        with _eg340._LOCK:
            _eg340._ANSWERED.clear()
        from panel.routes import websites as _w340
        _w340._STATUS.clear()
        _cleanup340()
