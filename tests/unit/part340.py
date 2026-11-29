"""Part 340 of the unit suite: PHP verifies TLS, and a per-site allow_url_fopen switch.

1. TLS for PHP: the php.ini a PHP settings save writes names the image's CA bundle (openssl.cafile, curl.cainfo)
   after the site's own lines, and the Advanced editor refuses both keys (MyBB turned certificate checks off when
   PHP named no bundle, and accepted any certificate).
2. allow_url_fopen on the PHP tab: Off by default (OWASP's value), saved On from the form's switch and written in
   the php.ini, shown back by the site's answer, with a note naming MyBB's File Verification while it is on.

HOW IT RUNS. part12's app and its database. ssh_manager.websites' PHP apply runs for real down to the
account's shell, which is recorded (nothing reaches a host: part12's tripwire is armed).
"""
import base64 as _b64340
import os

from flask import g as _g340

from unit.part01 import check, eq
from unit.part12 import _P9_TRIPPED, _p9, _p9_arm, _p9_client, _p9_json, _p9_patch, _p9_restore_all
from unit.part301 import _COMMON301, _node301, _page301
from panel.core import config as _cfg340
from panel.db.models import RemoteServer as _Remote340, User as _User340, Website as _Site340, db as _db340
from panel.ops.ssh_manager import websites as _sw340
from panel.services import websites as _ws340

_TOKEN340 = "r" * 40
_ROWS340 = {"sites": [], "remotes": [], "users": []}
_SH340 = []
# The image's CA bundle, pinned as a literal.
_CA340 = "/etc/ssl/certs/ca-certificates.crt"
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
        all(lines.index(k) > after for k in ("openssl.cafile = " + _CA340, "curl.cainfo = " + _CA340) if k in lines),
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
    for state in ("On", "Off"):
        routes = {"/api/websites/7": _replace340(data, "@ON@", state)}
        got[state] = _node301(page, _COMMON301 + ["website_site.js", "website_tuning.js"], scenario, routes=routes)
    note = ("allow_url_fopen is on: PHP code can open web addresses as files. OWASP recommends Off. MyBB's File "
            "Verification needs it on. It is still saved.")
    eq("allow_url_fopen (the PHP tab, js/website_tuning.js): the switch shows the saved On, and a note says OWASP "
       "recommends Off and names MyBB's File Verification (a note, the value is still saved); Off shows no note",
       (got["On"], got["Off"]), ({"checked": True, "notes": [note]}, {"checked": False, "notes": []}))


def _replace340(obj, old, new):
    if isinstance(obj, dict):
        return {k: _replace340(v, old, new) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_replace340(v, old, new) for v in obj]
    return new if obj == old else obj


# ── 3. each app's own hosts ───────────────────────────────────────────────────────────────────────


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
    except (KeyboardInterrupt, SystemExit):
        raise
    except BaseException:  # noqa: BLE001 - a section that raises (eventlet's Timeout too) is reported by name
        _db340.session.rollback()
        _ran340.last = traceback.format_exc()[-1500:]
        return False


_ran340.last = ""
_trips340 = len(_P9_TRIPPED)
with _p9.app_context():
    try:
        _p9_arm(who="part340")
        _seams340()
        _host340, _su340 = _rows340()
        for _sec340 in (_s1_tls, _s2_fopen):
            check("part340: %s ran to the end" % _sec340.__name__, _ran340(_sec340, _host340, _su340), _ran340.last)
        eq("part340: nothing reached a host (part12's tripwire)", _P9_TRIPPED[_trips340:], [])
    finally:
        _p9_restore_all()
        from panel.routes import websites as _w340
        _w340._STATUS.clear()
        _cleanup340()
