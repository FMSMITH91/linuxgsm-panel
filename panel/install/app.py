"""LinuxGSM Panel - Full Game Server Administration Panel.

Routes:
  GET  /                    -> Dashboard (server overview)
  GET  /login               -> Login page
  GET  /setup               -> Initial setup wizard (multi-step)
  POST /setup               -> Process setup steps
  GET  /server/<id>         -> Single server detail + console
  POST /server/<id>/action  -> Execute server action (start/stop/restart/update)
  POST /server/<id>/command -> Send console command
  GET  /servers/manage      -> Redirects to the dashboard (the list folded into it)
  GET  /servers/install     -> The install form
  POST /servers/add         -> Install a new game server
  POST /servers/<id>/delete -> Uninstall a game server
  GET  /remotes             -> Manage remote VPS connections
  POST /remotes/add         -> Add a remote VPS
  POST /remotes/<id>/edit   -> Edit remote VPS
  POST /remotes/<id>/delete -> Remove remote VPS
  POST /remotes/<id>/test   -> Test remote VPS connection
  GET  /users               -> User management (admin)
  POST /users/add           -> Add user
  POST /users/<id>/edit     -> Edit user
  POST /users/<id>/delete   -> Delete user
  GET  /groups              -> Group management (admin)
  POST /groups/add          -> Add group
  POST /groups/<id>/edit    -> Edit group (permissions + server access)
  POST /groups/<id>/delete  -> Delete group
  GET  /logs                -> Audit log viewer
  GET  /api/servers         -> JSON server list
  GET  /api/server/<id>     -> JSON server status
  GET  /api/console/<id>    -> JSON console log (recent lines)
  POST /api/command/<id>    -> JSON send command
  socket.io join_console    -> Live console streaming (events, not a route:
                               connect / join_console / leave_console / disconnect)
"""
import logging
import os
import re
import sys

# This file lives in panel/install/, and `python panel/install/app.py` puts panel/install/ first on
# sys.path, not the checkout, so the panel package two levels up is not importable on its own.
_CHECKOUT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, _CHECKOUT)
import threading
import time
import gzip as _gzip
from datetime import timedelta

# eventlet announces its own deprecation on import — upstream's words, not a nit: "Eventlet is
# deprecated ... we strongly recommend against using it for new projects ... we recommend migrating
# to a different framework." Migrating off it is tracked separately; the banner is silenced here so
# it does not print on every start.
#
# Silenced by MESSAGE, and only around the import. What used to be here was
# `filterwarnings("ignore", category=DeprecationWarning)` — process-wide, permanent, and it never
# matched this warning at all, because EventletDeprecationWarning subclasses Warning rather than
# DeprecationWarning. So the banner printed anyway while every REAL DeprecationWarning in the panel
# was silenced for the life of the process. `datetime.utcnow()` was deprecated in 3.12 and scheduled
# for removal, and the panel called it 22 times without ever saying so.
#
# catch_warnings() restores the previous filter state on exit, so nothing leaks past this block.
import warnings as _w

# Python 3.13+ binds one of threading's own locks into a function's DEFAULTS:
# `_DeleteDummyThreadOnDel.__del__(self, _active_limbo_lock=_active_limbo_lock, _active=_active)`.
# monkey_patch replaces BOTH — the lock with a green one, and threading._active with a new dict —
# but it walks module dicts, lists and attributes, never a defaults tuple. So that __del__ kept the
# originals: it removed finished dummy threads from a dict nothing reads any more (they were never
# removed from the live one) under a lock nothing else takes, and eventlet, counting the lock,
# printed "1 RLock(s) were not greened ... make sure you run eventlet.monkey_patch() before
# importing any other modules" on every start under 3.14 (Ubuntu 26.04) — a fix nothing can apply,
# because threading creates that lock at interpreter start-up. Hand the lock default a stand-in
# while eventlet patches, then rebind both to what the module now uses. Only when the defaults are
# exactly the shape above; any other Python is left alone.
_dd_del = getattr(getattr(threading, "_DeleteDummyThreadOnDel", None), "__del__", None)
_dd_defaults = getattr(_dd_del, "__defaults__", None)
_dd_rebind = (isinstance(_dd_defaults, tuple) and len(_dd_defaults) == 2
              and _dd_defaults[0] is getattr(threading, "_active_limbo_lock", None)
              and _dd_defaults[1] is getattr(threading, "_active", None))
if _dd_rebind:
    _dd_del.__defaults__ = (threading._PyRLock(), _dd_defaults[1])
del _dd_defaults   # it still holds the original lock, and eventlet counts every one that survives

# Before eventlet's first import, which reads it once: no greendns, so no dnspython (green_dns below).
os.environ["EVENTLET_NO_GREENDNS"] = "yes"
with _w.catch_warnings():
    _w.filterwarnings("ignore", message=r"\s*Eventlet is deprecated")  # i18n-ignore: a warnings filter
    import eventlet
    eventlet.monkey_patch()

if _dd_rebind:
    _dd_del.__defaults__ = (threading._active_limbo_lock, threading._active)
del _w, _dd_del, _dd_rebind

# Panel imports live AFTER the patch, all of them. terminal/clock used to sit above it and got
# away with it only because neither pulls in anything eventlet needs to green — a latent trap for
# whichever of them grows a dependency first. tests/unit asserts this ordering now.
from panel.core import green_dns, green_write, runtime_stats, terminal
# eventlet's green os.write retries a broken pipe for ever, so communicate(input) to a child that
# exits unread would spin and never return; install() lets it raise. First, before anything below
# can start a process.
green_write.install()
green_dns.install()   # name lookups on tpool's threads, so the OS resolver never blocks the hub
from panel.core.clock import utcnow

import secrets
from flask import Flask, current_app, g, has_request_context, jsonify, redirect, request, session, url_for
from markupsafe import Markup
from panel.core import i18n, wsgi_serve
from flask_login import (current_user)
from flask_wtf.csrf import CSRFProtect
from werkzeug.exceptions import HTTPException
from werkzeug.routing import IntegerConverter

from panel.security.auth import (ALL_PERMISSIONS, R17C_MAX_ROW_ID, accessible_remote_ids,
    authorize_after_body, audit_username, client_ip, configure_proxy_trust, get_user_permissions,
    init_auth, log_action, strip_legacy_superadmin_grants)
from panel.core.config import (
    DATA_DIR, DB_ENGINE_OPTIONS, DB_PATH, get_secret_key, load_config, save_config, update_config, is_unreadable,
    harden_data_permissions, read_setup_token, record_running_port, remove_setup_token,
    autoblock_host_ids, _r13a_cfg_text, _r15a_cfg_int)
from panel.services import notifications
# The two chat bots. They import nothing from app.py — every dependency they have comes from
# the module that owns it — so unlike panel.routes.* this needs no lazy import to break a cycle.
from panel.services.bots.discord import (_discord_command_watch, _report_dc_pending_update)
from panel.services.bots.telegram import (_report_tg_pending_update, _telegram_command_watch)
from panel.services.certs import (_ensure_self_signed_cert, own_cert_until, own_tls_hsts, tls_failed_bind)
from panel.db.prefs import (_effective_prefs, _panel_layout)
from panel.core.middleware import PrefixMiddleware, ProxiedBanGate
from panel.security import banlist as _banlist
# The pure layers, now that they live outside this module. app.py used to DEFINE these and every
# route module imported them back out of it — app.py imports the route modules, so the arrow went
# both ways. It points one way now: panel.core knows nothing about app.py, and app.py and the route
# modules each import what they use. Deliberately NOT a re-export of the whole surface: a name
# app.py does not use has no reason to be reachable through app.py, and leaving it importable from
# here is what let the cycle grow in the first place. See the docstrings in panel/core/validation.py
# and panel/core/http.py.
from panel.core.validation import (MAX_PORT, MIN_PORT, _port_or, _valid_hex_color, canonical_ip,
                                   canonical_ip_or_network, ip_address_or_none, whitelist_without)
from panel.core.origins import _host_port, _origin_candidates, _origin_key
from panel.core.http import _r23c_error_json, _wants_json, http_error_page, http_error_sentence, unreachable_error
from panel.services.monitoring import (_METRIC_RETENTION_DAYS, _METRIC_SAMPLE_SECONDS,
    _MONITOR_SECONDS, _player_poll_cadence, _player_poll_wait, _autoblock_reconcile, _autoblock_threshold,
    _host_reachable, _monitor_pass, _record_metric_samples, _refresh_player_counts)
from panel.services import history_rollup as _history_rollup, host_reboot as _host_reboot
from panel.core.panel_state import (_install_jobs, _install_lock,
    _last_sample_prune, _monitor_state, _os_update_seen, _player_counts)
from panel.db.models import (AuditLog, GameServer, Group, RemoteServer, SetupState, User, db,
    init_db, CUSTOM_ARG_PLACEHOLDER, GlobalBan, RowReplaced, claim_row,
    row_birth, row_label, still_held, each_held_row, _r21c_host_label, _r21c_host_text)
from panel.ops.ssh_manager import (_remote_listening_ports, is_local_server, get_server_status,
    game_engine, console_steamid_ban, pro_status, game_engine as
    sm_game_engine, set_game_priority_bulk, game_users_off_priority, lgsm_get_values,
    remote_set_fail2ban_ignoreip, F2B_NOT_INSTALLED, ensure_node_tools_cron, ensure_persistent_bans)
# Reached through the MODULE, not bound by name: these are the seams the test suite
# monkeypatches. `from x import f` copies the function object, so a stub on the source
# module would never be seen — attribute access resolves at call time and is stable
# however the handler moves.
from panel.ops import ssh_manager as _sm
from panel.ops import tailscale_integration as ts
from panel.ops import system_ops as so
# The debug report's runtime hooks: the log handlers and error counter (R23, R24), the hub-lag watch
# (R17) and Serve's boot outcome as a fixed reason (R20). Through the modules, at call time.
from panel.ops.debug_report import errors as _dr_errors
from panel.ops.debug_report import process as _dr_process
from panel.ops.serve_upkeep import (_boot_audit, _boot_shared_funnel, _panel_tailscale_url,
    _r25j_boot_host_records, _remove_serve_leftovers, _tailscale_banner)
from panel.ops import backup as bk
from panel.services import lgsm_data

_log = logging.getLogger("panel.app")

# Dedicated failed-login logger. Writes to data/auth.log (set up in create_app) in a fixed,
# fail2ban-parseable format so the optional panel-login fail2ban jail can ban repeat offenders.
_authlog = logging.getLogger("panel.auth")
AUTH_LOG_PATH = os.path.join(str(DATA_DIR), "auth.log")


def _log_ip(ip):
    """Only a valid IP literal is written to auth.log (fail2ban bans IPs anyway); anything else
    becomes 'unknown'. CR/LF are stripped explicitly first, so a forged header value can never
    inject a second line into the log fail2ban parses.

    And an IPv6 zone id is refused, because ipaddress kept it verbatim: 'fe80::1%x panel login
    failed from 203.0.113.9' was written whole, and fail2ban's unanchored search banned
    203.0.113.9 — or, given a hostname there, every address that name resolves to."""
    s = str(ip or "").replace("\r", "").replace("\n", "").strip()
    return canonical_ip(s) or "unknown"


def _session_label(ua):
    """A short, human device/browser label from a session's User-Agent (best-effort, display only)."""
    ua = ua or ""
    br = ("Edge" if "Edg/" in ua else
          "Opera" if ("OPR/" in ua or "Opera" in ua) else
          "Chrome" if ("Chrome" in ua and "Chromium" not in ua) else
          "Firefox" if "Firefox" in ua else
          "Safari" if "Safari" in ua else "")
    os_ = ("Windows" if "Windows" in ua else
           "Android" if "Android" in ua else
           "iPhone" if "iPhone" in ua else
           "iPad" if "iPad" in ua else
           "macOS" if ("Macintosh" in ua or "Mac OS" in ua) else
           "Linux" if "Linux" in ua else "")
    if br and os_:
        return "%s on %s" % (br, os_)
    return br or os_ or "Unknown device"


def _has_remember_cookie():
    """True when the browser is still sending flask-login's "remember me" cookie.

    Only presence matters here — the cookie's VALUE is never trusted at this point (the user
    loader is what validates it); this answers "does this login outlive the session cookie?" so a
    UserSession row can be given the right expiry window.

    Written as a comparison rather than bool() on request data deliberately. That is what the
    question actually is, and bool()/float() over request data is a pattern the security scanners
    flag on sight — correctly for float() and complex(), where a hostile string becomes NaN. Not
    worth an exception entry for a test that reads better spelled out.
    """
    name = current_app.config.get("REMEMBER_COOKIE_NAME", "remember_token")
    return (request.cookies.get(name) or "") != ""


def _register_session(user, remember=None):
    """Record a server-side row for this login and tag `user` with its sid so User.get_id embeds it
    (letting load_user validate it and the account page revoke it individually). Also drops this
    user's expired sessions. `remember` records which cookie keeps this login alive, which is what
    decides when the row expires — a plain login dies with the session cookie (hours), a "remember
    me" one with the remember cookie (days). Returns the sid, or None when the row could not be
    written even on a second try.

    The row also records the client — its address and User-Agent — which is what "strong" session
    protection binds the login to (auth._session_row_binding_ok). It is the ONLY copy of that
    binding a remember cookie can be checked against: the one in the Flask session is gone the
    moment that cookie is dropped.

    None used to be shrugged off: "login still proceeds, the cookie just falls back to epoch-only".
    That cookie ("<id>:<epoch>") names no row, so nothing expires it server-side (the idle expiry
    lives on the row), the account page cannot list or revoke it, and it is bound to no client at
    all. One momentary SQLite lock at sign-in minted a login that only a password change could
    end. So the write is tried twice, and a caller that is signing someone in refuses the sign-in
    on None rather than issuing that cookie (_login_succeed)."""
    from panel.db.models import UserSession, prune_expired_sessions
    sid = secrets.token_urlsafe(24)
    if remember is None:
        # Not told (adopting a login that predates this bookkeeping) — ask the browser. If it is
        # still sending a remember cookie, this login outlives the session cookie, and recording it
        # as a plain one would expire the row hours before the login itself actually dies.
        remember = _has_remember_cookie()
    prune_expired_sessions(user.id)   # commits (or rolls back) on its own
    for _try in (1, 2):
        # Twice, in a fresh transaction each time: the failure this is for is a lock held for a
        # moment (a backup, a WAL checkpoint), and the busy timeout has already waited once.
        try:
            db.session.add(UserSession(
                user_id=user.id, sid=sid, remember=bool(remember),
                ip=(client_ip() or "")[:64],
                user_agent=(request.headers.get("User-Agent", "") or "")[:300]))
            db.session.commit()
            break
        except Exception:
            db.session.rollback()
            if _try == 2:
                _log.warning("could not record a login session (twice); refusing to issue an "
                             "unregistered one", exc_info=True)
                return None
    user._sid = sid
    return sid


def _setup_auth_log():
    """Attach a small rotating file handler to _authlog once, so failed logins land in
    data/auth.log for fail2ban to tail. Best-effort — a logging failure must never block a login."""
    if any(getattr(h, "_panel_auth", False) for h in _authlog.handlers):
        return
    try:
        from logging.handlers import RotatingFileHandler
        h = RotatingFileHandler(AUTH_LOG_PATH, maxBytes=512 * 1024, backupCount=3)
        h.setFormatter(logging.Formatter("%(asctime)s %(message)s", datefmt="%Y-%m-%d %H:%M:%S"))
        h._panel_auth = True
        _authlog.addHandler(h)
        _authlog.setLevel(logging.INFO)
        _authlog.propagate = False   # keep these lines out of the main app log / journal
    except Exception:
        _log.debug("auth-log setup failed", exc_info=True)


def _read_version():
    """The panel's version: the running commit's date, as system_ops.panel_version works it out.

    Asked once, at import, so a failure reads as "unknown" rather than stopping the app loading.
    """
    try:
        return so.panel_version()
    except Exception:
        return "unknown"


PANEL_VERSION = _read_version()
# The exact git commit this process is running. Computed once (it can't change until a restart,
# and a self-update restarts the process). "" when not a git checkout.
try:
    PANEL_COMMIT = so.panel_commit()
except Exception:
    PANEL_COMMIT = ""
# Same reasoning: a checkout's origin cannot change under a running process. Derived from the
# remote rather than hardcoded, so a fork's panel links to the fork -- the same rule the
# "report an issue" URL already follows.
try:
    PANEL_REPO_URL = so.github_repo_url()
except Exception:
    PANEL_REPO_URL = ""


# Largest file the browser upload accepts (enforced in the upload route AND as the app-wide
# MAX_CONTENT_LENGTH, so an oversized body is rejected before it's read).
_MAX_UPLOAD_BYTES = 50 * 1024 * 1024

# Short-lived cache of each remote's listening ports (the dashboard status poll). Keyed by
# remote id -> (expiry_epoch, set_of_ports). Collapses the thundering herd: a servers_changed
# broadcast makes EVERY open dashboard call /api/servers at once, and without this each one
# would run its own `ss` scan per remote. Invalidated on start/stop/restart so status stays
# accurate right after an action. TTL is short — status only ever lags by a couple of seconds.

# How many CONTIGUOUS ports one server of a game occupies, for auto-picking a non-colliding
# port at install. Most LinuxGSM games answer queries on the game port itself, so a server needs
# just ONE port (default 1) — that's why two Call of Duty servers should sit on 28960 and 28961,
# not 28960 and 28962. A few games spread game + query/steam/voice across an ADJACENT block; those
# reserve the whole block so two of them can't overlap. Anything not listed defaults to 1. This is
# only a hint for STOPPED servers — resolve_free_port also unions in the host's live listening
# ports, so a running server's real footprint is always respected regardless of this table.
#
# Keyed by LinuxGSM shortname (held to tests/unit/lgsm_shortnames.txt). "valheim" and "7d2d" were
# keys and match no LinuxGSM game, and Unturned was keyed "unturned" where LinuxGSM's is "unt", so
# its block was never reserved.
_PORT_SPAN = {
    "rust": 2,                       # game 28015 + query 28016
    "vh": 3,                         # 2456–2458
    "sdtd": 3,                       # 26900–26902 (game + query)
    "arma3": 5,                      # 2302 + steam query/voice 2303–2306
    "ark": 2,                        # 7777 game + 7778 raw
    "squad": 2,                      # game 7787 + query 7788
    "unt": 2,                        # game 27015 + steam query 27016
}


# Characters a filename may keep in the plain `filename=` parameter: everything else is replaced.
# Quotes and backslashes would end the quoted string early, and CR/LF would split the header.




def _port_span(game_type):
    """Contiguous ports one server of `game_type` reserves (default 1)."""
    return _PORT_SPAN.get((game_type or "").lower(), 1)


def _first_free_block(desired, span, occupied, limit=400):
    """Lowest start port >= `desired` whose `span` contiguous ports are all clear of `occupied`,
    or None when there is no such block within `limit` tries or before the port range runs out.

    RETURNS None RATHER THAN A BEST GUESS. It used to return the last candidate after exhausting
    `limit` — a port that is occupied by definition — so the caller was handed a colliding port
    AND told the search had succeeded. The install then died on the host with srcds's own
    "Port N was unavailable", which points at the game rather than at the allocator. The same walk
    could also run past 65535 and hand back a port that does not exist. A caller that cannot be
    given a free block has to be told so; there is no useful port to invent here."""
    p = max(int(desired), MIN_PORT)
    for _ in range(limit):
        if p + span - 1 > MAX_PORT:
            return None
        if all((p + k) not in occupied for k in range(span)):
            return p
        p += 1
    return None




_PRO_MAX_AGE = 86400   # only auto-run the slow `pro status` client if the stored value is >1 day old
_CUSTOM_CMD_ENGINES = {"valve": "Valve / Source & GoldSrc",
                       "idtech3": "idTech3 / Quake3 (CoD family)",
                       "minecraft": "Minecraft"}


# Source (srcds) instances bind a SourceTV port and a client port besides the game port, and LinuxGSM
# starts them with `-strictportbind`, which makes srcds QUIT if ANY of those is already taken. So a
# 2nd Source server on one host must de-conflict all of them — de-conflicting only the game port (as
# resolve_free_port does) still leaves SourceTV/client at their shared defaults (27020/27005) and the
# second server dies with "Port 27020 was unavailable". These keys live in the LinuxGSM config.
_SOURCE_AUX_PORT_KEYS = ("clientport", "sourcetvport")


def _dedupe_aux_ports(have, occupied):
    """Pure port picker. `have` = {config_key: current_port_int}; `occupied` = ports already in use
    on the host. Return {config_key: new_port} ONLY for keys whose current port collides and must
    move — each is bumped to the next free port scanning upward, reserving it so two keys can't land
    on the same port. Free ports keep their value (and are reserved) and are omitted from the result.
    Deterministic (iterates `have` in insertion order) so it can be tested directly."""
    updates = {}
    occ = set(occupied)
    for key, p in have.items():
        if p in occ:
            np = p + 1
            while np in occ and np <= 65535:
                np += 1
            if np > 65535:
                continue                 # nothing free above it — leave as-is rather than pick junk
            updates[key] = np
            occ.add(np)
        else:
            occ.add(p)
    return updates


def _add_sibling_ports(occupied, remote, remote_id, skip_short_name=None):
    """Union into `occupied` every panel game server's reserved port block on this remote, plus
    every OTHER valve server's CONFIGURED SourceTV/client ports. Returns `occupied`.

    The aux ports belong in that set for the same reason the game-port block does: the panel wrote
    them into that sibling's config, so they are authoritative even when it is STOPPED and so not
    listening for _remote_listening_ports to find. This walk used to exist only here, and
    resolve_free_port had the block half alone — while _PORT_SPAN has no entry for any valve game,
    so each Source server reserved exactly one port. Five stopped Source servers on 27015-27019
    therefore left 27020 (the first one's sourcetvport) looking free, and a sixth install took it.
    The install succeeded; the cost landed later, on whoever started the older server and got
    "Port 27020 was unavailable" out of a server nobody had touched. One walk now, so the two
    cannot drift apart again.

    `skip_short_name` is the instance being resolved: its own aux ports are the values being
    moved, not a constraint on them.

    A sibling whose config could not be read (lgsm_get_values' None — a tailscale/local read
    that timed out does not raise) reserves nothing, but is SAID: `or {}` read it silently as "no
    aux ports configured", and a new install could then take that stopped sibling's sourcetvport
    with nothing anywhere explaining the later "Port N was unavailable". Not a refusal: a sibling
    whose account is gone (an orphaned row) would then block every install on the host for good."""
    from panel.services.port_check import held_ports   # its block, and a port saved while it ran
    for e in GameServer.query.filter_by(remote_id=remote_id).all():
        occupied.update(held_ports(e, _port_span(e.game_type)))
        if e.short_name == skip_short_name or sm_game_engine(e.game_type) != "valve":
            continue
        try:
            sib = lgsm_get_values(remote, e.short_name, e.lgsm_name, _SOURCE_AUX_PORT_KEYS)
        except Exception:
            _log.debug("aux-port: sibling servercfg read failed", exc_info=True)
            sib = None
        if sib is None:
            _log.warning("aux-port: the LinuxGSM config of %s on %s could not be read, so its "
                         "SourceTV/client ports were not reserved", e.short_name,
                         getattr(remote, "name", "the host"))
            continue
        # _port_or, not isdecimal + int(): the config is the game account's to write, and a value
        # past 4300 digits made int() raise ValueError out of every Install on the host (a 500
        # naming nothing). A value that is no port reserves nothing, as a blank one does.
        occupied.update(p for p in (_port_or(v, None) for v in sib.values()) if p is not None)
    return occupied


def _resolve_source_aux_ports(remote, remote_id, short_name, lgsm_name, main_port):
    """Config updates that move THIS instance's SourceTV/client ports off any already taken on the
    host, so a 2nd Source server can start under -strictportbind. Reads the instance's effective
    clientport/sourcetvport (absent/blank => not a Source game => returns {}); the 'occupied' set is
    the host's live listening ports, every panel server's reserved game-port block, this instance's
    own game port, and every OTHER valve server's configured aux ports (authoritative even when that
    sibling is stopped and so not listening). Best-effort — returns {} on any read failure."""
    try:
        cur = lgsm_get_values(remote, short_name, lgsm_name, _SOURCE_AUX_PORT_KEYS)
    except Exception:
        return {}
    if cur is None:
        return {}                        # config unreadable — same best-effort answer as a raise
    # _port_or for the same reason as _add_sibling_ports: an over-long value raised out of int().
    have = {k: p for k, p in ((k, _port_or(cur.get(k), None)) for k in _SOURCE_AUX_PORT_KEYS)
            if p is not None}
    if not have:
        return {}                        # game has no SourceTV/client ports — nothing to do
    # `or ()`: None means the scan failed. Treating that as 'no ports occupied' can suggest
    # a port that is actually taken — the install then fails with a clear error, which is
    # the same outcome this had before the scanner learned to say 'I could not read'.
    # Deliberately NOT resolve_free_port's refusal: this runs after the install, where refusing
    # moves nothing and helps nobody, and the ports the panel itself configured (the siblings'
    # below) are still avoided. But said in the log, so a later "Port N was unavailable" has a
    # recorded reason rather than looking like the de-confliction never ran.
    live = _remote_listening_ports(remote)
    if live is None:
        _log.warning("aux-port: could not read the listening ports on %s; SourceTV/client ports "
                     "were checked against the panel's own servers only",
                     getattr(remote, "name", "the host"))
    occupied = set(live or ())
    occupied.add(int(main_port))
    _add_sibling_ports(occupied, remote, remote_id, skip_short_name=short_name)
    return {k: str(v) for k, v in _dedupe_aux_ports(have, occupied).items()}


# Known, actionable failure lines from a game's start log (srcds/LinuxGSM), most specific first — so a
# failed auto-start can tell the admin WHY instead of a bare "offline". ANSI colour is stripped first.
_START_ERROR_PATTERNS = (
    r"Port\s+\d+\s+was unavailable[^\n]*",              # -strictportbind: a needed port is taken
    r"Host_Error:[^\n]*",
    r"(?:Couldn't|Could not|Failed to)\s+(?:open|load|find|bind|allocate|mount)[^\n]*",
    r"FATAL[^\n]*",
)


def _extract_start_error(out):
    """A short, human-meaningful reason from a start log, or "" when nothing clear stands out (so the
    caller can fall back to a generic message rather than surfacing srcds boot noise). Never raises."""
    text = terminal.strip_escapes(out or "")
    for pat in _START_ERROR_PATTERNS:
        m = re.search(pat, text, re.I)
        if m:
            # Collapse whitespace and drop angle brackets: this game-generated text is surfaced in
            # the install job message, which the progress UI inserts via innerHTML, so keep it inert.
            return re.sub(r"\s+", " ", m.group(0)).replace("<", "").replace(">", "").strip()[:200]
    return ""


# ── What each host's last OS-update check found ─────────────


def _is_security_pkg(p):
    """An apt suite ending in "-security" ("jammy-security") is what marks a security update."""
    return "-security" in ((p or {}).get("suite") or "")


def _os_update_born(remote):
    """(id, created_at, display name) of a host row: what a cached update check belongs to.

    Take it when the row is LOADED, before the check runs. SQLite hands a deleted host's id to the
    next host added, and a check still in flight when that happens answers for the old machine
    under an id that is now the new one's — while its first SSH contact COMMITS (the host-key pin),
    which expires the row object, so created_at and the name read off it afterwards reload from
    the new host's row and make the old machine's packages look like the new one's.
    """
    return remote.id, getattr(remote, "created_at", None), remote.display_name


def _os_update_current(seen, created):
    """Whether a cached check belongs to the row holding its id NOW (created_at is the identity).

    An entry noted for an earlier row with the same id — or one with no identity recorded at all —
    is not this host's, and reads as "not checked yet": it named the old host and listed its
    pending packages (patch-level reconnaissance) to whoever could see the new one.
    """
    return bool(seen) and "created" in seen and seen["created"] == created


def _os_update_note(remote, result, born=None):
    """Record one host's check result. A check that FAILED is dropped rather than stored: apt
    produces no output when it fails, which is exactly what a clean host produces, so recording it
    would clear a real banner and tell you the host is up to date when nobody ever asked it.

    `born` is _os_update_born(remote) as the caller took it when it loaded the row; a caller that
    ran no SSH since loading it may leave it out."""
    if not result or not result.get("ok"):
        return
    rid, created, name = born if born is not None else _os_update_born(remote)
    pkgs = result.get("packages") or []
    _os_update_seen[rid] = {
        "name": name,
        "count": len(pkgs),
        "security": sum(1 for p in pkgs if _is_security_pkg(p)),
        # What apt holds back (Ubuntu's phased rollout, or kept back): shown on the card, never in
        # the count above, so it raises no banner or alert of its own (system_ops.split_held).
        "packages": pkgs, "deferred": result.get("deferred") or [],
        "deferred_known": bool(result.get("deferred_known")), "at": time.time(),
        "created": created,
    }


# ── Live player-count cache ────────────────────────────────


def _cached_player_max(server_id):
    """Last known max-player capacity for a server (int), or None when unknown / not polled yet."""
    entry = _player_counts.get(server_id)
    return entry.get("max") if entry else None


def _cached_player_name(server_id):
    """Last known in-game server name (the hostname players see in the browser) for a server, or None
    when unknown / not gamedig-queryable."""
    entry = _player_counts.get(server_id)
    return entry.get("name") if entry else None


def _player_count_watch(app):
    """Keep _player_counts fresh in the background so the dashboard and Game Servers page can show
    live per-server counts (and a total) without a query on the request path."""
    while True:
        _t0 = time.time()
        try:
            _refresh_player_counts(app)
            runtime_stats.beat("player-counts", _player_poll_cadence(app, time.time()), time.time() - _t0)
        except Exception:
            runtime_stats.bump("loopfail", "player-counts")
            _log.debug("player-count poller pass failed", exc_info=True)
        _player_poll_wait(app, _t0, time)


def _prune_metric_samples(app):
    """Roll complete hours into the year-long hourly history, then drop samples past the retention window.

    At most every 30 min so it isn't per-pass churn (panel/services/history_rollup.py).
    """
    if time.time() - _last_sample_prune[0] < 1800:
        return
    _last_sample_prune[0] = time.time()
    with app.app_context():
        _history_rollup.tick(utcnow(), _METRIC_RETENTION_DAYS)


def _metrics_history_watch(app):
    """Background loop: sample metrics into history every _METRIC_SAMPLE_SECONDS, then prune old rows."""
    while True:
        try:
            _t0 = time.time()
            _record_metric_samples(app)
            runtime_stats.beat("metrics-history", _METRIC_SAMPLE_SECONDS, time.time() - _t0)
        except Exception:
            runtime_stats.bump("loopfail", "metrics-history")
            _log.debug("metrics-history sampler pass failed", exc_info=True)
        try:
            _prune_metric_samples(app)
        except Exception:
            _log.debug("metrics-history prune failed", exc_info=True)
        time.sleep(_METRIC_SAMPLE_SECONDS)


def _keep_game_priority(remote, users):
    """One priority-keeper step for one host: renice the game accounts that drifted off -1.

    Reads the nice values first, unprivileged (game_users_off_priority), and spends the root
    renice only on accounts with a settled process off priority. When the read cannot answer it
    is None, and every account is reniced, which is what the keeper always did.
    """
    users = sorted(users)
    due = game_users_off_priority(remote, users)
    if due is None:
        due = users
    if due:
        set_game_priority_bulk(remote, due)


def _still_in_db(row):
    """Re-read `row` from the database. False when it has been deleted since it was loaded (by
    another session: a request deleting a host commits on its own), or cannot be read at all.
    Refreshing also drops any relationship loaded earlier, so `gs.remote` is read afresh too.
    False as well once another row has taken its id: the refresh raises models.RowReplaced
    rather than turning `row` into that row."""
    try:
        db.session.refresh(row)
        return True
    except Exception:
        db.session.rollback()
        return False


def _node_tools_cron_pass(app):
    """One pass of _node_tools_cron_watch. Two jobs, both about player queries working from cron:

      * every host gets the weekly cron that re-runs install-gamedig.sh, and every REMOTE first
        gets gamedig itself, from the lockfile this checkout holds (hosts.ensure_node_tools_cron):
        so a host that predates it, or a remote added without the 'Prepare & Secure' bootstrap,
        is brought onto the pinned tree, and a panel update that brings a new lockfile reaches the
        remotes within a day. It fetches nothing on a host that already has that tree;
      * every game server's own crontab gets cron.upgrade_managed_cron_tracking, the in-place
        upgrade the Scheduled Tasks page already runs on every read, given the server's game type
        and port. It is what turns an existing restart-when-empty line into the one
        set_daily_restart writes today: a line from before #331 restarts whenever the player
        query fails — and the oldest send it to 127.0.0.1, which a Source server never answers,
        so they restarted it every day with players on it — and one from before #362 looks
        gamedig up on cron's PATH, which on a host whose gamedig is in /usr/local/bin never
        counted a player. That line is otherwise rewritten only when the
        operator toggles the setting, so it would have gone on doing either for as long as nobody
        opened the page. State-preserving by design, and a no-op for a crontab with nothing to
        upgrade, which after the first pass is all of them.

    It acts only on hosts in the database: deleting a host from the panel stops this at once, and
    leaves on that host what was installed there (docs/install.md, "Removing a host"). Both lists are read
    once, at the start, and one host's gamedig install can take minutes, so a host deleted while a
    pass is under way was still in the list and got written to again. Each row is re-read from the
    database just before it is acted on, and one that is gone is skipped.

    Idempotent + best-effort: one host or server failing never stops the rest. Last, the one-time
    close of TeamSpeak 3's ServerQuery rules (game_ports.lgc_ts3_heal_pass), a no-op once done."""
    with app.app_context():
        for r in RemoteServer.query.all():   # includes the local/panel host
            if not _still_in_db(r):
                continue
            try:
                ensure_node_tools_cron(r)
            except Exception:
                _log.debug("node-tools cron ensure failed for %s", row_label(r, "name"),
                           exc_info=True)
        from panel.routes._shared import game_account_write_refusal
        for gs in GameServer.query.all():
            if not _still_in_db(gs) or gs.remote is None:
                continue
            try:
                # It rewrites the crontab, so it asks what every cron write asks, as the Scheduled
                # Tasks page's own upgrade does: the account a legacy row names may be the host's
                # sudo login, which no panel write touches.
                if game_account_write_refusal(gs.remote, gs.short_name) is not None:
                    continue
                _sm.upgrade_managed_cron_tracking(gs.remote, gs.short_name, gs.lgsm_name, port=gs.port,
                                                  game_type=gs.game_type, query_type=gs.query_type)
            except Exception:
                _log.debug("cron upgrade failed for %s", row_label(gs, "name"), exc_info=True)
    from panel.services import game_ports as _gp
    _gp.lgc_ts3_heal_pass(app)


def _node_tools_cron_watch(app):
    """Once at startup and daily after: _node_tools_cron_pass, then _shared.lg265_refresh_pass."""
    from panel.routes import _shared   # lg265_refresh_pass: the command lists update-lgsm can have grown
    while True:
        try:
            _t0 = time.time()
            _node_tools_cron_pass(app)
            _shared.lg265_refresh_pass(app, _still_in_db)
            runtime_stats.beat("node-tools", 86400, time.time() - _t0)
        except Exception:
            runtime_stats.bump("loopfail", "node-tools")
            _log.debug("node-tools cron watch pass failed", exc_info=True)
        time.sleep(86400)   # daily


# ── Power actions: is this game actually running? ──────────────


def _live_run_state(gs, remote):
    """Is ANY trace of this server alive right now? True/False, or None when that can't be read.

    A listening game port OR a live process owned by the game user. That is deliberately WIDER
    than the panel's `status` column, which means "a player could connect" and is the listening
    port alone. The two used to be the same predicate, and the narrow question is the wrong one
    here: this exists only to refuse a power action that would be a no-op, and a server whose game
    has crashed inside a surviving srcds_run reads offline in the status column while its tmux
    session is still there to be cleared. Refusing that Stop would leave no way out of the panel.

    Reads through server_live_metrics' 2s cache, which an open dashboard is usually filling
    anyway. An SSH blip returns the all-zero default dict; ram_total is 0 only in that case
    (`free -b` never fails on a reachable host), so it is the sentinel for "don't claim to know"."""
    try:
        m = _sm.server_live_metrics(remote, gs.short_name, gs.port, game_type=gs.game_type)
    except Exception:
        _log.debug("live run-state check failed", exc_info=True)
        return None
    if not m or not m.get("ram_total"):
        return None
    return bool(m.get("port_open") or m.get("game_procs"))


# ── Proactive monitor → admin notifications ────────────────────


def _monitor_watch(app):
    """Background monitor loop that feeds the admin notifications (server down, host unreachable,
    disk low)."""
    runtime_stats.loop_started("monitor", _MONITOR_SECONDS)
    while True:
        time.sleep(_MONITOR_SECONDS)
        try:
            _t0 = time.time()
            with app.app_context():
                _monitor_pass()
            runtime_stats.beat("monitor", _MONITOR_SECONDS, time.time() - _t0)
        except Exception:
            runtime_stats.bump("loopfail", "monitor")
            _log.debug("monitor pass failed", exc_info=True)


# ── Rolling auto-block: keep the top-20 offenders (last 7 days) UFW-blocked, releasing an IP once it
# ── ages out of that window. Which hosts have it on is stored in the panel config (a list of remote
# ── ids). Only rules the panel itself tagged 'panel-autoblock' are ever added/removed here — manual
# ── blocks and any other UFW rules are left untouched.


def _autoblock_hosts():
    return autoblock_host_ids(load_config().get("autoblock_hosts", []))


def _set_autoblock_host(remote_id, enabled):
    def _mut(cfg):   # read-modify-write under the config lock (toggled alongside threshold/whitelist)
        hosts = autoblock_host_ids(cfg.get("autoblock_hosts", []))
        hosts.add(remote_id) if enabled else hosts.discard(remote_id)
        cfg["autoblock_hosts"] = sorted(hosts)
    update_config(_mut)


# ── Auto-block threshold: an IP earns an all-ports UFW block once its failed-login count over the
# ── rolling 7-day window reaches this many. Ranking (old "top 20") let a patient attacker who spaced
# ── attempts wider than fail2ban's findtime slip through; a cumulative count over 7 days can't be
# ── dodged that way, and a still-active attacker stays blocked instead of aging out at rank 21.


# ── Login-security whitelist: IPs / CIDRs that are NEVER fail2ban-banned or UFW auto-blocked (global,
# ── on top of the automatic tailnet exemption). Stored as validated canonical strings in the config.
def _valid_ip_or_cidr(value):
    """Canonical 'ip' or 'cidr' string for a user-entered value, or None if it isn't a real one.

    An IPv6 zone id is not a real one: ipaddress parsed '::1%<anything>' and kept the text, which
    is why _security_whitelist_add grew its own guard. The refusal lives here now, so every caller
    has it (panel/core/validation.py)."""
    return canonical_ip_or_network(value)


def _security_whitelist():
    return list(load_config().get("security_whitelist", []) or [])


def _security_whitelist_add(value):
    canon = _valid_ip_or_cidr(value)
    # A value can parse as an address and still not be one fail2ban may be given: ipaddress keeps an
    # IPv6 zone id VERBATIM, and `::1%<anything>` survives it with spaces and newlines intact. Stored
    # here, it reached the root-owned jail file as extra lines (bantime, [sshd] enabled = false, ...).
    # A zone id means nothing to a ban list, so refuse it, and anything that is not one plain token.
    # _valid_ip_or_cidr refuses a zone itself now; this stays as the jail file's own last check.
    if not canon or "%" in canon or any(c.isspace() or not c.isprintable() for c in canon):
        return None

    def _mut(cfg):   # read-modify-write under the config lock so a concurrent write can't clobber it
        cfg["security_whitelist"] = sorted(set(cfg.get("security_whitelist", []) or []) | {canon})
    update_config(_mut)
    return canon


def _security_whitelist_remove(value):
    """Take `value` off the whitelist (validation.same_whitelist_entry); the entries it took ([] when none)."""
    removed = []
    update_config(lambda cfg: cfg.update(
        security_whitelist=whitelist_without(cfg.get("security_whitelist", []), value, removed)))
    return removed


def _apply_whitelist_to_fail2ban():
    """Rewrite the panel-login jail so its ignoreip matches the current whitelist (no-op if the jail
    is already correct). Best-effort and panel-host-only — for remotes see _apply_whitelist_to_remotes."""
    # ensure_panel_fail2ban REWRITES the jail. From an unreadable config.json it would write the
    # defaults — no whitelist and port 5000 — so the admin's own whitelisted IP becomes bannable
    # and the jail watches a port nobody listens on. Leave the jail as it is until the file reads.
    _cfg = load_config()
    if is_unreadable(_cfg):
        _log.warning("config.json could not be read; the fail2ban jail was left as it is")
        return False, "config.json could not be read; fail2ban was left as it is"
    wl = list(_cfg.get("security_whitelist", []) or [])
    # Every OTHER jail on this host (sshd first) as well, as remotes have long had. Its own
    # failure must not stop the panel-login jail below, which is what this function reports on.
    try:
        _ok, _msg = so.ensure_panel_host_whitelist(wl)
        if not _ok:
            _log.info("fail2ban whitelist for the host's other jails: %s", _msg)
    except Exception:
        _log.debug("applying whitelist to the host's other jails failed", exc_info=True)
    try:
        # The port this process serves, not config.json's: they differ while a saved port change
        # waits for its restart, and after one whose restart could not be scheduled the change-port
        # rollback pointed the jail back at the port still served. A whitelist edit then moved it
        # onto the saved port, and failed logins on the live one went unbanned (review 1017a).
        # Read in the app's context (the whitelist routes' worker gives one); config's port without.
        return so.ensure_panel_fail2ban(AUTH_LOG_PATH, ts._r13b_bound_port(_cfg), wl)
    except Exception:
        _log.debug("applying whitelist to fail2ban failed", exc_info=True)
        return False, "could not update fail2ban"


def _r34a_f2b_autostart(app):
    """The boot self-heal of the panel-login jail, then the whitelist on every remote."""
    # In the app's context, so the jail is written for the bind and port this process listens on
    # (app.config BOOT_BIND / BOOT_PORT, recorded before this thread starts), not config.json's
    # alone. Without one, an unset bind that boot resolved to loopback (logins arriving through
    # Tailscale Serve) got the web-port-only ban on every start, which matches none of the proxied
    # clients, and it undid the all-ports jail a whitelist edit had written (review 1022a).
    # Through _apply_whitelist_to_fail2ban, not a direct ensure_panel_fail2ban: that is where
    # an unreadable config.json is refused, instead of rewriting the jail from defaults.
    try:
        with app.app_context():
            _log.info("panel fail2ban: %s", _apply_whitelist_to_fail2ban()[1])
    except Exception:
        _log.debug("panel fail2ban autostart failed", exc_info=True)
    # Re-sync the whitelist into every remote's fail2ban too, so a remote that was offline or
    # newly added during a whitelist change catches up. Only when there's something to apply.
    if _security_whitelist():
        try:
            _apply_whitelist_to_remotes(app)
        except Exception:
            _log.debug("remote fail2ban whitelist sync failed", exc_info=True)


def _apply_whitelist_to_remotes(app, unban_ip=None, only=None):
    """Push the whitelist into every remote host's fail2ban over SSH, so a whitelisted IP is never
    banned on a remote either (parity with the panel host). Best-effort and backgrounded — one SSH
    round-trip per remote (`only`: one remote's id). Needs its own app context (runs from a background thread)."""
    with app.app_context():
        _cfg = load_config()
        if is_unreadable(_cfg):
            # The same reason as _apply_whitelist_to_fail2ban: an empty list pushed from defaults
            # would strip the whitelist out of every remote's jail.
            _log.warning("config.json could not be read; remote fail2ban whitelists left as they are")
            return
        wl = list(_cfg.get("security_whitelist", []) or [])
        for remote in RemoteServer.query.filter_by(is_local=False, **({} if only is None else {"id": only})).all():
            try:
                ok, why = remote_set_fail2ban_ignoreip(remote, wl, unban_ip=unban_ip)
                # Named when it did not take: the answer was dropped, so a host whose fail2ban
                # kept banning a whitelisted address left no trace. No fail2ban is not a failure.
                if not ok and why != F2B_NOT_INSTALLED:
                    _log.warning("the fail2ban whitelist did not reach remote %s: %s",
                                 row_label(remote, "id"), why)
            except Exception:
                _log.debug("remote fail2ban ignoreip failed for remote %s", row_label(remote, "id"),
                           exc_info=True)


def _apply_whitelist_everywhere(app, unban_ip=None):
    """Apply the whitelist to fail2ban on the panel host AND every remote. Run in a background thread
    (SSH per remote) so the request that changed the whitelist returns immediately."""
    _apply_whitelist_to_fail2ban()                     # panel-login jail (local)
    if unban_ip:
        try:
            so.fail2ban_unban_ip_everywhere(unban_ip)  # lift a current local ban immediately
        except Exception:
            _log.debug("whitelist: local unban-everywhere failed", exc_info=True)
    _apply_whitelist_to_remotes(app, unban_ip=unban_ip)


# ── Global ban list: one SteamID banned on every Source/GoldSrc server across every host ─────────
def _valve_game_servers():
    """Every installed valve-engine (Source/GoldSrc) game server — the only engine with SteamID bans."""
    return [gs for gs in GameServer.query.filter_by(installed=True).all()
            if game_engine(gs.game_type) == "valve"]


def _fan_out_global_ban(app, steamid, unban=False):
    """Apply (or lift) one SteamID on every valve server across all hosts, and RECORD what happened.

    Backgrounded, so the flash that started it cannot report the result — which is exactly why the
    result has to land in the audit log. console_steamid_ban already computes a precise outcome
    ('banned' / 'unbanned' / 'offline' / 'failed'); this used to call it for effect and throw that
    away, while the page said "Banned <id> across all Source servers" and the audit row — written
    BEFORE this thread starts, with log_action's default success=True — asserted a success nobody
    had checked. A server that was stopped, mid-restart, or on an unreachable host simply did not
    get the ban, and nothing anywhere said so.

    The old docstring claimed "a stopped server picks the ban up from writeid/banned_user.cfg or
    the next Sync". It cannot: banid/writeid run THROUGH the console, so no console means no write
    to banned_user.cfg, and _sync_global_bans takes the identical path — a server down at ban time
    and at sync time never receives it at all. The tally below is what makes that visible.

    ensure_persistent_bans runs first, because a ban the engine drops on the next map change is not
    a ban. It was only ever called on the INSTALL path, so every IMPORTED valve server was missing
    the `exec banned_user.cfg` line. It is idempotent and cheap (a grep, then an append only when
    absent), and this is the one place that knows a ban is about to be applied to this server."""
    done, offline, failed = [], [], []
    with app.app_context():
        for gs in _valve_game_servers():
            target = _valve_ban_target(gs)
            if target is None:
                continue
            remote, name, lgsm = target
            try:
                ensure_persistent_bans(remote, name, lgsm)
                ok, why = console_steamid_ban(remote, name, lgsm, steamid, unban=unban)
                (done if ok else (offline if why == "offline" else failed)).append(name)
            except RowReplaced:
                _log.debug("global-ban fan-out: %s was deleted during the pass", name)
            except Exception:
                failed.append(name)
                _log.debug("global-ban fan-out failed for %s", name, exc_info=True)
        _log_ban_fanout("global_ban_apply" if not unban else "global_ban_lift",
                        steamid, done, offline, failed)


def _valve_ban_target(gs):
    """(remote, short_name, lgsm_name) of a server a ban pass loaded; None once it is not that row.

    A pass takes seconds per server, and the first SSH contact with a host commits the pass's own
    session (the host-key pin, ssh_manager._core._persist_host_key), which expires every server
    the pass loaded. A later server deleted after that, its id taken, then reloaded from the other
    row and raised models.RowReplaced — out of the `except` too, whose getattr(gs, "short_name",
    "?") read the row again — so the pass stopped there: every server after it missed the ban, and
    no outcome row was written. So a server no longer held is skipped, and its names are read once,
    here, for the calls, the tally and the log.
    """
    try:
        # Inside the try as well: still_held reloads the row once it has checked the id, and the
        # id can be taken between the two.
        if not still_held(gs):
            return None
        return gs.remote, gs.short_name, gs.lgsm_name
    except RowReplaced:
        return None


def _log_ban_fanout(action, steamid, done, offline, failed):
    """One audit row saying what a ban fan-out actually achieved. success=False when any server
    missed it, so /logs shows the difference between "applied everywhere" and "applied where it
    could" — which is the whole point of collecting the outcomes."""
    bits = ["%d applied" % len(done)]
    if offline:
        bits.append("%d not running (%s)" % (len(offline), ", ".join(sorted(offline)[:6])))
    if failed:
        bits.append("%d failed (%s)" % (len(failed), ", ".join(sorted(failed)[:6])))
    try:
        log_action(None, action, target=steamid, detail="; ".join(bits),
                   success=not (offline or failed))
    except Exception:
        _log.debug("could not record the ban fan-out outcome", exc_info=True)


def _sync_global_bans(app):
    """Re-apply the WHOLE global ban list to every valve server (covers newly added servers and any
    whose native ban list was reset), and record the outcome — same reasoning as
    _fan_out_global_ban: this runs in the background, so the audit row is the only place the result
    can appear."""
    with app.app_context():
        bans = [b.steamid for b in GlobalBan.query.all()]
        tally = ([], [], [])     # done, offline, failed
        for gs in _valve_game_servers():
            target = _valve_ban_target(gs)     # see there: a server deleted during the pass
            if target is not None:
                _sync_bans_onto(target, bans, tally)
        if bans:
            _log_ban_fanout("global_ban_sync", "%d ban(s)" % len(bans), *tally)


def _sync_bans_onto(target, bans, tally):
    """_sync_global_bans for one server: every SteamID in `bans`, each outcome into `tally`."""
    remote, name, lgsm = target
    done, offline, failed = tally
    try:
        ensure_persistent_bans(remote, name, lgsm)
    except Exception:
        _log.debug("persistent-ban setup failed for %s", name, exc_info=True)
    for sid in bans:
        try:
            ok, why = console_steamid_ban(remote, name, lgsm, sid)
            (done if ok else (offline if why == "offline" else failed)).append("%s/%s" % (name, sid))
        except RowReplaced:
            _log.debug("global-ban sync: %s was deleted during the pass", name)
            return
        except Exception:
            failed.append("%s/%s" % (name, sid))
            _log.debug("global-ban sync failed for %s", name, exc_info=True)


def _local_remote_id():
    r = RemoteServer.query.filter_by(is_local=True).first()
    return r.id if r else None


def _run_autoblock_now(app, remote_id):
    """Reconcile one host's auto-block immediately (in the background), so toggling it on takes effect
    without waiting for the hourly tick."""
    def _go():
        with app.app_context():
            try:
                remote = db.session.get(RemoteServer, remote_id)
                if remote:
                    _autoblock_reconcile(remote)
            except Exception:
                _log.debug("immediate autoblock reconcile failed for %s", remote_id, exc_info=True)
    threading.Thread(target=_go, name="autoblock-now", daemon=True).start()


def _autoblock_watch(app):
    """Reconcile every auto-block host hourly, so the block list rolls with the 7-day window."""
    runtime_stats.loop_started("autoblock", 3600)
    while True:
        time.sleep(3600)
        # Every pass in a try, as _monitor_watch's is: this thread is started bare (no _supervise),
        # so one exception out of a pass ended it for good, silently — no host's block list rolled
        # again until a restart, while Settings still showed auto-block on.
        try:
            _autoblock_pass(app)
            runtime_stats.beat("autoblock", 3600)
        except Exception:
            runtime_stats.bump("loopfail", "autoblock")
            _log.debug("autoblock pass failed", exc_info=True)


def _autoblock_pass(app):
    """One hourly pass of _autoblock_watch: reconcile every opted-in host."""
    host_ids = _autoblock_hosts()
    if host_ids:
        with app.test_request_context():
            for rid, born in _autoblock_births(host_ids).items():
                _autoblock_tick_host(rid, born)


def _autoblock_births(host_ids):
    """{id: row_birth} of the opted-in hosts that exist, as the tick finds them; {} when unreadable.

    Read once, at the top of the tick: the identity each host is reconciled under (see
    _autoblock_tick_host). A failed read skips this tick rather than ending the thread.
    """
    try:
        return {r.id: row_birth(r) for r in
                RemoteServer.query.filter(RemoteServer.id.in_(list(host_ids))).all()}
    except Exception:
        db.session.rollback()
        _log.debug("autoblock tick: the opted-in hosts could not be read", exc_info=True)
        return {}


def _autoblock_tick_host(rid, born):
    """One host's hourly reconcile, when `rid` still names the host that was opted in.

    `rid` is from the tick's snapshot of autoblock_hosts, and every host before it costs tens of
    seconds of SSH. A host deleted in that time has its id dropped from the list
    (remotes._forget_deleted_remote_config) but not from the snapshot, and the next host added
    takes the id: loaded by id alone, it had `ufw deny` rules added and released on a machine whose
    operator never turned auto-block on. `born` (models.row_birth, from the snapshot) is the host
    that was opted in, so this does not depend on that best-effort config write having landed.
    """
    try:
        remote = claim_row(RemoteServer, rid, born)
        if remote is None:
            return
        a, r = _autoblock_reconcile(remote)
        if a or r:
            log_action(None, "autoblock_reconcile", target=remote.name,
                       detail="+%d blocked, -%d released" % (a, r), actor="system", remote=remote)
    except Exception:
        _log.debug("autoblock tick failed for remote %s", rid, exc_info=True)


# ── Settling an install whose live progress was lost ─────────────────────────────────────────────
# Two callers ask the host whether an install finished: the reconcile ticker (every 10 minutes, for
# every "installing", "configuring" or "failed" row) and /api/server/<id>/install-status, when a row
# says "installing" but no job holds its progress. Each asks with one `details` over SSH — a full
# `du` of serverfiles, measured at 13s on a 6.5GB server against a 30s timeout.
#
# Nothing stopped them asking at once. The install-status poll runs on a 2.5s setInterval with no
# in-flight guard (manage_servers.js watchInstall), so one open Game Servers page stacked a new
# `details` every 2.5s behind the one still running: about five concurrent full-tree `du` runs on
# the game host per open tab, plus the ticker's, all answering the same question. Only one asks
# now; the others are told the check is under way and poll again.
_install_reconciling = set()
_install_reconciling_lock = threading.Lock()


def _begin_install_reconcile(server_id):
    """Claim the one host check for `server_id`. False when another caller already holds it."""
    with _install_reconciling_lock:
        if server_id in _install_reconciling:
            return False
        _install_reconciling.add(server_id)
        return True


def _end_install_reconcile(server_id):
    """Release what _begin_install_reconcile claimed."""
    with _install_reconciling_lock:
        _install_reconciling.discard(server_id)


def _install_job_live(server_id):
    """Is an install job for this server running right now?"""
    with _install_lock:
        return (server_id in _install_jobs
                and _install_jobs[server_id].get("status") == "running")


def _install_changed_during_check(gs, status_before):
    """Whether an install STARTED on `gs` while its host was being asked about the last one.

    The answer the host gave is about the install that was lost, and the check takes up to 30s.
    Retry on a failed row (manage_servers.retry_install) sets the row "installing" and queues a
    fresh job in that window, and the verdict was then written over the install now running:
    "failed" on a row whose files had not landed YET, or "installed/offline" on one whose earlier
    attempt had got that far — which the status poll then flipped online/offline, ending the
    progress row of an install still downloading. Both the job board and the stored status are
    asked, fresh: the row object in hand still holds what was loaded before the check.
    """
    if _install_job_live(gs.id):
        return True
    try:
        now = (db.session.query(GameServer.status)
               .filter(GameServer.id == gs.id).scalar())
    except Exception:
        db.session.rollback()
        return True          # cannot tell: leave the row to the next tick rather than guess
    return now != status_before


def _reconcile_stranded_install(app, gs):
    """One row from the reconcile ticker's query: settle it against the host, if it can tell."""
    if _install_job_live(gs.id):
        return   # a genuinely in-progress install — leave it alone
    if not _begin_install_reconcile(gs.id):
        return   # the install-status poll is asking the host about this one right now
    try:
        _reconcile_checked_install(app, gs)
    finally:
        _end_install_reconcile(gs.id)


def _r30a_reconcile_pass(app):
    """One pass of the install-reconcile ticker: every stranded row, each on its own (each_held_row)."""
    each_held_row(GameServer.query.filter(GameServer.status.in_(("installing", "configuring", "failed"))).all(),
                  lambda gs: _reconcile_stranded_install(app, gs), "install-reconcile")


def _reconcile_checked_install(app, gs):
    """_reconcile_stranded_install's work, once it holds the row's host check."""
    from panel.routes._shared import _looks_installed, _notify_servers_changed
    status_before = gs.status
    try:
        verdict = _looks_installed(app, gs.remote, gs.short_name, gs.lgsm_name)
    except Exception:
        verdict = None
    # None (host unreachable): leave it; the next tick retries. And a row deleted during the
    # read, its id taken by another server, is not what the host was asked about — nor is one an
    # install was started on while the host was being asked (see _install_changed_during_check).
    if verdict is None or not still_held(gs) or _install_changed_during_check(gs, status_before):
        return
    if verdict is True:
        gs.installed = True
        gs.status = "offline"   # live metrics flip it to online if running
        # The recorded failure goes too, as InstallJob.finish clears it: a failed install recovered
        # by hand (an Update from the control bar) otherwise kept its old reason, the debug report
        # described a working server as a failed install, and if the files later went missing the
        # dashboard banner showed that stale reason as the new one.
        gs.install_error, gs.install_error_i18n, gs.install_retryable = "", None, True
        db.session.commit()
        _notify_servers_changed(app)
        app.logger.info("reconciled stranded install '%s' -> installed", gs.short_name)
    elif verdict is False:
        # Only when something ACTUALLY changed. "failed" is itself in the query's filter set
        # (deliberately — see install_reconcile_ticker), so unlike the True branch this row comes
        # back every tick, and writing the two values it already holds re-fired a
        # `servers_changed` broadcast to every open dashboard — each one then re-requesting
        # /api/servers and restarting its install-progress poller — and logged "reconciled
        # stranded install 'X' -> failed" 144 times a day about a reconciliation that did not
        # happen. _sync_toggles_from_cron compares before it commits for the same reason.
        if gs.installed or gs.status != "failed":
            gs.installed = False
            gs.status = "failed"
            db.session.commit()
            _notify_servers_changed(app)
            app.logger.info("reconciled stranded install '%s' -> failed", gs.short_name)


def _prune_jobs(registry, lock, max_age=7200):
    """Drop job entries whose last update is older than max_age seconds (default 2h).

    Finished jobs are normally removed when their status is polled, but a job whose
    result is never polled would otherwise linger forever — this bounds the registry so
    it can't grow without limit over a long-running process. Called when a new job starts."""
    now = time.time()
    with lock:
        stale = [k for k, j in registry.items()
                 if now - (j.get("updated") or j.get("started") or 0) > max_age]
        for k in stale:
            registry.pop(k, None)

# LinuxGSM commands the panel is willing to run from a button. Each only appears for a game whose
# LinuxGSM command list actually includes it, so fastdl shows only for Source games. fastdl asks a
# few yes/no questions (all default Y) and loops forever on EOF, so it's fed answers in _bg_action.
# The wipe variants were dropped: they're destructive and their non-interactive behaviour couldn't
# be verified without a live Rust server (fastdl proved these commands DO prompt-loop). Genuinely
# interactive/foreground commands (console, debug, send, install, auto-install, skeleton, developer,
# sponsor, and the mods-install/mods-remove pickers, which are handled by the dedicated mods UI)
# are excluded — they can't be driven by a blind one-click button.
RUNNABLE_ACTIONS = {
    "start", "stop", "restart", "monitor", "update", "validate", "backup",
    "details", "check-update", "force-update", "update-lgsm", "mods-update",
    "postdetails", "test-alert", "fastdl", "workshop-update",
}
# Long-running ones run in the background so the HTTP request returns immediately.
LONG_ACTIONS = {"update", "validate", "backup", "force-update", "mods-update", "fastdl",
                "workshop-update"}
# Read-only ones: show their output back to the user.

# LinuxGSM alert providers: a toggle key (on/off) + the fields each needs. Exposed as a
# friendly per-server "Alerts" editor that writes straight into the LinuxGSM config.
ALERT_PROVIDERS = [
    {"id": "discord", "label": "Discord", "toggle": "discordalert",
     "fields": [{"key": "discordwebhook", "label": "Webhook URL"}]},
    {"id": "telegram", "label": "Telegram", "toggle": "telegramalert",
     "fields": [{"key": "telegramtoken", "label": "Bot token"},
                {"key": "telegramchatid", "label": "Chat ID"}]},
    {"id": "email", "label": "Email", "toggle": "emailalert",
     "fields": [{"key": "email", "label": "To address"},
                {"key": "emailfrom", "label": "From (optional)"}]},
    {"id": "pushover", "label": "Pushover", "toggle": "pushoveralert",
     "fields": [{"key": "pushovertoken", "label": "App token"},
                {"key": "pushoveruserkey", "label": "User key"}]},
    {"id": "pushbullet", "label": "Pushbullet", "toggle": "pushbulletalert",
     "fields": [{"key": "pushbullettoken", "label": "Access token"}]},
    {"id": "slack", "label": "Slack", "toggle": "slackalert",
     "fields": [{"key": "slacktoken", "label": "Webhook / token"}]},
    {"id": "gotify", "label": "Gotify", "toggle": "gotifyalert",
     "fields": [{"key": "gotifywebhook", "label": "Server URL"},
                {"key": "gotifytoken", "label": "App token"}]},
    # Key names are LinuxGSM's own (lgsm/config-default/config-lgsm/*/_default.cfg), not ours — the
    # panel writes them straight into the server's config, so a name we invented would be written
    # and then silently ignored by every alert run. ntfy's server is exposed because self-hosting is
    # the common case; blank means LinuxGSM's own default of https://ntfy.sh. The token is only
    # needed for a reserved or private topic.
    {"id": "ntfy", "label": "ntfy", "toggle": "ntfyalert",
     "fields": [{"key": "ntfytopic", "label": "Topic"},
                {"key": "ntfyserver", "label": "Server (blank = ntfy.sh)"},
                {"key": "ntfytoken", "label": "Access token (optional)"}]},
    {"id": "ifttt", "label": "IFTTT", "toggle": "iftttalert",
     "fields": [{"key": "iftttmakerapi", "label": "Maker API key"},
                {"key": "iftttevent", "label": "Event name"}]},
]

# The game dropdown is built from LinuxGSM's own serverlist.csv (every supported
# game). For all entries the server name is exactly "{shortname}server", so the
# install just uses that — no per-game mapping needed.
_GAME_LIST_CACHE = {"games": None}


def game_os_unsupported(game_os, host_os):
    """True when LinuxGSM caps this game at an OLDER release than the host runs.

    Both are LinuxGSM's own slugs ("ubuntu-24.04"); `game_os` is a cap from lgsm_data.lgc_distro_cap,
    never the serverlist's os column (see lgsm_data._LGC_DISTRO_CAPS).

    Unknown or unparseable on either side answers False: a game whose OS we cannot read is not
    evidence of a problem, and hiding a game that would have worked is worse than letting it try.
    A game declaring a NEWER release than the host is left alone too — that is LinuxGSM being
    ahead of this box, not a refusal.
    """
    def _parse(slug):
        parts = (slug or "").strip().lower().split("-")
        if len(parts) != 2 or not parts[0]:
            return None
        try:
            return (parts[0], tuple(int(x) for x in parts[1].split(".")))
        except ValueError:
            return None
    g, h = _parse(game_os), _parse(host_os)
    if not g or not h or g[0] != h[0]:
        return False
    return g[1] < h[1]


def load_game_list():
    """All LinuxGSM-supported games, from LinuxGSM's own serverlist.csv.

    That file is fetched and cached rather than committed here — see lgsm_data — so a game
    LinuxGSM adds shows up without waiting for a panel release. An empty list means the data
    could not be had; `lgsm_data.status()` says why, and the install page surfaces it rather than
    rendering an empty menu.
    """
    # Keyed on the rows it was built from: lgsm_data hands back the same list object until its
    # weekly re-read, so a new object means new data. This used to be kept for the life of the
    # process, and a game LinuxGSM added after the panel started never reached the install menu.
    rows = lgsm_data.serverlist()
    if _GAME_LIST_CACHE["games"] is not None and _GAME_LIST_CACHE.get("rows") is rows:
        return _GAME_LIST_CACHE["games"]
    games = []
    for row in rows:
        sn = (row.get("shortname") or "").strip()
        name = (row.get("gamename") or "").strip()
        if sn and name:
            # The serverlist's os column rides along as data. It is not a cap
            # (lgsm_data._LGC_DISTRO_CAPS says why); legacy_os below is.
            games.append({"shortname": sn, "name": name, "os": (row.get("os") or "").strip()})
    # Mark the games LinuxGSM refuses on newer releases. The picker cannot know which host is about
    # to be chosen, so it states the game's OWN Ubuntu limit; the install route and the picker's
    # script compare it against the host once one is (_os_cap_refusal, filterGamesForHost).
    for row in games:
        row["legacy_os"] = lgsm_data.lgc_distro_cap(row["shortname"])
        row["legacy_caps"] = lgsm_data.lgc_distro_caps(row["shortname"])
    games.sort(key=lambda row: row["name"].lower())
    # Only memoise a real answer: caching [] would make one failed fetch permanent for the life
    # of the process, so a later retry (or the background warm) could never take effect.
    if games:
        _GAME_LIST_CACHE["games"] = games
        _GAME_LIST_CACHE["rows"] = rows
    return games


_LGSM_NAME_MAP = {"data": None}


def lgsm_name_to_game_type(lgsm_name):
    """Map a LinuxGSM 'gameservername' (e.g. 'gmodserver') to the panel's game_type / shortname
    (e.g. 'gmod'), from LinuxGSM's serverlist, or from the games it retired. Used when importing
    servers discovered on a host. Returns None for a game the panel doesn't know."""
    rows = lgsm_data.serverlist()      # same object until lgsm_data re-reads it — see load_game_list
    if _LGSM_NAME_MAP["data"] is None or _LGSM_NAME_MAP.get("rows") is not rows:
        m = {}
        for row in rows:
            gsn = (row.get("gameservername") or "").strip()
            sn = (row.get("shortname") or "").strip()
            if gsn and sn:
                m[gsn] = sn
        if m:                      # same reasoning as load_game_list: never memoise a failure
            _LGSM_NAME_MAP["data"] = m
            _LGSM_NAME_MAP["rows"] = rows
    else:
        m = _LGSM_NAME_MAP["data"]
    # A game LinuxGSM retired is on no list now, and its installs still run (lgsm_data.RETIRED_GAMES).
    return m.get(lgsm_name) or lgsm_data.retired_game_by_script(lgsm_name)

# ─── App Factory ──────────────────────────────────────────────


# Lightweight in-memory login throttle (single-process eventlet app). Blocks an IP
# after too many failed logins within the window — a basic brute-force speed bump.
_LOGIN_FAILS = {}
_LOGIN_FAILS_LOCK = threading.Lock()
# IPs whose rate-limit block we've already written to the audit log this window, so a client that
# keeps hammering after being blocked adds ONE "login_blocked" entry, not one per request.
_LOGIN_BLOCK_LOGGED = {}
LOGIN_MAX_FAILS = 8
LOGIN_WINDOW = 300  # seconds
# Notify when a SUPER ADMIN username is under a failed-login attack: >= this many fails against it
# within the window fires the "admin_bruteforce" alert, at most once per window per admin.
_ADMIN_BF_THRESHOLD = 5
_ADMIN_BF_NOTIFIED = {}   # admin username -> ts we last alerted (dedup)


def _prune_login_fails(now):
    """Drop IPs whose failures have all aged out of the window. Without this the map
    grows one entry per client IP that ever failed a login (a public login page gets
    hit by scanners from countless IPs), leaking memory. Call under _LOGIN_FAILS_LOCK."""
    for ip in [k for k, v in _LOGIN_FAILS.items() if not v or now - v[-1] >= LOGIN_WINDOW]:
        del _LOGIN_FAILS[ip]
    for ip in [k for k, t in _LOGIN_BLOCK_LOGGED.items() if now - t >= LOGIN_WINDOW]:
        del _LOGIN_BLOCK_LOGGED[ip]
    for u in [k for k, t in _ADMIN_BF_NOTIFIED.items() if now - t >= LOGIN_WINDOW]:
        del _ADMIN_BF_NOTIFIED[u]


def _maybe_alert_admin_bruteforce(who, ip, now):
    """Fire the admin_bruteforce notification when the ATTEMPTED username belongs to an existing
    super admin AND it has failed to log in enough times within the window. Once per window per
    admin. Best-effort — never breaks the login response."""
    try:
        if not who or who == "(blank)":
            return
        target = User.query.filter_by(username=who).first()
        if not target or not target.is_superadmin:
            return
        since = utcnow() - timedelta(seconds=LOGIN_WINDOW)
        fails = AuditLog.query.filter(AuditLog.action == "login_failed",
                                      AuditLog.username == audit_username(who),
                                      AuditLog.timestamp >= since).count()
        if fails < _ADMIN_BF_THRESHOLD:
            return
        with _LOGIN_FAILS_LOCK:
            fire = (now - _ADMIN_BF_NOTIFIED.get(who, 0)) >= LOGIN_WINDOW
            if fire:
                _ADMIN_BF_NOTIFIED[who] = now
        if fire:
            notifications.notify(
                "admin_bruteforce", "Admin account under attack",
                "%d failed logins for super admin '%s' from %s in the last %d min."
                % (fails, who, ip, LOGIN_WINDOW // 60))
    except Exception:
        _log.debug("admin-bruteforce alert check failed", exc_info=True)


# A burst of this many NEW fail2ban bans in one watch cycle looks like an active attack wave.
_BAN_SPIKE_THRESHOLD = 3








# Terminal control noise that "fancy" game consoles write into their log. Minecraft/Paper run a
# JLine console that emits ANSI escapes (colour, and \x1b[K "erase to end of line" — which shows up
# as a literal "[K" once the ESC byte is dropped), carriage returns to redraw the input line, and a
# bare "> " prompt line after every message. Plain-text consoles (Source/CoD/GMod) have none of it.
_CONSOLE_PROMPT_RE = re.compile(r"^>\s*$")
# The prompt test runs on the line with its colour REMOVED. JLine wraps its prompt in SGR, and
# once render_colour started keeping those, "\x1b[0m> \x1b[0m" stopped matching "^>\s*$" — so
# every prompt line the panel has been dropping for a year would have come back at once.
_sgr_bare = re.compile(r"\x1b\[[0-9;]*m")


def _clean_console_text(text):
    """Console-log text rendered the way a terminal would show it, then with JLine's bare '> ' prompt
    lines dropped. A no-op for plain-text game consoles. Never drops a real message: only lines that
    are *just* the prompt are removed, so an echoed command like '> list' is kept."""
    if not text:
        return text
    return "\n".join(ln for ln in terminal.render_colour(text).split("\n")
                      if not _CONSOLE_PROMPT_RE.match(_sgr_bare.sub("", ln)))


def _session_lifetimes(cfg, app=None):
    """(PERMANENT_SESSION_LIFETIME seconds, REMEMBER_COOKIE_DURATION) from config.json, coerced
    and held to the ranges the Settings form enforces (panel/core/session_policy.py). Given `app`,
    its SESSION_ABSOLUTE_SECONDS (the absolute limit, models.session_absolute_limits) is set too.

    config.json is hand-editable and these were read raw. "session_lifetime_hours": "8" made the
    lifetime a 3,600-character STRING, which only fails when Flask adds it to a datetime while
    saving a permanent session — so the panel started, and every sign-in answered 500. A
    non-numeric remember_days raised in int() and the panel did not start at all."""
    from panel.core import session_policy
    idle, absolute, remember = session_policy.lifetimes(cfg)
    if app is not None:
        app.config["SESSION_ABSOLUTE_SECONDS"] = absolute
    return idle, remember


def _attach_debug_logging(app, cfg=None):
    """The stderr handler, the error counter and the opt-in debug log (debug_report/errors.py), once.

    After app.logger exists, so the stderr handler replaces Flask's default one. Best-effort: a
    logging setup that fails must never stop the panel starting.
    """
    try:
        _dr_errors.attach_log_handlers(app.logger, cfg, DATA_DIR)   # + data/debug.log, when config says so
    except Exception:
        _log.debug("debug-report log handlers not attached", exc_info=True)


def _spawn_daemon(fn, *args):
    """Start `fn(*args)` on a daemon thread from this module's `threading` (green once patched)."""
    threading.Thread(target=fn, args=args, daemon=True, name="hub-lag-watch").start()


def _start_hub_lag_watch():
    """The hub-lag greenlet (R17): once per process, only under eventlet's thread patching.

    Not in the recovery CLI (NO_WORKERS_ENV): it is background work of the service's.
    """
    if os.environ.get(NO_WORKERS_ENV):
        return
    try:
        _dr_process.start_hub_lag_watch(spawn=_spawn_daemon)
    except Exception:
        _log.debug("hub-lag watch not started", exc_info=True)


def _adopt_game_processes():
    """Move game servers an earlier run started out of this unit's cgroup, once per panel start.

    They go into scopes of their own (system_ops.adopt_game_processes). Never raises.
    """
    try:
        so.adopt_game_processes()
    except Exception:
        _log.debug("moving game processes out of the panel's cgroup failed", exc_info=True)


def _r16a_prune_audit(cfg):
    """Delete audit rows older than config's audit_log_retention_days; -> rows deleted.

    _r15a_cfg_int, not int(): a hand-edited `true` is int 1, and that deleted every audit row older
    than a day at each start (then VACUUMed them away). Anything but a number reads as unset, off.
    """
    days = _r15a_cfg_int(cfg.get("audit_log_retention_days", 0), 0)
    if days <= 0:
        return 0
    from panel.db.models import AuditLog
    cutoff = utcnow() - timedelta(days=days)
    deleted = AuditLog.query.filter(AuditLog.timestamp < cutoff).delete()
    if deleted:
        db.session.commit()
        # A plain DELETE leaves the freed pages in the file. After a
        # meaningful prune, reclaim the space + refresh stats so enabling
        # retention actually shrinks the DB (cheap on a small file).
        if deleted >= 100:
            from panel.db.models import optimize_database
            optimize_database()
    return deleted


class _R17cRowIdConverter(IntegerConverter):
    """`<int:…>` bounded to the ids SQLite can bind.

    Werkzeug's int converter takes any length of digits, and every such route hands the number to a
    lookup: `/remote/99999999999999999999/manage` reached get_or_404, whose bind raised OverflowError
    — a bare 500 with a traceback. Past the bound the URL matches no route, a 404 like any other id
    with no row. A route that states its own `max` keeps it.
    """

    def __init__(self, url_map, *args, **kwargs):
        kwargs.setdefault("max", R17C_MAX_ROW_ID)
        super().__init__(url_map, *args, **kwargs)


def create_app():
    # The UI lives in the panel package (panel/templates, panel/static), served at the same /static
    # URL it always was, so a cached page, a bookmark and asset_url's hashes keep their paths.
    # root_path: Flask would resolve the folders against this module's own directory, panel/install/.
    # The URL is /static, from the folder's name.
    app = Flask(__name__, root_path=_CHECKOUT, template_folder="panel/templates", static_folder="panel/static")
    cfg = load_config()
    # The commit this process loaded at start, for the debug report's header (R4). app.config, not
    # the module global alone: app.py runs as __main__ while the routes import a second copy.
    app.config["PANEL_COMMIT"] = PANEL_COMMIT
    _attach_debug_logging(app, cfg)

    # One-time nudge for installs still sitting on the previous, longer session defaults (12h idle / 14d
    # remember) → the tighter 8h / 3d. Only while no Settings save has stored session_idle_minutes: from then
    # on a 14 is the operator's own choice, and it went back to 3 at every start.
    _cfg_changed, _old_form = False, "session_idle_minutes" not in cfg
    if _old_form and cfg.get("session_lifetime_hours") == 12:
        cfg["session_lifetime_hours"] = 8
        _cfg_changed = True
    if _old_form and cfg.get("remember_days") == 14:
        cfg["remember_days"] = 3
        _cfg_changed = True
    if _cfg_changed:
        save_config(cfg)

    app.config["SECRET_KEY"] = get_secret_key()
    app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{DB_PATH}"
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
    # The lock wait and hidden bound values: see config.DB_ENGINE_OPTIONS.
    app.config["SQLALCHEMY_ENGINE_OPTIONS"] = dict(DB_ENGINE_OPTIONS)
    app.config["SESSION_COOKIE_NAME"] = "lgpanel_session"
    # Idle session timeout (sliding — refreshed on each request). 8h by default so a
    # forgotten browser doesn't stay logged in overnight; configurable.
    app.config["PERMANENT_SESSION_LIFETIME"] = _session_lifetimes(cfg, app)[0]

    # Cookie path must cover the mount point — always use root to be safe
    # since we don't know the final mount until after setup
    app.config["SESSION_COOKIE_PATH"] = "/"

    # Session-cookie hardening. HttpOnly keeps JS from reading it; Secure keeps it to
    # HTTPS (the panel is served over HTTPS via Tailscale Serve); SameSite=Lax stops a
    # cross-site page from sending the cookie on a POST, which mitigates CSRF on the
    # form endpoints (the JSON API additionally requires an application/json body).
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    # Secure defaults ON once the panel is REACHED over HTTPS — whether it terminates TLS
    # itself, or something in front does. Override with cookie_secure.
    #
    # This used to mirror _effective_https's Tailscale case and not its PROXY case, so the
    # deployment the README recommends — `trust_proxy: true` behind nginx/Caddy — issued the
    # session cookie and the 3-day remember-me token with no Secure flag, and both then travel in
    # cleartext on any http:// request to the same host (a typo'd link, the first visit before
    # HSTS pins, a downgrade). A captured remember token is a working login for remember_days.
    # _security_headers already emits HSTS on those requests, so the rest of the code knew.
    #
    # site_domain is NOT evidence of TLS — it is a hostname typed into the setup wizard — and
    # counting it was the mirror mistake: `use_https: false` plus a domain marked the cookies
    # Secure while the panel served plain HTTP, which a browser answers by dropping them. The
    # password is right, the cookie never comes back, and / bounces to /login forever.
    app.config["SESSION_COOKIE_SECURE"] = cfg.get("cookie_secure", _https_ready(cfg))

    # "Remember me" cookie (flask-login). Capped at the configured remember_days (default 3,
    # max 90 — see settings.html) instead of
    # flask-login's 365-day default — a stolen remember-token shouldn't be valid for a
    # year — and give it the same hardening as the session cookie.
    app.config["REMEMBER_COOKIE_DURATION"] = _session_lifetimes(cfg)[1]
    app.config["REMEMBER_COOKIE_HTTPONLY"] = True
    app.config["REMEMBER_COOKIE_SAMESITE"] = "Lax"
    app.config["REMEMBER_COOKIE_SECURE"] = app.config["SESSION_COOKIE_SECURE"]

    # Session protection. "strong" rejects a session cookie replayed from a different client
    # (IP+User-Agent binding); set "basic" if users roam between IPs a lot, or None to disable.
    # Enforced by auth._session_binding_ok, not by flask-login, whose own "strong" does nothing
    # for the permanent sessions every login creates. Cookie theft is also recoverable via
    # "sign out everywhere".
    app.config["SESSION_PROTECTION"] = cfg.get("session_protection", "strong")


    # Store mount prefix in app config so templates can access it
    app.config["_MOUNT_PREFIX"] = cfg.get("tailscale_mount", "/")

    # Initialize extensions
    init_auth(app)
    init_db(app)
    # SSH host-key pins are first captured on worker threads with no app context (the monitor's
    # probes, the /api/servers port scan); this is how they reach the database from there.
    _sm._core.register_pin_app(app)
    # One-time: drop the removed global notifications master switch from the stored config
    # (preserves a muted state via the channel toggles). No-op once the key is gone.
    try:
        notifications.migrate_master_switch()
    except Exception:
        _log.debug("notifications master-switch migration skipped", exc_info=True)
    # One-time: strip a stored "super_admin" group permission from when it was grantable. It is no
    # longer consulted anywhere, so this grants and revokes nothing — it clears a string the Groups
    # UI can no longer show or untick, and which a future has_permission(user, SUPER_ADMIN) would
    # otherwise silently start honouring again.
    try:
        with app.app_context():
            _stripped = strip_legacy_superadmin_grants()
        if _stripped:
            _log.info("removed the legacy super_admin permission from %d group(s)", _stripped)
    except Exception:
        _log.debug("legacy super_admin cleanup skipped", exc_info=True)
    # Lock down data/ (0700) and the sensitive files inside (DB, keys, config → 0600) now that the
    # DB exists — keeps them unreachable by other local users. Idempotent; tightens old installs too.
    harden_data_permissions()
    _setup_auth_log()   # failed logins → data/auth.log for the optional fail2ban jail
    try:
        with app.app_context():
            _retire_setup_token()    # a token left over from a wizard that has an admin now
    except Exception:
        _log.debug("setup token check skipped", exc_info=True)

    # CSRF protection for every state-changing request. Forms carry a hidden token
    # (auto-injected in base.html); the JSON API sends it as an X-CSRFToken header
    # (a global fetch wrapper adds it). Defense-in-depth on top of the SameSite=Lax
    # session cookie. Tests disable it via WTF_CSRF_ENABLED=False.
    app.config.setdefault("WTF_CSRF_TIME_LIMIT", None)  # token valid for the session
    # Protect per-request (below) instead of automatically, so we can skip CSRF for API-token
    # (Bearer) requests — those carry no session cookie, so CSRF (a cookie-riding attack) can't
    # apply, and an invalid token is still rejected by @login_required. (Sonar's S4502 reads the
    # line below as CSRF switched off. It is the automatic hook that goes; the before_request right
    # after it calls csrf.protect() on every request but a cookie-less Bearer one, and the smoke
    # suite posts tokenless forms to prove it.)
    app.config["WTF_CSRF_CHECK_DEFAULT"] = False  # NOSONAR - replaced by the explicit csrf.protect() hook below
    csrf = CSRFProtect(app)

    @app.before_request
    def _csrf_protect_unless_bearer():
        # csrf.protect() (called directly) does NOT itself honour WTF_CSRF_ENABLED — that check
        # normally lives in flask-wtf's auto before_request, which WTF_CSRF_CHECK_DEFAULT=False turns
        # off — so replicate it here (tests set WTF_CSRF_ENABLED=False).
        if not app.config.get("WTF_CSRF_ENABLED", True):
            return
        # The Bearer exemption is justified by "an API-token request carries no cookie, so there is
        # nothing for a cross-site page to ride" — so TEST THAT, rather than testing only for the
        # header. Exempting on the header alone meant a request that sent BOTH a Bearer header and
        # a session cookie skipped CSRF while flask-login authenticated it from the cookie: the
        # stated reason no longer held, and the code could not tell. Not reachable from a browser
        # today (a custom header forces a CORS preflight, and the SameSite=Lax cookie is not sent
        # cross-site anyway), which is why this is a narrowing and not a patch — but an exemption
        # should rest on the condition it claims.
        # EVERY cookie flask-login would authenticate from, not just the session one. The
        # remember cookie is the other: flask-login's _load_user tries it BEFORE the request
        # loader, so a login whose session cookie has expired is still authenticated by it — and
        # such a request is not "cookie-less". Measured: drop only the session cookie, keep
        # remember_token, POST /logout with no CSRF token and an INVALID Bearer header, and the
        # UserSession row was deleted. For up to remember_days that made every mutating endpoint
        # reachable cross-site by adding one header. A custom header does force a CORS preflight
        # the panel does not answer, which is the same reasoning the comment above already rates
        # as not good enough on its own: an exemption should rest on the condition it claims.
        _auth_cookies = (app.config["SESSION_COOKIE_NAME"],
                         app.config.get("REMEMBER_COOKIE_NAME", "remember_token"))
        if (request.headers.get("Authorization", "").startswith("Bearer ")
                and not any(request.cookies.get(_c) for _c in _auth_cookies)):
            return   # genuinely cookie-less API-token request: CSRF cannot apply
        csrf.protect()   # session/cookie request: full CSRF enforcement (no-op on safe methods)

    # A signed-in request's body is read HERE, before any check authorizes it, and who is asking is
    # then loaded again — so a token revoked, an account deactivated or a permission removed while a
    # client held its body back is what the checks ahead see (auth.authorize_after_body). After the
    # CSRF hook, so a JSON or text post that hook refuses costs no read (csrf.protect() parses a
    # FORM body itself, to find its token, so a refused form post is read either way); before the
    # password gate below, which is itself one of those checks.
    app.before_request(authorize_after_body)

    # ── An unhandled exception on a JSON endpoint must answer JSON ───────────────────────────
    # There was no errorhandler anywhere in this project, so an exception in a route came back as
    # Werkzeug's HTML 500 page. Every mutating endpoint here is called with
    # `.then(r => r.json())`, which then fails to parse it — so the user sees a generic "failed"
    # instead of the reason, and the panel log fills with tracebacks that look like the panel is
    # broken. The ordinary trigger is not a bug in the panel at all: run_privileged raises
    # ConnectionError for a host that is down and VerbError for an argument a verb refuses, and
    # nothing between the ops layer and the browser catches either.
    #
    # Only requests that ASKED for JSON are converted. Anything else re-raises, so a page render
    # keeps whatever behaviour it has today (including propagating under TESTING).
    @app.errorhandler(Exception)
    def _json_for_api_errors(e):
        # _wants_json() counts `Accept: application/json` too, as _form_ok/_form_err do when they
        # answer: an API client posting to a form endpoint got that endpoint's JSON on success and
        # an HTML error page (or a raised 500) on any fault.
        wants_json = request.path.startswith("/api/") or _wants_json()
        if not wants_json:
            # RETURN an HTTPException, do not re-raise it: Flask renders a returned one as its
            # normal page, while a raised one propagates — and under TESTING that means
            # `GET /logout` (405) stops being a 405 and becomes a crash in the caller.
            if isinstance(e, HTTPException):
                return http_error_page(e)
            raise e             # a page render keeps whatever behaviour it has today
        if isinstance(e, HTTPException):
            # abort(404) from get_or_404, a 405, flask-wtf's CSRF 400 — all of them rendered
            # Werkzeug's HTML page, which is the same unparseable body as the 500 below. 401 is
            # the exception: panel.js's session-expired handling reads the status and the
            # X-Auth-Required header off it, and that contract is not ours to reshape here.
            # A routing redirect (308) is not an error and is returned as Werkzeug built it.
            if e.code == 401 or (e.code or 500) < 400:
                return e
            return _r23c_error_json(i18n.tr(http_error_sentence(e))), (e.code or 500)
        # The endpoint name taken from app.view_functions, not off the request. Werkzeug only ever
        # matches a request to one of the app's own rules, so the two are the same string — but
        # py/log-injection traces every value reached through `request`, and this repo's answer to
        # a gate that will not be convinced is to give it nothing to trace rather than to dismiss
        # it (see the note in notifications._post). The string logged is now literally one of the
        # app's own dict keys.
        _rule = request.url_rule
        _ep = next((n for n in app.view_functions
                    if _rule is not None and n == _rule.endpoint), "?")
        if isinstance(e, ConnectionError):
            # ssh_manager raises ConnectionError for a host that is switched off, unresolvable or
            # refusing the panel's login — a normal state of a host, not a fault in the panel. A
            # route with no handler of its own (the firewall writes: open, allow-from, limit,
            # close, delete-rule) answered it with "Something went wrong — see the panel log" and
            # a traceback; this says what happened, in the viewer's language, with the same
            # answer http._unreachable gives the routes that catch it (a 200: a 502 is swapped
            # for Cloudflare's own page). A changed host key, or a command cut off part-way, is
            # said as that, not as "Host unreachable" (http._r20a_unreachable_said), with a `code`
            # saying which; `unreachable` stays true, since no reading was taken.
            return unreachable_error(_ep, e)
        _log.exception("unhandled error serving %s", _ep)
        # In the viewer's language (request_lang never raises). Pages write it after a mark
        # ("❌ " + message), which the page's translator does not look past, so English sent here
        # stayed English for every es/fr viewer.
        return _r23c_error_json(i18n.tr("Something went wrong — see the panel log.")), 500

    # Cap the total request body so an oversized upload can't be spooled to disk / read into memory
    # before the per-file size check runs. Werkzeug already bounds in-memory form fields, but NOT
    # multipart file parts; this rejects anything past the file limit (plus a little envelope
    # headroom) with a 413 up front. Keep it in step with _MAX_UPLOAD_BYTES.
    app.config["MAX_CONTENT_LENGTH"] = _MAX_UPLOAD_BYTES + 2 * 1024 * 1024

    # A fresh CSP nonce per request. Every one of our own <script> blocks carries it
    # (nonce="{{ csp_nonce }}"), so the Content-Security-Policy can drop 'unsafe-inline' from
    # script-src — an injected <script> without the (unguessable, per-request) nonce won't run.
    # Registered before check_setup so it's set even on the redirect-to-setup response.
    @app.before_request
    def _make_csp_nonce():
        g.csp_nonce = secrets.token_urlsafe(16)

    # ── Forced password change ───────────────────────────────────────────────────────────────
    # An account whose password was set by an ADMIN (created, or reset) holds a credential two
    # people know, that has been read off a screen and relayed through chat or spoken aloud. Until
    # the holder replaces it with one only they know, it is a handover token, not a password — so
    # the account can do exactly one thing: replace it.
    #
    # A before_request, not a decorator on each view. A decorator is a list of places to remember,
    # and the one that gets forgotten is the hole: 200-odd routes, an API that authenticates with a
    # bearer token, and any route added later would each have to opt in. This opts everything OUT by
    # default and names the handful that must stay reachable.
    _PW_GATE_OPEN = frozenset((
        "force_password_change",     # the page itself
        "account_change_password",   # …and the form it posts to
        "logout",                    # never trap someone in a session they want to leave
        "set_language", "api_i18n_catalog",   # the page's own language switcher
        "healthz", "static",
    ))

    @app.before_request
    def _require_password_change():
        if not getattr(current_user, "is_authenticated", False):
            return None
        if not getattr(current_user, "must_change_password", False):
            return None
        if (request.endpoint or "") in _PW_GATE_OPEN:
            return None
        # An in-page fetch or an API client cannot be redirected — it would follow the redirect and
        # try to read an HTML page as JSON. A status the caller can act on, the stable `error` code
        # and a header for an API client to branch on (no page script reads it: an account in this
        # state is shown no chrome and runs no pollers), and the message in the viewer's language.
        from panel.security.auth import _denial_wants_json
        if _denial_wants_json():
            resp = jsonify({"success": False, "error": "password_change_required",
                            "message": i18n.tr("Set your own password before using the panel.")})
            resp.status_code = 403
            resp.headers["X-Password-Change-Required"] = "1"
            return resp
        return redirect(url_for("force_password_change"))

    # ── Security response headers ──
    # STRICT script-src (OWASP CSP Cheat Sheet, "Nonce-based Strict Policy"): a per-request nonce
    # and 'strict-dynamic', NO 'self' and NO 'unsafe-inline'. Every one of our own <script> tags,
    # src= ones included, carries nonce="{{ csp_nonce }}"; all event handlers are attached via the
    # delegated dispatcher in base.html (data-action), never inline on* attributes. So an injected
    # <script>/handler without the nonce simply won't execute — nor a <script src> naming a file on
    # this origin that the panel does not vouch for (an add-on page's file under /addon-web/, which
    # 'self' would have matched).
    # Styles are split (CSP Level 3): style-src-elem is the nonce only, so an injected <style> or
    # <link rel=stylesheet> (the CSS-injection route that reads a page through attribute selectors)
    # does not apply; every <style> and stylesheet <link> of ours carries the nonce, and xterm's are
    # given it (host_terminal.js).
    # style-src-attr is 'none': no template or script writes a style="…" attribute (unit part236
    # holds them to that); a value from data is set through the CSSOM, which CSP does not govern.
    # style-src, the fallback for a browser without the split, is the same nonce.
    # Self-hosted assets only; nothing frames a panel page, none has a <base>, every form posts to the panel.
    # worker-src 'self': the one worker is the alerts service worker (static/push/sw.js), same origin.
    def _csp():
        nonce = getattr(g, "csp_nonce", "")
        return (
            "default-src 'self'; "
            "script-src 'nonce-%s' 'strict-dynamic'; " % nonce +
            "style-src 'nonce-%s'; style-src-elem 'nonce-%s'; " % (nonce, nonce) +
            "style-src-attr 'none'; img-src 'self' data:; font-src 'self' data:; "
            "connect-src 'self'; worker-src 'self'; "
            "frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'"
        )

    @app.after_request
    def _security_headers(resp):
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("Referrer-Policy", "same-origin")
        # CSP, X-Frame-Options and Permissions-Policy (camera, microphone, … denied): on anything a
        # browser could show as a page; a JSON answer, script, stylesheet, image or font is never one.
        from panel.security import headers as _sec_headers
        _sec_headers.set_page_headers(resp, _csp)
        # Keep the admin panel out of search engines. This header covers EVERY
        # response (crawlers can't miss it), and /robots.txt asks nicely too — a
        # private management UI has no business being indexed.
        resp.headers.setdefault("X-Robots-Tag", "noindex, nofollow, noarchive")
        # Don't advertise the framework/version to scanners/fingerprinters (the WSGI
        # server would otherwise send "Werkzeug/x Python/y"). Override, not setdefault.
        resp.headers["Server"] = "LinuxGSM Panel"
        # Advertise HSTS only for HTTPS backed by a TRUSTED cert — via a proxy that sets X-Forwarded-Proto,
        # Tailscale, or the operator's CA-signed certificate on our own TLS (certs.own_tls_hsts: one day for
        # its first 30 days). NOT for our own self-signed TLS: HSTS turns the one-time "not private" warning
        # into a hard, un-clickable-through block on a named host, locking the user out of their own panel.
        # Recorded as this header decided it, for the debug report's HSTS line (network._self_tls):
        # `cfg` is the config this process started from, and the report's own read of config.json
        # is the next start's once a bind or TLS change is saved.
        self_tls = app.config["_R32A_SELF_TLS"] = _effective_https(cfg)
        own = request.is_secure and self_tls and own_tls_hsts(app.config.get("BOOT_TLS_OWN"))
        if own or request.headers.get("X-Forwarded-Proto", "") == "https" or (request.is_secure and not self_tls):
            resp.headers.setdefault("Strict-Transport-Security", own or _sec_headers.HSTS)
        return resp

    # Compressible content types worth gzipping (skip already-compressed images/fonts/archives).
    _GZIP_TYPES = {"text/html", "text/css", "text/plain", "text/javascript",
                   "application/javascript", "application/json", "image/svg+xml",
                   "application/manifest+json", "application/xml"}
    _static_prefix = (app.static_url_path or "/static") + "/"

    @app.after_request
    def _compress_and_cache(resp):
        # 1) Cache the static assets (the vendored libraries and the panel's own JS/CSS). A long
        #    cache is safe only because templates load every one through asset_url(), whose URL
        #    carries a hash of the file's bytes: an update that changes a file changes its URL. A
        #    fixed URL is NOT refreshed by a reload, so a browser kept the vendored Socket.IO client
        #    it had for up to a week after the update that replaced it. This stops the browser
        #    revalidating ~600KB of assets on every page load.
        try:
            if request.path.startswith(_static_prefix):
                resp.headers["Cache-Control"] = "public, max-age=604800"   # 1 week
            elif "Cache-Control" not in resp.headers:
                # 1b) Every signed-in page is private and must be revalidated before it is shown
                #     again. Without this, Back (or reopening the tab) after the cookie expired
                #     could paint the old dashboard from the disk cache — fully rendered and
                #     completely dead, so every button on it failed instead of taking you to the
                #     login screen. `no-store` (OWASP HTTP Headers and Session Management cheat
                #     sheets: sensitive pages are not stored) also keeps no copy on disk; a browser
                #     may still restore it from the back/forward cache, and panel.js re-checks the
                #     session with /api/auth/ping on pageshow when it does.
                resp.headers["Cache-Control"] = "no-store"
        except Exception:  # nosec B110 - a cache header is an optimisation, never correctness:
            pass           # if request.path is unavailable the response still goes out, unchanged.
        # 2) gzip text responses (HTML ~10x, JSON ~17x smaller) when the client accepts it — the
        #    biggest win for page loads and the every-few-seconds status polls, especially remote.
        try:
            if ("gzip" in request.headers.get("Accept-Encoding", "").lower()
                    and resp.status_code == 200
                    and "Content-Encoding" not in resp.headers
                    and (resp.content_type or "").split(";")[0].strip() in _GZIP_TYPES):
                resp.direct_passthrough = False
                data = resp.get_data()
                if len(data) >= 500:   # not worth the CPU/overhead below this
                    # Level 4, not the default 6: profiling showed 6 shaves only ~7% more bytes
                    # off our HTML/JSON but costs ~50% more CPU per response. Since responses are
                    # CPU-serialized on eventlet's single hub and the byte difference is trivial on
                    # the wire, 4 is the better balance (near-max compression, much less CPU).
                    resp.set_data(_gzip.compress(data, 4))
                    resp.headers["Content-Encoding"] = "gzip"
                    _vary = resp.headers.get("Vary")
                    if not _vary:
                        resp.headers["Vary"] = "Accept-Encoding"
                    elif "accept-encoding" not in _vary.lower():
                        resp.headers["Vary"] = _vary + ", Accept-Encoding"
        except Exception:
            app.logger.debug("response gzip skipped", exc_info=True)
        return resp

    # One-time: encrypt any legacy plaintext secrets/PII already in the DB
    # (remote SSH credentials, and user email addresses).
    with app.app_context():
        from panel.db.at_rest import encrypt_legacy_at_start
        encrypt_legacy_at_start(app.logger)     # never raises; a failure is logged

    # One-time (idempotent): encrypt the columns that became EncryptedString — hostnames, SSH
    # usernames, public IPs, pinned host keys, and per-session IP/user-agent — so an existing
    # install stops leaving a map of its machines in plain sight inside panel.db.
    with app.app_context():
        try:
            from panel.db.models import encrypt_at_rest_columns
            _touched = encrypt_at_rest_columns()
            if _touched:
                app.logger.info("encrypted at-rest columns on %d row(s)", _touched)
        except Exception:
            db.session.rollback()
            app.logger.exception("at-rest column encryption migration failed")

    # Optional audit-log retention. Off by default (keep everything — audit history
    # shouldn't vanish by surprise). Set "audit_log_retention_days" in config.json to a
    # positive number to prune older entries on startup so the table can't grow forever.
    with app.app_context():
        try:
            _r16a_prune_audit(cfg)
        except Exception:
            db.session.rollback()

    # Audit IPs age out into network prefixes. Separate from audit_log_retention_days above,
    # which DELETES rows: the history is the reason the log exists, so the default reduces the
    # identifying part and keeps the entry rather than discarding both.
    with app.app_context():
        try:
            from panel.db.models import anonymise_audit_ips
            _anon = anonymise_audit_ips(cfg.get("audit_ip_retention_days", 90))
            if _anon:
                app.logger.info("reduced the IP on %d audit entries to a network prefix", _anon)
        except Exception:
            db.session.rollback()
            app.logger.exception("audit IP anonymisation failed")

    # Register blueprints/routes
    register_routes(app)
    register_template_filters(app)
    register_context_processors(app)

    # Always apply the prefix middleware. It resolves the mount per-request from the
    # X-Forwarded-Prefix header of a trusted proxy or from the config, and is a no-op
    # when there is no prefix. Applying it unconditionally means a sub-path mount like
    # /lgsm works immediately — including during first-run setup — without needing a
    # restart after the config is written.
    app.wsgi_app = PrefixMiddleware(app.wsgi_app)

    # Behind a reverse proxy (Caddy/nginx/Cloudflare Tunnel), trust ONE hop of
    # X-Forwarded-* so request.is_secure/scheme + client IP reflect the real client.
    # Off by default — only enable when actually behind a trusted proxy, or these
    # headers become spoofable. (Without it, client_ip() trusts XFF only from a ROOT-owned
    # loopback peer — tailscaled.)
    # Recorded in app.config so client_ip() can ask it without re-reading config.json on every
    # request — it has to know, because ProxyFix below rewrites remote_addr from the very header
    # client_ip is deciding whether to trust.
    app.config["_TRUST_PROXY"] = bool(cfg.get("trust_proxy"))
    # ...and WHICH peers it believes: trusted_proxies / trusted_proxy_users (Aikido 745379296).
    configure_proxy_trust(app, cfg)
    if cfg.get("trust_proxy"):
        from werkzeug.middleware.proxy_fix import ProxyFix
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)

    # Outermost: a banned client arriving through Tailscale Funnel (or a proxy on another machine)
    # is refused here, since the host firewall never sees its packets (see ProxiedBanGate). It
    # reads the raw X-Forwarded-For, before ProxyFix above rewrites anything.
    app.wsgi_app = ProxiedBanGate(app.wsgi_app)

    _start_hub_lag_watch()
    return app


# ─── Template Filters ─────────────────────────────────────────

def register_template_filters(app):
    @app.template_filter("datetime")
    def format_datetime(dt):
        # Timestamps are stored as naive UTC. Emit the UTC value (ISO with a trailing Z)
        # plus a readable UTC fallback, wrapped so the browser can render it in the
        # viewer's own timezone (see base.html localizeTimes()). No user input, so the
        # Markup is safe.
        if not dt:
            return "Never"
        iso = dt.replace(microsecond=0).isoformat() + "Z"
        return Markup(  # nosec B704 - both interpolations are datetime-derived, never user input
            '<span class="localtime" data-utc="%s">%s UTC</span>'
            % (iso, dt.strftime("%Y-%m-%d %H:%M:%S")))

    @app.template_filter("permlabel")
    def permission_label(perm):
        return ALL_PERMISSIONS.get(perm, perm)


# ─── Context Processors ───────────────────────────────────────









def _new_user_language(cfg, known):
    """The UI language a newly-created account starts in: whatever Settings → Localization is set
    to, or English.

    The setting is always a concrete language code. It used to allow a blank "creator's language"
    value, which was both confusing to read on the settings page and (before it was fixed) did
    nothing at all — so the option is gone and a blank left over from an older install simply reads
    as English. Validated against the supported-language map, so a language retired in a later
    version cannot be assigned. Pure, for testability."""
    # str() first: config.json is a file a human can hand-edit, and a non-string here would raise
    # on .strip() while creating a user — a 500 on account creation over a cosmetic setting.
    configured = str((cfg or {}).get("default_language") or "").strip()
    return configured if configured in known else "en"


def _current_lang():
    """Active UI language: the logged-in user's saved preference, else the session choice, else en.

    One definition, in panel.core.i18n, so a route translating the message it sends back
    (i18n.tr) asks exactly what the page's t() asks.
    """
    return i18n.request_lang()


# Content hash per static file, computed once per process. Cheap enough to do lazily and it must
# never be a per-request stat: these are on every page render.
_ASSET_HASHES = {}


def _asset_url(app, filename):
    """url_for('static', ...) with a content hash appended.

    The panel serves /static with `Cache-Control: public, max-age=604800`, so without this a
    browser would keep a week-old panel.js after an update. With it the URL changes the moment the
    bytes do, and not a moment sooner — which is what makes a long cache safe rather than a trap."""
    ver = _ASSET_HASHES.get(filename)
    if ver is None:
        try:
            import hashlib
            with open(os.path.join(app.static_folder, filename), "rb") as fh:
                ver = hashlib.sha256(fh.read()).hexdigest()[:12]
        except OSError:
            ver = ""      # missing file: still emit a usable URL and let the 404 speak for itself
        _ASSET_HASHES[filename] = ver
    url = url_for("static", filename=filename)
    return "%s?v=%s" % (url, ver) if ver else url


def register_context_processors(app):
    # A host's name on a page: the panel host's label translatable, a remote's own guarded.
    app.jinja_env.globals["host_label"] = _r21c_host_label
    app.jinja_env.globals["asset_url"] = lambda filename: _asset_url(app, filename)
    # RemoteServer.is_online defaults to False, so between a fresh install (or a panel restart)
    # and the first monitor pass, EVERY host reads as unreachable although nothing has been asked
    # yet. Rendering that as "Unreachable" states something false; "Checking…" states what is
    # actually true. _monitor_state["remotes"] holds an entry only once a host has really been
    # probed, so it is the exact signal — not a proxy like last_seen, which stays null for a host
    # that has been probed and genuinely never answered.
    app.jinja_env.globals["host_probed"] = lambda rid: rid in _monitor_state["remotes"]

    @app.context_processor
    def inject_globals():
        cfg = load_config()
        tailscale_url = _panel_tailscale_url(app.config, cfg, _serve_scheme_now)
        # Non-local remotes for the SYSTEM nav (one management link per remote VPS).
        nav_remotes = []
        try:
            if getattr(current_user, "is_authenticated", False) and (
                current_user.is_superadmin or "manage_remotes" in get_user_permissions(current_user)
            ):
                nav_remotes = (RemoteServer.query.filter_by(is_local=False)
                               .order_by(RemoteServer.name).all())
                # Only the hosts this admin's groups grant. manage_remotes() and get_remote() scope
                # hosts per group, but this list did not, so a host admin granted one remote saw
                # every other host's name and id in the sidebar on every page.
                if not current_user.is_superadmin:
                    _mine = accessible_remote_ids(current_user)
                    nav_remotes = [r for r in nav_remotes if r.id in _mine]
        except Exception:
            nav_remotes = []
        # The panel host's own remote-row id, so any page can render its "reboot required" banner
        # (the panel host is just a remote with is_local=True). Only for users who could act on it.
        local_remote_id = None
        try:
            if getattr(current_user, "is_authenticated", False) and (
                current_user.is_superadmin or "manage_remotes" in get_user_permissions(current_user)
            ):
                _lr = RemoteServer.query.filter_by(is_local=True).first()
                local_remote_id = _lr.id if _lr else None
                # Same scope as the sidebar: a banner for a host they cannot act on is a dead end.
                if local_remote_id is not None and not current_user.is_superadmin \
                        and local_remote_id not in accessible_remote_ids(current_user):
                    local_remote_id = None
        except Exception:
            local_remote_id = None
        lang = _current_lang()
        return {
            "site_title": cfg.get("site_title", "LinuxGSM Panel"),
            "login_tagline": _r13a_cfg_text(cfg, "login_tagline").strip(),
            "accent_color": _valid_hex_color(cfg.get("accent_color")),
            # Templates ask for their own panel order: panel_layout(region, default_keys) ->
            # (visible, hidden). Passed as a callable so a page declares the panels IT emitted and
            # nothing stored can add one — see _panel_layout.
            "panel_layout": (lambda region, keys: _panel_layout(
                _effective_prefs(current_user, cfg), region, keys)),
            # Whether a superadmin has published a house layout — the Account page's controls need it,
            # and it is rendered from two routes, so it belongs here rather than in either of them.
            "install_default_layout": bool(cfg.get("default_ui_prefs")),
            "current_year": utcnow().year,
            "tailscale_url": tailscale_url,
            # The prefix THIS request is served under — the SCRIPT_NAME PrefixMiddleware computed from
            # the live tailscale_mount, which is what url_for builds from. It was the mount as it was
            # at boot, so enabling or moving Tailscale Serve at runtime left window.MOUNT pointing at
            # the old mount: the pages rendered, and every fetch() and the console socket missed.
            "mount_prefix": (request.script_root if has_request_context()
                             else app.config.get("_MOUNT_PREFIX", "/")),
            "panel_version": PANEL_VERSION,
            "panel_commit": PANEL_COMMIT,
            "panel_repo_url": PANEL_REPO_URL,
            "csp_nonce": getattr(g, "csp_nonce", ""),
            "nav_remotes": nav_remotes,
            "local_remote_id": local_remote_id,
            # Whether to render the signed-in chrome — sidebar, topbar, nag banners and the
            # background pollers that come with them. Normally "are they signed in", but an account
            # that still has to replace a handed-over password is signed in and cannot use any of
            # it: every one of those links and polls is refused by the gate in create_app. Deciding
            # it HERE, once, means a page added to that chrome later is covered without anyone
            # remembering to cover it.
            "show_app_chrome": (getattr(current_user, "is_authenticated", False)
                                and not getattr(current_user, "must_change_password", False) and not g.get("_twofa_gate")),
            # i18n: `t()` translates a string for the active language (falls back to English);
            # the catalog is also handed to the browser so client JS can translate too.
            "t": lambda s: i18n.translate(lang, s),
            "host_text": lambda remote: _r21c_host_text(remote, lang),
            "current_lang": lang,
            "languages": i18n.LANGUAGES,
            "i18n_catalog": i18n.catalog(lang),
            "has_permission": lambda perm: (
                current_user.is_superadmin
                or perm in get_user_permissions(current_user)
            ) if hasattr(current_user, 'is_authenticated') and current_user.is_authenticated else False,
        }


# ─── Routes ───────────────────────────────────────────────────


# ─── Route helpers ────────────────────────────────────────────────────────────────────
# These were defined INSIDE register_routes(), which made them closures over its scope and
# meant no view using one could be moved out of that 6,570-line function. None of them
# actually needed anything from that scope — they are plain helpers — so they live at module
# level now. Behaviour is unchanged: a view calling one resolves it as a global instead of a
# closure cell, which is the same function. Hoisting them is the precondition for splitting
# the route table into modules, and it makes them directly testable and stubbable besides.

class PortScanUnreadable(ConnectionError):
    """The host's listening ports could not be read, so no port on it can be called free.

    A ConnectionError because that is what the paramiko transport already raises for the same
    host — the tailscale and local transports return ("", …, -1) instead, and _remote_listening_ports
    turns that into None — so a caller catching the one catches the other."""


def resolve_free_port(remote, remote_id, desired, game_type):
    """Find a free contiguous port block at/after `desired` on a remote for a `game_type`
    server. A block of _port_span(game_type) ports must clear (a) the ports other panel
    game servers on this remote reserve — each per its own game's span — (b) whatever is
    actually listening on the host right now, and (c) the SourceTV/client ports the panel
    configured on this remote's valve servers, which no span covers and which a stopped server
    still owns. Returns (start_port, changed), or (None, False)
    when no free block exists near `desired` — see _first_free_block on why that is not a port.
    Raises PortScanUnreadable when the host's listening ports could not be read.

    The span makes the increment game-correct: single-port games (most, incl. Call of Duty and
    Source) pack sequentially (28960, 28961, …) instead of wastefully skipping every other
    port, while multi-port games (Rust, Valheim, …) still reserve their whole adjacent block."""
    span = _port_span(game_type)
    # Whatever is currently listening on the host (cached scan) — covers running servers'
    # FULL real footprint (game + query + rcon + …) and any non-panel service, so we never
    # land on one even if a game's span table entry is imperfect.
    #
    # A scan that FAILED is not an empty one. This was `or ()` here, over a comment saying the
    # install "then fails with a clear error" — it did not. Step 6 opens the firewall for the
    # allocated port without scanning again when the game reports that same port, so a scan that
    # timed out handed the new server a port some other service was listening on, opened it to the
    # internet under the new server's name, and called the server online because something
    # answered there.
    live = _remote_listening_ports(remote)
    if live is None:
        raise PortScanUnreadable("the listening ports on %s could not be read"
                                 % getattr(remote, "name", "the host"))
    occupied = set(live)
    # Plus every panel server's reserved block (covers STOPPED servers, which aren't listening) —
    # AND every valve sibling's configured SourceTV/client ports, which are reserved for exactly
    # the same reason and were missing here. See _add_sibling_ports for what that cost.
    _add_sibling_ports(occupied, remote, remote_id)
    p = _first_free_block(desired, span, occupied)
    if p is None:
        return None, False      # nothing free nearby — the caller must refuse, not guess
    return p, (p != desired)

# ── Setup Wizard ────────────────────────────────────────
def is_setup_complete():
    """Whether the setup wizard has finished: a completed SetupState row.

    It was (that row AND config.json's setup_complete flag). The flag half fails open the other
    way too: load_config() falls back to DEFAULT_CONFIG (setup_complete False) when config.json is
    missing, truncated or not JSON, while the wizard's lock reads the row alone. So a finished
    install that lost its config redirected every page to /setup, and the locked wizard redirected
    to /login, which sent a signed-in admin back to / — ERR_TOO_MANY_REDIRECTS for everyone, with
    no way into Settings to repair it. The row is the one signal that cannot fall back to a
    default, and it is what the lock (_setup_open) already uses; the flag is still written."""
    return SetupState.query.filter_by(complete=True).first() is not None

# ── Setup-only Tailscale endpoints ─────────────────────────
# No login exists yet during setup, so these carry no @login_required. They are usable ONLY while
# setup is unfinished (forbidden once complete, same as the wizard itself), ONLY once the admin
# exists, and only by the browser that created it (_setup_ts_ok). They operate on THIS host only.
def _setup_open():
    # The SAME DB-row-only lock the wizard uses, and for the same reason — see the long
    # comment on setup_wizard() above, which describes this exact failure and then only
    # defended /setup with it.
    #
    # These four were gated on `not is_setup_complete()`, which was then (DB row AND config flag);
    # it reads the row alone now too, so the two agree. The config half failed OPEN:
    # load_config() swallows JSONDecodeError/OSError and returns DEFAULT_CONFIG, where
    # setup_complete is False. So on a fully configured install, a data/config.json that was
    # deleted, truncated by a full disk, or hand-edited into invalid JSON made
    # is_setup_complete() False and reopened all four to unauthenticated callers:
    # /install runs the Tailscale installer as root; /up returns an auth URL that joins THIS
    # HOST to whoever called it, with Tailscale SSH enabled; /serve rewrites bind_host and
    # site_domain. A missing config file should degrade the panel, not hand it over.
    #
    # state.complete is the one signal that is false for the whole wizard and true only once
    # it has finished, and it lives in the DB rather than in a file that falls back to
    # defaults. Gating on it is strictly more restrictive than what was here: during a genuine
    # first run no completed row exists, so the wizard's own endpoints behave identically.
    return SetupState.query.filter_by(complete=True).first() is None


def _setup_owner_hash(token):
    import hashlib
    return hashlib.sha256((token or "").encode("utf-8")).hexdigest()


def issue_setup_owner_token(data):
    """Bind the rest of the wizard to the browser that just created the admin.

    Stores a random token in that browser's session and its hash in the wizard state `data`
    (the caller commits it). See _setup_owner_ok for why."""
    token = secrets.token_urlsafe(32)
    session["_setup_owner"] = token
    data["owner"] = _setup_owner_hash(token)
    return token


def _superadmin_exists():
    return User.query.filter_by(is_superadmin=True).first() is not None


def claim_setup(candidate):
    """Does `candidate` match the setup token? If so, this browser may run the wizard.

    Stores the token's HASH in the session, never the token, and compares hashes so the two sides
    are always the same length and ASCII (compare_digest raises on non-ASCII str). An absent or
    unreadable token file matches nothing."""
    import hmac
    want = read_setup_token()
    if not want or not candidate:
        return False
    if not hmac.compare_digest(_setup_owner_hash(str(candidate).strip()), _setup_owner_hash(want)):
        return False
    session["_setup_claim"] = _setup_owner_hash(want)
    return True


def _setup_claimed():
    """Has this browser shown the CURRENT setup token (claim_setup)?"""
    import hmac
    claim = session.get("_setup_claim") or ""
    if not isinstance(claim, str) or not claim.isascii():
        return False
    want = read_setup_token()
    return bool(claim and want) and hmac.compare_digest(claim, _setup_owner_hash(want))


def _retire_setup_token():
    """Delete the setup token once it can no longer open anything: setup has finished, or an admin
    exists (from here the wizard answers to that admin — see _setup_owner_ok).

    The wizard deletes it itself when it creates the admin; this covers the rest — `manage.py
    create-admin` mid-wizard, an interrupted update, a copy restored by hand. Needs an app context."""
    if not _setup_open() or _superadmin_exists():
        if remove_setup_token():
            _log.info("setup token deleted: setup already has an administrator")


def _setup_owner_ok():
    """May THIS caller drive the wizard?

    _setup_open() only says the wizard has not finished. Before the first admin exists the wizard IS
    the panel — step 2 makes whoever submits it the superadmin, which is root on this host — and it
    was open to anyone who could reach the port: a default install opens that port itself and
    prints that "the first visit runs the setup wizard". Whoever got there first took the install,
    and the operator's own browser was then sent to a login it had no account for.

    So before any superadmin exists the caller must have shown the one-time setup token
    (claim_setup) — a secret the installer prints in the operator's own terminal, from a file only
    the panel's account can read (`manage.py setup-token` prints it again). It gates /setup and
    every /api/setup/* route alike, because they all ask this.

    From the moment the admin is created until the last step, the caller must be the browser that
    created it (the owner token issued then) or be signed in as a superadmin — which is also the
    way back in for an operator who lost that session: /login stays reachable in this window
    (check_setup). The steps in that window are the dangerous ones: /api/setup/tailscale/up joins
    this host to the CALLER's tailnet with Tailscale SSH on (a root shell under the default policy)
    and hands them the auth URL, /install runs the installer as root, step=welcome rewrites the
    bind and port, and step=remote_server makes the panel SSH to a host of their choosing."""
    if not _superadmin_exists():
        return _setup_claimed()
    try:
        if current_user.is_authenticated and current_user.is_superadmin:
            return True
    except Exception:
        _log.debug("setup owner: no user context", exc_info=True)
    import hmac
    import json as _json
    token = session.get("_setup_owner") or ""
    state = SetupState.query.first()
    try:
        want = (_json.loads(state.data or "{}") if state else {}).get("owner") or ""
    except (ValueError, TypeError, AttributeError):
        want = ""
    return bool(token and want) and hmac.compare_digest(_setup_owner_hash(token), want)


def _setup_ts_ok():
    """May this caller use the wizard's Tailscale endpoints (/api/setup/tailscale/*)?

    Only from step 3 on: the page that calls them renders after the admin exists, so nothing
    legitimate needs them earlier — and before then a browser holding the setup token is still not
    an account. An admin made with `manage.py create-admin` reaches the step by signing in."""
    return _setup_open() and _superadmin_exists() and _setup_owner_ok()

# ── Account / Two-factor auth ───────────────────────────
def _qr_svg(data):
    """Render `data` as an inline SVG QR code (no PIL needed)."""
    import io
    import qrcode
    import qrcode.image.svg
    qr = qrcode.QRCode(box_size=9, border=2, image_factory=qrcode.image.svg.SvgPathImage)
    qr.add_data(data)
    qr.make(fit=True)
    buf = io.BytesIO()
    qr.make_image().save(buf)
    return buf.getvalue().decode()

def _tag_json(tag):
    return {"id": tag.id, "name": tag.name, "color": tag.color or "", "notify": bool(tag.notify),
            "server_ids": sorted(gs.id for gs in tag.servers)}

def _apply_mod_restart(gs, remote):
    """A mod install/remove/update only takes effect after the server restarts — but we NEVER
    restart automatically. Auto-restarting would disconnect whoever's playing out from under the
    admin, so instead we just report whether a manual restart is needed and let them press
    'Restart now' when they're ready. A stopped server needs nothing (the change loads on next
    start). Returns (state, message) with state in {'needed','idle'}."""
    try:
        status = get_server_status(remote, gs)
    except Exception:
        status = "unknown"
    if status == "offline":
        if gs.restart_pending:              # clear any stale flag; nothing auto-restarts it now
            gs.restart_pending = False
            db.session.commit()
        # Sentences: the caller joins this to its own sentence, each translated whole (i18n.tr).
        return "idle", i18n.Sentence("The server is stopped — the change will load when you next start it.")
    # Running: a restart is needed to load the change, but we do NOT do it or queue it — the admin
    # decides. (We deliberately don't set restart_pending, so the empty-ticker won't restart it
    # either — no surprise restarts from installing a mod.)
    return "needed", i18n.Sentence("Restart the server to load the change — use Restart now when you're "
                                   "ready (nobody is disconnected until you do).")

def _selected_remotes(server_ids):
    """Resolve submitted remote ids to RemoteServer rows, skipping anything
    malformed or unknown. A group grants access per *remote* (host), which
    covers every game server on it — see auth.can_access_server."""
    out = []
    seen = set()
    for sid in server_ids:
        try:
            rid = int(sid)
        except (TypeError, ValueError, OverflowError):
            continue
        if rid in seen:
            continue
        rs = db.session.get(RemoteServer, rid)
        if rs:
            seen.add(rid)
            out.append(rs)
    return out

def _selected_game_servers(ids):
    """Resolve submitted game-server ids to GameServer rows (individual per-server grants,
    finer than the whole-host grants from _selected_remotes). Skips malformed/unknown ids."""
    out = []
    seen = set()
    for sid in ids:
        try:
            gid = int(sid)
        except (TypeError, ValueError, OverflowError):
            continue
        if gid in seen:
            continue
        g = db.session.get(GameServer, gid)
        if g:
            seen.add(gid)
            out.append(g)
    return out

def _custom_cmd_form(cmd=None):
    """Read + validate the custom-command form. Returns (fields, error). `fields` is a dict
    ready to assign onto a CustomCommand; `error` is a user-facing string or None."""
    name = (request.form.get("name") or "").strip()
    template = (request.form.get("command_template") or "").strip()
    arg_label = (request.form.get("argument_label") or "").strip()
    arg_pattern = (request.form.get("argument_pattern") or "").strip()
    # Scope arrives as a single "<type>|<value>" field (e.g. "all|", "engine|idtech3", "game|cod2").
    scope_raw = (request.form.get("scope") or "all").strip()
    scope_type, _, scope_value = scope_raw.partition("|")
    scope_type = scope_type.strip()
    scope_value = scope_value.strip()
    enabled = request.form.get("enabled") is not None
    if not name or not template:
        return None, "A label and a command template are required."
    if template.count(CUSTOM_ARG_PLACEHOLDER) > 1:
        return None, "The template may contain at most one {} placeholder."
    # The template is sent to tmux as a console line — forbid control chars / newlines so it
    # can't smuggle a second keystroke sequence. Normal console punctuation is allowed. The run's
    # own test, so the save refuses exactly what a press would: `ord(c) < 32` let DEL (0x7f)
    # through, and a template holding one saved fine and then answered 400 on every press.
    if _sm.console_has_control(template):
        return None, "The command template can't contain control characters or newlines."
    if scope_type not in ("all", "engine", "game"):
        scope_type = "all"
    # An engine scope the list no longer names is kept the same way as a game below: the form offers
    # the stored one, selected, so a save on an unrelated edit neither widens nor refuses it.
    _kept_engine = (cmd is not None and cmd.scope_type == "engine" and scope_value == cmd.scope_value)
    if scope_type == "engine" and not _kept_engine and scope_value not in _CUSTOM_CMD_ENGINES:
        return None, "Pick a valid engine for the engine scope."
    # A command already scoped to a game keeps it even when the current list lacks that game
    # (dropped or renamed upstream, or no list could be fetched): refusing it would make the
    # command uneditable, and the form offers its stored scope precisely so a save does not change it.
    _kept_game = (cmd is not None and cmd.scope_type == "game" and scope_value == cmd.scope_value)
    if scope_type == "game" and not _kept_game \
            and scope_value not in {g["shortname"] for g in load_game_list()}:
        return None, "Pick a valid game for the game scope."
    if scope_type == "all":
        scope_value = ""
    # A custom pattern must compile; otherwise fall back to the safe default (blank stores default).
    if arg_pattern:
        try:
            re.compile(arg_pattern)
        except re.error:
            return None, "The argument validation pattern isn't a valid regular expression."
    # ...and it must FIT, checked here rather than by slicing it into the column below. The
    # pattern was compiled in full and then stored as arg_pattern[:200], so a longer one was
    # validated as one regex and saved as a different one. A cut does not always break a regex —
    # an alternation sliced after a `|` leaves a trailing empty branch that matches ANYTHING — so
    # the failure mode is a validation rule that silently accepts more than the superadmin who
    # wrote it intended, for everyone allowed to run the command. Refuse instead of truncating.
    if len(arg_pattern) > 200:
        return None, i18n.Sentence("The argument validation pattern is too long ({n} characters, limit 200). "
                                   "Shorten it — truncating it here could silently widen what it accepts.",
                                   n=len(arg_pattern))
    # The template is the command itself; a cut changes what runs (a lost closing quote, a lost
    # argument). Same reasoning, same answer.
    if len(template) > 500:
        return None, i18n.Sentence("The command template is too long ({n} characters, limit 500).",
                                   n=len(template))
    return {"name": name[:80], "command_template": template,
            "argument_label": arg_label[:80], "argument_pattern": arg_pattern,
            "scope_type": scope_type, "scope_value": scope_value[:64],
            "enabled": enabled}, None

def _assign_command_groups(cmd):
    """Set which groups may run this command from the submitted checkboxes."""
    # groups._posted_ids, the one id parse: int() alone took "-5", " 7" and 2**64, and the last
    # raised OverflowError out of the SQLite driver at the IN (...) below — a 500.
    from panel.routes.groups import _posted_ids
    ids = _posted_ids("groups")
    cmd.groups = Group.query.filter(Group.id.in_(list(ids))).all() if ids else []

# ── Security tab (panel host): fail2ban bans, recent security events, raw logs ──
def _maybe_set_threshold(body):
    """If the request carries a 'threshold', validate + persist it. Returns the effective value."""
    # A JSON boolean is ignored as "many" is: int(True) is 1, and a threshold of 1 had every
    # auto-block host deny an address for a single failed attempt.
    # Nor a fraction: int(2.5) is 2, a threshold nobody asked for.
    _th = body.get("threshold")
    if _th is not None and not isinstance(_th, bool) and not (isinstance(_th, float) and not _th.is_integer()):
        try:
            val = max(1, min(int(body.get("threshold")), 100000))
            update_config(lambda cfg: cfg.update({"autoblock_threshold": val}))
            log_action(current_user, "autoblock_threshold", target="all hosts", detail="%d attempts / 7d" % val)
        # OverflowError as well: a JSON body is not limited to finite numbers — Python's json reads
        # `Infinity` and `1e400` as float('inf'), and int() of that raises OverflowError. Uncaught,
        # both auto-block toggles (panel host and remote) answered a 500 for {"threshold": 1e400}
        # instead of ignoring the value as they do "many" — and never applied the on/off switch
        # sent in the same request.
        except (TypeError, ValueError, OverflowError):
            _log.debug("ignoring a non-numeric autoblock threshold", exc_info=True)
    return _autoblock_threshold()

def _r17a_url_host(host):
    """`host` as a URL's host part: an IPv6 address in brackets (http://:::5000 opens nothing)."""
    return "[%s]" % host if ":" in (host or "") and not host.startswith("[") else host


def _pro_status_cached(remote, force=False):
    """Ubuntu Pro status, served from the persisted value so a page visit (even right after a
    panel restart) never re-spawns the slow client. Only refreshes on an explicit force or when
    the stored value is genuinely stale — the attach/detach/service actions refresh it directly,
    so it's otherwise set-and-forget. Returns the status dict."""
    cached = remote.cached_pro
    if cached and not force and (time.time() - cached.get("ts", 0)) < _PRO_MAX_AGE:
        return cached["data"]
    data = pro_status(remote, force=force)
    # Never persist a read that did not happen. This cache is served for _PRO_MAX_AGE — a day —
    # and survives restarts, so storing an unreadable result pins "Ubuntu Pro is not installed"
    # onto a host nobody managed to ask. The helper's own reader refuses to cache a failed read
    # for the same reason; this is the database half of it.
    if not data.get("unreadable"):
        try:
            remote.update_pro_cache(data)
            db.session.commit()
        except Exception:
            db.session.rollback()
    elif cached:
        # Something was known before. Hand that back rather than a blank — with the flag, so the
        # page can say the figure is the last one read rather than the current truth.
        return dict(cached["data"], unreadable=True, stale=True)
    return data

def _refuse_on_panel_host(remote, what, why=None):
    """A JSON 400 when a VPS-PREPARATION action is aimed at the panel's own host, else None.

    get_remote() already enforces WHICH hosts a user may touch. This is the other axis: WHICH
    KIND. Bootstrap, Tailscale-install and Tailscale-join prepare a fresh VPS — they apt
    full-upgrade the machine, rewrite its sshd config, pipe an installer into a root shell, and
    reboot it. Aimed at the host the panel runs on, that reboots the panel out from under the
    request, and can change the tailnet identity of the very machine the operator is reaching
    it through.

    manage_remotes.html already hides all three for the local host. This is the server-side
    half of that: a UI-only restriction on a destructive privileged action is not a
    restriction — the route still accepted a POST with the local host's id.

    `why` replaces the refusal for an action that does not reboot anything (the Tailscale migration
    and finalize), so it does not state something untrue about it. Each is a WHOLE sentence with a
    {what} slot, translated as one: it was two clauses spliced into a third, which no catalog key
    could match. `what` is an i18n.Sentence (the action's name, translated in its turn)."""
    if not is_local_server(remote):
        return None
    _log.warning("refused %s aimed at the panel's own host (remote_id=%s)", what, remote.id)
    return jsonify({
        "success": False,
        "message": i18n.tr(why or _PANEL_HOST_REBOOTS, what=what),
    }), 400


_PANEL_HOST_REBOOTS = i18n.Sentence(
    "{what} prepares a REMOTE VPS and can't target the panel's own host — it would reboot the panel "
    "mid-request. Use the panel's own pages for updates, firewall and Tailscale.")

# ── Scheduled tasks (cron) for the game user ──
# Same privilege gate as the file editor: a cron entry runs an arbitrary command
# as the (unprivileged) game user, exactly as file editing writes arbitrary
# content. The panel's own managed entries (autostart / maintenance / daily restart) are
# editable here too — nothing is locked in the generic editor any more (see
# ssh_manager._cron_managed_patterns, which now returns []). This comment previously claimed
# they were read-only, which read as a security guarantee that the code does not make.
def _sync_toggles_from_cron(gs, jobs):
    """Make the crontab the source of truth for the Autostart / Daily-restart switches.

    Both switches are stored as columns, but what they really mean is "is this line in the
    crontab". Three paths wrote the line without touching the column — install_game_cron() at
    install time, an import that adopted an existing setup, and deleting the line by hand in
    Scheduled Tasks (whose own help text promised that deleting `monitor` turns Autostart off).
    So the Details page could show Off while `*/5 * * * * ... monitor` was scheduled and
    running. Reconciles on every read or write of the cron list; returns True if it changed
    anything.

    `jobs` of None means the crontab could not be READ, and is refused. This function writes
    columns from an ABSENCE — "the monitor line is not in this list" — so a failed read fed to
    it as [] is not a no-op, it is a wipe: both switches go off, the host's crontab keeps
    running the lines, and nothing ever turns them back on. That is what an unreachable host
    did to a server whose Files & Config page you merely OPENED. `or []` would restore exactly
    that, which is why the guard is on `is None` and the comprehension no longer carries one."""
    if jobs is None:
        return False
    roles = {j.get("role") for j in jobs}
    changed = False
    for field, role in (("autostart", "autostart"), ("daily_restart", "daily-restart")):
        live = role in roles
        if bool(getattr(gs, field)) != live:
            setattr(gs, field, live)
            changed = True
    if changed:
        db.session.commit()
    return changed

# ── WebSocket Console ───────────────────────────────────
def _socket_origin_allowed(origin, environ=None):
    """Whether a browser page at `origin` may open the console/terminal socket.

    Exact origins listed in socketio_cors_origins win ("*" is ignored — see
    _explicit_socket_origins). Otherwise a page is allowed when it is served from
    the host this request arrived on, the host a proxy forwarded, or site_domain — PORT INCLUDED.

    It was a list built once at startup: ["https://<site_domain>", "http://<site_domain>"], with no
    port, else "*". So the default direct install — https://panel.example.com:5000 with that domain
    typed into the wizard — sent an Origin the list did not hold, every handshake was refused, and
    the live console and terminal never connected; a site_domain edited in Settings did nothing until
    a restart; and with no domain, ANY page could complete the handshake. Evaluated per request now,
    so a Settings change applies at once. (The connect gate also requires an authenticated session,
    and the SameSite=Lax cookie stops a cross-site page carrying one.)"""
    cfg = load_config()
    exact = _explicit_socket_origins(cfg.get("socketio_cors_origins"))
    if exact:
        return origin in exact
    key = _origin_key(origin)
    if key is None:
        return False                      # "null", a file: page, anything that is not http(s)
    scheme, host, port = key
    # Compared as (host, port), and the PORT is what refuses a page served on another port of the
    # panel's own address (a game's web map): a site ignores the port, so that page is same-site
    # and the Lax cookie rides along. A candidate with an explicit port must equal the origin's.
    # One with no port takes the ORIGIN's scheme default — a browser leaves the port out of Host
    # only for its scheme's default, and a TLS proxy that forwards Host (nginx `Host $host`) or
    # X-Forwarded-Host without X-Forwarded-Proto hands the panel a plain-http request for an https
    # page. Matching the scheme too, via wsgi.url_scheme, refused exactly those proxies: no console,
    # no terminal, and no message. The scheme itself adds nothing here — one port speaks one scheme.
    # Not accepted: a proxy that rewrites Host to loopback and forwards no host at all. Its page
    # cannot be told from any other, so it needs site_domain set (the README's nginx and Caddy
    # examples, and Tailscale Serve, all forward the host). Nor is any other host: a sibling
    # subdomain (another node on the same *.ts.net tailnet) is same-site, so the cookie is sent.
    default = 443 if scheme == "https" else 80
    for cand in _origin_candidates(environ or {}, cfg):
        hp = _host_port(cand)
        if hp and hp[0] == host and (hp[1] or default) == port:
            return True
    return False


_socket_wildcard_warned = []


def _explicit_socket_origins(explicit):
    """The exact origins an operator listed in socketio_cors_origins, with any "*" taken out.

    "*" was honoured, and anywhere in a list, before the per-request check ever ran (Aikido
    745379243). That check is the only thing refusing a page on ANOTHER PORT of the panel's own
    address or on a sibling tailnet node — both same-site, so the Lax session cookie rides along
    and the connect gate sees a logged-in user. With "*", any such page could open a terminal as
    whoever visited it. So "*" is ignored: a list that held only "*" falls through to the
    per-request check, which accepts the panel's own page however it is reached. Warned once, since
    whoever set it probably did so because their console would not connect: the answer is
    site_domain, or the exact origin.
    """
    if not explicit:
        return []
    # A hand-edited config can hold anything; list() of a number raised TypeError inside engineio's
    # CORS callback, on every handshake — no console and no terminal. Not a list: none listed, so
    # the per-request check below decides (which is not "*" either).
    if not isinstance(explicit, (str, list, tuple)):
        return []
    listed = [explicit] if isinstance(explicit, str) else list(explicit)
    # A blank entry ("" or spaces, from a hand edit) is no origin: kept, it made the list truthy
    # and every handshake was compared against "" and refused -- no console, no terminal -- where
    # dropping it lets an otherwise-empty list fall through to the per-request check, as "*" does.
    # Only strings are origins: str(None) is "None", which passed the blank test above, so a
    # hand-edited [null] or [0] made the list truthy and refused every handshake the same way.
    listed = [o.strip() for o in listed if isinstance(o, str)]
    exact = [o for o in listed if o not in ("*", "")]
    if "*" in listed and not _socket_wildcard_warned:
        _socket_wildcard_warned.append(True)
        _log.warning('socketio_cors_origins "*" is ignored; set site_domain or list the exact '
                     'origin (e.g. https://panel.example.com)')
    return exact


def _socketio_cors():
    """What SocketIO(cors_allowed_origins=...) is given: the per-request check above. engineio calls
    it as (origin, environ) for every request that carries an Origin header."""
    return _socket_origin_allowed

def _os_updates_for(remote):
    """One host's check result dict, or None if it could not be checked.

    Runs on a pool thread, so it touches no session and reads only already-loaded columns of
    `remote` — the same contract as _probe_host. Never raises."""
    try:
        if not _host_reachable(remote):
            return None       # an unreachable host is the monitor's alert to raise, not this one's
        if remote.is_local:
            res = so.os_update_available(refresh=True)
        else:
            res = _sm.remote_os_check_updates(remote) or {}
        # A failed check returns no packages, exactly like a clean host. Without this the state
        # would re-arm on the failure and re-announce the identical list on the next success.
        if not res.get("ok"):
            return None
        return res
    except Exception:
        _log.debug("os-update check failed for %s", getattr(remote, "name", "?"), exc_info=True)
        return None


# ─── Error responses shared by the route table ───────────────────────────────────────
# Hoisted out of register_routes for the same reason as the helpers above. `app.logger`
# becomes `current_app.logger`, which inside a request is the SAME logger object on the SAME
# channel — so no log line changes and not one of the 79 call sites needed touching. Every
# caller of both is a route view, so the request context they need is guaranteed.


# Set by manage.py, the offline recovery CLI, before it calls create_app(). That CLI runs BESIDE
# the live service, and importing this module monkey-patches threading, so every ticker
# register_routes starts would be a green thread in it: a prompt held past a ticker's first delay,
# then the first yield (hash_password's tpool hop), ran due restarts, install reconciles and update
# checks inside the CLI — blind to the service's in-memory state (a backup in progress) — and
# os._exit then cut them off part-way. Background work belongs to the service alone.
NO_WORKERS_ENV = "LGSM_PANEL_NO_WORKERS"


def _make_supervisor(app):
    """The supervisor register_routes hands every ticker: supervise(name, target).

    Runs `target` in a thread and, if it ever exits, logs it and starts it again five seconds
    later. Every thread is NAMED with `name` (a fixed code identifier, never a host or server
    name) and every respawn is counted, because the debug report reads both: threading.enumerate()
    for which workers are alive, runtime_stats' "respawn" group for how often each was restarted.
    Module level so a check can drive one runner without building the whole app.
    """
    def _supervise(name, target):
        if os.environ.get(NO_WORKERS_ENV):
            return   # the recovery CLI: no background workers (see NO_WORKERS_ENV)

        def _runner():
            while True:
                t = threading.Thread(target=target, name=name, daemon=True)
                t.start()
                t.join()   # only returns if the worker exited unexpectedly
                runtime_stats.bump("respawn", name)
                app.logger.error("%s thread exited — respawning in 5s", name)
                time.sleep(5)
        threading.Thread(target=_runner, name="supervise-" + name, daemon=True).start()
    return _supervise


def register_routes(app):
    # Before any route is added: a rule's converter is built when the rule is.
    app.url_map.converters["int"] = _R17cRowIdConverter
    # Lazy, like every other panel.routes import here: those modules do
    # `from app import ...` at their top, so they can only be imported once
    # this module's own body has finished.
    from panel.routes._shared import (_backup_ticker_pass, _daily_panel_backup, _run_due_game_backups,
        _run_due_restarts, _run_pending_backups)

    # ── Helpers ─────────────────────────────────────────────




    from panel.routes import route_helpers as _r_route_helpers
    _r_route_helpers.register(app)

    # ── Authentication Routes ──────────────────────────────
    from panel.routes import auth_routes as _r_auth_routes
    _r_auth_routes.register(app)

    # ── Server tags: install-wide labels for grouping, bulk actions and alert routing ──────────


    from panel.routes import tags as _r_tags
    _r_tags.register(app)

    # ── Dashboard ──────────────────────────────────────────
    from panel.routes import dashboard as _r_dashboard
    _r_dashboard.register(app)

    # ── Server Detail + Console ────────────────────────────

    from panel.routes import server_detail as _r_server_detail
    _r_server_detail.register(app)

    # ── Manage Game Servers ────────────────────────────────
    from panel.routes import manage_servers as _r_manage_servers
    _r_manage_servers.register(app)

    # ── Remote Server Management ───────────────────────────
    from panel.routes import remotes as _r_remotes
    _r_remotes.register(app)

    # ── Discover + import LinuxGSM servers already installed on a host ──
    from panel.routes import discover as _r_discover
    _r_discover.register(app)

    # ── User Management ────────────────────────────────────
    from panel.routes import users as _r_users
    _r_users.register(app)

    # ── Admin notifications (Telegram / Discord) ──────────────
    from panel.routes import admin_notifications as _r_admin_notifications
    _r_admin_notifications.register(app)

    # ── Group Management ───────────────────────────────────
    from panel.routes import groups as _r_groups
    _r_groups.register(app)

    # ── Custom Commands (superadmin-defined game commands handed to groups) ──
    # A dict of engine value -> label for the scope selector. Kept here (not a new ssh_manager
    # export) so the admin UI stays self-contained.



    from panel.routes import custom_commands as _r_custom_commands
    _r_custom_commands.register(app)

    # ── Audit Logs ──────────────────────────────────────────
    from panel.routes import audit as _r_audit
    _r_audit.register(app)

    # ── Tailscale Integration ───────────────────────────────
    from panel.routes import tailscale as _r_tailscale
    _r_tailscale.register(app)

    # ── Server Management (local) ──────────────────────────
    from panel.routes import host_local as _r_host_local
    _r_host_local.register(app)

    # ── Security tab for REMOTE hosts (fail2ban + SSH logs over SSH) ──
    from panel.routes import remote_security as _r_remote_security
    _r_remote_security.register(app)

    # ── Panel backup & restore (superadmin) ──────────────────────
    from panel.routes import panel_backup as _r_panel_backup
    _r_panel_backup.register(app)

    # ── Remote VPS Management (port/OS) ────────────────────
    from panel.routes import remote_vps as _r_remote_vps
    _r_remote_vps.register(app)

    # ── Ubuntu Pro (works for the panel host too, via its local remote id) ──


    from panel.routes import ubuntu_pro as _r_ubuntu_pro
    _r_ubuntu_pro.register(app)

    # ── Remote Tailscale Bootstrap Routes ──────────────────
    from panel.routes import remote_tailscale as _r_remote_tailscale
    _r_remote_tailscale.register(app)

    # ── Close port 22 after Tailscale ───────────────────────
    from panel.routes import close_port22 as _r_close_port22
    _r_close_port22.register(app)

    # ── Remote VPS Bootstrap Route (async, with live progress) ──
    from panel.routes import remote_bootstrap as _r_remote_bootstrap
    _r_remote_bootstrap.register(app)

    # ── API Routes ──────────────────────────────────────────
    from panel.routes import api as _r_api
    _r_api.register(app)

    # ── Config editor + file browser (per game server) ─────────



    # Defined before its first use: server_files takes the supervisor for the console
    # poller, and the tickers below all go through it.
    # _supervise and the priority keeper are the background layer, not file-browser code —
    # they only travelled with server_files because they sat inside that section's line
    # span. They belong beside the other tickers, which is here.
    # Start the console poller under a tiny supervisor: it has an inner try/except so it
    # shouldn't die, but if it ever exits we log and respawn it — console streaming
    # self-heals instead of silently staying dead until the next full restart.
    _supervise = _make_supervisor(app)

    from panel.routes import server_files as _r_server_files
    socketio = _r_server_files.register(app, _supervise)
    from panel.routes import pz_admin as _r_pz_admin
    _r_pz_admin.register(app)
    # AFTER socketio exists, and handed it: there is exactly one SocketIO in this app and the
    # terminal's events live on its DEFAULT namespace so the connect-time auth gate above applies
    # to them too. A second SocketIO(app) would collide on /socket.io/.
    from panel.routes import host_terminal as _r_terminal
    _r_terminal.register(app, socketio, _supervise)
    # Daily automatic backups: check hourly; daily_backup_tick() takes one only when the last
    # daily backup is ~a day old (and enabled), then prunes past the retention window.
    def backup_ticker():
        # Wait before the FIRST tick so a restart (e.g. a panel self-update) doesn't immediately
        # fire this batch — which can start a due backup, archiving a server on top of the cold-start
        # and pinning the CPU. Hourly cadence is unchanged; the first run is just shifted ~2 min.
        runtime_stats.loop_started("backup-ticker", 120)
        time.sleep(120)
        while True:
            # Each step on its own, and the pass's heartbeat or failure recorded there: under one
            # try, a daily panel backup that raised skipped both game sweeps for the pass, logged
            # at a level production drops. See _backup_ticker_pass.
            _backup_ticker_pass(app, (
                ("daily panel backup", _daily_panel_backup, (app, bk.daily_backup_tick)),
                # per-server schedules (each records its own last-run)
                ("scheduled game backups", _run_due_game_backups, (app,)),
                # 'wait until empty' full-backup queue
                ("queued game backups", _run_pending_backups, (app,))))
            time.sleep(3600)
    _supervise("backup-ticker", backup_ticker)
    # "Restart/stop when empty" needs to act PROMPTLY once the last player leaves — an hourly check
    # would leave the server up for up to an hour after it emptied. Run the deferred-action sweep on
    # a short cadence instead; it only does anything for servers that actually have a queued action.
    def due_actions_ticker():
        runtime_stats.loop_started("due-actions", 45)
        time.sleep(45)
        while True:
            try:
                _t0 = time.time()
                _run_due_restarts(app)   # apply queued 'restart/stop when empty' once a server empties
                runtime_stats.beat("due-actions", 90, time.time() - _t0)
            except Exception:
                runtime_stats.bump("loopfail", "due-actions")
                app.logger.debug("due-actions tick failed", exc_info=True)
            time.sleep(90)
    _supervise("due-actions", due_actions_ticker)
    # Self-heal installs stranded in "installing" with no live job — the panel restarting
    # mid-install (a deploy/self-update) loses the in-memory progress, and the status poller
    # SKIPS anything "installing"/"configuring", so such a server would sit stuck forever. On boot
    # (and periodically, to also catch a host that was unreachable earlier) reconcile each against
    # the real server: verified-installed → offline (metrics flip it online), clearly-not → failed.
    #
    # "failed" is in that list for the same reason, in the other direction. An install that failed
    # for a fixable reason — a game needing a Steam account that owns it is the common one — is
    # recoverable IN THE PANEL: its LinuxGSM config survives (the download is what failed, not the
    # setup), the Files & Config page now opens on it, and the control bar's Update runs SteamCMD
    # again. Without this the files would land and nothing would notice: installed stayed False,
    # the row stayed "failed", and the server the operator had just repaired remained unusable.
    # A row that is genuinely dead costs one `details` per 10 minutes, against an empty
    # serverfiles, which is the cheap case.
    # The per-row work is module level (_reconcile_stranded_install), so a check can drive one row
    # of it; it also holds the row's host check against the install-status poll asking the same
    # question at the same time.
    def install_reconcile_ticker():
        runtime_stats.loop_started("install-reconcile", 20)
        time.sleep(20)   # let boot settle; the per-server check is an SSH round trip
        while True:
            try:
                _t0 = time.time()
                with app.app_context():
                    _r30a_reconcile_pass(app)
                runtime_stats.beat("install-reconcile", 600, time.time() - _t0)
            except Exception:
                runtime_stats.bump("loopfail", "install-reconcile")
                app.logger.debug("install-reconcile tick failed", exc_info=True)
            time.sleep(600)
    _supervise("install-reconcile", install_reconcile_ticker)

    # Keep game processes at their slight CPU-priority edge (nice -1). The panel boosts a game on
    # its own start/restart, but the LinuxGSM monitor cron restarts a crashed server AS the game
    # user — which can't set a negative nice — so it falls back to nice 0. Re-apply the boost on a
    # slow cadence so every game, however it (re)started, settles at the intended priority. One
    # unprivileged `ps` read per host, then one batched `renice` for the accounts that drifted
    # (all of them when the read cannot answer); see _keep_game_priority.
    def priority_keeper():
        runtime_stats.loop_started("priority-keeper", 60)
        time.sleep(60)
        while True:
            try:
                _t0 = time.time()
                with app.app_context():
                    by_remote = {}   # remote_id -> (remote, {short_name, …})
                    for gs in GameServer.query.filter_by(installed=True).all():
                        if not gs.remote_id:
                            continue
                        by_remote.setdefault(gs.remote_id, (gs.remote, set()))[1].add(gs.short_name)
                    for remote, users in by_remote.values():
                        try:
                            _keep_game_priority(remote, users)
                        except Exception:
                            app.logger.debug("priority keeper: renice failed", exc_info=True)
                runtime_stats.beat("priority-keeper", 120, time.time() - _t0)
            except Exception:
                runtime_stats.bump("loopfail", "priority-keeper")
                app.logger.debug("priority keeper tick failed", exc_info=True)
            time.sleep(120)

    _supervise("priority-keeper", priority_keeper)

    # ── OS package updates, per host ───────────────────────────────────────────────────────────
    # Checked once a day, not on the monitor's 60s tick: each check runs `apt update`, which is a
    # network fetch on every host. It rides the existing update-check ticker rather than adding
    # another thread.
    #
    # Alerts on the TRANSITION (nothing waiting -> something waiting) and re-arms once the host is
    # clean again, the same shape as the disk-low alert. Telling you every day that the same twelve
    # packages are still there is how an alert becomes noise you filter out.


    from panel.routes import os_updates as _r_os_updates
    _r_os_updates.register(app, _supervise)

    # Make socketio accessible from app
    app.socketio = socketio
    return app


# ─── Main Entry Point ──────────────────────────────────────────

def _https_ready(cfg):
    """Is the panel REACHED over HTTPS — whether it terminates TLS itself or something in front
    does? This is what decides the Secure flag on the session and remember-me cookies.

    A named function so a test can ask it the question the cookie asks, rather than restating the
    expression and then proving its own restatement right. See the note at the call site for what
    it used to get wrong in both directions."""
    return bool(_effective_https(cfg)
                or cfg.get("tailscale_setup_done", False)
                or cfg.get("trust_proxy", False))


def _trust_proxy_bind_warning(cfg, bind):
    """What to tell the operator when trust_proxy is on but the panel listens beyond loopback, or "".

    The README and docs/https.md pair trust_proxy with bind_host 127.0.0.1. With another bind
    anything that reaches the port directly is a client too; its X-Forwarded-For is believed only
    from trusted_proxies (loopback unless listed), so this is not a hole any more (Aikido 745379296),
    but a direct path around the proxy is rarely what was meant, and it is the proxy's TLS that it
    goes around."""
    if not cfg.get("trust_proxy") or _bind_is_loopback(bind):
        return ""
    return ("trust_proxy is on but the panel listens on %s, so it can be reached without going "
            "through the proxy. Set \"bind_host\": \"127.0.0.1\" if the proxy runs on this host; "
            "a proxy elsewhere must be listed in trusted_proxies." % (bind or "all addresses"))


def _bind_is_loopback(bind_host):
    """True only for a concrete loopback address (127.0.0.0/8, ::1). "" (auto) is not: it can
    resolve to 0.0.0.0 or a tailnet IP at boot. Nor is a zoned one: '::1%x' is loopback to
    ipaddress, and no address the panel can bind."""
    addr = ip_address_or_none(bind_host)
    return addr is not None and addr.is_loopback


# The address this process binds, decided ONCE: bind_host when it is set, otherwise what boot picks
# (loopback when Tailscale Serve is proxying the panel, else a tailnet IP or 0.0.0.0). Cached because
# the process cannot rebind without a restart, and every caller has to agree with the boot's choice:
# _ts_backend_scheme points Serve at the scheme _effective_https says is being served.
_RESOLVED_BIND = {}


def _resolved_bind(cfg):
    host = _r13a_cfg_text(cfg, "bind_host").strip()
    if host:
        return host
    port = cfg.get("port", 5000)
    if port not in _RESOLVED_BIND:
        try:
            # nosec B104 - not a choice made here: the boot rule, unchanged, for a panel with no
            # configured bind and no Serve in front, so the first-run wizard is reachable.
            _RESOLVED_BIND[port] = ts.suggest_best_bind(port).get("bind_host") or "0.0.0.0"  # nosec B104
        except Exception:
            _log.debug("bind resolution failed; assuming 0.0.0.0", exc_info=True)
            _RESOLVED_BIND[port] = "0.0.0.0"  # nosec B104 - the same fallback boot always used
    return _RESOLVED_BIND[port]


def _effective_https(cfg):
    """Should the panel terminate TLS itself with the built-in self-signed cert?

    Self-signed HTTPS is the default so a fresh public install is encrypted out of the
    box. But when Tailscale Serve or a reverse proxy is in front, THAT layer terminates
    TLS (with a real cert) and forwards plain HTTP to us on loopback — serving HTTPS
    underneath would just break their http:// upstream. So we stand down in those cases
    and let them do it.

    Tailscale stands TLS down only when the panel is bound to LOOPBACK. Serve reaching us on
    127.0.0.1 is the one case where nothing else can see the plain HTTP. The wizard stores
    bind_host 0.0.0.0 by default, and nothing that marks Serve done changes it, so this used to turn
    a public, self-signed HTTPS panel into cleartext HTTP on every interface at the next restart.
    Passwords and Bearer tokens then crossed the network in the clear. With any other bind (or an
    unset one that resolves to a public address) the panel keeps its own TLS, and Serve is
    pointed at https+insecure://127.0.0.1 (see _ts_backend_scheme, which reads this).

    The bind is the RESOLVED one (_resolved_bind). An unset bind with Serve proxying already binds
    127.0.0.1 at boot, and treating that as public switched such installs to self-signed HTTPS for
    no gain — and made Serve's reachability depend on a re-point succeeding at every boot."""
    if not cfg.get("use_https", True):
        return False
    if cfg.get("tailscale_setup_done", False) and _bind_is_loopback(_resolved_bind(cfg)):
        return False
    if cfg.get("trust_proxy", False):
        return False
    return True


def _f2b_ban_events(seen, cur):
    """One ban-watcher tick, as a decision: (new_seen, new_bans, unbans).

    Pure, and module level, because this is where the bug was and a `while True` with a
    time.sleep() in it cannot be driven by a test. The loop below does the I/O and the logging;
    what to CONCLUDE from two readings is here.

    `cur is None` means the jail could not be read. That is not "nothing is banned": the watcher
    diffs consecutive readings, so answering set() invents an unban for every live ban now, and a
    ban plus a notification for each of them on the next good tick. The reading is discarded and
    `seen` is handed back untouched.

    `seen is None` is the first successful reading — adopt it silently, so bans that already
    existed when the panel started are not announced as new.
    """
    if cur is None:
        return seen, (), ()
    if seen is None:
        return cur, (), ()
    if cur == seen:
        return seen, (), ()
    return cur, tuple(sorted(cur - seen)), tuple(sorted(seen - cur))


def _f2b_record_events(app, new_bans, unbans):
    """Write the audit rows and fire the notifications for one ban-watcher tick.

    Separated from the loop for the same reason _f2b_ban_events is: the false NOTIFICATIONS were
    half of what the unreadable-jail bug produced — an "IP banned on the panel login" message per
    live ban, and a "Login attack in progress" alert once three arrived together — so what this
    emits, and at what threshold, is behaviour worth driving directly rather than reaching through
    a daemon thread.

    Takes the events rather than deciding them, so it cannot re-introduce the judgement it is
    paired with."""
    if not new_bans and not unbans:
        return
    with app.test_request_context():   # gives log_action an (empty) request/DB context
        for _ip in new_bans:
            log_action(None, "fail2ban_ban", target=_ip,
                       detail="banned after 5 failed panel logins in 10 min (1-hour ban)",
                       success=False)
            notifications.notify("ip_banned", "IP banned on the panel login",
                                 "%s was banned by fail2ban (5 failed logins in 10 min)" % _ip)
        for _ip in unbans:
            log_action(None, "fail2ban_unban", target=_ip, detail="ban expired or lifted")
    if len(new_bans) >= _BAN_SPIKE_THRESHOLD:   # a burst of bans at once = an attack wave
        notifications.notify("ban_spike", "Login attack in progress",
                             "%d IPs were just banned from the panel login at once." % len(new_bans))


def _ban_watch_tick(app, state):
    """One ban-watcher tick: the panel jail's bans recorded and fed to the ban gate, with UFW's.

    `state` is the loop's own {"seen": ...} (see _f2b_ban_events). The decision is stored in it
    the moment it is made, BEFORE anything that can raise: the audit rows, the whitelist from a
    hand-edited config.json, the UFW read. A tick that failed after deciding must not leave the
    loop holding the old `seen`, or every ban in it is announced again on every later tick — an
    audit row and an "IP banned" notification each 90 s for the whole hour of the ban — and, before
    the first good tick, no new ban is ever announced at all. Module level so a test drives the
    tick itself; the loop that calls it only sleeps and counts failures.
    """
    _taken = _t0 = time.monotonic()
    reading = _banlist.watch_f2b(so.panel_fail2ban_banned_ips, state.get("seen"))   # None: skipped
    state["seen"], new_bans, unbans = _f2b_ban_events(state.get("seen"), reading)
    _f2b_record_events(app, new_bans, unbans)
    # The same reading feeds the panel's own ban gate, for traffic the firewall rule never sees
    # (Tailscale Funnel, which can also be switched on outside the panel, so this does not ask),
    # with the UFW denies and the whitelist. Each reading carries when it was TAKEN, so a slower
    # read cannot overwrite a newer refresh. fail2ban is read when its files changed, while anything
    # is banned, and every banlist.F2B_FORCED_READ seconds (banlist.watch_f2b).
    _banlist.set_f2b(reading, _taken)
    _banlist.set_whitelist(load_config().get("security_whitelist") or [])
    # UFW only when its rule files changed (or every banlist.UFW_FORCED_READ seconds): the rules
    # live in those files, and re-reading them unchanged was a privileged call every 90 s.
    _banlist.watch_ufw(so.ufw_blocked_ips)
    runtime_stats.beat("ban-watch", 90, time.monotonic() - _t0)


def _f2b_ban_watch(app):
    """The ban-watcher: _ban_watch_tick every 90 s, forever, a failed tick counted and survived.

    It owns the tick's state, so a tick that raised after deciding keeps that decision (see
    _ban_watch_tick). Module level so a test drives this loop itself, with a sleep that stops it.
    """
    state = {"seen": None}
    while True:
        try:
            _ban_watch_tick(app, state)
        except Exception:
            runtime_stats.bump("loopfail", "ban-watch")
            _log.debug("fail2ban ban-watch tick failed", exc_info=True)
        time.sleep(90)


def _boot_ssl_args(app, cfg, host, port):
    """The self-signed TLS arguments for socketio.run, recording what really started (R20).

    app.config["BOOT_TLS"] is whether the panel serves TLS itself since boot; BOOT_TLS_ERROR the
    exception CLASS when TLS was configured and failed to start (never its message: it carries
    paths). A failure serves plain HTTP on loopback only and says so (certs.tls_failed_bind).
    """
    ssl_args = {}
    app.config["BOOT_TLS_ERROR"] = None
    if _effective_https(cfg):
        cert_path = str(DATA_DIR / "ssl" / "cert.pem")
        key_path = str(DATA_DIR / "ssl" / "key.pem")
        try:
            app.config["BOOT_TLS_OWN"] = own_cert_until(_ensure_self_signed_cert(cert_path, key_path, _r13a_cfg_text(cfg, "site_domain") or host))
            ssl_args = {"certfile": cert_path, "keyfile": key_path}
            print(f"  🔒 HTTPS enabled ({'your certificate' if app.config['BOOT_TLS_OWN'] else 'self-signed'}) — https://{_r17a_url_host(host)}:{port}")
            print("     A CA signed it." if app.config["BOOT_TLS_OWN"] else "     Browsers will show a certificate warning; click through to proceed.")
        except Exception as e:
            app.config["BOOT_TLS_ERROR"] = type(e).__name__
            tls_failed_bind(app.config, host, port, e)   # never plain HTTP off this host
    app.config["BOOT_TLS"] = bool(ssl_args)
    return ssl_args


def _boot_serve(app, cfg, port):
    """Re-point Tailscale Serve at the scheme being served, recording the outcome (R20).

    app.config["BOOT_SERVE"]: "ok", "failed:<fixed reason class>" or "not attempted". The failure
    message is raw tailscale stderr (a *.ts.net name, a login URL), so only its class is kept.

    Then, once the configured mount took, the panel's own routes at any OTHER mount on :443 come
    down (_remove_serve_leftovers), recorded apart in app.config["BOOT_SERVE_LEFTOVERS"] so
    BOOT_SERVE keeps meaning "the configured mapping was applied". The re-point used to write that
    one mount and stop: a second route to the panel, left on the scheme it was written with, 502'd
    from the next flip of the panel's own scheme while this said "ok".

    The scheme is the one this process REALLY serves (_serve_scheme_now reads BOOT_TLS, set by
    _boot_ssl_args just before this). It was _effective_https's answer, which says HTTPS for a TLS
    start that failed and fell back to HTTP, so the re-point wrote https+insecure in front of a
    plain-HTTP panel and a restart reproduced the 502 it was meant to heal.
    """
    app.config["BOOT_SERVE"] = app.config["BOOT_SERVE_LEFTOVERS"] = "not attempted"
    # First, whether or not Serve is set up: the Tailscale operator role an earlier panel gave its
    # account is taken back, then the panel's port is recorded where the root helper's record names
    # another (Serve publishes only the recorded port: the re-point below needs it). Never raises.
    _r25j_boot_host_records(app, port, _boot_audit)
    if not cfg.get("tailscale_setup_done"):
        return
    mount = cfg.get("tailscale_mount", "/") or "/"
    try:
        _ok, _msg = ts.setup_tailscale_serve(
            port=port,
            mount=mount,
            funnel=cfg.get("tailscale_use_funnel", False),
            backend_scheme=_serve_scheme_now(cfg, app.config),
            # A restart re-points the panel's route and changes no one's Funnel: Funnel is per
            # listener, and the default False here took another app on :443 off the internet.
            keep_shared_funnel=True,
        )
        app.config["BOOT_SERVE"] = "ok" if _ok else "failed:" + _dr_process.serve_reason(_msg)
    except Exception as e:
        app.config["BOOT_SERVE"] = "failed:" + type(e).__name__
        _log.debug("ignored non-fatal error", exc_info=True)
    if app.config["BOOT_SERVE"] == "ok":
        app.config["BOOT_SERVE_LEFTOVERS"] = _remove_serve_leftovers(
            port, mount, "at boot", lambda detail, ok: _boot_audit(app, detail, ok))
        _boot_shared_funnel(app, cfg, port, _boot_audit)


def _ts_backend_scheme(cfg):
    """Loopback scheme Tailscale Serve must use to reach us — has to match how the panel
    is actually listening right now, or Serve 502s. When we're terminating self-signed
    TLS ourselves, Serve talks https+insecure to us; otherwise plain http."""
    return "https+insecure" if _effective_https(cfg) else "http"


def _serve_scheme_now(stored, conf=None):
    """The scheme Serve must use to reach THIS process: what it really serves since boot.

    `stored` is config.json, `conf` the app's config. Its BOOT_TLS is what _boot_ssl_args found when
    the process started; the stored config only says what the NEXT start will serve. Every
    in-process Serve write used the stored answer (_ts_backend_scheme), and the setup wizard's Serve
    step stores a loopback bind that applies only from the next restart: its finish then published
    /lgsm on http in front of a process still serving TLS on every interface, a 502 until someone
    restarted the panel. Before boot has recorded anything (a test app, or create_app without
    __main__) the stored answer stands.
    """
    tls = (conf or {}).get("BOOT_TLS")
    if tls is None:
        return _ts_backend_scheme(stored)
    return "https+insecure" if tls else "http"


if __name__ == "__main__":
    # ONE copy of this module. systemd runs app.py directly, so it is __main__ here, and the route
    # modules' `from app import ...` (imported lazily, by create_app below) loaded a SECOND copy
    # under the name "app", with its own globals. State meant to be shared then was not: the
    # install-reconcile ticker claimed its one host check in __main__'s set while
    # /api/server/<id>/install-status claimed in app's, so both ran `details` (a full `du`) at once,
    # and the bind boot resolved was resolved again by the Tailscale routes. Registered before
    # create_app imports any route module, so every one of them gets this copy.
    sys.modules.setdefault("app", sys.modules["__main__"])
    app = create_app()
    cfg = load_config()
    # _r15a_cfg_int, as every other reader of this key does (firewall, the change-port form): a
    # hand-edited `"port": "5000"` reached socketio.run as a string, eventlet's bind raised
    # TypeError, and the service never came up. Anything but a number reads as unset. And a PORT,
    # not any integer (review 1016b): `0` bound an ephemeral port nobody knew, 70000 raised in bind
    # so the service never started, and 5000.7 read as 5000. Out of range, or not a whole number,
    # reads as unset too.
    port = _port_or(cfg.get("port", 5000), 5000)

    # Not explicitly configured: bind where the panel is actually reachable — 127.0.0.1 if
    # Tailscale Serve is up to proxy to it, otherwise 0.0.0.0 so the first-run setup wizard is
    # reachable over the network on a plain VPS. The SAME answer _effective_https reads.
    host = _resolved_bind(cfg)
    # What this process really listens on, for pages that must not claim more than that: the
    # wizard's complete page (a stored loopback bind applies only from the next start).
    app.config["_BOOT_BIND"] = host
    # The same, under the names the debug report reads (R19), with the port beside it. Recorded
    # BEFORE the first background thread starts: the login jail's self-heal below reads them.
    app.config["BOOT_BIND"] = host
    app.config["BOOT_PORT"] = port

    # Make sure the fail2ban panel-login jail is up and pointed at the current port. fail2ban is
    # installed by the panel installer; this self-heals the jail on every boot (and after a port
    # change) so it's protected by default — no manual "enable" click. Backgrounded so it never
    # delays startup, and idempotent so a healthy jail just costs a quick status read.
    threading.Thread(target=_r34a_f2b_autostart, args=(app,), name="f2b-autostart", daemon=True).start()

    # Game servers a previous run of the panel started may still be in this unit's cgroup — where
    # every stop signals them — from before the helper gave each its own scope. Move them out once.
    threading.Thread(target=_adopt_game_processes, name="cgroup-adopt", daemon=True).start()

    # Every stored secret under the current encryption key: values from before AES-256-GCM, or
    # under a key retired by a rotation, are re-encrypted in the background (panel/db/at_rest.py).
    from panel.db.at_rest import start_reencrypt
    start_reencrypt(app, prune=True)

    # Every installed server's port, read again from LinuxGSM once per start: an import used to
    # store whatever port the browser sent, and 27015 when it sent none, so a Minecraft server
    # could be monitored on Garry's Mod's port. A minute in, so the start itself is not slowed.
    def _port_reconcile():
        time.sleep(60)
        from panel.routes.manage_servers import sibling_port_blocks, withheld_game_ports
        from panel.services.game_ports import reconcile_stored_ports
        reconcile_stored_ports(app, withheld_game_ports, sibling_port_blocks)
    threading.Thread(target=_port_reconcile, name="port-reconcile", daemon=True).start()

    # Record fail2ban bans/unbans of the panel-login jail in the audit log, so the activity is
    # visible even though the jail runs automatically with no management UI. Seeds from the current
    # bans on start (so existing bans aren't re-logged) and polls for changes.
    if os.name == "posix":
        threading.Thread(target=_f2b_ban_watch, args=(app,), name="ban-watch", daemon=True).start()

    # Clean reboots (panel/services/host_reboot.py). FIRST, synchronously, before the monitor
    # thread below exists: every server a reboot plan still holds is marked expected-offline, or the
    # monitor would page "went offline unexpectedly" about one its first pass found up and the plan
    # then had down. (One it first finds down returns quietly anyway: nobody was told it went
    # down.) Then the two supervised loops: the restore (bring back what was running, or
    # undo a reboot that did not happen) and "reboot when everyone has left". A wait that was
    # pending when this process stopped is gone — on purpose — and the operator is told so.
    try:
        _host_reboot.resume_reboot_state(app)
        _host_reboot.announce_dropped_waits(app)
    except Exception:
        _log.exception("resuming the reboot state failed")
    _supervise = _make_supervisor(app)
    _supervise("host-reboot", lambda: _host_reboot.host_reboot_worker(app))
    _supervise("reboot-when-empty", lambda: _host_reboot.reboot_when_empty_watch(app))

    # Keep each auto-block host's rolling top-20 (7-day) UFW block list in sync.
    threading.Thread(target=lambda: _autoblock_watch(app), name="autoblock", daemon=True).start()

    # Keep live per-server player counts fresh for the dashboard / Game Servers page.
    threading.Thread(target=lambda: _player_count_watch(app), name="player-counts",
                     daemon=True).start()

    # Record CPU/RAM/player samples into history (for the trend charts on the server page).
    threading.Thread(target=lambda: _metrics_history_watch(app), name="metrics-history",
                     daemon=True).start()

    # Keep gamedig, the player-query tool, installed from its pinned lockfile on every host: the
    # weekly repair cron everywhere, and the lockfile's tree itself on remotes. See the pass above.
    threading.Thread(target=lambda: _node_tools_cron_watch(app), name="node-tools", daemon=True).start()
    # LinuxGSM's server list, dependency list and latest release, fetched now in the background:
    # the first install page after a start otherwise fetched the list on its request, and the first
    # server page could not yet say "LinuxGSM update available". Here, not in create_app, which
    # the test suites call: a fetch thread started there outlives the test that started it.
    lgsm_data.warm()

    # Proactive monitor: server-down / host-unreachable / disk-low admin notifications.
    threading.Thread(target=lambda: _monitor_watch(app), name="monitor", daemon=True).start()

    # Telegram command bot (/update, /status, …) — opt-in, locked to the configured chat.
    threading.Thread(target=lambda: _telegram_command_watch(app), name="telegram-bot",
                     daemon=True).start()

    # Discord command bot (!update, !status, …) — opt-in, locked to the configured channel. Holds a
    # persistent Gateway WebSocket; a no-op until a bot token + channel are configured with commands on.
    threading.Thread(target=lambda: _discord_command_watch(app), name="discord-bot",
                     daemon=True).start()

    # If a Telegram/Discord-triggered self-update just restarted us, tell the chat/channel it's back
    # (after a short settle so "back online" is true). No-op when there's no pending update.
    def _bot_update_report():
        time.sleep(8)
        for fn in (_report_tg_pending_update, _report_dc_pending_update):
            try:
                fn()
            except Exception:
                _log.debug("bot pending-update report failed", exc_info=True)
    threading.Thread(target=_bot_update_report, name="bot-update-report", daemon=True).start()

    _scheme = "https" if _effective_https(cfg) else "http"
    print(f"LinuxGSM Panel starting on {host}:{port}")
    _proxy_bind_note = _trust_proxy_bind_warning(cfg, host)
    if _proxy_bind_note:
        _log.warning("%s", _proxy_bind_note)
        print("  [!] " + _proxy_bind_note)
    print(f"Open {_scheme}://{_r17a_url_host(host)}:{port} in your browser")

    # Optional built-in HTTPS with a self-signed cert (for public, no-domain, no-proxy
    # setups). Browsers will warn about the self-signed cert — that's expected.
    ssl_args = _boot_ssl_args(app, cfg, host, port)

    # Self-heal Tailscale Serve's upstream scheme. If we flipped between self-signed HTTPS
    # and plain HTTP since Serve was configured (e.g. HTTPS during first-run setup, then
    # HTTP once Tailscale took over TLS on the next restart), re-point Serve at the scheme
    # we're actually listening on now. Idempotent when already correct; best-effort.
    _boot_serve(app, cfg, port)

    # The Tailscale address, AFTER the re-point: printed before it, the banner read Serve as it
    # was, not as boot left it.
    try:
        for _line in _tailscale_banner(cfg, port, app.config, ts.get_tailscale_info(),
                                       _serve_scheme_now):
            print(_line)
    except Exception:
        _log.debug("ignored non-fatal error", exc_info=True)

    wsgi_serve.serve(app, app.config["BOOT_BIND"], port, ssl_args, on_listen=record_running_port)   # debug=False reaches eventlet
