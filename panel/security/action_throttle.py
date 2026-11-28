"""A per-minute limit on a website's sensitive one-click actions, per user and per site.

Revealing a database password, resetting one, resetting a WordPress administrator's password and lifting a
blocked visitor each run a root helper or a wp-cli container on the host, and each answered every call: one
session could reveal a password a hundred times in half a second, rotate a database's password fifty times (the
site breaking on each), or ask the host for its deny list two hundred times without leaving a trace. So each
kind of action is counted in a sliding minute twice, once for the user and once for the site (OWASP
Authentication Cheat Sheet, "Login Throttling": a maximum number of attempts; Multi Tenant Security Cheat Sheet,
"API Security & Rate Limiting": the tenant, here the site, as a rate-limit dimension beside the user, and HTTP
429 with Retry-After). Past either count the action is refused with 429 and the seconds to wait, and the refusal
is audited once per window, so a flood fills neither the host nor the audit log.

The limit is Settings' "Sensitive website actions per minute" (config.json `site_action_limit`, default
session_policy.ACTION_LIMIT_DEFAULT, 0 = off). OWASP gives no number: its pages say to set quotas from
capacity and abuse risk, not one value for every system. The default is ten, well above what a person
clicking does and far below what the floods above sent; Settings shows it as the recommended value, and notes a
value above it or off, saving whatever is chosen. The counts live in this process (the panel is one process).
"""
import threading
import time
from collections import deque

from flask import current_app, jsonify

from panel.core import i18n

MAX_PER_MINUTE = 600
WINDOW = 60
S_TOO_MANY = "Too many of these in a minute. Try again in {n} seconds."
_MAX_KEYS = 20000
_HITS = {}                     # ("u"|"s", id, kind) -> deque of times
_NOTED = {}                    # (user id, site id, kind) -> the window end whose refusal was audited
_LOCK = threading.Lock()


def limit():
    """The actions of one kind allowed per minute, per user and per site (0: no limit)."""
    from panel.core import session_policy
    value = current_app.config.get("SITE_ACTION_LIMIT")
    return session_policy.action_limit({"site_action_limit": value} if value is not None else {})


def _prune(now):
    """Drop counts older than the window, then the oldest keys past _MAX_KEYS. Call under _LOCK."""
    for k in [k for k, v in _HITS.items() if not v or now - v[-1] >= WINDOW]:
        del _HITS[k]
    while len(_HITS) > _MAX_KEYS:
        del _HITS[min(_HITS, key=lambda k: _HITS[k][-1])]
    for k in [k for k, end in _NOTED.items() if end <= now]:
        del _NOTED[k]


def _wait(hits, now, cap):
    """Seconds until one more fits under `cap` in the window (0: it fits now)."""
    recent = [t for t in hits if now - t < WINDOW]
    if len(recent) < cap:
        return 0
    return int(recent[-cap] + WINDOW - now) + 1


def take(kind, user_id, site_id, now=None):
    """Count one `kind` action by `user_id` on `site_id`. -> 0 when allowed (counted), else the seconds to wait.

    `kind` is one of "reveal", "db_reset", "app_admin_reset" and "unblock"; each is counted on its own.
    """
    cap = limit()
    if not cap:
        return 0
    now = time.monotonic() if now is None else now
    keys = (("u", user_id, kind), ("s", site_id, kind))
    with _LOCK:
        _prune(now)
        wait = max(_wait(_HITS.get(k, ()), now, cap) for k in keys)
        if wait:
            return wait
        for k in keys:
            _HITS.setdefault(k, deque(maxlen=MAX_PER_MINUTE + 1)).append(now)
    return 0


def first_refusal(kind, user_id, site_id, wait, now=None):
    """Whether this refusal is the first of its window for this user, site and kind (the one that is audited)."""
    now = time.monotonic() if now is None else now
    key = (user_id, site_id, kind)
    with _LOCK:
        if _NOTED.get(key, 0) > now:
            return False
        _NOTED[key] = now + wait
        return True


def refusal(site, kind):
    """None when the signed-in user may run `kind` on `site` now (counted), else the 429 answer (Retry-After)."""
    from flask_login import current_user
    wait = take(kind, current_user.id, site.id)
    if not wait:
        return None
    if first_refusal(kind, current_user.id, site.id, wait):
        from panel.routes import websites as _w
        _w.audit(site, "website_throttled", "%s refused: more than %d a minute; later ones in this minute are not "
                 "recorded" % (kind, limit()), False)
    said = i18n.tr(S_TOO_MANY, n=wait)
    resp = jsonify({"success": False, "error": said, "message": said, "retry_after": wait})
    resp.status_code = 429
    resp.headers["Retry-After"] = str(wait)
    return resp


def reset():
    """Forget every count (tests)."""
    with _LOCK:
        _HITS.clear()
        _NOTED.clear()
