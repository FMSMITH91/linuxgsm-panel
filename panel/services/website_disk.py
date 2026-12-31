"""A website's disk limit while it runs: measured, warned about, and the site stopped when it is well over it.

The limit (Website.disk_mb) is checked before every upload, save, archive and backup (services/website_files), but a
site's own code writes into its document root without asking anyone. A user quota stops that where the host's file
system has one; most have none (ssh_manager.websites.quota_set says which), and there one looping script could fill
the disk every other site, game server and the panel's own database share. So the "auto-updates" loop
(services/updates_auto), which passes every five minutes, calls tick(): each site's folder is measured with du as the
site's own account, one site after another, at the lowest CPU and disk priority. OWASP Denial of Service Cheat Sheet,
"Input validation" (limits that keep one user from filling the file storage) and Docker Security Cheat Sheet, rule 7
(limit what a container may use).

What a reading means (websites.disk_state): 80 % of the limit warns, 100 % means nothing more is uploaded, and a site
whose OWN files (the folder less its backups) reach 120 % is stopped. The backups count toward the limit but never
stop a site: the panel makes them, not the site's code, and stopping it frees nothing. A folder du could not read to
its end is "unread": said on the page and alerted after UNREAD_AFTER readings in a row, never taken for "ok" and never
a reason to stop. A host that did not answer changes nothing.

The same reading keeps a stopped site stopped: one its page calls stopped that runs, or that its host would start at its
next boot (stopped by a panel from before websites.keep_stopped_sh), is stopped again (_keep_stopped).

Website.disk_state holds the last word (so a restart of the panel neither forgets it nor alerts again): "" (not
measured yet), ok, warn, full, unread, or stopped (the panel stopped it: it starts again once its own files are under
the limit, start_refusal).
"""
import logging
import re
import threading
import time

from panel.core import i18n
from panel.services import website_claims as _claims
from panel.services import website_files as _wf

_log = logging.getLogger("panel.website_disk")

EVERY = 300                       # seconds between two passes, and between two readings of a site
SLOWEST = 3600                    # the longest a site whose folder takes long to measure waits for its next reading
COST = 50                         # a reading that took n seconds is not repeated for COST * n: du stays under 2 % of the time
PAUSE = 0.2                       # seconds between two sites
UNREAD_AFTER = 3                  # readings in a row du could not finish before the site says so
ALERT_AGAIN = 86400               # the same alert about the same site at most once a day
ACTOR = "automatic"
STATES = ("running", "stopped", "failed")

_NEXT = {}                        # site id -> the monotonic time its next reading is due
_MISSES = {}                      # site id -> how many readings in a row du could not finish
_ALERTED = {}                     # (site id, state) -> time.time() of its last alert
_QUOTA_ASKED = set()              # hosts asked in this process whether they have user quotas
_PASS = {"at": None}
_LOCK = threading.Lock()

S_WARN = ("This website uses over 80 % of its {mb} MB of disk. At the limit nothing more can be uploaded, and the panel "
          "stops a website whose own files pass 120 % of it.")
S_STOPPED = ("The panel stopped this website because its own files passed 120 % of its {mb} MB of disk. Delete some on "
             "the Files tab, or have an administrator raise the disk limit on its Settings tab, then start it again.")
S_UNREAD = ("The panel can't measure how much disk this website uses because something in its files can't be read, so "
            "its disk limit is not being watched. Make those files readable or delete them.")
S_STILL_OVER = ("The panel stopped this website for passing its disk limit, and its own files still use {used} of {mb} MB. "
                "Delete some on the Files tab, or have an administrator raise the limit, then start it again.")
S_NOT_MEASURED = ("The panel stopped this website for passing its disk limit and could not measure its files now, so it "
                  "was not started. Make its files readable or delete some, then try again.")
S_NO_QUOTAS = ("This host's file system has no user quotas, so the panel measures this website every few minutes instead: "
               "it can pass the limit for a short time before it is stopped.")
S_ALERT_TITLE = "Website disk limit"
S_ALERT_WARN = "The website {site} uses {used} of its {mb} MB of disk."
S_ALERT_FULL = ("The website {site} has used all of its {mb} MB of disk ({used} MB): uploads are refused, and it is "
                "stopped when its own files pass 120 % of the limit.")
S_ALERT_STOPPED = ("The website {site} was stopped: its own files use {used} MB and its disk limit is {mb} MB. Delete some or "
                   "raise the limit, then start it on its page.")
S_ALERT_STUCK = "The website {site} is well over its disk limit ({used} of {mb} MB) and could not be stopped. Check it now."
S_ALERT_UNREAD = ("The disk use of the website {site} can't be measured because something in its files can't be read, so its "
                  "limit is not being watched.")
_ALERTS = {"warn": S_ALERT_WARN, "full": S_ALERT_FULL, "stopped": S_ALERT_STOPPED, "stuck": S_ALERT_STUCK,
           "unread": S_ALERT_UNREAD}


# ── one reading ─────────────────────────────────────────────────────────────────────────────────
def measure_sh(account):
    """Bash (as the site's account) printing total=, backups= (bytes on the disk) and active=, or unread=1.

    du's own exit status decides, not the number it printed: one it ended early at an unreadable folder is no
    measurement. A file the running site deleted between du's listing and its reading is no such failure, so an error
    that says only that is left out. Allocated blocks are counted, not the files' lengths: that is what fills the disk.
    """
    from panel.services import websites as _ws
    return (_ws._ENV + "cd %s/%s || exit 3; " % (_ws._q(_ws._home(account)), _ws._q(_ws.SITE))
            + "m() { o=$(set -o pipefail; LC_ALL=C timeout 100 nice -n 19 ionice -c 3 du -sx -B1 -- \"$1\" 2>&1 "
              "| tail -n 200); r=$?; [ $r -le 1 ] || return 1; "
              "[ $r = 0 ] || { [ $(printf '%s\\n' \"$o\" | wc -l) -lt 200 ] && ! printf '%s\\n' \"$o\" | grep '^du: ' "
              "| grep -qv ': No such file or directory$'; } || return 1; "
              "n=$(printf '%s\\n' \"$o\" | tail -n 1); n=${n%%[!0-9]*}; [ -n \"$n\" ] && echo \"$2=$n\"; }; "
              "m . total || echo unread=1; "
              "if [ -d backups ] && [ ! -L backups ]; then m backups backups || echo unread=1; else echo backups=0; fi; "
            + "[ -e %s ] && echo kept=1; " % _ws._q("%s/%s" % (_ws._home(account), _ws._kept_files()[0]))
            + "echo \"active=$(systemctl --user is-active %s 2>/dev/null | head -n 1)\"" % _ws.unit_service(_ws.UNIT))


def read(remote, site):
    """One reading of `site`: None when its host did not answer, else {"used", "own", "active", "kept"}.

    `used` and `own` (the folder less its backups) are MB, None when du could not finish; `active` says whether the
    site's container runs, `kept` whether its host leaves it stopped at a boot.
    """
    from panel.ops.ssh_manager import websites as _sw
    try:
        ok, out = _sw._as_site(remote, site.account, measure_sh(site.account), timeout=240)
    except Exception:  # noqa: BLE001 - a host that cannot be reached is no reading
        _log.debug("website %s: its disk use was not read", site.id, exc_info=True)
        return None
    got = dict(re.findall(r"^(total|backups|active|unread|kept)=(\S*)$", out or "", re.M))
    if not ok or "active" not in got:
        return None
    used = own = None
    if "unread" not in got and got.get("total", "").isdecimal() and got.get("backups", "").isdecimal():
        used = int(got["total"]) / _wf.MIB
        own = max(0.0, used - int(got["backups"]) / _wf.MIB)
    return {"used": used, "own": own, "active": got["active"] in ("active", "activating", "reloading"), "kept": "kept" in got}


# ── what the pages ask ──────────────────────────────────────────────────────────────────────────
def note(site):
    """{"level", "text"} the site's page shows about its disk use, or None when there is nothing to say."""
    text = {"warn": S_WARN, "full": _wf.S_DISK_FULL, "stopped": S_STOPPED, "unread": S_UNREAD}.get(site.disk_state or "")
    if text is None:
        return None
    return {"level": "danger" if site.disk_state == "stopped" else "warning", "text": i18n.tr(text, mb=int(site.disk_mb))}


def quota_note(site):
    """The Settings tab's line beside the disk limit on a host whose file system has no user quotas, or ""."""
    from panel.ops.ssh_manager import websites as _sw
    return i18n.tr(S_NO_QUOTAS) if _sw.HAS_QUOTAS.get(site.remote_id) is False else ""


def start_refusal(site):
    """Why a site the panel stopped for its disk use may not start yet (a sentence), or None.

    Measured now. Any other site starts without a reading (None), and so does one whose host did not answer: the
    start itself then says so.
    """
    if site.disk_state != "stopped":
        return None
    got = read(site.remote, site)
    if got is None:
        return None
    if got["own"] is None:
        return i18n.Sentence(S_NOT_MEASURED)
    if got["own"] >= site.disk_mb:
        return i18n.Sentence(S_STILL_OVER, used=int(got["own"]), mb=int(site.disk_mb))
    return None


def forget(site):
    """Have `site` measured at the next pass, its last word dropped (it was started, or its limit changed).

    The caller commits.
    """
    site.disk_state = ""
    _NEXT.pop(site.id, None)
    _MISSES.pop(site.id, None)


# ── the pass ────────────────────────────────────────────────────────────────────────────────────
def tick(app):
    """Measure every site that is due, unless the last pass began under EVERY seconds ago. Never raises.

    The auto-updates loop calls it each time it wakes, and between the items of a long nightly pass.
    """
    now = time.monotonic()
    if _PASS["at"] is not None and now - _PASS["at"] < EVERY - 10:
        return
    if not _LOCK.acquire(blocking=False):
        return
    try:
        _PASS["at"] = now
        with app.app_context():
            _pass_sites()
    except Exception:  # noqa: BLE001 - a background pass: the next one measures again
        _log.warning("website disk pass failed", exc_info=True)
    finally:
        _LOCK.release()


def _pass_sites():
    from panel.db.models import Website, db
    ids = [i for (i,) in Website.query.with_entities(Website.id).filter(Website.state.in_(STATES)).order_by(Website.id)]
    silent = set()                # hosts that did not answer in this pass: their other sites wait for the next one
    for site_id in ids:
        if _NEXT.get(site_id, 0) > time.monotonic():
            continue
        site = db.session.get(Website, site_id)
        if site is None or site.remote is None or not site.account or site.remote_id in silent:
            continue
        if not _one(site):
            silent.add(site.remote_id)
        time.sleep(PAUSE)


def _one(site):
    """Measure one site and act on it: whether its host answered."""
    _ask_quota(site)
    begun = time.monotonic()
    got = read(site.remote, site)
    if got is None:
        return False
    took = time.monotonic() - begun
    if not _still_there(site):
        return True
    was_stopped = site.state == "stopped"     # before _act: what it stops now, it stopped after this reading
    state = _act(site, got)
    if was_stopped:
        _keep_stopped(site, got)
    # One near its limit is measured at every pass, whatever that costs.
    wait = EVERY if state in ("warn", "full") else min(SLOWEST, max(EVERY, took * COST))
    _NEXT[site.id] = begun + wait - 10
    return True


def _keep_stopped(site, got):
    """Stop again a site its page calls stopped that runs, or that its host would start at its next boot."""
    from panel.db.models import db
    from panel.ops.ssh_manager import websites as _sw
    from panel.routes import websites as _w
    from panel.security.auth import log_website_action
    if got.get("kept", True) and not got["active"]:
        return
    with _claims.site_claim(site.id, "stop") as other:
        if other is not None or _w.gone(site):
            return                    # another action holds it: the next pass looks again
        db.session.refresh(site)
        if site.state != "stopped":
            return
        ok, said = _w.host_call(_sw.stop, site.remote, site)
        _w.forget_status(site.id)
        if got["active"]:
            log_website_action(None, site, "website_stop", detail="it ran although it is stopped here: %s" % (
                "stopped again" if ok else "not stopped: %s" % i18n.tr(said)), success=bool(ok), actor=ACTOR)


def _still_there(site):
    """Read `site`'s row again after a reading that took minutes: whether it still has a site to act on.

    Its limit may have been raised meanwhile, and the reading is judged against the one in force now.
    """
    from panel.db.models import db
    from panel.routes.websites import gone
    if gone(site):
        return False
    db.session.refresh(site)
    return site.state in STATES


def _ask_quota(site):
    """Set the site's quota once per host and process, which records whether the host has user quotas (HAS_QUOTAS)."""
    if site.remote_id in _QUOTA_ASKED:
        return
    _QUOTA_ASKED.add(site.remote_id)
    from panel.ops.ssh_manager import websites as _sw
    from panel.routes.websites import host_call
    host_call(_sw.quota_set, site.remote, site)


def _act(site, got):
    """Record what the reading `got` means for `site`, stop it when it is well over, alert: its new state."""
    from panel.services import websites as _ws
    state = _ws.disk_state(got["used"], site.disk_mb, got["own"])
    if state == "unread":
        _MISSES[site.id] = _MISSES.get(site.id, 0) + 1
        if _MISSES[site.id] < UNREAD_AFTER or site.disk_state == "stopped":
            return site.disk_state
    else:
        _MISSES.pop(site.id, None)
    if site.disk_state == "stopped":
        return _after_stop(site, got)
    if state == "over":
        # One that does not run (a person stopped it) has only its page say so: there is nothing to stop.
        return _stop(site, got) if got["active"] else _record(site, "full", got)
    return _record(site, state, got)


def _after_stop(site, got):
    """A site the panel stopped: it waits for its Start, and is stopped again when its host started it at a boot."""
    if not got["active"] or got["own"] is None:
        return site.disk_state
    if got["own"] >= site.disk_mb:
        return _stop(site, got)
    from panel.services import websites as _ws
    site.state = "running"
    return _record(site, _ws.disk_state(got["used"], site.disk_mb, got["own"]), got)


def _still_over(site, got):
    """Whether the reading `got` is over `site`'s limit as it is now (a Save may have raised it since)."""
    from panel.services import websites as _ws
    if site.disk_state == "stopped":
        return got["own"] >= site.disk_mb
    return _ws.disk_state(got["used"], site.disk_mb, got["own"]) == "over"


def _stop(site, got):
    """Stop `site`, held as its "disk" while that runs: its new state.

    One another action holds now (a restore, an update) is left to the next pass.
    """
    from panel.db.models import db
    from panel.ops.ssh_manager import websites as _sw
    from panel.routes import websites as _w
    from panel.security.auth import log_website_action
    with _claims.site_claim(site.id, "disk") as other:
        if other is not None or _w.gone(site):
            return site.disk_state
        db.session.refresh(site)
        if site.state not in STATES or not _still_over(site, got):
            return site.disk_state
        ok, said = _w.host_call(_sw.stop, site.remote, site)
        _w.forget_status(site.id)
        log_website_action(None, site, "website_stop", detail="over its disk limit: its own files use %d of %d MB%s" % (
            got["own"], site.disk_mb, "" if ok else "; not stopped: %s" % i18n.tr(said)), success=bool(ok), actor=ACTOR)
        if not ok:
            _alert(site, "stuck", got["own"])
            return _record(site, "full", got, quiet=True)
        site.state, site.state_reason = "stopped", ""
        return _record(site, "stopped", got)


_RANK = {"": 0, "ok": 0, "unread": 0, "warn": 1, "full": 2, "stopped": 3}


def _record(site, state, got, quiet=False):
    """Store `state` on `site` and alert when it got worse (or can no longer be read): `state`."""
    from panel.db.models import db
    was = site.disk_state or ""
    if state != was:
        site.disk_state = state
    db.session.commit()
    if state != was and not quiet and (state == "unread" or _RANK[state] > _RANK.get(was, 0)):
        _alert(site, state, got["own"] if state == "stopped" else got["used"])
    return state


def _alert(site, state, used):
    """Send the website_disk alert for `state`, at most once a day per site and state."""
    from panel.services import notifications
    key, now = (site.id, state), time.time()
    if now - _ALERTED.get(key, 0) < ALERT_AGAIN:
        return
    _ALERTED[key] = now
    try:
        text = i18n.Sentence(_ALERTS[state], site=site.name, used=int(used or 0), mb=int(site.disk_mb))
        notifications.notify("website_disk", S_ALERT_TITLE, str(text), remote=site.remote)
    except Exception:  # noqa: BLE001 - the page still says it
        _log.debug("website_disk alert not sent", exc_info=True)
