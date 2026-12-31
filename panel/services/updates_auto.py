"""The nightly window: website and add-on updates applied by themselves, so none waits on someone pressing Update.

WHEN. Every TICK seconds the loop asks, for each website and each game server with add-ons, whether its host's
clock is inside the window (services/updates.settings: 04:00-05:00 by default). Each item is tried once per
window (_DONE): one that is busy, or that fails, waits for the next night.

WHAT. A website whose image or site files changed (routes/websites.update_available) and an installed add-on
whose image differs from the catalog's (routes/addons_change.update_reason), when automatic updates are on for
it or the update is a security one (the signed catalog's `security` section): security updates are applied
even where an item's automatic updates are off. A game server's game whose newer build the daily check found
(services/game_updates), when its automatic updates are on (a default per game family) and no scheduled task of
its own runs LinuxGSM's update (game_updates_run.update_game): its crontab is read as the game account each
time (services/updates.read_lgsm_cron), and one that could not be read leaves it alone that night (CRON_UNREAD).
Panel, host packages and LinuxGSM keep their own settings (the update check, unattended-upgrades on each host, a
server's update-lgsm task).

THE DAILY CHECK. Each pass also reads one game server's check-update (game_updates.check_pass): the one read
longest ago, about once a day each, never while the panel runs something else on it.

ONE AT A TIME. The loop runs one update, waits for its end, then takes the next (OWASP Top 10 2025 A03,
"How to prevent": avoid updating everything at once; staged rollouts).

BUSY. A website with open connections from the web proxy (it answered a visitor in the last minutes:
ssh_manager.websites.recent_requests), or whose host did not say, waits; an add-on whose game server has
players on (the player poll's last count) waits, and so does a game update, also when a running server's count
is not known. A skip is recorded in the history (update_skipped).

FAILURE. The update's own code runs (the website's Update, the add-on's Update with the account's write
refusal first). When it fails, the item is put back on what it ran before: the website installed again from
its previous image (services/websites.pinned_image), the add-on's previous record and units restored and
started (services/addons.rollback_sh), unless the update had not changed anything yet. The history says so, and
the auto_update_failed alert is sent.

STOPPED. A stopped website, or an add-on that is not running, is updated and left stopped. A server whose add-ons
could not be read is read again at the next pass of the same window; the history says so once.
"""
import logging
import threading
import time

from panel.core import i18n, runtime_stats
from panel.services import stopped_servers as _stopped, updates as U, website_disk

_log = logging.getLogger("panel.updates.auto")

TICK = 300
FIRST_DELAY = 90          # the loop's first pass waits for the start to settle (the player poll's first counts)
ACTOR = "automatic"
_DONE = {}                 # item ref -> the window key it was tried in
_UNREAD = {}               # server id -> the window key its add-ons could not be read in (said once a window)
S_CLAIMED = "the panel is doing something else to it"
RUN_LOCK = threading.Lock()
SITE_STATES = ("running", "stopped", "failed")
# A game update the window leaves alone: whether a scheduled task of its own updates it is not known.
CRON_UNREAD = "its scheduled tasks could not be read, so whether one of them updates it is not known"


def loop(app):
    """Run the supervised "auto-updates" loop: a tick every TICK seconds. Never raises."""
    runtime_stats.loop_started("auto-updates", FIRST_DELAY)
    time.sleep(FIRST_DELAY)
    while True:
        t0 = time.time()
        website_disk.tick(app)      # each website's disk use against its limit, before anything that may take long
        try:
            tick(app)
        except Exception:
            runtime_stats.bump("loopfail", "auto-updates")
            _log.debug("automatic updates tick failed", exc_info=True)
        runtime_stats.beat("auto-updates", TICK, time.time() - t0)
        time.sleep(TICK)


def tick(app, now=None):
    """One pass: every website, then every game server's add-ons, whose host is inside the window now."""
    if not RUN_LOCK.acquire(blocking=False):
        return                # the last pass (or Update everything safe now) is still running
    try:
        with app.app_context():
            # Between two items too: a night of updates runs for longer than the disk check may wait.
            for ids, one in ((_site_ids, _site_pass), (_server_ids, _server_pass), (_server_ids, _game_pass)):
                for item_id in ids():
                    _item(one, app, item_id, now)
                    website_disk.tick(app)
            from panel.services import game_updates as _gu
            _gu.check_pass(now)
    finally:
        RUN_LOCK.release()


def _item(one, app, item_id, now):
    """Run one item's pass: one that raises is logged and counted, and the items after it still get theirs."""
    from panel.db.models import db
    try:
        one(app, item_id, now)
    except Exception:
        db.session.rollback()          # a refused write must not refuse the next item's
        runtime_stats.bump("loopfail", "auto-updates")
        _log.warning("automatic update of one item failed (%s %s)", one.__name__, item_id, exc_info=True)


def _site_ids():
    from panel.db.models import Website
    return [i for (i,) in Website.query.with_entities(Website.id).filter(Website.state.in_(SITE_STATES)).all()]


def _server_ids():
    from panel.db.models import GameServer
    return [i for (i,) in GameServer.query.with_entities(GameServer.id).filter(GameServer.installed.is_(True)).all()]


def _due(ref, remote, cfg, now):
    """The window key when `ref` may be tried now (its host inside the window, not tried in it yet), else None."""
    key = U.window_key(U.host_now(remote, now), cfg)
    return key if key is not None and _DONE.get(ref) != key else None


def tried_now(ref, remote, cfg, now=None):
    """Whether `ref` was already tried in the window its host's clock is in now: it then waits for the next night."""
    key = U.window_key(U.host_now(remote, now), cfg)
    return key is not None and _DONE.get(ref) == key


def wanted(ref, security, cfg):
    """Whether the window applies an item's update: automatic updates on for it, or a security update."""
    return bool(security) or U.auto_on(ref, cfg)


# ── websites ───────────────────────────────────────────────────────────────────────────────────
def _site_pass(app, site_id, now):
    from panel.db.models import Website, db
    from panel.routes import websites as _w
    site = db.session.get(Website, site_id)
    if site is None or site.remote is None or not _w.update_available(site):
        return
    cfg, ref = U.settings(), "website:%d" % site.id
    security = U.site_part(site) in U.security()["sites"]
    key = _due(ref, site.remote, cfg, now)
    if key is None or not wanted(ref, security, cfg):
        return
    _DONE[ref] = key
    busy = _site_busy(site)
    if busy:
        _site_audit(site, "update_skipped", busy, True)
        return
    update_site(app, site, ACTOR)


def _site_busy(site):
    """Why `site` waits for the next window ("" when it may be updated now)."""
    from panel.ops.ssh_manager import websites as _sw
    open_now = _sw.recent_requests(site.remote, site)
    if open_now is None:
        return "automatic: not updated, its host did not say whether it is busy; the next window tries again"
    if open_now:
        return "automatic: not updated, it answered visitors in the last minutes; the next window tries again"
    return ""


def _site_audit(site, action, detail, ok, who=ACTOR, user=None):
    from panel.security.auth import log_website_action
    log_website_action(user, site, action, detail=detail, success=ok, actor=who)


def update_site(app, site, who, user=None):
    """Update `site` with its own Update, held as the site's "update" (services/website_claims). -> (ok, sentence).

    A site another action holds now (a Delete, an install, a restore, an Update from its page) is not updated: the
    History says so and the next window tries again. A site removed meanwhile is left alone.
    """
    from panel.db.models import db
    from panel.routes import websites as _w
    from panel.services import website_claims as _claims
    with _claims.site_claim(site.id, "update") as other:
        if other is not None:
            said = _claims.busy_sentence(other)
            _site_audit(site, "update_skipped", "%s: not updated, %s" % (who, i18n.tr(said)), True, who, user)
            return False, said
        if _w.gone(site):
            return False, _w.S_GONE
        db.session.refresh(site)       # someone may have stopped it since this pass read it: it must stay stopped
        if site.state == "removing":
            return False, _w.S_GONE
        return _update_held(site, who, user)


def _update_held(site, who, user):
    """update_site's work, the site held: install it from its new image; on failure put it back.

    The failure alert is the nightly window's (no one pressed Update): a person who did sees how it ended.
    """
    from panel.routes import websites as _w
    prev = site.image_digest or ""
    ok, said = _w.install_site(site)
    _w.forget_status(site.id)
    if ok:
        _w.note_run_state(site, ok, said)
        _site_audit(site, "website_update", "%s: image updated" % who, True, who, user)
        U.forget_counts()
        return True, said
    back, back_said = rollback_site(site, prev)
    if not back:
        _note_down(site, said)
    words = "%s: failed: %s; %s" % (who, i18n.tr(said), "put back on its previous image" if back
                                     else "could not be put back: %s" % i18n.tr(back_said))
    _site_audit(site, "website_update", words, False, who, user)
    if user is None:
        _alert(site.name, back)
    return False, said


def _note_down(site, said):
    """Neither the new image nor the previous one runs: the page says failed, and its Start sets the site up again.

    A site someone stopped meanwhile stays stopped.
    """
    from panel.db.models import db
    from panel.routes import websites as _w
    db.session.refresh(site)
    if site.state == "running":
        _w.note_run_state(site, False, said)


def rollback_site(site, prev):
    """Install `site` again from its previous image `prev` (still on the host). -> (ok, sentence)."""
    from panel.routes import websites as _w
    if not prev:
        return False, "the panel had not recorded its previous image"
    site.rollback_image = prev
    try:
        ok, said = _w.install_site(site)
    finally:
        site.rollback_image = ""
    _w.forget_status(site.id)
    if ok:
        _w.note_run_state(site, ok, said)
    return ok, said


# How a failed update left the item, for the alert: put back (True, "back"), nothing changed ("same"), or neither.
_LEFT = {"back": "It was put back on what it ran before.", "same": "Nothing of it was changed."}


def _alert(name, back):
    from panel.services import notifications
    left = _LEFT.get("back" if back is True else back, "It could not be put back: check it now.")
    try:
        notifications.notify(
            "auto_update_failed", "Automatic update failed: %s" % name,
            "The automatic update of %s failed. %s See Updates in the panel." % (name, left))
    except Exception:
        _log.debug("auto_update_failed alert not sent", exc_info=True)


# ── add-ons ────────────────────────────────────────────────────────────────────────────────────
def _server_pass(app, gs_id, now):
    from panel.db.models import GameServer, db
    gs = db.session.get(GameServer, gs_id)
    if gs is None or gs.remote is None:
        return
    cfg = U.settings()
    from panel.services import addons as _ad
    # The server's add-ons are read from its host once per window: every later pass finds it done.
    key = _due("server:%d" % gs.id, gs.remote, cfg, now)
    if key is None or not _ad.offered(gs.game_type):
        return
    pending = _pending_addons(gs, cfg)
    if pending is None:                  # not read: the next pass of this window reads it again
        _note_unread(gs, key)
        return
    _DONE["server:%d" % gs.id] = key
    for addon_id, security in pending:
        ref = "addon:%d:%s" % (gs.id, addon_id)
        key = _due(ref, gs.remote, cfg, now)
        if key is None or not wanted(ref, security, cfg):
            continue
        _DONE[ref] = key
        _addon_once(app, gs, addon_id)


def _pending_addons(gs, cfg):
    """[(add-on id, security)] of the server's installed add-ons with an image update, read from its host now.

    None when they could not be read: that is not a server without updates.
    """
    from panel.ops import ssh_manager as _sm
    from panel.routes._shared import game_account_write_refusal
    from panel.services import addons as _ad
    if game_account_write_refusal(gs.remote, gs.short_name, reading=True):
        return None
    try:
        out, _err, rc = _sm.shell_as_game_user(gs.remote, gs.short_name, _ad.status_sh(), timeout=30)
    except Exception:
        return None
    if rc != 0:
        return None
    U.note_addons(gs.id, _ad.parse_status(out)["addons"])
    sec = U.security()["addons"]
    return [(k, k in sec) for k, row in sorted(U.addons_seen(gs.id).items()) if row.get("reason") == "image"]


def _note_unread(gs, key):
    """Say once a window, for a server the panel knows add-ons of, that they could not be read."""
    if _UNREAD.get(gs.id) == key or not U.addons_seen(gs.id):
        return
    _UNREAD[gs.id] = key
    from panel.security.auth import log_action
    log_action(None, "update_skipped", target=gs.name, actor=ACTOR, server=gs,
               detail="%s: add-ons not updated, they could not be read on the host; tried again until the window ends"
                      % ACTOR)


def _addon_once(app, gs, addon_id):
    """Update one add-on unless its game server has players on (update_addon refuses the rest)."""
    from panel.services.monitoring import _cached_player_count
    players = _cached_player_count(gs.id)
    if isinstance(players, int) and players > 0:
        _addon_skipped(gs, addon_id, "it has players on", ACTOR)
        return
    update_addon(app, gs, addon_id, ACTOR)


def _addon_skipped(gs, addon_id, why, who):
    from panel.security.auth import log_action
    log_action(None, "update_skipped", target=gs.name, actor=who, server=gs,
               detail="%s: %s not updated, %s; the next window tries again" % (who, addon_id, why))


def _addon_refusal(gs):
    """Why the server's add-ons may not be changed now ("" when they may): its account, or a reboot of its host.

    The card's own checks (routes/addons._guarded): the root-capable-account refusal before anything runs as the
    game account, and a clean reboot whose plan holds the server.
    """
    from panel.routes._shared import _reboot_holds, game_account_write_refusal
    why = game_account_write_refusal(gs.remote, gs.short_name)
    if why:
        return str(why)
    return "its host is being rebooted" if _reboot_holds(gs) else ""


_LEFT_AUDIT = {"back": "put back on its previous version", "same": "nothing was changed"}


def update_addon(app, gs, addon_id, who):
    """Update the add-on with its card's Update, in this thread; put it back when it fails. -> (ok, why).

    One that is not running is updated and left stopped. The rollback runs inside the add-on's job
    (addons_change.Undo), so nothing else starts or changes it before it is back.
    """
    from panel.db.models import row_birth
    from panel.routes import addons as _ra, addons_change as _ch
    from panel.security.auth import log_action
    from panel.services import addon_web as _aw
    refused = _addon_refusal(gs)
    if refused:
        _addon_skipped(gs, addon_id, refused, who)
        return False, refused
    with _ra._JOBS_LOCK:
        job = _ra.claim_job(gs.id, addon_id, "update")
    if job is not None:
        _addon_skipped(gs, addon_id, S_CLAIMED, who)
        return False, _ra.busy_sentence(job)
    undo = _ch.Undo(rollback_addon)
    _aw.revoke_server(gs.id, addon_id)
    _ch._worker(app, gs.id, row_birth(gs), addon_id, who, "update", None, undo)
    with _ra._JOBS_LOCK:
        why = (_ra._JOBS.get((gs.id, addon_id)) or {}).get("why") or ""
    U.forget_counts()
    if not why:
        return True, ""
    log_action(None, "addon_update", target=gs.name, actor=who, server=gs, success=False,
               detail="%s: %s" % (addon_id, _LEFT_AUDIT.get(undo.outcome, "could not be put back")))
    _alert("%s (%s)" % (addon_id, gs.name), undo.outcome)
    return False, why


def rollback_addon(gs, addon_id, run):
    """Put the add-on back as it was before update `run` (addons.rollback_sh): "back", "same" or "" (rollback_outcome)."""
    from panel.ops import ssh_manager as _sm
    from panel.routes._shared import game_account_write_refusal
    from panel.services import addons as _ad
    if game_account_write_refusal(gs.remote, gs.short_name):
        return ""
    try:
        out, _err, rc = _sm.shell_as_game_user(gs.remote, gs.short_name, _ad.rollback_sh(gs.short_name, addon_id, run),
                                               timeout=_ad.INSTALL_TIMEOUT, selfname=gs.lgsm_name)
    except Exception:
        return ""
    return _ad.rollback_outcome(out, rc)


# ── game servers' games ────────────────────────────────────────────────────────────────────────
def _game_pass(app, gs_id, now):
    """Update one server's game in the window: a newer build found, automatic updates on, nobody on it."""
    from panel.db.models import GameServer, db
    from panel.services import game_updates as _gu, game_updates_run as _gur
    gs = db.session.get(GameServer, gs_id)
    if gs is None or gs.remote is None or _gu.seen(gs.id).get("state") != "available":
        return
    cfg, ref = U.settings(), "game:%d" % gs.id
    key = _due(ref, gs.remote, cfg, now)
    if key is None or not U.game_auto_on(gs, cfg):
        return
    _DONE[ref] = key
    # Its crontab read now, as the game account: what was remembered is empty after a panel restart, and a
    # crontab that could not be read is not one without an update task.
    cron = U.read_lgsm_cron(gs)
    if cron is not None and cron.get("game"):
        return
    why = CRON_UNREAD if cron is None else game_busy(gs)
    if why:
        _gur._skipped(gs, why, ACTOR)
        return
    _gur.update_game(app, gs, ACTOR, str(gs.id) in cfg["backup"])
    U.forget_counts()


def game_busy(gs):
    """Why a game update waits for the next window ("" when it may run): players on, an unknown count, a hold."""
    from panel.services import game_updates as _gu
    from panel.services.monitoring import _cached_player_count
    players = _cached_player_count(gs.id)
    if isinstance(players, int) and players > 0:
        return "it has players on"
    if players is None and gs.status == "online":
        return "its player count is not known"
    if _stopped.left(gs) is not None:
        return "an earlier update, wipe or restore had stopped it and it is not running again yet"
    if gs.stop_pending or gs.restart_pending:
        return "a stop or restart is queued for when its players leave"     # its own start would undo the stop
    return _gu.busy_reason(gs)
