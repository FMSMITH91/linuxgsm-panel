"""Per-host OS package update checks and runs.

Moved out of register_routes() verbatim — see panel/routes/__init__.py for why.
"""
from panel.core import runtime_stats
from panel.core.panel_state import (_os_update_seen, _os_update_state)
from panel.db.models import (RemoteServer, db, rows_still_held)
from panel.ops import (system_ops as so)
from panel.services import (notifications)
from panel.services.certs import (_maybe_alert_cert_expiring)
from panel.services import tls_own
from panel.services import website_certs
from panel.services import schedules as _schedules
from panel.services import addons_catalog as _addon_catalog
from panel.services import upstream_versions as _upstream
from panel.routes import addons_geoip as _addons_geoip
from panel.services import websites_allow_url as _allow_url
from panel.services.monitoring import (_MONITOR_HOST_WORKERS)
import concurrent.futures
import time
from panel.core.clock import utcnow
from panel.core.config import (load_config, update_config)
from app import (_is_security_pkg, _log, _os_update_born, _os_update_note, _os_updates_for)

_OS_UPDATE_EVERY = 24 * 3600
# When this process last fetched the panel's own update status (the ticker's throttle, and what
# Settings > Schedules shows as its last run).
_UPDATE_RAN = {"at": 0.0}
# When this process started, as the stored created_at columns are (naive UTC). A host that existed
# before it may already have been told about what it has waiting; one added since cannot have been.
_PROCESS_STARTED = utcnow()


def _os_check_due(now):
    """Whether the daily OS-update sweep is due (Settings > Schedules: off, a time of day, or 24 h).

    The first pass in a process always runs when the check is on, whatever the time of day: it
    seeds what is already waiting (see _maybe_alert_os_updates), and waiting for the set time to
    seed would hold every alert back a further day after each restart.
    """
    if not _schedules.os_check_on():
        return False
    last = _os_update_state["last_run"]
    if not last:
        return True
    at = _schedules.os_check_at()
    if at is None:
        return now - last >= _OS_UPDATE_EVERY
    return _schedules.due_at_slot(at, last, now)


def _os_update_seeds(remote, seeding, first_read):
    """Whether this host's reading only SEEDS the alert state (recorded, never announced).

    Seeding was process-wide: only the first sweep after a restart seeded, so a host that did not
    answer THAT sweep (rebooting, apt locked) got no entry, read (0, 0) on the next day's sweep,
    and had the list it already had before the restart — already announced — announced again. Any
    host's first reading in this process seeds, unless the host was added after the process
    started: its first batch is news to everyone.
    """
    if seeding:
        return True
    if not first_read:
        return False
    created = getattr(remote, "created_at", None)
    return created is None or created < _PROCESS_STARTED


def _alert_website_certs(app):
    """The weekly alert for a website domain's own certificate close to expiry (website_certs), in an app context."""
    try:
        with app.app_context():
            website_certs.alert_expiring()
    except Exception:
        app.logger.debug("website certificate expiry tick failed", exc_info=True)


def _web_guard_tick(app):
    """The websites' ban events into the audit log (routes/websites_guard.tick). Never raises."""
    from panel.routes import websites_guard     # imported here: the Websites routes import far more than this module
    websites_guard.tick(app)


def _web_page_cache_tick(app):
    """Write WordPress sites' page cache state into their files where this process has not written it yet. Never raises.

    The first pass, 30 seconds after boot, writes every one (routes/websites.page_cache_tick); a failed write is
    tried again 30 minutes later.
    """
    from panel.routes import websites     # imported here, as websites_guard is above
    websites.page_cache_tick(app)


def _renew_tls(app):
    """The daily Let's Encrypt refresh (tls_own.maybe_renew), in an app context. Never raises.

    Its busy check (host_reboot.panel_host_busy) reads the panel host's row, and the update-check
    ticker runs in a bare thread with no context of its own.
    """
    try:
        with app.app_context():
            tls_own.maybe_renew(app.config)
    except Exception:
        app.logger.debug("Let's Encrypt refresh tick failed", exc_info=True)


def register(app, supervise):
    def _maybe_alert_os_updates(force=False):
        """Check every reachable host once a day and alert when updates appear. Never raises.

        Pushes its own app context: the update-check ticker runs in a bare thread and doesn't have
        one, and this is the only DB-touching thing on it.
        """
        try:
            now = time.time()
            if not force and not _os_check_due(now):
                return
            # The first pass after a restart SEEDS; it does not announce. `hosts` is a plain
            # in-memory dict (panel_state.py) and nothing persists it, so after a restart
            # `had_count, had_sec` reads (0, 0) for every host and the edge test below fires for
            # every update already pending — the identical list, re-announced ~30 s after boot.
            # Any restart did it: a click on "Update now", a reboot, a config change. Same
            # reasoning as app.py's refusal to re-arm on a failed check.
            seeding = not _os_update_state["last_run"]   # 0.0 until the first pass arms it
            with app.app_context():
                remotes = RemoteServer.query.all()
                # Armed only once the host list is actually in hand: a failure before this point
                # (a locked DB, no context) must retry on the next tick rather than burn the whole
                # day's throttle window on an attempt that did no work.
                _os_update_state["last_run"] = now
                if not remotes:
                    return
                # Each row's identity as LOADED, before any host is asked: see _os_update_born.
                born = {r.id: _os_update_born(r) for r in remotes}
                # `apt update` is a network fetch with a 60s timeout, on top of a reachability
                # probe; serially that is minutes of a shared ticker thread. Probe concurrently and
                # decide serially — as _monitor_pass does — so the alert logic stays single-threaded.
                checks = _check_hosts_for_updates(remotes)
                # A check takes up to a minute per host. A host deleted meanwhile, its id taken,
                # is not recorded: its successor inherited the old host's alert counts, which
                # swallowed its own first batch of updates.
                for remote in rows_still_held(remotes):
                    got = checks.get(remote.id)
                    if got is None:
                        continue          # couldn't tell — say nothing rather than guess
                    _record_and_announce(remote, got, seeding, born.get(remote.id))
                _forget_gone_hosts()
        except Exception:
            _log.debug("os-update sweep failed", exc_info=True)

    # Refresh the panel's "update available" status on the SERVER, on its own schedule — so the
    # check happens whether or not anyone has the panel open. The browser badge only polls while a
    # tab is looking at it; this keeps the server's own knowledge current (warms the shared cache in
    # system_ops), so the badge is correct the INSTANT someone loads a page instead of waiting on a
    # first client-side check. Each tick does a `git fetch` (+ a CI-state lookup only when actually
    # behind), and it logs once when a newly verified update first appears — a server-side record
    # even with nobody watching. Half-hourly is plenty for a code update.
    def update_check_ticker():
        runtime_stats.loop_started("update-check", 30)
        time.sleep(30)   # let boot settle before the first network fetch
        # What the last notification named, as the PREVIOUS process left it: see _update_tick.
        last_logged_sha = _announced_update()
        while True:
            try:
                _t0 = time.time()
                # How often is Settings > Schedules' (30 minutes to a day); this loop passes every
                # 30 minutes for the jobs below, so the fetch is skipped until it is due. A minute's
                # slack: a pass that started 1,799 s after the last is the same half-hour.
                if _t0 - _UPDATE_RAN["at"] >= _schedules.update_every() - 60:
                    _UPDATE_RAN["at"] = _t0
                    last_logged_sha = _update_tick(app, so.panel_update_status(force=True),
                                                   last_logged_sha)
                runtime_stats.beat("update-check", 1800, time.time() - _t0)
            except Exception:
                runtime_stats.bump("loopfail", "update-check")
                app.logger.debug("update-check tick failed", exc_info=True)
            # Deliberately OUTSIDE that try. These two only ride this thread for its cadence and
            # have nothing to do with the panel-update check — but sharing its `try` meant any
            # raise above skipped them, and panel_update_status shells out to git (`_git` catches
            # only TimeoutExpired, so a checkout on a host with no `git` binary raises straight
            # through). A persistent failure there would have silently disabled both alerts, which
            # is the exact way the OS-update alert was dead before. Each swallows its own errors.
            _renew_tls(app)                          # a renewed Let's Encrypt certificate, once a day
            _maybe_alert_cert_expiring(app.config)   # periodic TLS-cert expiry check
            _alert_website_certs(app)      # ...and the certificates operators gave website domains
            _maybe_alert_os_updates()      # ...and the once-a-day OS package check
            _addon_catalog.daily_tick()    # the signed add-on catalog: at the first pass, then daily
            _upstream.daily_tick()         # newer releases from their publishers: daily, and after the catalog changes
            _addons_geoip.tick(app)        # B3's country database: this month's, once DB-IP has it
            _allow_url.tick(app)           # web proxy allow lists read from an address: once a day
            _web_guard_tick(app)           # websites' ban events (fail2ban's, kept by the helper) into the audit log
            _web_page_cache_tick(app)      # WordPress sites' page cache state for Site Health, where not written yet
            time.sleep(1800)

    # This module owns both the ticker and the helper the tests drive, so it supervises and
    # publishes them itself. register_routes() passes its supervisor in rather than reaching back
    # into here for the names — which is what broke when the section first moved: the
    # _supervise(...) call and the `app._maybe_alert_os_updates = ...` export were left behind,
    # still naming functions that had gone.
    supervise("update-check", update_check_ticker)
    app._maybe_alert_os_updates = _maybe_alert_os_updates
    # The nightly window's automatic updates (services/updates_auto.py); the Updates page is remote_vps's.
    from panel.services import updates_auto as _updates_auto
    supervise("auto-updates", lambda: _updates_auto.loop(app))


def _check_hosts_for_updates(remotes):
    """{remote id: its update check} for every host, the checks run concurrently."""
    checks = {}
    with concurrent.futures.ThreadPoolExecutor(
            max_workers=min(_MONITOR_HOST_WORKERS, len(remotes))) as ex:
        for r, got in zip(remotes, ex.map(_os_updates_for, remotes)):
            checks[r.id] = got
    return checks


def _record_and_announce(remote, got, seeding, born=None):
    """Record one host's update check, and announce what this process saw newly appear."""
    # The banner and the OS Updates card read this: the sweep is the only thing that
    # asks every host, and its answer is what they show until someone forces a check.
    _os_update_note(remote, got, born)
    count, sec, names = _update_summary(got.get("packages") or [])
    first_read = remote.id not in _os_update_state["hosts"]
    had_count, had_sec = _os_update_state["hosts"].get(remote.id) or (0, 0)
    _os_update_state["hosts"][remote.id] = (count, sec)
    # Security updates get their own arm: they routinely land on a host that already
    # has ordinary updates pending, and keying on the total alone would swallow them.
    # `seeding` first: the counts above are now recorded, the banner and the card
    # have their answer, and only a transition THIS process witnessed alerts.
    if (_os_update_seeds(remote, seeding, first_read)
            or not _newly_waiting(count, sec, had_count, had_sec)):
        return
    _announce_os_updates(remote, names, count, sec)


def _update_summary(pkgs):
    """(package count, security-update count, up to five names to quote — security ones first)."""
    count = len(pkgs)
    sec = sum(1 for p in pkgs if _is_security_pkg(p))
    # The label, not the bare name: an amd64 + i386 pair was quoted "libx11-6, libx11-6".
    names = [p.get("label") or p.get("name", "?") for p in
             ([p for p in pkgs if _is_security_pkg(p)] or pkgs)][:5]
    return count, sec, names


def _newly_waiting(count, sec, had_count, had_sec):
    """Whether updates appeared on a host that had none, or security ones where there were none."""
    return bool((count and not had_count) or (sec and not had_sec))


def _announce_os_updates(remote, names, count, sec):
    """Notify that `remote` has `count` updates waiting, `sec` of them security; `names` quoted."""
    what = ("%d security update%s of %d waiting"
            % (sec, "" if sec == 1 else "s", count)) if sec else \
           ("%d update%s waiting" % (count, "" if count == 1 else "s"))
    notifications.notify(
        "os_updates",
        "Security updates on %s" % remote.display_name if sec
        else "Updates available on %s" % remote.display_name,
        "%s on %s: %s%s"
        % (what, remote.display_name, ", ".join(names),
           ", …" if count > len(names) else ""))


def _forget_gone_hosts():
    """Drop the alert state of hosts that no longer exist."""
    # Forget hosts that no longer exist: SQLite hands a deleted remote's row id to the
    # next one added, and inheriting its count would swallow the new host's first batch.
    #
    # The ids that exist NOW, not the list this sweep loaded at its start. The checks take up to a
    # minute a host, and a host deleted meanwhile had its entry written by the loop above after
    # the delete had already forgotten it; pruning against the start-of-sweep list kept it — under
    # an id the next host added may already own, whose viewers were then shown the deleted host.
    ids = {row[0] for row in db.session.query(RemoteServer.id).all()}
    for gone in [i for i in _os_update_state["hosts"] if i not in ids]:
        del _os_update_state["hosts"][gone]
    for gone in [i for i in _os_update_seen.copy() if i not in ids]:
        _os_update_seen.pop(gone, None)   # same reason: a freed row id can be reused


# config.json key: the commit the last "Panel update available" notification named ("" for none).
_ANNOUNCED_KEY = "panel_update_announced"


def _announced_update():
    """The commit the last update notification named, as stored; "" when none (or unreadable)."""
    try:
        return str(load_config().get(_ANNOUNCED_KEY) or "")
    except Exception:
        return ""


def _remember_announced_update(sha):
    """Store `sha` as the commit last announced. Best-effort; written only when it changes."""
    if _announced_update() == sha:
        return
    try:
        update_config(lambda cfg: cfg.update({_ANNOUNCED_KEY: sha}))
    except Exception:
        _log.debug("could not record the announced panel update", exc_info=True)


def _update_tick(app, st, last):
    """One update-check tick's notification: announce a newly available commit once.

    Returns the commit now announced, "" once the panel is not behind. `last` is what the previous
    tick returned, and it is kept in config.json as well as in the loop — the loop's copy was all
    there was, and it starts empty in every new process, so each restart re-sent "Panel update
    available" for the very commit it had already announced, 30s after boot: a port change, a
    reboot, a DB repair, a systemd restart after a crash, each one a fresh Telegram/Discord alert
    about nothing new. The OS-update alert beside it was fixed for exactly this ("the identical
    list, re-announced ~30 s after boot"); this one was not.
    """
    if st.get("update_available"):
        tgt = _update_target(st)
        key = _announce_key(st)
        if tgt and key != last:
            _announce_panel_update(app, st, tgt)
            _remember_announced_update(key)
            return key
        return last
    # Cleared only on a reading that the panel is NOT behind by anything it runs: nothing to
    # fetch, or only docs/CI/test commits (_no_runtime_update). A failed fetch, checks that could
    # not be read, or an update in progress also say update_available False, and clearing on them
    # re-sent "Panel update available" for the same commit on the next good check.
    if not _r14c_not_behind(st):
        return last
    if last:
        _remember_announced_update("")   # up to date — let a future update announce again
    return ""


def _r14c_not_behind(st):
    """Whether an update status positively says nothing the panel runs is waiting."""
    return bool(st.get("fetched")) and (st.get("behind") == 0 or bool(st.get("docs_only")))


def _announce_key(st):
    """Return the commit an update announcement is de-duplicated on.

    That is the newest commit in the update that changes a file the panel runs (runtime_sha),
    falling back to the target. Keyed on the target alone, a docs or CI commit merged on top of an
    update not yet installed moved the target and sent "Panel update available" again, for the
    same change.
    """
    return st.get("runtime_sha") or _update_target(st)


def _update_target(st):
    """The commit a panel-update status says to move to ("" when it names none)."""
    return st.get("target_sha") or st.get("remote_sha") or ""


def _announce_panel_update(app, st, tgt):
    """Log and notify a newly verified panel update to commit `tgt`, listing its changes."""
    app.logger.info(
        "panel update available: version %s (%s), %s commit(s) behind",
        st.get("remote_version", "?"), tgt[:7], st.get("behind", "?"))
    # Mirror the panel's update widget: name the target commit AND list the
    # changes (commit subjects) so you can see what's in the update.
    changes = [c[:100] for c in (st.get("changes") or [])][:10]
    change_lines = ("\n" + "\n".join("• " + c for c in changes)) if changes else ""
    notifications.notify(
        "update_available", "Panel update available",
        "%s (%s) — %s commit(s) behind:%s\nRe-run the installer, or send /update in Telegram."
        % (st.get("remote_version", "?"), tgt[:7], st.get("behind", "?"), change_lines))
