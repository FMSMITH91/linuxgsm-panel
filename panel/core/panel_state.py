"""Process-wide caches and locks shared by the monitor loop and the request handlers.

These were module-level in app.py already — app.py's own note explains why they were hoisted out
of register_routes: "every one of these is process-wide anyway, none is per-app". Splitting the
monitor loop into monitoring.py is what forces them into a module of their own, because both sides
genuinely read and write the same objects.

EVERY name here is MUTATED IN PLACE, never rebound. That is what makes `from panel_state import
_player_counts` safe: importers share the one object. Rebinding one of these (`_player_counts = {}`)
would silently give the rebinding module a private copy and strand every other reader on the old
one — clear it with `.clear()` instead.
"""
import contextlib
import threading   # noqa: F401  (locks below are constructed from it)

# This module exists ONLY to hold these; every one is read and written by importers
# (app.py, monitoring.py) and none is used here, which is exactly what CodeQL's
# py/unused-global-variable flags — it analyses a module in isolation and cannot see the
# `from panel_state import ...` on the other side. __all__ is not a suppression: it is the
# idiomatic way to declare an export-only module's surface, and it makes the intent
# explicit for readers too.
__all__ = [
    "_reboot_when_empty",
    "_rwe_lock",
    "_host_reboots",
    "_hr_lock",
    "_answered_since",
    "_reboot_awaiting",
    "_max_players_cache",
    "_os_update_seen",
    "_player_counts",
    "_server_full_alerted",
    "_server_peak_notified",
    "_last_sample_prune",
    "_monitor_state",
    "_expected_offline",
    "_expected_stop",
    "_cron_restart_pending",
    "_action_output",
    "_console_backlog",
    "_console_partial",
    "_console_offsets",
    "_install_jobs",
    "_install_lock",
    "_full_backup_lock",
    "_game_backup_status",
    "_os_update_state",
    "register_server_state",
    "register_remote_state",
    "server_keyed_state",
    "remote_keyed_state",
    "keyed_state_with_locks",
    "forget_rows",
    "r36j_route_job",
    "r36j_route_jobs",
]


# ── Row-keyed state, registered where it is declared ──────────────────────────────────────────
# Every map registered here is keyed by a database row id. Those tables have AUTOINCREMENT now
# (panel/db/id_sequence.py), but one it could not rebuild still hands a deleted row's id straight
# to the next INSERT (plain INTEGER PRIMARY KEY = rowid) — so there a newly added server or host
# inherits whatever the deleted one left behind unless the id is forgotten.
# monitoring._forget_deleted_rows is what forgets it.
#
# THE LIST USED TO BE WRITTEN OUT BY HAND in that function, which made every new map an edit
# somebody had to remember to make somewhere else. Two were missed: _game_backup_status and the
# GMod content-apply state, both of which are read to RENDER a server's page, so a recycled id
# showed the new server the PREVIOUS one's backup outcome or a content install stuck at "running".
# Registering at the declaration means the pruner's list and the declarations are the same list,
# so a map that is not registered is visibly a decision rather than indistinguishable from one
# that was forgotten.
#
# Entries are (mapping, lock). `lock` is None for a map nothing serialises, and the map's own
# lock where one exists — the pruner runs on the monitor thread, so a map that its writers only
# ever touch under a lock must be pruned under the same one. Every such lock in this module is
# held for a dict operation and nothing else (no I/O, no network), so taking it here cannot stall
# the sweep.
_server_keyed_state = []
_remote_keyed_state = []


def register_server_state(mapping, lock=None):
    """Mark `mapping` as keyed by GameServer.id so the pruner clears deleted ids from it.

    Returns `mapping`, so a declaration can wrap itself: `_x = register_server_state({})`.

    Pass `lock` when the map has one — the pruner will hold it while it prunes.
    """
    _server_keyed_state.append((mapping, lock))
    return mapping


def register_remote_state(mapping, lock=None):
    """Mark `mapping` as keyed by RemoteServer.id. Returns `mapping` — see above."""
    _remote_keyed_state.append((mapping, lock))
    return mapping


def server_keyed_state():
    """Every registered GameServer.id-keyed map.

    A tuple: the registry is appended to at import time and only read afterwards, and handing out
    the live list invites a caller to mutate it.
    """
    return tuple(m for m, _lock in _server_keyed_state)


def remote_keyed_state():
    """Every registered RemoteServer.id-keyed map."""
    return tuple(m for m, _lock in _remote_keyed_state)


def keyed_state_with_locks():
    """(server entries, remote entries), each entry a (mapping, lock) pair — what the pruner walks.

    Separate from the two accessors above because every OTHER reader wants the maps and only the
    pruner needs to know which of them is serialised.
    """
    return tuple(_server_keyed_state), tuple(_remote_keyed_state)


def forget_rows(remote_ids=(), server_ids=()):
    """Drop these host and game-server ids from every registered map, NOW.

    The monitor's sweep does the same against the live id sets, but a minute later — and the
    first request of the next row to take a freed id can arrive long before that. Measured end to
    end: a delegated admin whose own server took a deleted one's id read that server's console
    backlog (the Steam login it had printed) and had the console poller tail its action log on
    their host; one whose host took a deleted host's id read that host's pending packages.

    Called from the delete routes, and on every INSERT of a host or game server (models.py), which
    is what covers state written after the delete by something the delete could not see. An
    action-output entry dropped here is marked `forgotten` — itself and every run it displaced —
    because the worker that registered it is still running and will END it later: see
    _shared._end_action_tail, which must then say nothing into what is now another server's
    console.
    """
    for entries, ids in ((_remote_keyed_state, remote_ids), (_server_keyed_state, server_ids)):
        ids = [i for i in ids if i is not None]
        if not ids:
            continue
        for mapping, lock in entries:
            with lock if lock is not None else contextlib.nullcontext():
                for i in ids:
                    gone = mapping.pop(i, None)
                    if mapping is _action_output:
                        while isinstance(gone, dict):
                            gone["forgotten"] = True
                            gone = gone.get("prev")


_rwe_lock = threading.Lock()

# Hosts the operator asked to "reboot when empty" — reboot once every game server on them is idle.
# remote_id -> {"by": username, "since": epoch, "origin", "expires", "boot", "waiting_on",
# "checked_at", "unknown_since", "reminded", "bounces", "not_before"} (host_reboot.arm_wait writes
# it; a stop phase that could not read a count adds "unread_bounces"). In-memory on purpose: a panel restart clears any pending request, so no surprise reboot
# ever survives a restart — and the restart says so (host_reboot.announce_dropped_waits).
#
# Registered WITH its lock rather than pruned by name in _forget_deleted_rows, which is what it
# used to be: it was the one row-keyed map the registry could not express, so it stayed a
# hand-written special case beside the loop that walks everything else.
_reboot_when_empty = register_remote_state({}, _rwe_lock)

# The clean reboot the panel is running for a host RIGHT NOW (panel/services/host_reboot.py):
# remote_id -> {plan, phase, mode, by, origin, since, sent, servers, done, total, left, cancel}. In
# memory on purpose, like the wait above: a panel restart loses the job, and what it had already
# done is in GameServer.reboot_restore, which the restore worker reads back and either finishes or
# undoes. Every read and write is under _hr_lock, and each holds it for a dict operation only. Where
# both locks are held at once, _hr_lock is taken FIRST and _rwe_lock inside it (host_reboot.cancel
# says why); nothing takes them the other way round.
_hr_lock = threading.Lock()
_host_reboots = register_remote_state({}, _hr_lock)

# Hosts whose clean reboot has been SENT: remote_id -> {"sent": epoch, "back": epoch|None}. While
# the host is down, and for a few minutes after it is seen to have rebooted, the monitor records its
# reachability but does not page "Host unreachable" / "Host back online" about it: the panel made
# that outage, and its own summary says when the host is back (monitoring._reboot_alerts_muted).
_reboot_awaiting = register_remote_state({})

_max_players_cache = register_server_state({})   # server_id -> int  (capacity is ~static, so read it once and reuse)

# The daily sweep already asks every host what it has waiting; this is that answer, kept so the
# login banner and the OS Updates card can SHOW it without re-running `apt update` on a page load.
# Distinct from the sweep's own arming state (_os_update_state in create_app), which exists only to
# decide whether to send a chat alert and must keep its exact shape.
#
# Written by the sweep AND by every explicit check, so installing updates from the panel clears the
# banner right away instead of leaving it up until tomorrow's sweep.
_os_update_seen = register_remote_state({})   # remote.id -> {name, count, security, packages, deferred, at}

# A gamedig query per server is far too slow to run on every dashboard status poll (every 8s), so a
# background poller refreshes the counts on a slower cadence and the request path just reads this
# cache. count is an int, or None when the game genuinely can't be queried ("—" in the UI).
_player_counts = register_server_state({})   # server_id -> {"count": int|None, "ts": float}

_server_full_alerted = register_server_state({})   # server_id -> bool (currently at cap; re-arms when it drops below)

_server_peak_notified = register_server_state({})   # server_id -> ts of the last new-record alert (rate-limit)

_last_sample_prune = [0.0]   # 1-element holder so _prune_metric_samples updates it without `global`

# disk_pct / load_pct thresholds are user-configurable — see notifications.get_thresholds().
# "remote_misses" / "server_misses": consecutive failed checks of a host/server still recorded as
# up, which have not yet reached monitoring._DOWN_CONFIRM_SWEEPS (see _record_host_reachability).
# "server_unannounced": servers recorded down without anyone being told (a panel Stop, or a server
# this process first saw down); their return is not announced either (monitoring._server_transition;
# host_reboot._finish marks one a reboot left stopped, and unmarks one its summary reported on).
_monitor_state = {"remotes": register_remote_state({}), "servers": register_server_state({}),
                  "disk": register_remote_state({}), "load": register_remote_state({}),
                  "remote_misses": register_remote_state({}),
                  "server_misses": register_server_state({}),
                  "server_unannounced": register_server_state({})}

_expected_offline = register_server_state({})   # server_id -> ts the panel last stopped/restarted it

# server_id -> the _expected_offline ts of a panel STOP (monitoring._mark_expected_offline). While the
# two agree the server is meant to STAY down: the monitor records that down at once and never pages
# it. Every other mark (a restart, a reboot plan's hold, the plan's end) writes a new ts to
# _expected_offline and so ends it on its own; a server so marked is meant to come back.
_expected_stop = register_server_state({})

# Game users whose ~/.restart-pending flag is set, per host id. The DAILY-RESTART cron sets that
# flag on the box at 05:00 and its hourly partner restarts once the server empties — a mechanism the
# panel writes but then cannot see, because the panel's own "restart when empty" is a DB column and
# nothing connects the two. The banner therefore stayed hidden while a restart really was queued.
# Display only: the column is never written from this, so the panel's own queue is untouched and
# nothing can be restarted twice.
_cron_restart_pending = register_server_state({})

# A long LinuxGSM action (update/validate/backup/…) currently running for this server, and the
# host-side file its output is being written to. The console poller tails that file and pushes
# the new bytes to whoever has the console open — which is what makes "watch the live console for
# progress" true. Without it an update ran entirely out of sight: its output was captured over
# SSH and only ever reached the audit log, so the console the panel told you to watch stayed
# silent for the whole download.
#
# server_id -> {"action": str, "path": str, "user": str, "pos": int}. `pos` is the byte offset
# the poller has already sent, and the POLLER is the only writer of it (one thread, so a plain
# int is enough). Starting at 0 means a console opened mid-update replays from the beginning.
_action_output = register_server_state({})

# The lines the PANEL itself pushed into a server's console — a long action's markers and output.
# Bounded, in memory, and the reason it exists is a refresh: /api/console rebuilds the console by
# tailing the GAME's console log, which an update never writes to, so everything the panel pushed
# lived only in the open page and vanished the moment you reloaded it ("when you refresh the page
# after i did update, those messages went away"). Replayed on the next console load instead.
#
# Not persisted: a panel restart clearing the last update's output is fine, and this must never
# grow into a second log file. _CONSOLE_BACKLOG_MAX caps it per server.
_console_backlog = register_server_state({})   # server_id -> [line, ...]

# The tail of a console-log chunk that the poller's byte-range read cut mid-line, held until the
# next read completes it. Without it a 64KB boundary lands inside a line and the console shows the
# halves as two — seen in the wild as a bare "[20" where a LinuxGSM timestamp had been sliced.
_console_partial = register_server_state({})   # server_id -> str

# Where the console poller has read each server's log up to: {"ino": inode, "pos": byte offset}.
# The INODE is what tells a rotated log from a grown one. LinuxGSM's start does `mv consolelog
# <dated name>; touch consolelog`, and a size-only check ("did it shrink?") misses every rotation
# where the new log outgrows the old offset within one poll — measured on the test VPS, a Minecraft
# start writes 4.5KB of library unpacking in under two seconds, so the poller read the NEW file
# from the OLD offset: the boot output was never shown and the first line it pushed began mid-line.
# Dropped for a server once nobody is watching it (see server_files._console_tick), so reopening a
# console starts from "now" instead of replaying everything written while it was closed as if live.
_console_offsets = register_server_state({})   # server_id -> {"ino": int, "pos": int}

# ── Background-job state ─────────────────────────────────────────────────────────────────────
# These lived at module level in app.py, which was fine while the only readers were app.py's own
# routes and the workers nested inside register_routes(). Extracting those workers into their own
# module makes app.py the wrong home: a jobs module importing app.py — which imports the jobs
# module — is a cycle. They are process-wide shared state, which is exactly what this module is
# for, so they move here alongside the monitor's own maps and follow the same contract: MUTATED IN
# PLACE, never rebound.

# Live game-server install progress, keyed by GameServer id (same process, so a plain dict + lock
# is fine). Written by the install job runner, read by /api/server/<id>/install-status.
#
# REGISTERED, like every other row-keyed map. It was not, and it is keyed by a GameServer id that
# SQLite reused (and still does where id_sequence.py could not add AUTOINCREMENT): deleting a
# remote takes its game servers with it (delete_remote bulk-deletes them with no check for an
# install in flight), so a finished — or still "running" — job outlives the
# row it describes. The next server to take that id then answers /install-status with the dead
# one's outcome, and a "running" leftover makes uninstall_server refuse it as "still installing".
# _prune_jobs bounds this by AGE, which is a different guarantee: it only runs when a new install
# starts, and not for two hours.
_install_lock = threading.Lock()
_install_jobs = register_server_state({}, _install_lock)

# Only one game-file backup at a time (full OR single-server) — they are slow and space-heavy.
_full_backup_lock = threading.Lock()
# Last on-demand per-server backup outcome, keyed by server id (transient, in-memory).
_game_backup_status = register_server_state({})

# The daily OS-update sweep's ARMING state: when it last ran, and the per-host counts it alerted
# on. Distinct from _os_update_seen above, which is what the login banner and the OS Updates card
# read — this one exists only to decide whether to send a chat alert, and must keep its exact
# shape (see the transition tests in smoke_test.py).
#
# "hosts" is registered like every other row-keyed map. It used to be left to the sweep's own
# prune, which forgets only ids that no row holds — and a deleted host's id is held again by the
# next host added, which then inherited "already told you about N updates" and had its own first
# batch swallowed (a host added after the panel started is supposed to be announced; see
# os_updates._os_update_seeds). The INSERT now forgets it, as it forgets the rest.
# "hosts": remote.id -> (count, security_count)
_os_update_state = {"last_run": 0.0, "hosts": register_remote_state({})}

# A mods install or remove (synchronous, up to 600 s) and a Scheduled tasks > Run now, by server id while
# their request runs: [kind, ...]. A clean reboot's census reads it (host_reboot._row_blockers) as it
# reads a running install, backup or LinuxGSM action: a reboot requested while one ran passed the
# census, stopped the server and rebooted under the mods install. Entered BEFORE the reboot refusal is
# asked, so a reboot registered after that answer finds the entry (the SSH port move's order). Each
# entry is removed when its block ends, so nothing outlives the request to be inherited by a reused id.
_r36j_jobs_lock = threading.Lock()
_r36j_jobs = {}


@contextlib.contextmanager
def r36j_route_job(gid, kind):
    """Register `kind` ("mods", "cron") as running on server `gid` for the block; let go on every exit path."""
    with _r36j_jobs_lock:
        _r36j_jobs.setdefault(gid, []).append(kind)
    try:
        yield
    finally:
        with _r36j_jobs_lock:
            kinds = _r36j_jobs.get(gid) or []
            if kind in kinds:
                kinds.remove(kind)
            if not kinds:
                _r36j_jobs.pop(gid, None)


# Kinds a server holds that outlive this process's registrations: each source answers the kinds it
# holds for a server id from what it stored (routes/game_restore: a restore's config.json record, which
# a panel restart in the middle leaves behind until the recovery sweep settles it).
_r36j_sources = []


def register_route_job_source(source):
    """Add `source(gid) -> kinds` to what r36j_route_jobs answers (once per source)."""
    if source not in _r36j_sources:
        _r36j_sources.append(source)


def r36j_route_jobs(gid):
    """The kinds r36j_route_job has registered on server `gid` now, each once (for the reboot census).

    With every kind a registered source holds for it (register_route_job_source).
    """
    with _r36j_jobs_lock:
        kinds = set(_r36j_jobs.get(gid) or ())
    for source in list(_r36j_sources):
        kinds.update(source(gid))
    return sorted(kinds)


def live_actions(gid):
    """Every long LinuxGSM action still running on server `gid` (_action_output), newest first.

    The WHOLE registration chain, not its head. A later action displaces the running one into
    `prev` (_shared._begin_action_tail), and the head is marked ended at the START of its final
    read (_end_action_tail), before the displaced run is tailed again. Reading the head alone, an
    update still downloading under a validate whose end read was out was no action at all, and a
    reboot could stop the server under it. _button_backup_running walks the chain the same way
    (which is why a displaced Backup-button backup was already seen, as a "backup"). Read by the
    clean reboot's census (host_reboot) and the scheduled wipe's wait (wipe_schedule).
    """
    live, seen, e = [], set(), _action_output.get(gid)
    while isinstance(e, dict) and id(e) not in seen:
        seen.add(id(e))
        if not e.get("ended") and not e.get("forgotten"):
            live.append(e)
        e = e.get("prev")
    return live


def _answered_since(remote_id, sent, now):
    """Record that a host the panel rebooted answers again, for its alerts as well as its mute.

    The monitor passes less often than this. Left recorded as down, a host that died again before the
    monitor's next pass had no outage counted, and none was reported once the mute ended.
    """
    _reboot_awaiting[remote_id] = {"sent": sent, "back": now}
    _monitor_state["remotes"][remote_id] = True
    _monitor_state["remote_misses"].pop(remote_id, None)
