"""One server's detail page, its live console and its per-server actions.

Moved out of register_routes() verbatim — see panel/routes/__init__.py for why.
"""
from flask import (flash, jsonify, redirect, render_template, request, url_for)
from flask_login import (current_user, login_required)
from panel.core import (clock, pattern_match, terminal)
from panel.core.panel_state import (_cron_restart_pending, _install_jobs, _install_lock, r36j_route_job,
                                     r36j_route_jobs)
from panel.db.models import (_NO_BIRTH, CUSTOM_ARG_DEFAULT_PATTERN, CUSTOM_ARG_PLACEHOLDER,
    CustomCommand, GameServer, GlobalBan, RemoteServer, User, claim_row, db, row_birth, row_label,
    still_held)
from panel.ops.ssh_manager import (GAMEDIG_TYPE as GAMEDIG_TYPE_MAP, _resolve_from_console,
    _sanitize_steamid, game_engine, is_player_queryable, moderation_caps, player_count as
    sm_player_count, player_list, send_console_command, set_autostart, set_daily_restart,
    console_has_control)
# Reached through the MODULE, not bound by name: these are the seams the test suite
# monkeypatches. `from x import f` copies the function object, so a stub on the source
# module would never be seen — attribute access resolves at call time and is stable
# however the handler moves.
from panel.ops import ssh_manager as _sm
from panel.security.auth import (MANAGE_SERVERS, MODERATE_SERVER, READONLY_ACTIONS,
    RESTART_SERVER, SEND_COMMAND, VIEW_CONSOLE, VIEW_FILES, _fpm_can_view, _perm_for_action,
    files_access,
    allowed_custom_commands,
    _r17c_row_id, can_access_server, can_moderate_action, can_run_custom_command, get_game,
    get_user_permissions, has_permission, log_action, server_access_required)
from panel.services.monitoring import (_PLAYER_POLL_WORKERS, _end_offline_window as _mon_end_offline_window,
                                       _mark_expected_offline, want_fresh_player_counts)
from panel.services import console_secrets as _csec, game_updates as _gu, lgsm_players as _lgp
from panel.services import port_check as _pck, stopped_servers as _stopped
from panel.routes import _lgsm_update as _lgu
import concurrent.futures
import contextlib
import functools
import posixpath
import re
import shlex
import threading
import time
from panel.core import i18n
from sqlalchemy.exc import (SQLAlchemyError)
from panel.core.http import (_json_body, _json_str, _log_and_generic, _r12c_json_flag,
                             _r13b_json_flag)
from app import (LONG_ACTIONS, RUNNABLE_ACTIONS, _apply_mod_restart, _live_run_state, _log)
from panel.routes._shared import (CONSOLE_CONTROL_MSG, _action_log_path, _begin_action_tail, _console_push,
    _console_send_failure, _end_action_tail, _host_timezone_cached, _json_int, _maybe_resolve_public_ip,
    _server_action_buttons, _r20b_audit_on_raise, _r21b_audited, _r39a_wipe_running, grs_restore_running,
    BUTTON_BACKUP_BUSY, button_backup_claim, UPDATE_ACTIONS, update_busy_sentence, update_claim, update_release,
    game_account_write_refusal, uninstall_running, uninstall_sentence,
    lg265_refresh_commands, lg265_schedule_gained)


# Said when the host call was made but its audit row could not be written (the database was
# locked past its busy timeout): the row's commit raised, and the route used to report the action
# itself as failed. Or, from the failure path's own second write, answered with a 500.
_R25B_AUDIT_UNWRITTEN = "The audit log entry for this could not be written. The panel's log has the details."
_R25B_ACTION_UNSURE = ("That action may or may not have run: the panel's database refused a write during it. "
                       "Check the server's state; the panel's log has the details.")


def _r25b_audit(user, action, target, **kwargs):
    """log_action, but a row that cannot be written is rolled back and logged, never raised.

    True when the row was written. For the routes below, where the host call has already happened
    by the time the row is written, so a raise here is not the action failing.
    """
    try:
        log_action(user, action, target=target, **kwargs)
        return True
    except Exception:
        db.session.rollback()
        _log.warning("could not write the audit row for %s", str(target or "")[:80]
                     .replace("\r", " ").replace("\n", " "), exc_info=True)
        return False


def _r25b_action_failed_flash(exc):
    """(message, category) for a server action that raised `exc`.

    A database error is a commit's (an audit row, a status), and by then the action may have run
    or be running in the background: it was reported as failed.
    """
    if isinstance(exc, SQLAlchemyError):
        return _R25B_ACTION_UNSURE, "warning"
    return "That action failed. The audit log has the details.", "danger"


def _summarise_action_output(detail):
    """One short line out of a LinuxGSM command's output, for a chat-sized completion message.

    LinuxGSM prints a banner, a progress spool and then its verdict, so the LAST non-empty line is
    the one worth repeating — the first is always the logo. Blank output is normal for a clean
    start, hence the empty-string fall-through rather than a placeholder.
    """
    rows = [r.strip() for r in (detail or "").splitlines() if r.strip()]
    return rows[-1][:200] if rows else ""


def _fire_on_done(on_done, ok, detail, action, server_id):
    """Deliver a backgrounded action's outcome to whoever asked to be told.

    Swallows everything: on_done is a chat-bot send, i.e. a network call to a third party, and it
    runs on the worker thread that just finished the real work. A Telegram outage must not surface
    as 'background action failed' in the log, and must not be the last thing this thread does
    before the bookkeeping it was actually for.
    """
    if not on_done:
        return
    try:
        # None is neither: LinuxGSM postponed or refused the action (lgsm_players.outcome), and
        # the detail is the panel's sentence saying which.
        on_done(None if ok is None else bool(ok), _summarise_action_output(detail))
    except Exception:
        _log.debug("completion callback for %s on server %s failed", action, server_id,
                   exc_info=True)


def _clean_action_output(s):
    """Strip ALL ANSI/CSI escape sequences and collapse runs of spaces/tabs, for a clean message.

    Colors end in 'm', but LinuxGSM also emits erase-line sequences (ESC [ K) etc.
    """
    s = terminal.strip_escapes(s or "")
    return re.sub(r"[ \t]{2,}", " ", s)


# What a read-only action's output may grow to in the reply. It was 600 characters, which cut
# `details` off two sections in (2026-11-05: one ended at "Memory" on a lone "S").
# The reply is JSON to the page's output dialog, which scrolls; LinuxGSM's whole `details` is a
# few kilobytes. The form route flashes into the session COOKIE, so it keeps the short form.
_DTL_REPLY_MAX = 64 * 1024
_DTL_FLASH_MAX = 600
_DTL_MASK = "********"
# `details` is the one LinuxGSM command that prints passwords in the clear: info_messages.sh's
# fn_info_messages_password_strip masks them for every command BUT details. The labels it prints
# a secret under (v26.5.0): Server/RCON/Admin/Stats/Beta/Web Interface/Telnet password, Auth Token,
# Salt. column -t then pads the label, which _clean_action_output collapses to one space.
# The word is found by a lookahead that stops at the first one, and the label is then taken to the
# colon once: a label with the word repeated many times and no colon (a game account's own output)
# is read in time linear in its length, where trying each word in turn took its square.
_DTL_SECRET_LINE = re.compile(r"^(?=[^:\n]*?(?:password|passwd|token|salt|secret|api ?key|gslt))"
                              r"(?P<label>[^:\n]*):[ \t]*(?P<value>\S[^\n]*)$", re.I | re.M)
# Values that are not secrets: what LinuxGSM prints for an unset or already-masked field.
_DTL_NOT_SECRET = {"NOT SET", _DTL_MASK, "true", "false", "on", "off", "yes", "no"}
_DTL_CMDLINE_HEAD = "Command-line Parameters"
_DTL_CMDLINE_HIDDEN = "%s (hidden: it can hold passwords and the Steam server token)" % _DTL_MASK


def _dtl_sees_secrets(actor):
    """Whether `actor` may read `details` unmasked: whoever can already open the server's configs.

    VIEW_FILES reads the LinuxGSM configs those passwords are kept in (Files & Config, the file
    browser). Anyone with less — `details` needs only VIEW_CONSOLE — gets them masked. A caller that
    is not a panel user (no is_superadmin) is masked too.
    """
    if getattr(actor, "is_superadmin", None) is None:
        return False
    try:
        return bool(has_permission(actor, VIEW_FILES))
    except Exception:
        return False


def _dtl_outputs(action, out, clean, actor):
    """(the audit row's text, the text the reply shows) for a short action's output.

    For `details`, the audit text is masked whoever ran it — the log's readers are not the runner,
    and its last 400 characters can be the start command line — and the reply is masked unless
    `actor` may see the secrets (_dtl_sees_secrets). Anything else is as it was.
    """
    if action != "details":
        return _clean_action_output(out), clean
    masked = _dtl_mask_secrets(clean)
    return masked, (clean if _dtl_sees_secrets(actor) else masked)


def _dtl_flash_text(action, msg):
    """`msg` cut to _DTL_FLASH_MAX for a read-only action's flash, which rides in the session cookie.

    A browser drops a cookie past 4 KB — and with it the login. The page's own Maintenance menu
    shows the whole output.
    """
    if action in READONLY_ACTIONS and isinstance(msg, str):
        return msg[:_DTL_FLASH_MAX]
    return msg


def _dtl_mask_labelled(text):
    """Mask every labelled secret's value; -> (text, the values masked)."""
    found = set()

    def _mask(m):
        value = m.group("value").strip()
        if value in _DTL_NOT_SECRET:
            return m.group(0)
        found.add(value)
        return "%s: %s" % (m.group("label"), _DTL_MASK)

    return _DTL_SECRET_LINE.sub(_mask, text or ""), found


def _dtl_mask_values(text, found):
    """Mask each of `found` wherever else it appears in `text`.

    Longest first, so a password that contains a shorter one is replaced whole. Three characters at
    least: a one-letter "password" would mask that letter all through the output.
    """
    for value in sorted((v for v in found if len(v) >= 3), key=len, reverse=True):
        text = text.replace(value, _DTL_MASK)
    return text


def _dtl_hide_cmdline(text):
    """Replace the start command line under "Command-line Parameters" with _DTL_CMDLINE_HIDDEN.

    The line after the heading's ==== separator, and whatever follows it up to the next blank line
    (the same command, wrapped).
    """
    lines = text.split("\n")
    try:
        head = next(i for i, ln in enumerate(lines) if ln.strip() == _DTL_CMDLINE_HEAD)
    except StopIteration:
        return text
    first = next((i for i in range(head + 1, len(lines))
                  if lines[i].strip() and set(lines[i].strip()) != {"="}), None)
    if first is None:
        return text
    last = next((i for i in range(first + 1, len(lines)) if not lines[i].strip()), len(lines))
    return "\n".join(lines[:first] + [_DTL_CMDLINE_HIDDEN] + lines[last:])


def _dtl_mask_secrets(text):
    """Return `details` output with its secrets masked.

    Each labelled one, its value wherever else it appears, and the start command line, which
    carries them (and a GSLT no label names) as flags.
    """
    out, found = _dtl_mask_labelled(text)
    return _dtl_hide_cmdline(_dtl_mask_values(out, found))


def _noop_power_refusal(gs, remote, action):
    """Why a start/stop would be a no-op on this server, or None when it should run.

    Don't fire a power action that is already a no-op. LinuxGSM answers "Server already
    started" and exits, but start/stop run in the background here and their output is
    discarded, so the panel reported "'start' issued — status updates in a few seconds" as a
    success for a server it had listed as online moments earlier. It had the answer and
    wasn't using it.

    Two-step on purpose: the cached status column decides whether to LOOK (so the normal case
    costs nothing), and the host decides whether to REFUSE. A stale "online" must never be
    what stops someone starting a server that has actually died. 'restart' is never guarded —
    it is correct from either state, and so is the way out if this ever refuses wrongly.
    The message deliberately doesn't repeat the server's name: the chat bots prefix every reply
    with it, and the background branch doesn't name it either. It is a whole Sentence, though:
    the web page shows it too (_r15e_said translates it), and the lower-case fragment it was,
    worded to follow the bots' prefix, matched no catalog key and read as English to every viewer.
    """
    if action == "start" and gs.status == "online" and _live_run_state(gs, remote):
        return i18n.Sentence("That server is already running. Use 'restart' if you want it bounced.")
    if action == "stop" and gs.status == "offline" and _live_run_state(gs, remote) is False:
        return i18n.Sentence("That server is already stopped.")
    return None


def _pck_rules():
    """manage_servers' port rules, as game_ports' mover takes them (imported here: a route module)."""
    from panel.routes.manage_servers import sibling_port_blocks, withheld_game_ports
    return _pck.move_rules(withheld_game_ports, sibling_port_blocks)


def _pck_gate(gs, remote, action, actor, port_gate):
    """The port check before a panel Start, or a Restart of a server not online: a refusal, or None.

    `port_gate` is None for callers that never check (the chat bots, the bulk worker), "check" for
    the page's action endpoint, and "force" for its "Start anyway", which skips the check and is
    audited as a forced start. See panel/services/port_check.py.
    """
    if port_gate is None or not _pck.wants_check(gs, action):
        return None
    if port_gate == "force":
        log_action(actor, f"force_{action}_server", target=gs.name, server=gs,
                   detail="started with the port check skipped")
        return None
    return _pck.start_refusal(gs, remote, action)


def _pck_power_refusal(gs, remote, action, actor, port_gate):
    """_noop_power_refusal, then the port check (_pck_gate). -> the refusal, or None."""
    return _noop_power_refusal(gs, remote, action) or _pck_gate(gs, remote, action, actor, port_gate)


def _pck_after_power(gs, remote, action, rc, bound):
    """After a Start or Restart that ran: move the stored port to one saved while the server ran.

    Only once it exited 0 with no LinuxGSM outcome (the caller passes only those): the game has then
    been started on the saved port. A Restart LinuxGSM postponed or refused, a wipe's refusal, or a
    failed run leaves the old process on the old port, so the stored port stays and the saved one
    keeps waiting (port_check.follow_pending). `bound` is the port the start was issued on
    (port_check.start_port, read before the run): a port saved DURING the run, which the game did not
    bind, is not followed and waits for the next start. The stored port still moves to `bound` when
    that is a port saved before the run, since the old stored port is the one the game left. That
    holds when the later save put the port BACK to the stored one too (it cleared pending_port): the
    game still bound `bound`, so the stored port follows it and the save waits for the next start.
    """
    if rc != 0 or action not in ("start", "restart"):
        return
    later = _pck.start_port(gs)
    if later == bound:
        _pck.follow_pending(gs, remote, _pck_rules())
    elif bound != gs.port:
        _r42r_follow_bound(gs, remote, bound, later)


def _r42r_follow_bound(gs, remote, bound, later):
    """Store `bound`, the port the start was issued on, and keep `later`, saved during the run, pending.

    follow_pending moves to whatever pending_port holds and clears it, so `bound` is put there for
    the move; the later save then waits for the next start, as one saved while it runs does. A move
    the re-read's rules refuse leaves the stored port as it was.
    """
    gs.pending_port = bound
    _pck.follow_pending(gs, remote, _pck_rules())
    gs.pending_port = None if later == gs.port else later
    db.session.commit()


def _pck_after_save(gs, settings):
    """Follow a game port the Settings tab just saved (port_check.after_settings_save). -> a note, or None.

    Never raises: the save has happened, and a port not followed now is followed by the next panel
    start's re-read.
    """
    if _pck.saved_port(gs, settings) is None:
        return None
    try:
        return _pck.after_settings_save(gs, settings, _live_run_state(gs, gs.remote), _pck_rules())
    except Exception:
        db.session.rollback()
        _log.warning("a port saved on the Settings tab could not be followed", exc_info=True)
        return None


def _pck_save_body(gs, data, ok, msg):
    """The Settings tab save's reply body, with the note on a game port it saved (_pck_after_save)."""
    body = {"success": ok, "message": i18n.tr(msg or ("Saved" if ok else "Failed"))}
    # The settings map only: the raw editor's text is the whole file, not a key that was set.
    note = _pck_after_save(gs, data.get("settings")) if ok and data.get("raw") is None else None
    if note:
        body["port_note"] = i18n.tr(note)   # the Settings tab shows it beside "Saved"
    return body


def _after_power_action(app, gs, remote, short_name, action, rc):
    """The bookkeeping after an action that exited `rc`: port scan, queued flags, CPU priority.

    Only a start/stop/restart that exited 0 has any. Shared by the synchronous path and the
    background power action, which mirrors it.
    """
    if rc != 0 or action not in ("restart", "start", "stop"):
        return
    # This changed what's listening on the host — drop the cached port scan so the dashboard
    # reflects the new state on its next poll instead of up to a TTL of stale "offline/online".
    _sm._invalidate_port_scan(remote.id)
    # A manual start/stop/restart makes any queued 'when empty' restart/stop moot — clear both. Not the stop and
    # start of a job of the panel's (the nightly update's backup): what a person queued meanwhile still counts.
    if (gs.restart_pending or gs.stop_pending) and not _stopped.held(gs.id):
        gs.restart_pending = False
        gs.stop_pending = False
        db.session.commit()
    # Give the freshly-(re)started game a small CPU-priority edge over background work.
    if action in ("restart", "start"):
        try:
            _sm.set_game_priority(remote, short_name)
        except Exception:
            app.logger.debug("game priority boost failed (non-fatal)", exc_info=True)


_BARE_STATUS = frozenset(("fail", "failed", "error"))


def _action_failure_reason(clean):
    """The most relevant LinuxGSM line of a failed action's output: the last error-ish one, else the last.

    A line that is only LinuxGSM's status word ("... FAIL", printed after the step's own line has
    been overwritten) says nothing about why: the error-ish line before it is taken instead, and
    the bare one only when there is no other.
    """
    bare = ""
    for line in reversed(clean.splitlines()):
        low = line.lower()
        if any(k in low for k in ("fail", "unable", "error", "missing", "not found", "no such")):
            if set(re.findall(r"[a-z]+", low)) <= _BARE_STATUS:
                bare = bare or line.strip()
                continue
            return line.strip()
    if bare:
        return bare
    return clean.splitlines()[-1].strip() if clean.splitlines() else ""


def _run_sync_action(app, gs, remote, action, actor, origin):
    """Run a short action in the request and report it: (ok, message)."""
    timeout = 90 if action == "restart" else 60
    # Read before the SSH, which can take a minute: the row can be deleted and its id taken by
    # then, and a read after a commit would be of that row (models.RowReplaced refuses it).
    name, short_name = gs.name, gs.short_name
    # update-lgsm never prints the release it moved to: read it before and after (_lgsm_update).
    who = (remote, short_name, gs.lgsm_name, gs.id)
    before = _lgu.script_release(*who[:3]) if action == _lgu.ACTION else None
    with _r20b_audit_on_raise(f"{action}_server", who=actor, actor=origin, target=name, server=gs):
        out, err, rc = _sm.run_as_game_user(remote, short_name, action, timeout=timeout,
                                            selfname=gs.lgsm_name)
    clean = _clean_action_output((out or "") + "\n" + (err or "")).strip()
    audit_detail, shown = _dtl_outputs(action, out, clean, actor)
    log_action(actor, f"{action}_server", target=name, success=(rc == 0), detail=audit_detail[-400:],
               actor=origin, server=gs)
    _after_power_action(app, gs, remote, short_name, action, rc)
    if action == _lgu.ACTION:
        return _lg265_after_update_lgsm(app, gs, who, (name, before, rc, clean))
    if action in READONLY_ACTIONS:
        if action == "check-update":
            _gu.note_output(who[3], clean)      # the Updates page's game row says what this said
        return True, f"{action}: {shown[:_DTL_REPLY_MAX] or 'no output'}"
    ok, msg = _run_sync_outcome(action, name, rc, clean)
    note = _lg265_ahl_note(action, clean)
    return ok, (i18n.Sentences(msg, note) if note else msg)


def _run_sync_outcome(action, name, rc, clean):
    """A start/stop/restart's (ok, message) from its exit code and cleaned output."""
    # The outcomes are i18n.Sentences: English for the chat bots, which send them as they are, and
    # translated whole by the routes that show them (_r15e_said).
    if rc == 0:
        return True, i18n.Sentence("'{action}' succeeded for '{name}'.", action=action, name=name)
    # Surface WHY it failed — pull the most relevant LinuxGSM line.
    reason = _action_failure_reason(clean)[:280]
    if not reason:
        return False, i18n.Sentence("'{action}' failed for '{name}': unknown — check the console",
                                    action=action, name=name)
    return False, i18n.Sentence("'{action}' failed for '{name}': {reason}", action=action, name=name,
                                reason=reason)


# LinuxGSM v26.5.0's fix_ahl.sh runs Action Half-Life on ReHLDS, which only works on Steam's
# steam_legacy branch; an install made before that is on the default branch, and every start
# warns (exit 0) and the server keeps crashing until one force-update moves it. The line exists
# only from v26.5.0, so matching it is already keyed on the account's release.
_LG265_AHL_REHLDS = "ReHLDS requires the steam_legacy branch"
_LG265_AHL_NOTE = i18n.Sentence("Action Half-Life now runs on ReHLDS, which needs Steam's steam_legacy "
                                "branch: run force-update once (Maintenance menu) to move this server to it.")


def _lg265_ahl_note(action, clean):
    """The force-update note when a start/restart's output carries fix_ahl.sh's warning, else None."""
    if action in ("start", "restart") and _LG265_AHL_REHLDS in (clean or ""):
        return _LG265_AHL_NOTE
    return None


def _lg265_ahl_said(app, gs, held, action, clean):
    """A background start's detail, the AHL note (_lg265_ahl_note) first when there is one.

    The note is said in `gs`'s console too while `held`: the row is still the server it ran on.
    """
    note = _lg265_ahl_note(action, clean)
    if not note:
        return clean
    if held:
        _console_push(app, gs.id, f"[panel] {action}: {note}")
    return "\n".join((str(note), clean))


def _lg265_after_update_lgsm(app, gs, who, run):
    """After update-lgsm: what it did in plain words, and the command list it may have grown. -> (ok, msg).

    `who` is (remote, account, selfname, server id), read before the run; `run` is (name, the
    release read before it, rc, cleaned output). The release is read once more (_lgsm_update), the
    outcome is said in the server's console too, so every page open on it re-reads its LinuxGSM line
    (a panel marker ends an action there), and the release it moved to may offer more commands
    (lg265_refresh_commands).
    """
    name, before, rc, clean = run
    after = _lgu.script_release(*who[:3])
    ok, msg = _lgu.outcome(name, before, after, rc, _action_failure_reason(clean)[:280] if rc else "")
    from panel.services import updates as _upd
    _upd.note_lgsm(who[3], msg.lgsm)      # the Updates page's LinuxGSM row follows the run
    _console_push(app, who[3], f"[panel] update-lgsm: {msg}")
    if rc == 0:
        _lg265_refresh_after_update(gs)
    return ok, msg


def _lg265_refresh_after_update(gs):
    """Re-read the command list a newer LinuxGSM release may have grown; a failure only logs."""
    try:
        lg265_refresh_commands(gs)
    except Exception:
        db.session.rollback()
        _log.debug("command list refresh after update-lgsm failed for %s", row_label(gs, "name"),
                   exc_info=True)


def _r15e_said(msg):
    """_run_action's message for the viewer: a Sentence translated whole, any other text as it is."""
    return i18n.tr(msg)


def _install_busy_reason(gs):
    """Why no LinuxGSM action may run on `gs` yet ("still installing" / "not installed"), or None.

    Nothing on the server side repeated the dashboard's rule (dashboard.js: a row is busy while it
    is not installed, or installing/configuring) — only the per-row buttons are disabled, and the
    row's bulk checkbox is not. So "Select all on this host" + Update queued a second SteamCMD
    into the serverfiles the install job was still downloading into, and Restart started a server
    whose config and ports were not settled. A failed install is not a server to act on either.
    """
    with _install_lock:
        job = _install_jobs.get(gs.id)
        running = job is not None and job.get("status") == "running"
    if running or gs.status in ("installing", "configuring"):
        return "still installing"
    if not gs.installed:
        return "not installed"
    return None


# The actions that read a server and change nothing on it: the only ones run while its scheduled
# wipe is being tried (_r39a_wipe_refusal). `monitor` is not one here: it starts a server it finds down.
_R39A_WIPE_SAFE_ACTIONS = frozenset(("details", "check-update", "postdetails", "test-alert"))


def _r39a_wipe_refusal(server_id, name, action):
    """Why `action` is not run on a server whose scheduled wipe is being tried now, else None.

    LinuxGSM's wipe stops the server, deletes its map (and blueprints) and starts it again, and the
    backup before it stops and starts it too (routes/wipe_schedule): a Restart, Start, Update or
    Backup in the middle started the server while its files were going, or archived them as they
    went. Asked by the routes, the bulk bar and the chat bots here, and again by the background run
    once it has registered (the wipe waits on that registration: wipe_schedule._r39a_other_work).

    A Backup also waits for a queued stop or restart being run ("queued", _shared._settle_queued_action),
    as every other backup does (_shared._R39A_BACKUP_HOLD_KINDS): LinuxGSM's backup starts the server
    again after archiving, so a server queued to stop came back up. The queued run in turn waits for
    this run's "action" registration, so of the two that start together at least one waits.
    """
    if uninstall_running(server_id):     # every action: the account is about to be deleted
        return uninstall_sentence(name, action)
    if action == "backup" and "queued" in r36j_route_jobs(server_id):
        return i18n.Sentence("A queued stop or restart of '{name}' is running — '{action}' was not run. Try again "
                             "once it has finished.", name=name, action=action)
    if action in _R39A_WIPE_SAFE_ACTIONS or not _r39a_wipe_running(server_id):
        return None
    if grs_restore_running(server_id):
        return i18n.Sentence("'{name}' is being restored from a backup — '{action}' was not run. Try again "
                             "once it has finished.", name=name, action=action)
    return i18n.Sentence("A scheduled wipe of '{name}' is running — '{action}' was not run. Try again once "
                         "it has finished.", name=name, action=action)


def _r40_action_blocked(gs, remote, action):
    """Why `action` is not run on `gs` at all right now (installing, a clean reboot, a wipe), else None.

    The single routes, the bulk worker and the chat bots all come through _run_action, so all of
    them are refused here. One whole sentence per install reason: the reason was spliced into a
    shared one.
    """
    busy = _install_busy_reason(gs)
    if busy == "still installing":
        return i18n.Sentence("'{name}' is still installing — '{action}' was not run.",
                             name=gs.name, action=action)
    if busy:
        return i18n.Sentence("'{name}' is not installed — '{action}' was not run.",
                             name=gs.name, action=action)
    from panel.services import host_reboot as _hr
    if _hr.reboot_busy(remote.id):
        return _hr.busy_message(remote.display_name)
    return _r39a_wipe_refusal(gs.id, gs.name, action)


def _run_action(app, gs, remote, action, actor, origin=None, on_done=None, port_gate=None):
    """Execute a whitelisted action (permission already checked).

    Returns (ok, message). Long actions run in the background.

    `origin` names a non-user caller for the audit log — currently the chat bots, which have
    no panel account to attribute to. Without it their actions were recorded as "system", so
    the log showed a server restarting with nothing to say a chat message caused it.

    `on_done(ok, detail)` is called when a BACKGROUNDED action actually finishes, and only
    then — the two background branches below return the moment the work is handed off, so
    their (True, "...started") is "accepted", not "done". A caller with nowhere to show
    progress needs the other half: the chat bots say "restarting…" on the return value and
    then have nothing more to say, leaving the chat silent on whether it worked. The
    synchronous branch never calls it, because there the return value already IS the
    outcome.

    `port_gate`: see _pck_gate. A Start or Restart that runs and exits 0 moves the stored port to
    one saved on the Settings tab while the server ran (_pck_after_power, in the background worker).
    """
    # The host is being rebooted cleanly: its plan has decided who brings each server back, and a
    # start, stop or update in the middle of the stop phase would be a second hand on the same
    # server (panel/services/host_reboot.py). After the reboot is sent, an operator's own Start or
    # Stop wins instead: the server leaves the plan, so the restore never acts behind their back.
    blocked = _r40_action_blocked(gs, remote, action)
    if blocked:
        return False, blocked
    from panel.services import host_reboot as _hr
    if action in ("start", "stop", "restart") and gs.reboot_restore:
        _hr.exclude_row(gs, actor, action, origin=origin)
    if action == "stop":
        waits = _stopped.stop_refusal(gs)
        if waits:
            return False, waits
        _stopped.person_acts(gs)    # before the no-op refusal: a server a job left stopped is to stay stopped
    # A power action that is already a no-op is refused — see _noop_power_refusal.
    refusal = _pck_power_refusal(gs, remote, action, actor, port_gate)
    if refusal:
        return False, refusal
    if action in ("start", "stop", "restart"):
        # What the monitor's alerts need to know: a Stop stays down (never paged), a Restart comes
        # back (paged only if it does not), and a Start ends a Stop's window.
        _mark_expected_offline(gs.id, action)
        _stopped.person_acts(gs)
    if action in LONG_ACTIONS:
        return _start_long_action(app, gs, remote, action, (actor, origin), on_done)
    if action in ("start", "stop", "restart"):
        # These block for ~8-17s (srcds Steam/VAC init on start, a graceful `quit` wait on stop,
        # plus LinuxGSM confirming the outcome). Run them in the background so the click returns
        # immediately and the status poll reflects the result, instead of hanging the button.
        _bg_power_action(app, gs, remote, action, actor, origin=origin, on_done=on_done)
        return True, i18n.Sentence("'{action}' issued — status updates in a few seconds.", action=action)
    if action in _R39A_WIPE_SAFE_ACTIONS:
        return _run_sync_action(app, gs, remote, action, actor, origin)
    # `monitor` can start the server: registered for its run, as the background ones are.
    with r36j_route_job(gs.id, "action"):
        return _run_sync_action(app, gs, remote, action, actor, origin)


def _start_long_action(app, gs, remote, action, who, on_done):
    """_run_action's long actions: started in the background (_bg_action) and audited. -> (ok, message).

    One update, force-update or validate of a server at a time (_shared.update_claim): a second one is refused
    while the first runs, and the hold is let go when its run ends (_bg_action). `who` is (actor, origin).
    """
    if action in UPDATE_ACTIONS and not update_claim(gs.id):
        return False, update_busy_sentence(gs.name, action)
    _bg_action(app, gs, remote, action, on_done=on_done)
    log_action(who[0], f"{action}_server", target=gs.name, actor=who[1], server=gs)
    return True, i18n.Sentence("'{action}' started — watch the live console for progress.",
                               action=action)


def _bulk_run_one(app, gs, remote, action, actor):
    """One server's turn of a bulk action, in the worker: run it, or audit and say why it was refused.

    The request has already answered "started" for every server it queued, so a refusal decided here (the host
    rebooting, a wipe, restore or update running, the server already in that state) was heard by no one. The
    single-server button shows it; here it goes to the audit log and that server's console. A short action
    that ran and failed has its own audit row (_run_sync_action) and is not written again.
    """
    why = _r40_action_blocked(gs, remote, action)
    if not why:
        ok, why = _run_action(app, gs, remote, action, actor)
        if ok or not (action in LONG_ACTIONS or action in ("start", "stop", "restart")):
            return
    log_action(actor, f"{action}_server", target=gs.name, success=False, detail="refused: %s" % why, server=gs)
    _console_push(app, gs.id, f"[panel] {action}: {why}")


def _bg_bulk_action(app, server_id, remote_id, action, actor_id, born=_NO_BIRTH):
    """Run one server's action in the background for the bulk endpoint.

    A request that fans out to many servers then returns immediately instead of blocking on
    each SSH round trip. Re-fetches the rows inside the worker's app context (the request's
    objects would be detached), then dispatches through the same _run_action path as the
    single-server controls.

    `born` is the row the request checked access to (models.row_birth): the worker's lookup by
    id must find THAT row, not a server that took the id after a delete — the access check was
    made on the one the request saw.
    """
    _app = app

    def _run():
        try:
            with _app.app_context():
                gs = claim_row(GameServer, server_id, born)
                remote = db.session.get(RemoteServer, remote_id)
                actor = db.session.get(User, actor_id)
                if gs and remote:
                    _bulk_run_one(app, gs, remote, action, actor)
        except Exception:
            app.logger.exception("bulk action %s failed for server %s", action, server_id)

    threading.Thread(target=_run, daemon=True).start()


def _bulk_server_ids(raw_ids):
    """The bulk endpoint's selected ids as ints, dropping what isn't one."""
    ids = []
    for sid in raw_ids[:100]:   # cap the batch — bounds the SSH fan-out per request
        # _json_int, not int(): `[Infinity]` raised OverflowError past `except (TypeError,
        # ValueError)` (a 500), and 3.7 was quietly server 3. _r17c_row_id: an id past SQLite's
        # range raised OverflowError at the lookup below; it is no server, so it is dropped.
        n = _r17c_row_id(_json_int(sid))
        if n is not None:
            ids.append(n)
    return ids


def _bulk_skip(gs, sid, action):
    """The skipped-list entry for a server the bulk action leaves out, or None to queue it.

    A server the caller may not access is answered as one that does not exist: its name, or that its id is in use,
    is not theirs to learn.
    """
    if gs is None or not can_access_server(current_user, sid):
        return {"server_id": sid, "name": "#%d" % sid, "reason": "not found"}
    busy = _install_busy_reason(gs)
    if busy:
        return {"server_id": sid, "name": gs.name, "reason": busy}
    # Never run 'update' on a game that has no LinuxGSM update command (e.g. the Call of
    # Duty family) — in a mixed selection those are skipped, not failed.
    if action == "update" and not gs.supports_update:
        return {"server_id": sid, "name": gs.name, "reason": "no update support"}
    return None


def _preresolve_ban_steamid(gs, target, steamid):
    """The SteamID a ban on this server should carry: the one sent, else the console's.

    Only a Valve server without a valid id in the request asks the console; a lookup that fails
    leaves `steamid` as it was.
    """
    if game_engine(gs.game_type) == "valve" and not _sanitize_steamid(steamid):
        try:
            _rp = _resolve_from_console(gs.remote, gs.short_name, gs.game_type, target, gs.lgsm_name)
            if _rp and _rp.get("steamid"):
                steamid = _rp["steamid"]
        except Exception:
            _log.debug("moderate: steamid pre-resolve failed", exc_info=True)
    return steamid


def _ensure_bans_persist(server):
    """Make the server's config exec its ban file, logging (never raising) a failure."""
    try:
        _sm.ensure_persistent_bans(server.remote, server.short_name, server.lgsm_name)
    except Exception:
        _log.debug("ensure_persistent_bans failed for %s", row_label(server, "name"), exc_info=True)


def _moderate_here(gs, action, target, message, steamid, num):
    """Apply a kick/ban/say on this server and audit it: (ok, message)."""
    # A ban the engine drops on the next map change is not a ban. `banid ...; writeid`
    # persists the id to cfg/banned_user.cfg, but the engine only reloads that file if the
    # server config execs it — and ensure_persistent_bans is what appends that line. It ran
    # on the install path and on the two GLOBAL-ban paths, whose own docstring states the
    # rule ("this is the one place that knows a ban is about to be applied to this
    # server"), and not here. A server IMPORTED rather than installed through the panel
    # therefore never had the line, so every ban issued from the Players panel lasted until
    # the map changed. Idempotent and cheap: a grep, then an append only when absent.
    if action == "ban":
        _ensure_bans_persist(gs)
    # Audited when the console send RAISES too (_r20b_audit_on_raise): a direct-SSH host that is
    # down raises, and api_server_moderate's except answered it with no row at all.
    with _r20b_audit_on_raise("moderate_%s" % action, detail=(target or steamid or message)[:120],
                              target=gs.name, server=gs):
        ok, msg = _sm.moderate(gs.remote, gs.short_name, gs.game_type, action,
                               target=target, message=message,
                               selfname=gs.lgsm_name, steamid=steamid, num=num)
    log_action(current_user, "moderate_%s" % action, target=gs.name,
               detail=(target or steamid or message)[:120], success=ok, server=gs)
    return ok, msg


def _ban_fanout_targets(gs, origin_eng, steamid, target):
    """The OTHER servers a cross-server ban from `gs` should reach, as (id, row_birth) pairs.

    Access and engine checks are cheap (DB only), so they pick the targets up front. SteamID bans
    go to every Valve server, name bans to every Minecraft server; slot-based (idTech3) bans
    reference a live connection slot, so they can't be ported and stay on this server only.

    Each carries its row's identity: the bans run later, a few at a time, and one server's slow
    SSH is time enough for another to be deleted and its id taken by a server the access check
    here never saw.
    """
    targets = []
    for other in GameServer.query.filter_by(installed=True).all():
        if other.id == gs.id or game_engine(other.game_type) != origin_eng:
            continue
        if not can_access_server(current_user, other.id):
            continue
        if (origin_eng == "valve" and steamid) or (origin_eng == "minecraft" and target):
            targets.append((other.id, row_birth(other)))   # idTech3 slot bans don't port; skipped
    return targets


def _ban_one_other(app, origin_eng, steamid, target, item):
    """(server name, 'banned' | 'failed') — never a bare bool. `item` is (id, row_birth).

    It used to collapse every non-success to False, and the tally then counted only
    the servers it had succeeded on. Both halves of that are invisible failure:
    `except Exception: return False` swallows the ConnectionError a paramiko host
    raises, and _sm.moderate returns ok=False for a host reached over Tailscale or
    locally, because those transports return ("", "…", -1|255) instead of raising.
    A failed read is not a fact — which servers MISSED the ban is the half of this
    result an operator has to have.
    """
    oid, born = item
    with app.app_context():
        o = claim_row(GameServer, oid, born)
        if not o:
            return "#%d" % oid, "failed"
        try:
            # ...and on every server the fan-out touches, for the same reason.
            try:
                _sm.ensure_persistent_bans(o.remote, o.short_name, o.lgsm_name)
            except Exception:
                _log.debug("ensure_persistent_bans failed for %s", row_label(o, "name"),
                           exc_info=True)
            kw = {"steamid": steamid} if origin_eng == "valve" else {"target": target}
            ok2, _m = _sm.moderate(o.remote, o.short_name, o.game_type, "ban",
                                   selfname=o.lgsm_name, **kw)
            return o.short_name, ("banned" if ok2 else "failed")
        except Exception:
            _log.debug("ban fan-out failed for %s", getattr(o, "name", oid),
                       exc_info=True)
            return getattr(o, "short_name", "?"), "failed"


def _fan_out_ban(app, targets, origin_eng, steamid, target, msg):
    """Ban on every server in `targets` IN PARALLEL, audit the tally, and return the new message.

    Parallel so a many-server ban doesn't block on one SSH round trip per server.

    Tally BOTH outcomes, and mirror _log_ban_fanout (app.py): the audit row goes in
    whatever happened, with success=not missed and the missed names in `detail`, so
    /logs shows the difference between "applied everywhere" and "applied where it
    could". The row used to be gated on `applied`, so a fan-out that reached nothing
    — the second host powered off — wrote no moderate_ban_all row at all and left
    `msg` as the origin server's "Done.", while the origin's own row still asserted
    success=True. The operator believed the player was banned install-wide.
    """
    applied, missed = [], []
    _ban_other = functools.partial(_ban_one_other, app, origin_eng, steamid, target)
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(_PLAYER_POLL_WORKERS, len(targets))) as ex:
        for _nm, _outcome in ex.map(_ban_other, targets):
            (applied if _outcome == "banned" else missed).append(_nm)
    _bits = ["%d applied" % len(applied)]
    if missed:
        _bits.append("%d missed (%s)" % (len(missed), ", ".join(sorted(missed)[:6])))
    log_action(current_user, "moderate_ban_all",
               target="%d of %d server(s)" % (len(applied), len(targets)),
               detail=("%s: %s" % ((steamid or target)[:120], "; ".join(_bits)))[:200],
               success=not missed)
    if missed:
        # Counts on BOTH sides, in a form that is grammatical at 0 and at 1. The
        # old sentence named only the successes, so a partial fan-out read as a
        # complete one and the servers that missed it were never mentioned.
        return _r15e_then(msg, i18n.tr("Other servers: {applied} of {total} banned, {missed} could not "
                                       "be reached.", applied=len(applied), total=len(targets),
                                       missed=len(missed)))
    return _r15e_then(msg, i18n.tr("Also banned on {n} other server." if len(applied) == 1 else
                                   "Also banned on {n} other servers.", n=len(applied)))


def _r15e_then(msg, sentence):
    """The reply so far, then one more sentence — each translated whole, joined by a space.

    `msg` is the server's own answer (the game's words, or a catalog sentence the page would
    translate); the counts were spliced onto it in English.
    """
    return " ".join(s for s in (i18n.tr((msg or "").strip()), sentence) if s)


def _record_global_ban(steamid, target, reason, msg):
    """Put a SteamID on the managed global ban list unless it is already there: the new message."""
    _sid = _sanitize_steamid(steamid)
    if _sid and not GlobalBan.query.filter_by(steamid=_sid).first():
        db.session.add(GlobalBan(steamid=_sid, player_name=(target or "")[:80],
                                 reason=reason, created_by=current_user.username))
        db.session.commit()
        log_action(current_user, "global_ban_add", target=_sid,
                   detail=reason or "via all-servers ban")
        msg = _r15e_then(msg, i18n.tr("Added to the global ban list."))
    return msg


def _ban_on_every_server(app, gs, msg, target, steamid, reason):
    """Carry a successful scope-"all" ban from `gs` to the rest of the install: the new message.

    The fan-out reaches the servers that exist right now (see _ban_fanout_targets and
    _fan_out_ban); a superadmin's SteamID ban is also recorded on the global list.
    """
    origin_eng = game_engine(gs.game_type)
    targets = _ban_fanout_targets(gs, origin_eng, steamid, target)
    if targets:
        msg = _fan_out_ban(app, targets, origin_eng, steamid, target, msg)
    # Record a superadmin's cross-server SteamID ban on the MANAGED global list, so it
    # shows on /global-bans and re-applies to servers added later (the fan-out above only
    # hit servers that exist right now). Managing that list is superadmin-only, so gate it.
    if origin_eng == "valve" and current_user.is_superadmin:
        msg = _record_global_ban(steamid, target, reason, msg)
    return msg


def _bg_power_action(app, gs, remote, action, actor, origin=None, on_done=None):
    """Run a start/stop/restart in the background so the click returns immediately.

    The command is slow — srcds Steam/VAC init on start, a graceful shutdown wait on stop, plus
    LinuxGSM's confirm step. The dashboard/list status poll reflects the outcome. Mirrors the
    synchronous path's post-action bookkeeping (audit log, port-scan invalidation, clearing 'when
    empty' flags, and the CPU-priority nudge).
    """
    # Plain values, read here on the request's thread: the worker re-fetches the rows in its own
    # app context, because the request's ORM objects are detached by the time it runs. The name
    # and the row's identity too: the command takes up to a minute and a half, and by the time it
    # answers the server can have been deleted and its id taken by another.
    server_id, remote_id, short_name, selfname = gs.id, remote.id, gs.short_name, gs.lgsm_name
    name, born = gs.name, row_birth(gs)
    actor_id = actor.id if actor else None
    _app = app

    def _run():
        # Seeded to the failure case on purpose: every exit from the try below that isn't a
        # clean rc==0 — a raise, a vanished host row — has to reach on_done as a failure. A
        # caller that was told "starting…" and then hears nothing cannot tell a dead server
        # from a dead bot.
        ok, detail = False, "the action didn't run"
        try:
            with _app.app_context():
                remote = db.session.get(RemoteServer, remote_id)
                gs = claim_row(GameServer, server_id, born)
                actor = db.session.get(User, actor_id) if actor_id else None
                if not remote or not gs:
                    detail = "the server or its host is no longer configured"
                    return
                bound = _pck.start_port(gs)     # the port this start binds (_pck_after_power)
                with r36j_route_job(server_id, "action"), \
                        _r41r_audit_raise(f"{action}_server", name, (actor, origin), (server_id, born)):
                    out, rc = _r39a_power_unless_wiping(app, remote, (server_id, short_name, selfname, name),
                                                        action)
                if out is None:
                    detail = str(rc)        # refused: rc is the refusal (_r39a_power_unless_wiping)
                    # The request wrote no row for a power action (its outcome is audited when it
                    # finishes), so the refusal is the row: a wipe began between the click and here.
                    log_action(actor, f"{action}_server", target=name, actor=origin, success=False,
                               detail=detail[:300], server=gs)
                    return
                ok, detail = (rc == 0), terminal.strip_escapes(out or "")
                ok, detail, held = _r40_power_outcome(app, gs, (out, rc), (action, actor, origin, name))
                if held:
                    _pck_after_power(gs, remote, action, rc, bound)
                    _after_power_action(app, gs, remote, short_name, action, rc)
        except Exception:
            app.logger.exception("power action %s failed for server %s", action, server_id)
        finally:
            # finally, not the end of the try: the bookkeeping above (priority nudge, commit)
            # can raise AFTER the action itself succeeded, and the caller still needs to hear
            # that it succeeded.
            _fire_on_done(on_done, ok, detail, action, server_id)

    threading.Thread(target=_run, daemon=True).start()


@contextlib.contextmanager
def _r41r_audit_raise(action, name, who, ident):
    """Around a background action's host call: a raise is audited as its failed outcome, then re-raised.

    The click's own request wrote no outcome row (a power action's is written when it finishes, a
    long action's "_complete" row too), so a direct-SSH host that was down or refused the key left
    nothing in the audit log, while a tailscale or local host — which answers rc -1 rather than
    raising — was audited as failed (_shared._r20b_audit_raised). `who` is (user, origin): the
    worker has no request to take the viewer from. The row is filed under the server only while
    the id still holds the row the request saw (`ident` is (id, row_birth)), read after the raise,
    since the call can run for minutes and the server be deleted meanwhile.
    """
    try:
        yield
    except Exception as exc:
        from panel.routes._shared import _r20b_audit_raised
        server_id, born = ident
        try:
            db.session.rollback()
            gs = claim_row(GameServer, server_id, born)
        except SQLAlchemyError:
            gs = None
        _r20b_audit_raised(action, exc, name, who=who[0], actor=who[1], server=gs)
        raise


def _r40_power_outcome(app, gs, result, ctx):
    """A finished background start/stop/restart's (ok, detail, bookkeeping due), audited.

    `result` is (out, rc); `ctx` is (action, actor, origin, server name). The outcome is audited
    under the server only while it is still that server, and its bookkeeping (the queued flags,
    the priority nudge, _after_power_action) is due only then. The caller runs that bookkeeping
    itself, after it has this answer: the bookkeeping can raise after the action succeeded, and
    the success must still reach on_done.
    """
    out, rc = result
    action, actor, origin, name = ctx
    clean = terminal.strip_escapes(out or "")
    held = still_held(gs)
    oc = _lgp.outcome_of(out, rc, action)
    if oc is not None:
        # The button answered "issued" long before: the console says what LinuxGSM did.
        ok, detail = _lg264_said(oc, action, gs, held, (actor, origin, name), console=app)
        return ok, detail, False
    log_action(actor, f"{action}_server", target=name, success=(rc == 0),
               detail=clean[-400:], actor=origin, server=gs if held else None)
    return rc == 0, _lg265_ahl_said(app, gs, held, action, clean), held


def _r39a_power_unless_wiping(app, remote, ident, action):
    """_lg264_run_power under the caller's "action" registration: (out, rc), or (None, why) refused.

    The wipe is asked about again here, after the registration, since the request's own answer
    (_run_action) came before the thread started: a wipe that began in between saw nothing of this.
    `ident` is (server id, account, script, server name).
    """
    server_id, short_name, selfname, name = ident
    wiping = _r39a_wipe_refusal(server_id, name, action)
    if wiping:
        # The quiet window _run_action opened for it ends: nothing was stopped.
        _mon_end_offline_window(server_id)
        _console_push(app, server_id, f"[panel] {action}: {wiping}")
        return None, str(wiping)
    return _lg264_run_power(remote, (server_id, short_name, selfname), action)


def _lg264_run_power(remote, ident, action):
    """A start/stop/restart with its time for LinuxGSM's player warning: (out, rc).

    The warning countdown (warnplayerstimer) runs BEFORE the stop, so the action is given its
    minutes on top of the usual 60/90 s, and the monitor's "expected offline" window starts when
    the stop does rather than when the button was pressed.
    """
    server_id, short_name, selfname = ident
    extra = _lgp.allowance_seconds(remote, short_name, selfname, action)
    if extra:
        _mark_expected_offline(server_id, action, extra)
    timeout = (90 if action == "restart" else 60) + extra
    out, _, rc = _sm.run_as_game_user(remote, short_name, action, timeout=timeout,
                                      selfname=selfname)
    return out, rc


def _lg264_said(oc, action, gs, held, who, console=None):
    """Audit LinuxGSM's postponed or refused `action` as what it was: (None, the panel's sentence).

    Its own audit action (lgsm_postponed / lgsm_refused / lgsm_busy), never the action's success or
    failure row: LinuxGSM exits 0 for all three, and "'stop' succeeded" about a server still running with its
    players on is the report this replaces. A refused stop or a postponed restart ends the action's
    quiet window (warning minutes and all), so a crash of the server that is still up pages as usual.
    `console`: the app, for a Stop/Restart whose button answered long before — the sentence is said
    in the server's console too, as a long action's end is (_announce_action_end); only while the
    id is still that server's. A long action passes None: its own end says it.
    """
    actor, origin, name = who
    msg = _lgp.outcome_message(oc, action, monitor=bool(getattr(gs, "autostart", True)))
    postponed = oc["code"] == "lgsm_postponed"
    log_action(actor, ("lgsm_busy" if oc["code"] == "lgsm_busy"
                       else "lgsm_postponed" if postponed else "lgsm_refused"), target=name,
               success=postponed, detail="%s: %s" % (action, msg), actor=origin,
               server=gs if held else None)
    if held and action in ("stop", "restart"):
        _mon_end_offline_window(gs.id)
    if held and console is not None:
        _console_push(console, gs.id, f"[panel] {action}: {msg}")
    return None, str(msg)


_R37B_FASTDL_UNREAD = i18n.Sentence(
    "FastDL was not run: the panel could not read which LinuxGSM release this server's account "
    "runs, and on v26.5.0 a wrong answer deletes the FastDL folder. Try again; if this keeps happening, "
    "run update-lgsm first (a release older than v23.3.0 has no lgsm/modules/core_modules.sh to read).")


def _run_teed(app, remote, server_id, short_name, action, selfname, monitor=True):
    """Run a long action with its output teed to the host file the console tails: (out, err, rc).

    `monitor`: the server's Autostart (LinuxGSM's monitor cron) is on, which is what runs an
    update or backup LinuxGSM postponed.
    """
    # fastdl asks yes/no questions; which, and what each answer does, depends on the account's
    # LinuxGSM release (v26.5.0's first one deletes the directory on Y): _sm.fastdl_answers.
    answers = None
    if action == "fastdl":
        answers = _sm.fastdl_answers(remote, short_name, selfname, (selfname or "").removesuffix("server"))
        if answers is None:
            # The release could not be read, and a wrong guess there deletes the FastDL folder:
            # not run, and said so where the button told the operator to look.
            msg = _R37B_FASTDL_UNREAD
            _console_push(app, server_id, f"[panel] {action}: {msg}")
            return "", str(msg), 1
    # tee_log makes run_as_game_user write the output where _action_log_path says
    # and hand the whole of it back at the end, so the audit entry and the bot's
    # completion summary are unchanged while the console tails the file.
    logf = _action_log_path(short_name, action)
    # Plus LinuxGSM's in-game warning before it stops the server (warnplayerstimer), which an
    # update or a backup spends before any of its own work.
    timeout = _lgp.timeout_for(remote, short_name, selfname, action, 1800)
    _begin_action_tail(app, server_id, action, logf, short_name)
    rc = None
    out = ""
    try:
        out, err, rc = _sm.run_as_game_user(remote, short_name, action,
                                            timeout=timeout, selfname=selfname,
                                            answers=answers, tee_log=True)
    finally:
        # rc is None if the SSH call raised and -1 if the transport gave up
        # waiting; _end_action_tail says "stopped reporting" for both rather than
        # guessing — a 30-minute timeout does not mean the update stopped running.
        oc = _lgp.outcome_of(out, rc, action)
        _end_action_tail(app, server_id, remote, action, rc,
                         note=_lgp.outcome_message(oc, action, monitor=monitor) if oc else None)
    return out, err, rc


def _restart_after_mods_update(app, gs, remote, action, rc):
    """Updated mods only load after a restart — apply it when empty, else flag pending."""
    if action == "mods-update" and rc == 0 and gs:
        try:
            _apply_mod_restart(gs, remote)
        except Exception:
            app.logger.warning("post mods-update restart of %s failed",
                               row_label(gs, "name"), exc_info=True)


def _db_dump_before(app, server_id, remote, short_name, action):
    """Before LinuxGSM's own `backup` (the Backup action, a chat bot's /backup): the databases first.

    The server's databases are dumped into its files in one call, so the archive carries them, as
    on the panel's backup paths (_shared._marked_backup). A dump that fails or is refused is said in
    the console; it never stops the backup.
    """
    if action != "backup":
        return
    from panel.routes import databases as _dbr
    note = _dbr.dump_for_backup(server_id, remote, short_name)
    if note:
        _console_push(app, server_id, f"[panel] {action}: {note}")


def _bg_refusal(server_id, name, action, free):
    """Why a long action is not run after all, or None to go ahead.

    A wipe or restore of the server (_r39a_wipe_refusal), or for a Backup another backup of it (`free`
    False: button_backup_claim).
    """
    return _r39a_wipe_refusal(server_id, name, action) or (None if free else BUTTON_BACKUP_BUSY)


def _bg_action(app, gs, remote, action, on_done=None):
    """Run a long LinuxGSM command in the background (green thread).

    The command's output is TEED THROUGH a file on the host so the console poller can tail it
    while the action runs — see _action_log_path. The panel promises "watch the live console
    for progress" when it accepts one of these, and for a long time that promise was empty:
    the output was captured over SSH into a variable and only ever surfaced in the audit log
    after the fact, so an update that spent ten minutes downloading left the console it told
    you to watch completely silent.

    The server is looked up again when the command ends — up to half an hour later — by the
    identity the request saw (models.row_birth). By id alone, a server deleted meanwhile answered
    with the one that took its id: the outcome was audited under it, and a mods-update's restart
    was applied to it.
    """
    # Plain values, read here on the request's thread (see _bg_power_action).
    server_id, remote_id, short_name, selfname = gs.id, remote.id, gs.short_name, gs.lgsm_name
    born, autostart, name = row_birth(gs), bool(getattr(gs, "autostart", True)), gs.name
    _app = app
    # An update's hold (_shared.update_claim, taken by _run_action), let go ONCE: as soon as LinuxGSM's command
    # ends, before its outcome is recorded (a caller that reads the outcome may update again at once), and on any
    # other way out. A second release could free a hold another update took meanwhile.
    held = [action in UPDATE_ACTIONS]

    def _let_go():
        if held and held.pop():
            update_release(server_id)

    def _run():
        ok, detail = False, "the action didn't run"
        try:
            with _app.app_context():
                remote = db.session.get(RemoteServer, remote_id)
                if not remote:
                    detail = "its host is no longer configured"
                    return
                with r36j_route_job(server_id, "action"), button_backup_claim(server_id, action) as free:
                    # Asked again under the registration (see _r39a_power_unless_wiping).
                    wiping = _bg_refusal(server_id, name, action, free)
                    if wiping:
                        _console_push(_app, server_id, f"[panel] {action}: {wiping}")
                        detail = str(wiping)
                        # The request audited "started"; this is how it ended: not run.
                        log_action(None, f"{action}_complete", target=name, success=False,
                                   detail=detail[:300], server=claim_row(GameServer, server_id, born))
                        return
                    _db_dump_before(_app, server_id, remote, short_name, action)
                    t0 = time.time()
                    with _r41r_audit_raise(f"{action}_complete", name, (None, None), (server_id, born)):
                        out, err, rc = _run_teed(_app, remote, server_id, short_name, action, selfname,
                                                 monitor=autostart)
                _let_go()
                ok, detail = (rc == 0), terminal.strip_escapes(out or err or "")
                gs = claim_row(GameServer, server_id, born)
                oc = _lgp.outcome_of(out, rc, action)
                built = _gu.after_run(server_id, action, out, rc, oc is None, time.time() - t0)   # the Updates row
                if oc is not None:
                    # Postponed (update, backup) or refused (workshop-update, validate): said as
                    # that, and nothing was changed on the host, so nothing below applies.
                    ok, detail = _lg264_said(oc, action, gs, gs is not None,
                                             (None, None, gs.name if gs else short_name))
                    return
                # The build an update installed leads the row (the Updates page's History says it).
                log_action(None, f"{action}_complete", target=gs.name if gs else short_name,
                           success=(rc == 0), detail=_gu.complete_detail(built, detail), server=gs)
                # An update/validate/fastdl can restart the server (port cycles) — drop the
                # cached port scan so the dashboard shows the real state on its next poll.
                _sm._invalidate_port_scan(remote_id)
                # ...and an update is the one thing that moves the installed build, so the
                # version the detail page shows must not stay on its pre-update value for the
                # rest of the TTL. Dropped whatever the exit code: a half-finished update has
                # still changed the files on disk.
                _sm.invalidate_game_version(remote_id, short_name)
                _restart_after_mods_update(app, gs, remote, action, rc)
        except Exception:
            app.logger.exception("background action failed")
        finally:
            _let_go()
            _fire_on_done(on_done, ok, detail, action, server_id)

    threading.Thread(target=_run, daemon=True).start()


def register(app):
    """Register the server detail page, its per-server actions and the moderation routes."""
    _register_detail_page(app)
    _register_actions(app)
    _register_bulk_action(app)
    _register_players(app)
    _register_moderation(app)
    _register_custom_commands(app)
    _register_when_empty(app)
    _register_schedules(app)
    _register_commands(app)
    _cmpa_register_logs(app)
    # A Minecraft server's operators, whitelist and bans (app.py is at its size limit).
    from panel.routes import mc_lists as _mcl_routes
    _mcl_routes.register(app)
    # A PaperMC server's plugins from Modrinth (app.py is at its size limit).
    from panel.routes import modrinth_plugins as _mdr_routes
    _mdr_routes.register(app)
    # A server's Steam Workshop list: items, a collection, or Project Zomboid's ini (app.py is at its size limit).
    from panel.routes import workshop as _wsc_routes
    _wsc_routes.register(app)
    # A Call of Duty server's mod folder, and which Mods card a game gets (app.py is at its size limit).
    from panel.routes import cod_mods as _codm_routes
    _codm_routes.register(app)
    # The Mods tab's cards for Arma 3 / DayZ folders, Factorio and Minecraft packs (app.py is at its size limit).
    from panel.routes import game_mods as _gm_routes
    _gm_routes.register(app)
    # Published on `app` because the module-level Telegram and Discord command bots drive a
    # start/stop/restart through this exact function, rather than a copy of its logic. It used to
    # be assigned at the end of register_routes(); now the module that owns it does the publishing,
    # so the export cannot outlive the definition moving.
    app._run_action = functools.partial(_run_action, app)


def _register_detail_page(app):
    """The server detail page itself."""
    @app.route("/server/<int:server_id>")
    @login_required
    @server_access_required
    def server_detail(server_id):
        gs = get_game(server_id)
        if not gs.installed:
            # A server that never finished installing has no console to show either way — but say
            # which of the two it is. "Still installing" for an install that FAILED sends the
            # operator away to wait for something that is not going to happen, and the Game Servers
            # page offers this link on a failed row.
            if gs.status == "failed":
                # Only send them there if they can actually get in. Files & Config bounces a user
                # with neither VIEW_FILES nor MANAGE_SERVERS on a failed install straight back here, and here is a route that bounces them
                # there — two redirects that each look reasonable alone and together are an
                # infinite loop the browser ends with ERR_TOO_MANY_REDIRECTS. Reproduced with a
                # VIEW_CONSOLE-only user on a failed row: twelve hops and still going.
                _fa = files_access(current_user)
                if _fa["view"] or _fa["manage"]:
                    flash("That install failed, so there's no console yet — its LinuxGSM config is "
                          "on the Files & Config page if the failure asked you to change a "
                          "setting.", "warning")
                    return redirect(url_for("server_files", server_id=gs.id))
                flash("That install failed, so there's no console yet. Ask an administrator to "
                      "retry or remove it.", "warning")
                return redirect(url_for("index"))
            flash("That server is still installing — its console isn't available until it's done.", "info")
            # `index`, not `manage_servers`: that route is @permission_required(MANAGE_SERVERS,
            # INSTALL_SERVER) and its whole body is `return redirect(url_for("index"))` anyway. A
            # VIEW_CONSOLE-only member sent there failed the gate on a page they never asked for,
            # so the hop added a red "You do not have permission to do that." beside the blue
            # notice above — a false statement about their own rights, on the way to the same
            # destination. Same rule as the failed-install branch just above: pick a target the
            # viewer can actually enter.
            return redirect(url_for("index"))
        remote = gs.remote

        # Render fast: no SSH on the render path. Live status, console output and
        # per-game metrics all stream in asynchronously (websocket + /stats + /console
        # polling), so the page appears instantly instead of waiting on the remote.
        console_lines = []

        # Available actions based on permissions
        user_perms = get_user_permissions(current_user)
        is_sa = current_user.is_superadmin

        def _can(perm):
            return is_sa or perm in user_perms

        # The control bar (start/stop/restart/update + maintenance), built once and shared with
        # Files & Config so the two pages cannot drift apart again.
        actions, maintenance, all_commands, _ = _server_action_buttons(app, gs)

        can_send_command = _can(SEND_COMMAND)
        can_autostart = _can(RESTART_SERVER)
        fpm = files_access(current_user, user_perms)

        # Public address players connect to. For the LOCAL panel host, remote.host is
        # 127.0.0.1 (loopback SSH), so resolve/cache the real public IP instead. Do it in the
        # background: show remote.host now, fill in the public IP next load — never block the
        # render on an SSH that hangs for the whole connect timeout on an unreachable remote.
        if not remote.public_ip:
            _maybe_resolve_public_ip(app, remote.id)
        public_host = remote.public_ip or ("" if remote.is_local else remote.host)

        # Granular moderation flags (kick / ban / announce can be granted independently now).
        can_kick = can_moderate_action(current_user, "kick")
        can_ban = can_moderate_action(current_user, "ban")
        can_say = can_moderate_action(current_user, "say")
        can_moderate = can_kick or can_ban or can_say
        # Custom commands this user may run on THIS server (respects group assignment + scope).
        custom_commands = allowed_custom_commands(current_user, gs)
        return render_template("server_detail.html", server=gs, remote=remote,
                               console_lines=console_lines, actions=actions,
                               maintenance=maintenance, all_commands=all_commands,
                               can_send_command=can_send_command, can_moderate=can_moderate,
                               can_kick=can_kick, can_ban=can_ban, can_say=can_say,
                               custom_commands=custom_commands,
                               can_autostart=can_autostart, public_host=public_host,
                               # Which clock this host's cron entries fire on. "" when it could
                               # not be read, which the page says rather than assuming UTC.
                               host_timezone=_host_timezone_cached(remote, app),
                               # The console log lives under the game user's home, so the file
                               # browser's download route already serves it — no second endpoint.
                               # It needs VIEW_FILES though, where the console itself only
                               # needs VIEW_CONSOLE, so the button is hidden for anyone who would
                               # just be bounced by it.
                               console_log_rel="log/console/%s-console.log" % gs.lgsm_name,
                               can_download_log=fpm["view"],
                               # Saving in the Workshop and Plugins cards, and turning LinuxGSM's
                               # log stamping off, write the server's files: EDIT_FILES.
                               can_edit_files=fpm["edit"],
                               # Files & Config opens for any of the permissions its tabs need.
                               can_open_files=fpm["page"],
                               quick_commands=_cmpa_quick_commands(gs),
                               hist_scope=_r37g_hist_scope(gs),
                               cron_restart_pending=_cron_restart_pending.get(gs.id, False))


def _register_actions(app):
    """The LinuxGSM action endpoints for one server, from the page's form or as JSON."""
    @app.route("/server/<int:server_id>/action", methods=["POST"])
    @login_required
    @server_access_required
    def server_action(server_id):
        gs = get_game(server_id)
        action = request.form.get("action", "")
        if action not in RUNNABLE_ACTIONS:
            flash(i18n.tr("Unknown or unsupported action: {action}", action=action), "danger")
            return redirect(url_for("server_detail", server_id=server_id))
        if not current_user.is_superadmin and not has_permission(current_user, _perm_for_action(action)):
            flash(i18n.tr("You don't have permission to run '{action}'.", action=action), "danger")
            return redirect(url_for("server_detail", server_id=server_id))
        try:
            ok, msg = _run_action(app, gs, gs.remote, action, current_user)
            msg = _dtl_flash_text(action, msg)
            flash(_r15e_said(msg), "info" if (action in LONG_ACTIONS or action in READONLY_ACTIONS) else ("success" if ok else "warning"))
        except Exception as e:
            # Rolled back first, as _r20b_audit_raised does: a raise from a commit leaves the
            # session refusing every write, and the failure row below would raise in its turn.
            db.session.rollback()
            # Unless the host call's own wrapper already wrote the row (a short action's SSH that
            # raised, _run_sync_action): one attempt, one row. _r25b_audit: a second write that
            # raised the same way turned the reply into a 500.
            if not _r21b_audited(e):
                _r25b_audit(current_user, f"{action}_server", target=gs.name, detail=str(e), success=False,
                            server=gs)
            # The exception text is in the audit log above, not in the flash: echoing str(e) to the
            # browser is how internals leak into the UI (py/stack-trace-exposure), and this
            # codebase's rule is never to do it.
            flash(*_r25b_action_failed_flash(e))
        return redirect(url_for("server_detail", server_id=server_id))

    @app.route("/api/server/<int:server_id>/action", methods=["POST"])
    @login_required
    @server_access_required
    def api_server_action(server_id):
        """JSON action endpoint for inline controls (dashboard/lists) — no reload."""
        gs = get_game(server_id)
        data = _json_body()
        action = _json_str(data, "action")
        if action not in RUNNABLE_ACTIONS:
            return jsonify({"success": False,
                            "message": i18n.tr("Unsupported action: {action}", action=action)}), 400
        if not current_user.is_superadmin and not has_permission(current_user, _perm_for_action(action)):
            return jsonify({"success": False, "message": "Permission denied"}), 403
        force = _r13b_json_flag(data, "force", False)
        try:
            return jsonify(_pck_reply(app, gs, action, force))
        except SQLAlchemyError as e:
            # The form route's answer (server_action): a commit that raised — an audit row, a
            # status — is not the action failing, and a long one is already running. This answered
            # 500 "request failed" from the dashboard, the detail page and the palette.
            db.session.rollback()
            # `action` is one of RUNNABLE_ACTIONS by now, but it came from the request: CR/LF are
            # replaced explicitly, as _shared.py does (CodeQL accepts no %r as a sanitiser).
            _log.warning("server action %s: a database write failed",
                         action.replace("\r", "\\r").replace("\n", "\\n"), exc_info=True)
            if not _r21b_audited(e):
                _r25b_audit(current_user, f"{action}_server", target=gs.name, detail=str(e), success=False,
                            server=gs)
            return jsonify({"success": False, "code": "action_unsure", "message": i18n.tr(_R25B_ACTION_UNSURE)})
        except Exception:
            return jsonify({"success": False, "message": _log_and_generic("request failed")}), 500


def _pck_reply(app, gs, action, force):
    """api_server_action's reply body: _run_action with the port check, and a port refusal flagged."""
    ok, msg = _run_action(app, gs, gs.remote, action, current_user, port_gate="force" if force else "check")
    body = {"success": ok, "message": _r15e_said(msg)}
    if isinstance(msg, _pck.PortBusy):
        body["port_in_use"] = True   # the page offers "Start anyway" (force) for this one
    if isinstance(msg, _lgu.LgsmUpdated):
        body["lgsm"] = msg.lgsm      # the page's LinuxGSM line, and what's new in the releases it moved
    return body


def _register_bulk_action(app):
    """One action across several selected servers at once."""
    @app.route("/api/servers/bulk-action", methods=["POST"])
    @login_required
    def api_bulk_action():
        """Run one action (start/stop/restart/update/…) across several servers at once.

        Checks the caller's permission for the action once, then their access to EACH
        selected server, and dispatches each in the background so the request returns
        immediately — the dashboard's status poll reflects the outcome. Returns a
        per-server queued/skipped list. The fan-out is capped so one request can't spawn
        an unbounded number of SSH operations.
        """
        data = _json_body()
        action = _json_str(data, "action")
        raw_ids = data.get("server_ids")
        if action not in RUNNABLE_ACTIONS:
            return jsonify({"success": False,
                            "message": i18n.tr("Unsupported action: {action}", action=action)}), 400
        if not isinstance(raw_ids, list) or not raw_ids:
            return jsonify({"success": False, "message": "No servers selected"}), 400
        if not current_user.is_superadmin and not has_permission(current_user, _perm_for_action(action)):
            return jsonify({"success": False, "message": "Permission denied"}), 403

        queued, skipped = [], []
        for sid in _bulk_server_ids(raw_ids):
            gs = db.session.get(GameServer, sid)
            skip = _bulk_skip(gs, sid, action)
            if skip:
                skipped.append(skip)
                continue
            _bg_bulk_action(app, gs.id, gs.remote_id, action, current_user.id, row_birth(gs))
            queued.append({"server_id": sid, "name": gs.name})

        if queued:
            log_action(current_user, "bulk_%s" % action, target="%d server(s)" % len(queued),
                       detail="ids=%s" % ",".join(str(q["server_id"]) for q in queued))
        return jsonify({"success": bool(queued), "action": action,
                        "queued": queued, "skipped": skipped})


def _register_players(app):
    """The Players panel: the player count and list, and the gamedig query-type override."""
    @app.route("/api/server/<int:server_id>/players")
    @login_required
    @server_access_required
    def api_server_players(server_id):
        """Current player count for a server (or null if not queryable).

        Used to warn before a restart that would disconnect players.
        """
        gs = get_game(server_id)
        try:
            pc = sm_player_count(gs.remote, gs.short_name, gs.game_type, gs.port, gs.query_type)
        except Exception:
            pc = None
        return jsonify({"players": pc})

    @app.route("/api/server/<int:server_id>/playerlist")
    @login_required
    @server_access_required
    def api_server_playerlist(server_id):
        """Live list of connected players, and which moderation actions this game supports.

        Names plus score/time where the game reports them, for the Players panel. The automatic
        poll asks gamedig only (never the game console); the panel sends `?console=1` only when you
        click the refresh button, so a single `status` is issued on your explicit request, not on a
        timer.
        """
        gs = get_game(server_id)
        # The console opt-in needs VIEW_CONSOLE, like /api/console does. gamedig touches nothing on
        # the host, but allow_console falls through to console_player_list, which TYPES `status`
        # into the game's tmux pane and reads the pane back — so an account that could merely SEE a
        # server could run a console command on it and collect every player's SteamID, on a GET
        # that CSRF does not cover. The read-only half stays open to anyone with access: it is the
        # console half that reaches the host.
        allow_console = (request.args.get("console") == "1"
                         and (current_user.is_superadmin
                              or has_permission(current_user, VIEW_CONSOLE)))
        # The timed poll (no ?console=1) may share a list read seconds ago by another viewer; the
        # refresh button and the re-read after a kick ask for a fresh one.
        try:
            players = player_list(gs.remote, gs.short_name, gs.game_type, gs.port, gs.query_type,
                                  selfname=gs.lgsm_name, allow_console=allow_console,
                                  shared=request.args.get("console") != "1")
        except Exception:
            players = None
        # None => couldn't read over the network (and console wasn't run). Tell the UI so it shows a
        # "set a GSLT / load once from console" hint instead of a misleading "no players connected".
        unknown = players is None
        return jsonify({"players": players or [], "unknown": unknown,
                        "console_capable": bool(game_engine(gs.game_type)),
                        "caps": moderation_caps(gs.game_type),
                        "queryable": is_player_queryable(gs.game_type, gs.query_type),
                        "engine": game_engine(gs.game_type),
                        "query_type": gs.query_type or "",
                        "default_query": GAMEDIG_TYPE_MAP.get(gs.game_type, "")})

    @app.route("/api/server/<int:server_id>/query-type", methods=["POST"])
    @login_required
    @server_access_required
    def api_server_query_type(server_id):
        """Override (or clear) the gamedig query type for a server.

        So games the built-in map gets wrong or doesn't cover (e.g. cod) can still be queried.
        Validated to a gamedig-safe charset.

        Requires MODERATE_SERVER, SEND_COMMAND or MANAGE_SERVERS. Deliberately NOT the granular
        moderation permissions (kick_player / say_server): this writes server configuration, so it
        is not routed through can_moderate_action, which grants on any single moderation right.
        """
        gs = get_game(server_id)
        if not (current_user.is_superadmin or has_permission(current_user, MODERATE_SERVER)
                or has_permission(current_user, SEND_COMMAND)
                or has_permission(current_user, MANAGE_SERVERS)):
            return jsonify({"success": False, "message": "Permission denied"}), 403
        raw = _json_str(_json_body(), "query_type").lower()
        if raw and not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,39}", raw):
            return jsonify({"success": False, "message": "Invalid query type — use letters, "
                            "numbers, - or _ (see the gamedig games list)."}), 400
        gs.query_type = raw or None
        db.session.commit()
        log_action(current_user, "set_query_type", target=gs.name, detail=raw or "(default)",
                   server=gs)
        _r16b_retype_restart_check(gs)
        return jsonify({"success": True, "query_type": gs.query_type or "",
                        "queryable": is_player_queryable(gs.game_type, gs.query_type)})


def _r16b_retype_restart_check(gs):
    """Re-type the server's restart-when-empty check after its query-type override changed.

    The hourly line names the gamedig type it queries, or is the unconditional `if true` when there
    is none, and the daily heal only runs once a day: until then the line kept the old type, and a
    game queryable only through the new override was still restarted at the daily time whoever was
    playing. The in-place upgrade rewrites a recognised check to what set_daily_restart writes now.
    It rewrites the crontab, so it asks what every cron write asks, silently, as _cron_listing does,
    and skips while a restore has the crontab set aside (a line written then is lost when it is put
    back). Best-effort: the override is stored either way, and the daily pass rewrites the line.
    """
    if not gs.daily_restart or grs_restore_running(gs.id):
        return
    try:
        if game_account_write_refusal(gs.remote, gs.short_name) is None:
            _sm.upgrade_managed_cron_tracking(gs.remote, gs.short_name, gs.lgsm_name,
                                              game_type=gs.game_type, port=gs.port,
                                              query_type=gs.query_type)
    except Exception:  # noqa: BLE001 - best-effort, see above
        _log.debug("restart check re-type skipped", exc_info=True)


def _register_moderation(app):
    """Kick, ban and announce from the Players panel, with the cross-server ban fan-out."""
    @app.route("/api/server/<int:server_id>/moderate", methods=["POST"])
    @login_required
    @server_access_required
    def api_server_moderate(server_id):
        """Kick/ban a player or announce a message via the game console.

        Requires the moderate permission (or full console access / superadmin — those can already
        do it by hand). The player name is sanitized in ssh_manager.moderate() so a hostile name
        can't inject.
        """
        gs = get_game(server_id)
        data = _json_body()
        action = _json_str(data, "action")
        if action not in ("kick", "ban", "say"):
            return jsonify({"success": False, "message": "Unknown action"}), 400
        # Per-action permission: a mod may hold only kick, only ban, etc. (SEND_COMMAND / the
        # umbrella MODERATE_SERVER / superadmin still grant all three).
        if not can_moderate_action(current_user, action):
            return jsonify({"success": False, "message": "Permission denied"}), 403
        # Every one of these through _json_str, like `action` above and `reason` below. They were
        # read raw off the body, and _json_body guarantees only that the BODY is a dict — it says
        # nothing about the VALUES. `{"scope": 1}` has no .strip(), and that line sat ABOVE the
        # try:, so nothing in the handler caught it: a malformed field came back as a JSON 500
        # "Internal server error" with a traceback in the panel log, reading as a panel fault. The
        # slices below ((target or steamid or message)[:120] at the audit row, (target or "")[:80]
        # on the GlobalBan) are the same shape — `TypeError: unhashable type: 'slice'` for a dict
        # value — caught, but still a 500 for a request that deserves a 400.
        target = _json_str(data, "target")
        steamid = _json_str(data, "steamid")
        num = _json_str(data, "num")
        scope = _json_str(data, "scope") or "this"
        message = _json_str(data, "message")
        reason = _json_str(data, "reason")[:200]
        # A Valve ban needs the SteamID up front — to also fan it out and record a global ban. The
        # on-screen list may be gamedig-sourced (no id), so resolve it from the console once here;
        # otherwise the cross-server fan-out below (guarded on `steamid`) would be silently skipped.
        if action == "ban":
            steamid = _preresolve_ban_steamid(gs, target, steamid)
        try:
            ok, said = _moderate_here(gs, action, target, message, steamid, num)
            # In the viewer's language: moderate()'s answers are catalog sentences. The fan-out's
            # _r15e_then looks it up again, which leaves a translated sentence as it is.
            msg = i18n.tr(said)
            # Cross-server ban: on a successful ban with scope "all", apply the SAME ban to every
            # OTHER server the user can moderate that acts on this player's identifier — see
            # _ban_on_every_server.
            if ok and action == "ban" and scope == "all":
                msg = _ban_on_every_server(app, gs, msg, target, steamid, reason)
            return jsonify({"success": ok, "message": msg})
        except Exception:
            return jsonify({"success": False, "message": _log_and_generic("moderation failed")}), 500


_PATTERN_TOO_SLOW = ("That value took too long to check against this command's pattern, so nothing was run. "
                     "Ask a superadmin to simplify the pattern.")


def _r18a_custom_line(cmd):
    """(the console line custom command `cmd` runs, None), or (None, why) when it is refused.

    The posted {} value is validated against the command's pattern before substitution, and the
    finished line must hold no control character. Apart from the route so it stays within the
    complexity the code-quality gate allows.
    """
    final = cmd.command_template or ""
    if cmd.has_argument:
        value = _json_str(_json_body(), "value")
        # COMPILE first, MATCH second. These used to be one try block: `raise ValueError` for a
        # value that did not match was caught by the same `except (re.error, ValueError)` as a
        # broken stored pattern, so every rejected value fell through to the lenient default and
        # a command restricted to `^(easy|normal|hard)$` accepted `9999` and `rm-rf`. The
        # shell-injection half of the guard still held (the default charset has no
        # metacharacters); the AUTHORIZATION half — "this mod may change the map, but only to
        # these three" — did nothing at all. Driven through the real route to confirm it.
        pattern = cmd.effective_pattern()
        try:
            re.compile(pattern)
        except re.error:
            # A bad STORED pattern must not become a bypass — fall back to the safe default.
            pattern = CUSTOM_ARG_DEFAULT_PATTERN
        # The default runs in linear time. A pattern somebody wrote may not, and the match never yields, so
        # it runs where it can be stopped (panel/core/pattern_match.py).
        matched = (re.fullmatch(pattern, value) is not None if pattern == CUSTOM_ARG_DEFAULT_PATTERN
                   else pattern_match.fullmatch(pattern, value))
        if matched is None:
            return None, i18n.tr(_PATTERN_TOO_SLOW)
        if not matched:
            return None, (i18n.tr("Invalid value for {label}.", label=cmd.argument_label)
                          if cmd.argument_label else i18n.tr("Invalid value for argument."))
        final = final.replace(CUSTOM_ARG_PLACEHOLDER, value)
    # Refused before the send, as the two console senders do: a permissive stored pattern
    # (`.+`) lets U+0003 through, and send_console_command's own refusal (rc 1) read here as a
    # 502 "could not run that on the host", with the reason in English, and a failed run audited.
    if console_has_control(final):
        return None, i18n.tr(CONSOLE_CONTROL_MSG)
    return final, None


def _register_custom_commands(app):
    """Running a superadmin-defined custom command on one server."""
    @app.route("/api/server/<int:server_id>/custom-command/<int:cmd_id>", methods=["POST"])
    @login_required
    @server_access_required
    def api_server_custom_command(server_id, cmd_id):
        """Run a superadmin-defined custom command on this server.

        The command TEMPLATE is trusted (authored by a superadmin); the only user input is the
        optional {} value, which is validated against the command's pattern before substitution so
        it can't inject extra console commands.
        """
        gs = get_game(server_id)
        cmd = db.session.get(CustomCommand, cmd_id)
        if not cmd or not can_run_custom_command(current_user, cmd, gs):
            return jsonify({"success": False, "message": "Permission denied"}), 403
        final, refused = _r18a_custom_line(cmd)
        if refused:
            return jsonify({"success": False, "message": refused}), 400
        # The audit rows keep the sent line masked (console_secrets.mask_command), as the command
        # form's do: a template such as `rcon_password {}` puts the typed value in it.
        audit_detail = ("%s: %s" % (cmd.name, _csec.mask_command(gs.id, final)))[:200]
        try:
            # Audited when the send RAISES too, as the command form is (_r20b_audit_on_raise).
            with _r20b_audit_on_raise("custom_command", detail=audit_detail, target=gs.name, server=gs):
                _, err, rc = send_console_command(gs.remote, gs.short_name, final,
                                                  timeout=10, selfname=gs.lgsm_name)
            # _r25b_audit: the command has run by now, so a row whose commit raises is not the send
            # failing (it answered 500 "custom command failed" for a command the game already had).
            audited = _r25b_audit(current_user, "custom_command", target=gs.name,
                                  detail=audit_detail, success=(rc == 0), server=gs)
            note = {} if audited else {"audit_unwritten": True}
            if rc != 0:
                # 200, not 502: Cloudflare (Tunnel, docs/https.md) swaps an origin 502 for its own
                # page, so the reason never reached the toast. The page reads `success`.
                # The audit note too: the toast shows only `message`, and on this path it said only
                # why the send failed, so a send /logs has no row for read as audited.
                fail = _console_send_failure(rc, err)
                return jsonify(dict(note, success=False, message=fail if audited else i18n.tr(
                    i18n.Sentences(fail, _R25B_AUDIT_UNWRITTEN))))
            ran = i18n.Sentence("Ran '{name}'.", name=cmd.name)
            return jsonify(dict(note, success=True, message=i18n.tr(
                ran if audited else i18n.Sentences(ran, _R25B_AUDIT_UNWRITTEN))))
        except Exception:
            return jsonify({"success": False, "message": _log_and_generic("custom command failed")}), 500


def _register_when_empty(app):
    """Queueing a restart or a stop for once the server is empty."""
    @app.route("/api/server/<int:server_id>/restart-when-empty", methods=["POST"])
    @login_required
    @server_access_required
    def api_server_restart_when_empty(server_id):
        """Queue a restart for once the server is empty (players leave), instead of kicking them now.

        Reuses restart_pending — the hourly ticker restarts it as soon as it's empty.
        """
        gs = get_game(server_id)
        if not current_user.is_superadmin and not has_permission(current_user, _perm_for_action("restart")):
            return jsonify({"success": False, "message": "Permission denied"}), 403
        gs.restart_pending = True
        gs.stop_pending = False   # restart supersedes a queued stop
        gs.pending_by = current_user.id     # asked again when it runs (services/queued_work)
        db.session.commit()
        log_action(current_user, "restart_when_empty", target=gs.name, success=True, server=gs)
        return jsonify({"success": True,
                        "message": i18n.tr("Queued — {name} will restart automatically once it's empty.",
                                           name=gs.name)})

    @app.route("/api/server/<int:server_id>/stop-when-empty", methods=["POST"])
    @login_required
    @server_access_required
    def api_server_stop_when_empty(server_id):
        """Queue a stop for once the server is empty, instead of kicking players now.

        The hourly ticker stops it as soon as it's empty.
        """
        gs = get_game(server_id)
        if not current_user.is_superadmin and not has_permission(current_user, _perm_for_action("stop")):
            return jsonify({"success": False, "message": "Permission denied"}), 403
        gs.stop_pending = True
        gs.restart_pending = False   # stop supersedes a queued restart
        gs.pending_by = current_user.id     # asked again when it runs (services/queued_work)
        db.session.commit()
        log_action(current_user, "stop_when_empty", target=gs.name, success=True, server=gs)
        return jsonify({"success": True,
                        "message": i18n.tr("Queued — {name} will stop automatically once it's empty.",
                                           name=gs.name)})


def _r12c_not_a_flag(value, name):
    """The 400 for a switch that was not a JSON boolean (_r12c_json_flag gave None), else None."""
    if value is None:
        return jsonify({"success": False, "message": i18n.tr("{key} must be true or false.", key=name)}), 400
    return None


def _autostart_restore_gate(gs):
    """A 409 while the server is being restored (its crontab is set aside for the switch-over), else None."""
    if grs_restore_running(gs.id):
        return jsonify({"success": False, "message": i18n.tr(i18n.Sentence(
            "'{name}' is being restored from a backup. Try again once it has finished.", name=gs.name))}), 409
    return None


def _daily_restart_refusal(gs):
    """The daily-restart switch's refusal: no permission (403), or a restore running (409, as Autostart's).

    A restore sets the account's crontab aside and puts it back, so a line written meanwhile is lost.
    rbac_test's route audit counts this helper as the view's permission gate (_GATE_TOKENS).
    """
    if not current_user.is_superadmin and not has_permission(current_user, RESTART_SERVER):
        return jsonify({"success": False, "message": "Permission denied"}), 403
    return _autostart_restore_gate(gs)


def _autostart_reboot_gate(gs, enabled):
    """The Autostart switch while its host is being rebooted: a 409 to return, or None to go on.

    The reboot plan read this server's Autostart line to decide who brings it back, so the switch
    waits while the plan is being made and run; after the reboot is sent, the operator's change
    wins and the server leaves the plan (host_reboot.exclude_row).
    """
    from panel.services import host_reboot as _hr
    if _hr.reboot_busy(gs.remote_id):
        return jsonify({"success": False,
                        "message": i18n.tr(_hr.busy_message(gs.remote.display_name))}), 409
    if gs.reboot_restore:
        _hr.exclude_row(gs, current_user, "Autostart %s" % ("on" if enabled else "off"))
    return None


def _r14b_daily_host_time(body, gs, viewer_tz, host_tz):
    """The daily restart's (hour, minute) on the host's clock for this request; None for a bad time.

    No time given (the plain on/off toggle) keeps whatever is already set, so flicking the switch
    off and on again cannot silently move the schedule to a default. A time that is given must BE
    one: "5pm" or "17:60" parsed to the 05:00 default and moved the schedule there, answering
    success.
    """
    if body.get("time") in (None, ""):
        return clock.parse_hhmm(gs.daily_restart_at)
    want = clock.parse_hhmm(body.get("time"), default=None)
    if want is None:
        return None
    # Entered in the viewer's zone -> stored in the host's. With either zone unknown this is a
    # no-op, which leaves the time where the operator put it rather than shifting it by a guess.
    return clock.convert_wall_time(want[0], want[1], viewer_tz, host_tz)


def _register_schedules(app):
    """Autostart, the daily restart schedule and the one-shot 'tell me when it's empty' flag."""
    @app.route("/api/server/<int:server_id>/autostart", methods=["POST"])
    @login_required
    @server_access_required
    def api_server_autostart(server_id):
        """Toggle autostart.

        This manages the game user's LinuxGSM `monitor` cron (which keeps the server in its
        intended state across crashes/reboots) — it does not start or stop the server here and now.
        """
        gs = get_game(server_id)
        if not current_user.is_superadmin and not has_permission(current_user, RESTART_SERVER):
            return jsonify({"success": False, "message": "Permission denied"}), 403
        data = _json_body()
        # A JSON boolean or a 400: bool("false") is True, so a request to turn autostart off
        # turned it ON (and installed the monitor cron). A restore's 409 still comes first.
        enabled = _r12c_json_flag(data, "enabled", None)
        refused = (_autostart_restore_gate(gs) or _r12c_not_a_flag(enabled, "enabled")
                   or _autostart_reboot_gate(gs, enabled))
        if refused is not None:
            return refused
        try:
            # Every attempt audited, as the cron card's writes are (_write_refused names these two
            # as the same host crontab writes): a refused write and a raise left no row at all.
            with _r20b_audit_on_raise("set_autostart", detail=str(enabled), target=gs.name, server=gs):
                ok, detail = set_autostart(gs.remote, gs.short_name, enabled, gs.lgsm_name)
            if ok:
                # The crontab HAS changed: audited first, so a commit of the column that raises
                # (a locked database) cannot leave that change with no row, as the cron card's
                # writes are. The next cron listing syncs the column from the crontab anyway.
                log_action(current_user, "set_autostart", target=gs.name, detail=str(enabled),
                           server=gs)
                gs.autostart = enabled
                db.session.commit()
                return jsonify({"success": True, "enabled": enabled})
            log_action(current_user, "set_autostart", target=gs.name, success=False,
                       detail=("%s - %s" % (enabled, detail or ""))[:300], server=gs)
            return jsonify({"success": False,
                            "message": i18n.tr(detail) if detail else "Failed to update crontab"}), 502
        except Exception:
            return jsonify({"success": False, "message": _log_and_generic("request failed")}), 500

    @app.route("/api/server/<int:server_id>/daily-restart", methods=["POST"])
    @login_required
    @server_access_required
    def api_server_daily_restart(server_id):
        """Toggle the daily restart-when-empty schedule, and set the time it runs.

        The time arrives in the VIEWER's zone (`time` as "HH:MM", `tz` as the IANA name their
        browser reports) and is converted to the host's before it reaches the crontab, because
        cron fires on the host's clock and nothing else's. Both renderings come back, so the page
        can say "05:00 your time — 11:00 on that host" rather than printing a number whose
        meaning depends on a box the operator never looks at.
        """
        gs = get_game(server_id)
        refused = _daily_restart_refusal(gs)
        if refused is not None:
            return refused
        body = _json_body()
        # A JSON boolean or a 400, as Autostart: bool("false") is True, so `{"enabled": "false"}`
        # wrote the restart-when-empty cron line it asked to remove.
        enabled = _r13b_json_flag(body, "enabled", None)
        viewer_tz = clock.valid_timezone(body.get("tz"))
        host_tz = _host_timezone_cached(gs.remote)
        try:
            at = _r14b_daily_host_time(body, gs, viewer_tz, host_tz)
            if at is None:
                return jsonify({"success": False, "message": "time must be HH:MM."}), 400
            host_h, host_m = at
            _at = "%s at %02d:%02d %s" % (enabled, host_h, host_m, host_tz or "host time")
            # Audited on every outcome, as Autostart is: a refused write and a raise left no row.
            with _r20b_audit_on_raise("set_daily_restart", detail=_at, target=gs.name, server=gs):
                ok, detail = set_daily_restart(gs.remote, gs.short_name, gs.lgsm_name,
                                               gs.game_type, gs.port, enabled,
                                               at=(host_h, host_m), query_type=gs.query_type)
            if ok:
                # Audited before the column commit, as Autostart above (the crontab has changed).
                log_action(current_user, "set_daily_restart", target=gs.name,
                           detail="%s at %02d:%02d %s" % (enabled, host_h, host_m,
                                                          host_tz or "host time"), server=gs)
                gs.daily_restart = enabled
                gs.daily_restart_at = "%02d:%02d" % (host_h, host_m)
                db.session.commit()
                back_h, back_m = clock.convert_wall_time(host_h, host_m, host_tz, viewer_tz)
                return jsonify({"success": True, "enabled": enabled,
                                "host_time": gs.daily_restart_at, "host_tz": host_tz,
                                "local_time": "%02d:%02d" % (back_h, back_m),
                                "viewer_tz": viewer_tz})
            log_action(current_user, "set_daily_restart", target=gs.name, success=False,
                       detail=("%s - %s" % (_at, detail or ""))[:300], server=gs)
            return jsonify({"success": False,
                            "message": i18n.tr(detail) if detail else "Failed to update schedule"}), 502
        except Exception:
            return jsonify({"success": False, "message": _log_and_generic("request failed")}), 500

    @app.route("/api/server/<int:server_id>/notify-empty", methods=["POST"])
    @login_required
    @server_access_required
    def api_server_notify_empty(server_id):
        """Toggle the one-shot 'alert me once this server is empty' flag.

        A plain DB flag the player poller acts on. Fires a single server_empty notification when the
        count next hits 0, then clears itself — so an admin can wait for 0 players before making a
        change.
        """
        gs = get_game(server_id)
        if not current_user.is_superadmin and not has_permission(current_user, RESTART_SERVER):
            return jsonify({"success": False, "message": "Permission denied"}), 403
        enabled = _r13b_json_flag(_json_body(), "enabled", None)     # bool("false") is True
        gs.notify_when_empty = enabled
        db.session.commit()
        if enabled:
            want_fresh_player_counts()           # the alert now needs the 45 s poll; no idle wait
        log_action(current_user, "set_notify_when_empty", target=gs.name, detail=str(enabled),
                   server=gs)
        return jsonify({"success": True, "enabled": enabled})


def _lg265_schedule_refreshed(gs, old, cmds):
    """The Refresh button's half of lg265_refresh_commands: schedule what the stored list gained.

    The list is already stored, so a crontab write that fails is logged, not said as a failed refresh.
    """
    try:
        lg265_schedule_gained(gs, old, cmds)
    except Exception:
        _log.debug("scheduling the refreshed commands failed", exc_info=True)


def _register_commands(app):
    """Re-reading the server's LinuxGSM command list, and sending a console command from the page."""
    @app.route("/server/<int:server_id>/refresh-commands", methods=["POST"])
    @login_required
    @server_access_required
    def refresh_server_commands(server_id):
        """Re-read this server's supported commands from LinuxGSM and store them.

        Gated like api_server_query_type, and for the same reason: this SSHes to the host and
        overwrites stored server configuration — the list the control bar and install_game_cron
        are built from. It carried @server_access_required alone, so any account that could SEE a
        server could make the panel connect to its host and rewrite that list, with no audit row.
        rbac_test checks server ACCESS structurally and nothing checks that a mutating route needs
        a PERMISSION, so no gate caught it.
        """
        gs = get_game(server_id)
        if not (current_user.is_superadmin or has_permission(current_user, MODERATE_SERVER)
                or has_permission(current_user, SEND_COMMAND)
                or has_permission(current_user, MANAGE_SERVERS)):
            flash("You don't have permission to refresh this server's commands.", "danger")
            return redirect(url_for("server_detail", server_id=server_id))
        try:
            cmds = _sm.list_server_commands(gs.remote, gs.short_name, gs.lgsm_name)
            # An EMPTY list is not a measurement. list_server_commands captures rc and never
            # reads it, so a timeout, a non-zero exit or an empty pane all parse to [] — and
            # run_command does not raise for the local host or a Tailscale host (both return
            # ("", "...error", -1)), so the except branch below never sees it. Writing [] over a
            # good list is exactly the outcome the comment under this block describes: "a host
            # that answers oddly can empty it, hiding Start/Stop/Update for everyone". Keep what
            # we had and say the read failed, rather than recording an absence as a fact.
            if not cmds:
                log_action(current_user, "refresh_commands", target=gs.name,
                           detail="host returned no commands — keeping the stored list",
                           success=False, server=gs)
                flash(i18n.tr("Couldn't read the command list for '{name}' — the host returned nothing, "
                              "so the stored list is unchanged.", name=gs.name), "warning")
                return redirect(url_for("server_detail", server_id=gs.id))
            _old_cmds = gs.get_commands()
            gs.set_commands(cmds)
            db.session.commit()
            _lg265_schedule_refreshed(gs, _old_cmds, cmds)
            # ...and an audit row, which the docstring above says was the other half of the bug
            # ("with no audit row") and which the permission fix left undone. The stored list
            # drives the control bar and install_game_cron: a host that answers oddly can empty
            # it, hiding Start/Stop/Update for everyone, and /logs showed nothing happened.
            # api_server_query_type — same permission set, same "writes server configuration"
            # rationale — has logged since it was written.
            log_action(current_user, "refresh_commands", target=gs.name,
                       detail="%d commands" % len(cmds), success=True, server=gs)
            flash(i18n.tr("Loaded {n} commands for '{name}'.", n=len(cmds), name=gs.name), "success")
        except Exception:
            _log.debug("command list refresh failed for %s", row_label(gs, "name"), exc_info=True)
            db.session.rollback()   # the commit above can be what raised (see server_action)
            # _r25b_audit: when the database is what refused, this second write raised too (a 500).
            _r25b_audit(current_user, "refresh_commands", target=gs.name,
                        detail="could not read the command list", success=False, server=gs)
            flash(i18n.tr("Could not read the command list for '{name}'.", name=gs.name), "danger")
        return redirect(url_for("server_detail", server_id=server_id))

    @app.route("/server/<int:server_id>/command", methods=["POST"])
    @login_required
    @server_access_required
    def server_command(server_id):
        gs = get_game(server_id)
        remote = gs.remote
        cmd_text = request.form.get("command", "").strip()

        if not cmd_text:
            flash("No command entered.", "warning")
            return redirect(url_for("server_detail", server_id=server_id))

        # Permission check
        if not current_user.is_superadmin and not has_permission(current_user, SEND_COMMAND):
            flash("You don't have permission to send commands.", "danger")
            return redirect(url_for("server_detail", server_id=server_id))
        # A control character is a keystroke to the pane (^C stopped the game), not console text.
        if console_has_control(cmd_text):
            flash(i18n.tr(CONSOLE_CONTROL_MSG), "warning")
            return redirect(url_for("server_detail", server_id=server_id))

        # Masked for the audit rows and the notice, which rides in the session cookie: a typed
        # `rcon_password X` (console_secrets.mask_command). The game is sent the command as typed.
        shown = _csec.mask_command(gs.id, cmd_text)
        try:
            # LinuxGSM runs each instance in a tmux session owned by its own user.
            _, err, rc = send_console_command(remote, gs.short_name, cmd_text, timeout=10, selfname=gs.lgsm_name)
        except Exception as e:
            db.session.rollback()
            _r25b_audit(current_user, "send_command", target=gs.name, detail=f"{shown} - {e}",
                        success=False, server=gs)
            flash("Failed to send that command. The audit log has the details.", "danger")
            return redirect(url_for("server_detail", server_id=server_id))
        # Logged whatever happened, with success=(rc == 0), as the JSON sibling
        # (server_files.api_send_command) does; this branch logged only on success, so an attempt
        # that failed left no audit row at all. Outside the send's try: a row whose commit raised
        # was reported as a failed send, for a command the game had already been given.
        if not _r25b_audit(current_user, "send_command", target=gs.name, detail=shown,
                           success=(rc == 0), server=gs):
            flash(_R25B_AUDIT_UNWRITTEN, "warning")
        if rc != 0:
            flash(_console_send_failure(rc, err), "warning")
            return redirect(url_for("server_detail", server_id=server_id))
        flash(i18n.tr("Command sent: {command}", command=shown), "success")
        return redirect(url_for("server_detail", server_id=server_id))


# ── Quick commands and LinuxGSM's other logs (the script log, the game's own log) ─────────────────
# A few one-tap commands per console dialect, shown under the command box to anyone who may send
# commands at all: the send goes through /api/command, which checks SEND_COMMAND itself. A command
# ending in a space takes an argument, so the chip puts it in the box rather than sending it.
_CMPA_QUICK = {
    "valve": ("status", "say ", "changelevel "),
    "idtech3": ("status", "say ", "map "),
    "minecraft": ("list", "say ", "save-all"),
}
# Bedrock's console has no save-all (its save is `save hold`/`save resume`, a two-step backup aid).
_CMPA_QUICK_BEDROCK = ("list", "say ")

# How much of a log one read returns: lines, then bytes, so one enormous line cannot size the reply.
_CMPA_LOG_LINES = 300
_CMPA_LOG_BYTES = 256 * 1024
# The reply when the log is not there: a positive token, so an empty reply is never read as "missing".
_CMPA_NO_FILE = "CMPANOFILE"
# Rotated archives in the game's log directory: not text, and never the newest log being written.
_CMPA_ARCHIVE_GLOBS = "*.gz|*.zip|*.bz2|*.xz|*.zst|*.7z|*.tar"


def _cmpa_quick_for(engine):
    """The commands for one console dialect (game_engine's family name, not a game_type)."""
    return _CMPA_QUICK.get(engine, ())


def _r37g_hist_scope(gs):
    """The console history's storage scope (console_history.js): this account, this server, the row's birth.

    created_at is naive UTC. The template read it with .timestamp(), which takes a naive datetime as
    the panel process's LOCAL time, so a change of that zone (or of TZ in the unit's environment)
    renamed every history key and the history was lost. Read as UTC, it is one number for good.
    """
    import calendar
    born = calendar.timegm(gs.created_at.utctimetuple()) if gs.created_at else 0
    return ".".join(str(int(n)) for n in (current_user.id, gs.id, born))


def _cmpa_quick_commands(gs):
    """The quick-command chips for this server's game: [(command, fills_box)], [] for an unknown game."""
    if (gs.game_type or "").lower() == "mcb":
        cmds = _CMPA_QUICK_BEDROCK
    else:
        cmds = _cmpa_quick_for(game_engine(gs.game_type))
    return [(c.strip(), c.endswith(" ")) for c in cmds]


def _cmpa_log_rel(gs, kind):
    """The log's path under the game user's home, built from the server's own row (never the request).

    `game` names the DIRECTORY: LinuxGSM links log/server to the game's own log directory
    (install_logs.sh, `ln -nfs "${gamelogdir}" "${logdir}/server"`), or writes there directly when
    the game's gamelogdir is log/server itself. Which file in it is newest is decided on the host.
    """
    if kind == "script":
        name = gs.lgsm_name + "-script.log"
        return posixpath.join("log", "script", name)
    return "log/server"


def _cmpa_tail_sh():
    """The framed tail of "$F": `N<name>`, then B<last lines>E. pipefail, so a failed tail is no E."""
    return ('printf \'N%s\\n\' "${F##*/}"; printf B; '
            f'tail -n {_CMPA_LOG_LINES} -- "$F" | tail -c {_CMPA_LOG_BYTES} || exit 1; printf E')


def _cmpa_log_cmd(gs, kind):
    """The read-only shell that tails one of the server's LinuxGSM logs, as its game account."""
    path = shlex.quote("/home/%s/%s" % (gs.short_name, _cmpa_log_rel(gs, kind)))
    nofile = "{ echo %s; exit 0; }" % _CMPA_NO_FILE
    if kind == "script":
        return (f"set -o pipefail; F={path}; [ -e \"$F\" ] || {nofile}; [ -f \"$F\" ] || exit 1; "
                + _cmpa_tail_sh())
    # The newest plain file in the directory, not following a link inside it to somewhere else.
    return (f"set -o pipefail; D={path}; [ -e \"$D\" ] || {nofile}; [ -r \"$D\" ] && [ -x \"$D\" ] "
            "|| exit 1; F=; for f in \"$D\"/*; do [ -f \"$f\" ] && [ ! -L \"$f\" ] || continue; "
            f"case \"$f\" in {_CMPA_ARCHIVE_GLOBS}) continue;; esac; "
            "if [ -z \"$F\" ] || [ \"$f\" -nt \"$F\" ]; then F=$f; fi; done; "
            f"[ -n \"$F\" ] || {nofile}; " + _cmpa_tail_sh())


def _cmpa_framed(out, rc):
    """(file name, text between the frame) of a whole reply, or None for one that is not whole."""
    head, _nl, rest = out.partition("\n")
    if rc != 0 or not head.startswith("N") or not (rest.startswith("B") and rest.endswith("E")):
        return None
    return head[1:], rest[1:-1]


def _cmpa_parse_log(out, rc):
    """A log read's reply as {state, file, lines}: state "ok", "missing" or "unreadable".

    "unreadable" is the read that did not run or did not finish — a host that did not answer, a
    timeout, a tail that failed — and is never shown as an empty log: on the transports that do not
    raise, a failed read is ("", …, -1), and "" is not a log with nothing in it.
    """
    out = out or ""
    if rc == 0 and out.strip() == _CMPA_NO_FILE:
        return {"state": "missing", "file": "", "lines": []}
    framed = _cmpa_framed(out, rc)
    if framed is None:
        return {"state": "unreadable", "file": "", "lines": []}
    name, body = framed
    capped = len(body.encode("utf-8", "replace")) >= _CMPA_LOG_BYTES
    if body.endswith("\n"):
        body = body[:-1]
    lines = terminal.render(body).split("\n") if body else []
    if capped and lines:
        lines = lines[1:]     # the byte cap cut the first line partway
    return {"state": "ok", "file": name, "lines": lines}


def _cmpa_register_logs(app):
    """Reading LinuxGSM's script log and the game's own log, read-only, from the server page."""
    @app.route("/api/server/<int:server_id>/log/<any(script, game):kind>")
    @login_required
    @server_access_required
    def api_server_lgsm_log(server_id, kind):
        """The last lines of the server's LinuxGSM script log or of the game's own newest log.

        The same permission as the file browser and its download of the console log, which is where
        these files could be read until now: VIEW_FILES. And the same refusal for an account
        that can become root, whose home the file browser does not read either. The path is the
        server's own, from its row; the request only picks which of the two.
        """
        from panel.routes.server_files import _read_refused
        gs = get_game(server_id)
        if not _fpm_can_view():
            return jsonify({"error": i18n.tr("You don't have permission to view this server's files.")}), 403
        refused = _read_refused(gs, "read_file", _cmpa_log_rel(gs, kind))
        if refused is not None:
            return refused
        try:
            out, _err, rc = _sm.read_as_game_user(gs.remote, gs.short_name, _cmpa_log_cmd(gs, kind),
                                                  timeout=15, selfname=gs.lgsm_name)
        except Exception:
            _log.debug("log read for server %s failed", row_label(gs, "id"), exc_info=True)
            out, rc = "", -1
        body = _cmpa_parse_log(out, rc)
        body["kind"] = kind
        return jsonify(body)
