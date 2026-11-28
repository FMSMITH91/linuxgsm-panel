"""Uploading a backup archive from the browser: a game server's (to restore it) and the panel's own.

The panel's app-wide request cap (MAX_CONTENT_LENGTH, app.py: 50 MB and its envelope) stays as it
is, and so does the hook that reads a signed-in request's whole body before anything authorizes it
(auth.authorize_after_body): a backup goes up in pieces of UPLOAD_CHUNK bytes, each its own POST of
raw bytes (CSRF in the X-CSRFToken header, as every fetch sends it), held in memory one piece at a
time. Three requests per upload: start (the size, checked against the cap and the free space),
each piece (at the offset the stored part file has reached, so a piece whose answer was lost is
not appended twice), and finish (the whole file checked as a restore checks it, then listed under
a name the panel makes).

A game server's: RESTORE_BACKUP and EDIT_FILES on that server (server_access_required), and a plain game
account (_shared.game_account_write_refusal): an uploaded archive is any content the uploader chose, and
restoring it writes the LinuxGSM script and config that run as the game account. Written as the game account
into its own LinuxGSM backup dir (services/game_restore's upload commands, the transport every
other game-account command takes), and checked by the same member check a restore runs before it
is listed. The panel's: superadmin only, written by the panel into its own backup dir and checked
as backup.restore_backup checks an archive (ops/backup.upload_finish).
"""
import base64
import re
import secrets
import threading
import time
from contextlib import contextmanager

from flask import jsonify, request
from flask_login import current_user, login_required

from panel.core import i18n, runtime_stats
from panel.core.http import _json_body, _log_and_generic
from panel.db.models import LOCAL_HOST_LABEL
from panel.ops import backup as bk
from panel.ops import ssh_manager as _sm
from panel.core.stdin_chunks import StdinChunks
from panel.routes import _shared
from panel.security.account_guard import step_up_required
from panel.security.auth import (EDIT_FILES, RESTORE_BACKUP, get_game, has_permission, log_action,
                                 permission_required, server_access_required, superadmin_required)
from panel.services import game_restore as grs, upload_sweep

# upload id -> {"uid", "kind", "sid", "user", "size", "got", "ts"}. An upload untouched this long is forgotten.
# Every command and file path takes the id from this record (made here by secrets), never the URL's.
_uploads = {}
_uploads_lock = threading.Lock()
_UPLOAD_IDLE = 2 * 3600
# An upload of this user's to the same target with no request running and none for this long is one
# the page has stopped sending (the connection dropped, the tab closed, the sign-in ended): a new start
# by the same user replaces it instead of being refused for _UPLOAD_IDLE. The page sends each piece as
# soon as the last one answers, so a live upload is never this quiet between requests.
_UPLOAD_STALLED = 60
_GAME_PIECE_TIMEOUT = 300
_GAME_FINISH_TIMEOUT = 4 * 3600     # a large archive read to its end (the command prints a heartbeat)
_BUP_UID = re.compile(r"[0-9a-f]{32}")


def _bup_stalled(e, now):
    """Whether upload `e` is the signed-in user's and has gone quiet (_UPLOAD_STALLED)."""
    return e["user"] == current_user.id and not e.get("busy") and now - e["ts"] > _UPLOAD_STALLED


def _bup_prune(now):
    """Under the lock: forget every upload with no request running and none for _UPLOAD_IDLE.

    A finish can run for hours (_GAME_FINISH_TIMEOUT); forgotten meanwhile, a new upload to the same
    server was accepted, and its start deleted the part file the finish was still checking.
    """
    for uid in [u for u, e in _uploads.items() if now - e["ts"] > _UPLOAD_IDLE and not e.get("busy")]:
        _uploads.pop(uid, None)


def _bup_take_target(kind, sid, now):
    """Under the lock: whether the target is free, and the id of the stalled upload taken out for it.

    (True, id or None) when free; (False, None) when a live upload, or another user's, holds it.
    """
    _bup_prune(now)
    same = [e for e in _uploads.values() if e["kind"] == kind and e["sid"] == sid]
    if any(not _bup_stalled(e, now) for e in same):
        return False, None
    for e in same:
        _uploads.pop(e["uid"], None)
    return True, (same[0]["uid"] if same else None)


def _bup_new(kind, sid, size):
    """Register a new upload: (its id or None, the id of this user's stalled upload it replaced or None).

    One upload per server (or for the panel) at a time; the caller removes a replaced one's part file.
    """
    now = time.time()
    with _uploads_lock:
        free, old = _bup_take_target(kind, sid, now)
        if not free:
            return None, None
        uid = secrets.token_hex(16)
        _uploads[uid] = {"uid": uid, "kind": kind, "sid": sid, "user": current_user.id, "size": size, "got": 0,
                         "ts": now}
        return uid, old


@contextmanager
def _bup_working(e, alone=False):
    """A request on upload `e` is running: it is not stalled, and its quiet time starts when the request ends.

    With `alone` (a piece) it yields False, and marks nothing, while another request on the upload is
    still running: a piece the page sends again after losing an answer must not append beside the
    first one, which is still writing the same staged piece on the host.
    """
    with _uploads_lock:
        free = not e.get("busy")
        if free or not alone:
            e["busy"] = e.get("busy", 0) + 1
    if alone and not free:
        yield False
        return
    try:
        yield True
    finally:
        with _uploads_lock:
            e["busy"] -= 1
            e["ts"] = time.time()


def _bup_busy():
    """The answer to a piece sent while the upload's previous request is still running: try again shortly."""
    return jsonify({"success": False, "busy": True,
                    "message": i18n.tr("The previous piece is still being written. Try again in a moment.")}), 409


def _bup_get(uid, kind, sid):
    """The upload `uid` when it is this user's, of this kind, for this server; else None."""
    if not isinstance(uid, str) or not _BUP_UID.fullmatch(uid):
        return None
    with _uploads_lock:
        e = _uploads.get(uid)
        if e is None or e["kind"] != kind or e["sid"] != sid or e["user"] != current_user.id:
            return None
        e["ts"] = time.time()
        return e


def _bup_drop(uid):
    with _uploads_lock:
        _uploads.pop(uid, None)


def _bup_size(limit):
    """The size the start request declares, when it is a whole number from 1 to `limit`; else None."""
    size = _json_body().get("size")
    if isinstance(size, bool) or not isinstance(size, int) or not 0 < size <= limit:
        return None
    return size


def _bup_offset():
    """The piece request's ?offset= as a whole number, or -1."""
    try:
        return int(request.args.get("offset", ""))
    except ValueError:
        return -1


def _bup_piece_refusal(entry, chunk):
    """The refusal for a piece request that does not fit its upload (a response), or None."""
    size = len(request.get_data(cache=True))
    if not size or size > chunk:
        return jsonify({"success": False, "message": i18n.tr("Each piece must be 1 byte to 4 MB.")}), 413
    offset = _bup_offset()
    if offset < 0 or offset + size > entry["size"]:
        return jsonify({"success": False, "message": i18n.tr("That piece does not fit the upload.")}), 400
    return None


def _bup_too_big(limit):
    return jsonify({"success": False, "message": i18n.tr(
        "Give the archive's size: a whole number of bytes, at most {limit}.", limit=_sm._fmt_size(limit))}), 400


def _bup_no_edit():
    """The 403 for a game upload without EDIT_FILES (RESTORE_BACKUP is the route's decorator), else None."""
    if current_user.is_superadmin or has_permission(current_user, EDIT_FILES):
        return None
    return jsonify({"success": False, "message": i18n.tr(
        "Uploading a backup also needs the permission to change the server's files.")}), 403


def register(app):
    """The upload routes: four for a game server's backup, four for the panel's (start, piece, finish, cancel)."""
    _register_game(app)
    _register_game_cancel(app)
    _register_panel(app)


def start_sweep(app):
    """Start the sweep of the part files a restart left (services/upload_sweep) on its supervised thread.

    manage_servers.register calls this, beside the wipe sweep and the restore recovery, not register(): a page
    built from the backup routes alone starts no ticker. The same supervisor every ticker gets
    (app._make_supervisor: named, respawned, and not started under the recovery CLI's no-workers switch).
    """
    from app import _make_supervisor   # lazily: app imports this module while it is still loading
    _make_supervisor(app)("upload-sweep", lambda: _bup_sweep_ticker(app))


def _bup_live_games():
    """The ids of the game servers an upload of this process is on now."""
    with _uploads_lock:
        return {e["sid"] for e in _uploads.values() if e["kind"] == "game"}


def _bup_sweep_ticker(app):
    runtime_stats.loop_started("upload-sweep", upload_sweep.EVERY)
    while True:
        time.sleep(upload_sweep.EVERY)
        t0 = time.time()
        try:
            upload_sweep.sweep_pass(app, _bup_live_games())
            runtime_stats.beat("upload-sweep", upload_sweep.EVERY, time.time() - t0)
        except Exception:
            runtime_stats.bump("loopfail", "upload-sweep")
            app.logger.warning("upload part file sweep failed", exc_info=True)


def _register_game(app):
    """A game server's backup: start, each piece, finish."""
    @app.route("/api/panel/backup/game/<int:server_id>/upload", methods=["POST"])
    @login_required
    @permission_required(RESTORE_BACKUP)
    # Above server_access_required, which reads the view's own parameters (a wrapper has none).
    @step_up_required       # an uploaded archive is restored over the server: asked at its start, as a database's
    @server_access_required
    def api_panel_backup_game_upload(server_id):
        """Start an upload: check the size against the cap and the host's free space, make the part file."""
        return _bup_game_start(server_id)

    @app.route("/api/panel/backup/game/<int:server_id>/upload/<uid>", methods=["POST"])
    @login_required
    @permission_required(RESTORE_BACKUP)
    @server_access_required
    def api_panel_backup_game_upload_piece(server_id, uid):
        """Append one piece at its offset; answers how much the host holds now."""
        return _bup_game_piece(server_id, uid)

    @app.route("/api/panel/backup/game/<int:server_id>/upload/<uid>/finish", methods=["POST"])
    @login_required
    @permission_required(RESTORE_BACKUP)
    @server_access_required
    def api_panel_backup_game_upload_finish(server_id, uid):
        """Check the whole archive as a restore does and list it under a LinuxGSM backup's name.

        A finish whose answer did not come back keeps the upload, so the page can ask again (the part
        file is still there unless the check refused it).
        """
        return _bup_game_finish(server_id, uid)


def _register_game_cancel(app):
    """A game server's upload, cancelled: its part file removed and the upload forgotten."""
    @app.route("/api/panel/backup/game/<int:server_id>/upload/<uid>/cancel", methods=["POST"])
    @login_required
    @permission_required(RESTORE_BACKUP)
    @server_access_required
    def api_panel_backup_game_upload_cancel(server_id, uid):
        """Cancel an upload: its part file (and a staged piece) removed, the upload forgotten."""
        return _bup_game_cancel(server_id, uid)


_BUP_B64_STEP = 49152      # a multiple of 3, so each slice's base64 joins the next without padding


def _bup_b64_chunks(data):
    """A piece's bytes as base64, 64 KB at a time (the transport writes them as they come)."""
    view = memoryview(data)
    return StdinChunks(base64.b64encode(view[i:i + _BUP_B64_STEP]) for i in range(0, len(view), _BUP_B64_STEP))


def _bup_game_run(gs, script, timeout, stdin=None):
    """One upload command as the game account: (state, value) as services/game_restore.upload_outcome reads it."""
    try:
        cmd = _sm.game_user_cmd(gs.short_name, script)
        out, err, _rc = _sm.run_command(gs.remote, cmd, timeout=timeout, sudo=False,
                                        **({"stdin_text": stdin} if stdin is not None else {}))
    except Exception:
        _log_and_generic("game backup upload command failed")
        return "unread", i18n.Sentence("the host could not be reached")
    return grs.upload_outcome((out or "") + "\n" + (err or ""))


def _register_panel(app):
    """The panel's own backup: start, each piece, finish (superadmin only)."""
    @app.route("/api/panel/backup/upload", methods=["POST"])
    @login_required
    @superadmin_required
    def api_panel_backup_upload():
        """Start an upload of a panel backup: the size checked, the part file made."""
        return _bup_panel_start()

    @app.route("/api/panel/backup/upload/<uid>", methods=["POST"])
    @login_required
    @superadmin_required
    def api_panel_backup_upload_piece(uid):
        """Append one piece at its offset."""
        return _bup_panel_piece(uid)

    @app.route("/api/panel/backup/upload/<uid>/cancel", methods=["POST"])
    @login_required
    @superadmin_required
    def api_panel_backup_upload_cancel(uid):
        """Cancel a panel backup upload: its part file removed, the upload forgotten."""
        return _bup_panel_cancel(uid)

    @app.route("/api/panel/backup/upload/<uid>/finish", methods=["POST"])
    @login_required
    @superadmin_required
    def api_panel_backup_upload_finish(uid):
        """Check the archive as a restore would and list it under a generated name."""
        return _bup_panel_finish(uid)


def _bup_game_start(server_id):
    """Start an upload: check the size against the cap and the host's free space, make the part file."""
    gs = get_game(server_id)
    refused = _bup_no_edit()
    if refused is not None:
        return refused
    if not gs.installed or not gs.remote_id:
        return jsonify({"success": False, "message": i18n.tr("Server is not installed.")}), 400
    why = _shared.game_account_write_refusal(gs.remote, gs.short_name)
    if why is not None:
        log_action(current_user, "game_backup_upload", target=gs.name, success=False, server=gs,
                   detail="refused: %s" % why)
        return jsonify({"success": False, "message": i18n.tr(why)}), 409
    size = _bup_size(grs.UPLOAD_MAX)
    if size is None:
        return _bup_too_big(grs.UPLOAD_MAX)
    uid, old = _bup_new("game", gs.id, size)
    if uid is None:
        return jsonify({"success": False, "message": i18n.tr("An upload to this server is already running.")}), 409
    if old:
        _bup_game_run(gs, grs.upload_cancel_script(gs.short_name, old), 60)
    state, val = _bup_game_run(gs, grs.upload_start_script(gs.short_name, uid, size), 60)
    if state != "ok":
        _bup_drop(uid)
        log_action(current_user, "game_backup_upload", target=gs.name, success=False, server=gs,
                   detail="refused: %s" % val)
        return jsonify({"success": False, "message": i18n.tr(val)}), 200
    upload_sweep.remember(gs.id)
    return jsonify({"success": True, "id": uid, "chunk": grs.UPLOAD_CHUNK})


def _bup_game_piece(server_id, uid):
    """Append one piece at its offset; answers how much the host holds now."""
    gs = get_game(server_id)
    entry = None if _bup_no_edit() else _bup_get(uid, "game", gs.id)
    if entry is None:
        return jsonify({"success": False, "message": i18n.tr("No such upload.")}), 404
    refused = _bup_piece_refusal(entry, grs.UPLOAD_CHUNK)
    if refused is not None:
        return refused
    with _bup_working(entry, alone=True) as mine:
        if not mine:
            return _bup_busy()
        state, val = _bup_game_run(gs, grs.upload_chunk_script(gs.short_name, entry["uid"], _bup_offset()),
                                   _GAME_PIECE_TIMEOUT, stdin=_bup_b64_chunks(request.get_data(cache=True)))
    if state == "ok" and str(val).isdecimal():
        entry["got"] = int(val)
        return jsonify({"success": True, "received": entry["got"]})
    if state == "offset":
        entry["got"] = val
        return jsonify({"success": False, "received": val, "resume": True}), 409
    return jsonify({"success": False, "message": i18n.tr(val)}), 200


def _bup_game_finish(server_id, uid):
    """Check the whole archive as a restore does and list it under a LinuxGSM backup's name.

    A finish whose answer did not come back keeps the upload, so the page can ask again (the part
    file is still there unless the check refused it).
    """
    gs = get_game(server_id)
    entry = None if _bup_no_edit() else _bup_get(uid, "game", gs.id)
    if entry is None:
        return jsonify({"success": False, "message": i18n.tr("No such upload.")}), 404
    with _bup_working(entry):
        state, val = _bup_game_run(gs, grs.upload_finish_script(gs.short_name, gs.lgsm_name or gs.short_name,
                                                                entry["uid"], entry["size"], time.time()),
                                   _GAME_FINISH_TIMEOUT)
    if state == "unread":
        return jsonify({"success": False, "retry": True, "message": i18n.tr(val)}), 200
    _bup_drop(entry["uid"])
    upload_sweep.forget(gs.id)
    ok = state == "ok"
    detail = ("%s (%d bytes)" % (val, entry["size"])) if ok else ("refused: %s" % val)
    log_action(current_user, "game_backup_upload", target=gs.name, success=ok, server=gs, detail=detail[:500])
    if not ok:
        return jsonify({"success": False, "message": i18n.tr(
            "The upload was not kept: {why}.", why=val if state == "refused" else i18n.Sentence(
                "it is not all on the host"))}), 200
    return jsonify({"success": True, "name": val, "message": i18n.tr(
        "Uploaded as {name}. Restore it from the list.", name=val)})


def _bup_game_cancel(server_id, uid):
    """Cancel an upload: its part file (and a staged piece) removed, the upload forgotten."""
    gs = get_game(server_id)
    entry = None if _bup_no_edit() else _bup_get(uid, "game", gs.id)
    if entry is None:
        return jsonify({"success": False, "message": i18n.tr("No such upload.")}), 404
    _bup_drop(entry["uid"])
    state, _val = _bup_game_run(gs, grs.upload_cancel_script(gs.short_name, entry["uid"]), 60)
    if state == "ok":
        upload_sweep.forget(gs.id)
    return jsonify({"success": state == "ok"})


def _bup_panel_start():
    """Start an upload of a panel backup: the size checked, the part file made."""
    size = _bup_size(bk.UPLOAD_MAX)
    if size is None:
        return _bup_too_big(bk.UPLOAD_MAX)
    uid, old = _bup_new("panel", 0, size)
    if uid is None:
        return jsonify({"success": False, "message": i18n.tr("A panel backup upload is already running.")}), 409
    if old:
        bk.upload_discard(old)
    refusal = bk.upload_begin(uid, size)
    if refusal:
        _bup_drop(uid)
        return jsonify({"success": False, "message": i18n.tr(refusal)}), 200
    return jsonify({"success": True, "id": uid, "chunk": bk.UPLOAD_CHUNK})


def _bup_panel_piece(uid):
    """Append one piece at its offset."""
    entry = _bup_get(uid, "panel", 0)
    if entry is None:
        return jsonify({"success": False, "message": i18n.tr("No such upload.")}), 404
    refused = _bup_piece_refusal(entry, bk.UPLOAD_CHUNK)
    if refused is not None:
        return refused
    with _bup_working(entry, alone=True) as mine:
        if not mine:
            return _bup_busy()
        ok, now = bk.upload_append(entry["uid"], _bup_offset(), request.get_data(cache=True))
    entry["got"] = max(now, 0)
    if ok:
        return jsonify({"success": True, "received": now})
    if now < 0:
        _bup_drop(entry["uid"])
        return jsonify({"success": False, "message": i18n.tr("No such upload.")}), 404
    return jsonify({"success": False, "received": now, "resume": True}), 409


def _bup_panel_cancel(uid):
    """Cancel a panel backup upload: its part file removed, the upload forgotten."""
    entry = _bup_get(uid, "panel", 0)
    if entry is None:
        return jsonify({"success": False, "message": i18n.tr("No such upload.")}), 404
    _bup_drop(entry["uid"])
    bk.upload_discard(entry["uid"])
    return jsonify({"success": True})


def _bup_panel_finish(uid):
    """Check the archive as a restore would and list it under a generated name."""
    entry = _bup_get(uid, "panel", 0)
    if entry is None:
        return jsonify({"success": False, "message": i18n.tr("No such upload.")}), 404
    _bup_drop(entry["uid"])
    try:
        ok, res = bk.upload_finish(entry["uid"], entry["size"])
    except Exception:
        bk.upload_discard(entry["uid"])
        return jsonify({"success": False, "message": _log_and_generic("panel backup upload failed")}), 200
    log_action(current_user, "panel_backup_upload", target=LOCAL_HOST_LABEL, success=ok,
               detail=(("%s (%d bytes)" % (res, entry["size"])) if ok else "refused: %s" % res)[:500])
    if not ok:
        why = res if isinstance(res, i18n.Sentence) else i18n.Sentence(res)
        return jsonify({"success": False, "message": i18n.tr("The upload was not kept: {why}", why=why)}), 200
    return jsonify({"success": True, "name": res, "message": i18n.tr("Uploaded as {name}.", name=res)})
