"""Backup upload part files a panel restart left behind: removed once stale, not at the next upload.

A backup goes up in pieces to a part file (a game server's: up to 32 GiB in its LinuxGSM backup dir; the
panel's: in its own backup dir), and the uploads in flight are known only to the running process. A start
removed the stale part files beside it, so a part file a restart cut off waited, filling the disk, until
the next upload to the same place. Each game server an upload started on is recorded in config.json, and
this sweep (routes/backup_upload's supervised thread, every EVERY seconds) removes the part files there
once they are services/game_restore.UPLOAD_STALE_MIN old and no upload of this process is running on that
server; then it forgets the server. The panel's own backup dir is swept the same way, with no record needed.
"""
import time

from panel.core.config import load_config, update_config

EVERY = 600
_CFG_KEY = "backup_upload_parts"


def _records(cfg):
    got = cfg.get(_CFG_KEY)
    return got if isinstance(got, dict) else {}


def remember(sid):
    """Record that an upload's part file was made on game server `sid` (now)."""
    def _mut(cfg):
        allr = _records(cfg)
        cfg[_CFG_KEY] = allr
        allr[str(int(sid))] = time.time()
    update_config(_mut)


def forget(sid):
    """Drop game server `sid`'s record (its upload finished, was cancelled, or its part files were swept)."""
    def _mut(cfg):
        _records(cfg).pop(str(int(sid)), None)
    if str(int(sid)) in _records(load_config()):
        update_config(_mut)


def due(live, now=None):
    """The recorded server ids whose part files are stale by now, less those in `live` (uploads running)."""
    from panel.services import game_restore as _grs
    now = time.time() if now is None else now
    out = []
    for key, ts in _records(load_config()).items():
        if not str(key).isdecimal() or int(key) in live:
            continue
        if not isinstance(ts, (int, float)) or now - ts >= _grs.UPLOAD_STALE_MIN * 60:
            out.append(int(key))
    return out


def sweep_server(gs):
    """Remove game server `gs`'s stale part files as its account: True when that ran (or there is nothing to do).

    The account check comes first (_shared.game_account_write_refusal): nothing is deleted as an account the
    host has not confirmed is a plain game account; the record is kept and asked again next time.
    """
    from panel.ops import ssh_manager as _sm
    from panel.routes import _shared
    from panel.services import game_restore as _grs
    if gs is None or not gs.installed or not gs.remote_id:
        return True
    if _shared.game_account_write_refusal(gs.remote, gs.short_name) is not None:
        return False
    try:
        out, _err, rc = _sm.shell_as_game_user(gs.remote, gs.short_name, _grs.upload_sweep_script(gs.short_name),
                                               timeout=60)
    except Exception:  # noqa: BLE001 - the host did not answer: asked again next time
        return False
    return rc == 0 and _grs.upload_swept(out)


def sweep_pass(app, live):
    """One pass: the panel's own stale part files, then each recorded game server's (`live`: ids uploading now)."""
    from panel.db.models import GameServer, db
    from panel.ops import backup as _bk
    _bk.upload_sweep_stale()
    with app.app_context():
        for sid in due(live):
            try:
                if sweep_server(db.session.get(GameServer, sid)):
                    forget(sid)
            except Exception:  # noqa: BLE001 - one server's failure does not stop the others
                db.session.rollback()
                app.logger.warning("sweeping the upload part files of server %s failed", sid, exc_info=True)
