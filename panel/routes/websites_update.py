"""Update now for one website: run in the background, answered at once when it is quick, followed when it is not.

A PHP site's Update builds its new image on its host: minutes on a small one, up to the install's 30-minute deadline
(ssh_manager.websites.install). Held in one web request, a phone that slept or a proxy that gave up ended the request
first. The page could only say "The update failed." while the update went on, and nobody learnt how it ended.

So the update runs in its own thread, through the nightly window's own code (services/updates_auto.update_site): it
holds the site as its "update", writes the History row, and a failed update is put back on the image it ran before.
The request waits WAIT_SECONDS for it and answers as before when it ends in time. Otherwise it answers that the update
is still running, with the address the page follows (GET /websites/<id>/update-status) until it ends.
"""
import logging
import threading
import time

from flask import current_app

from panel.core import i18n

_log = logging.getLogger(__name__)

WAIT_SECONDS = 20
S_STILL = ("Still updating: building the new image can take a few minutes. You can leave this page; the History on "
           "the Updates page shows how it ends.")
S_UPDATED = "The website was updated."
# site id -> {"state": running|done|failed, "started", "said"}: this process's last Update of each site.
_JOBS = {}
_LOCK = threading.Lock()


def job(site_id):
    """A copy of the last Update of `site_id` this process ran ({} when none)."""
    with _LOCK:
        return dict(_JOBS.get(site_id) or {})


def forget(site_id):
    """Drop what this process knows of `site_id`'s Update (the site was removed)."""
    with _LOCK:
        _JOBS.pop(site_id, None)


def _note(site_id, **part):
    with _LOCK:
        if site_id in _JOBS:
            _JOBS[site_id].update(part)


def start(site, user):
    """Run `site`'s Update in the background as `user` and wait up to WAIT_SECONDS for it.

    The caller holds the site as its "update" (websites.held_refusal); the update's thread takes that hold over, so
    a second Update, a Delete or a restore meanwhile is refused as before. -> (finished, ok, sentence). Not finished:
    it goes on, and job() says how it ends.
    """
    with _LOCK:
        _JOBS[site.id] = {"state": "running", "started": time.time(), "said": ""}
    done = threading.Event()
    app = current_app._get_current_object()
    args = (app, site.id, getattr(user, "id", None), threading.get_ident(), done)
    threading.Thread(target=_worker, args=args, daemon=True).start()
    if not done.wait(WAIT_SECONDS):
        return False, False, ""
    got = job(site.id)
    return True, got.get("state") == "done", got.get("said") or ""


def _worker(app, site_id, user_id, holder, done):
    from panel.db.models import User, Website, db
    from panel.routes import websites as _w
    from panel.services import updates_auto as _ua
    from panel.services import website_claims as _claims
    took = _claims.take_over(site_id, holder)
    ok, said = False, _w.S_UNREACHABLE
    with app.app_context():
        try:
            site, user = db.session.get(Website, site_id), db.session.get(User, user_id) if user_id else None
            if site is None:
                ok, said = False, _w.S_GONE
            else:
                ok, said = _ua.update_site(app, site, user.username if user else _ua.ACTOR, user)
        except Exception:  # noqa: BLE001 - an Update that raised ends failed, never "running" for good
            _log.warning("website update raised", exc_info=True)
            db.session.rollback()
        finally:
            if took:
                _claims.release(site_id)
            _note(site_id, state="done" if ok else "failed", said=said or (S_UPDATED if ok else ""))
            done.set()


def status_json(site_id):
    """GET /websites/<id>/update-status: {state, seconds, message} of the site's last Update here.

    `state` is "" when this process ran none (the panel restarted since: the History has how it ended).
    """
    got = job(site_id)
    state = got.get("state", "")
    return {"success": True, "state": state,
            "seconds": int(time.time() - got["started"]) if got.get("started") else 0,
            "message": i18n.tr(got["said"]) if state != "running" and got.get("said") else ""}
