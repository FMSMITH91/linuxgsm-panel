"""One action at a time per website: its install, Update, Retry, restore and Delete each hold the site while they run.

So does the panel's own stop of a site over its disk limit (services/website_disk).

Without it an Update and a Delete of one site ran side by side: the Delete removed the account and the row, then
the Update's install made the account again and started its container, a site the panel no longer listed or
managed. Two Deletes at once removed the account twice and wrote two audit rows, and two Updates restarted the
site twice. So each of these holds the site (claim) for its whole run, and a second one meanwhile is refused with
what is running (OWASP Transaction Authorization Cheat Sheet, 1.5: the check and the mark are one atomic step, so
one authorised operation runs once; 2.8: the final check sits at the execution step itself).

A hold belongs to the thread (greenlet) that took it, and that thread may take it again (an Update that installs
holds "update", and its install then passes): every install goes through install_site's own claim, so any path
that installs the site (Settings, PHP version, an app's step) meets a Delete that is running. A hold is in this
process only, as the database claims are (routes/databases.database_claim): the panel is one process.
"""
import contextlib
import threading

from panel.core import i18n

SAID = {
    "install": "This website is being set up right now. Try again when that has finished.",
    "update": "This website is being updated right now. Try again when that has finished.",
    "restore": "This website is being restored from a backup right now. Try again when that has finished.",
    "delete": "This website is being removed.",
    "change": "This website is being changed right now. Try again when that has finished.",
    "backup": "This website is being backed up right now. Try again when that has finished.",
    "disk": "This website is being stopped right now because it is over its disk limit. Try again when that has finished.",
    "stop": "This website is being stopped right now. Try again when that has finished.",
}
_BUSY = {}                        # site id -> (what, the holding thread's ident, how many holds it took)
_STOPS = {}                       # site id -> how many Stops of it run now (stopping)
_LOCK = threading.Lock()


def claim(site_id, what):
    """Hold site `site_id` for `what` (a SAID key). -> None when held now, else what another thread is doing."""
    me = threading.get_ident()
    with _LOCK:
        held = _BUSY.get(site_id)
        if held is None:
            _BUSY[site_id] = (what, me, 1)
            return None
        if held[1] == me:
            _BUSY[site_id] = (held[0], me, held[2] + 1)
            return None
        return held[0]


def release(site_id):
    """Let go of one hold this thread took on `site_id` (the last one frees the site)."""
    me = threading.get_ident()
    with _LOCK:
        held = _BUSY.get(site_id)
        if held is None or held[1] != me:
            return
        if held[2] > 1:
            _BUSY[site_id] = (held[0], me, held[2] - 1)
        else:
            _BUSY.pop(site_id, None)


def take_over(site_id, from_ident):
    """Make this thread the holder of the hold thread `from_ident` took on `site_id`: -> whether it moved.

    A request's Update goes on in the background (routes/websites_update): its thread takes the request's hold over,
    so a second Update, a Delete or a restore meanwhile is still refused.
    """
    me = threading.get_ident()
    with _LOCK:
        held = _BUSY.get(site_id)
        if held is None or held[1] != from_ident:
            return False
        _BUSY[site_id] = (held[0], me, held[2])
        return True


def running(site_id):
    """What holds `site_id` now (a SAID key), or None."""
    with _LOCK:
        held = _BUSY.get(site_id)
    return held[0] if held else None


def write_refusal(site_id):
    """Why a file of the site may not be changed now (a sentence), or None.

    A restore (a WordPress move that failed runs one too) puts another folder in place of the site's files, and an
    install, update or removal writes or deletes them: a file saved meanwhile would be answered as saved and then be
    gone. A backup only reads, and the stop over the disk limit writes nothing.
    """
    what = running(site_id)
    return None if what in (None, "backup", "disk") else busy_sentence(what)


def busy_sentence(what):
    """The sentence refusing a second action while `what` runs."""
    return i18n.Sentence(SAID.get(what, SAID["update"]))


@contextlib.contextmanager
def stopping(site_id):
    """Mark `site_id` as being stopped by a person while the block runs (stop_pressed).

    Stop is never held up by another action, so it can land while an Update or a restore is about to start the site:
    until its state is stored, this is what tells them.
    """
    with _LOCK:
        _STOPS[site_id] = _STOPS.get(site_id, 0) + 1
    try:
        yield
    finally:
        with _LOCK:
            left = _STOPS.pop(site_id, 1) - 1
            if left:
                _STOPS[site_id] = left


def stop_pressed(site_id):
    """Whether a person's Stop of `site_id` is running now."""
    with _LOCK:
        return site_id in _STOPS


@contextlib.contextmanager
def site_claim(site_id, what):
    """Hold `site_id` for `what` while the block runs; yields None when held, else what is running (nothing held)."""
    got = claim(site_id, what)
    try:
        yield got
    finally:
        if got is None:
            release(site_id)
