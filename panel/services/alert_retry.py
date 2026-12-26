"""One delayed second attempt for an alert no service took.

notifications.py (the panel's channels) and push_alerts.py (users' own devices) hand the sends of a batch
that failed here. Only sends the service certainly did not take come here: the connection was never made,
or it answered 429 or 503. One whose answer was lost may have been delivered, and sending it again would
show the alert twice, so it is not tried again.

Bounded: one attempt after DELAY seconds, never a third, and at most WAITING_MAX batches waiting. The wait
is a timer of its own, so the next alert is not held behind it, and flush() before a reboot does not wait
for it.
"""
import logging
import threading

_log = logging.getLogger("panel.alert_retry")

DELAY = 30.0            # seconds; well inside every push's TTL
WAITING_MAX = 20
# HTTP answers that say the request was not taken (RFC 6585 4, RFC 9110 15.6.4). Not 500, 502 or 504: a
# gateway answers those for a request the service behind it may have carried out.
NOT_TAKEN_HTTP = frozenset({429, 503})

_lock = threading.Lock()
_waiting = [0]


class NotTaken(str):
    """The reason a send failed, when the service certainly did not take the message."""

    __slots__ = ()


def refused(reason, code):
    """`reason` for an answer with HTTP status `code`, as a NotTaken when that status means not taken."""
    return NotTaken(reason) if code in NOT_TAKEN_HTTP else reason


def like(reason, text):
    """`text` marked NotTaken when `reason` is."""
    return NotTaken(text) if isinstance(reason, NotTaken) else text


def later(fn, *args):
    """Run fn(*args) once, DELAY seconds from now. False (logged) when WAITING_MAX batches already wait."""
    with _lock:
        if _waiting[0] >= WAITING_MAX:
            full = True
        else:
            full = False
            _waiting[0] += 1
    if full:
        _log.warning("too many alerts wait for a second attempt; one batch is not tried again")
        return False
    timer = threading.Timer(DELAY, _run, (fn, args))
    timer.daemon = True
    try:
        timer.start()
    except Exception:  # noqa: BLE001 - an alert must never break the action that raised it
        _done()
        _log.warning("a second attempt could not be scheduled", exc_info=True)
        return False
    return True


def _done():
    with _lock:
        _waiting[0] -= 1


def _run(fn, args):
    try:
        fn(*args)
    except Exception:  # noqa: BLE001 - nothing is above a timer to catch it
        _log.warning("the second attempt to send alerts failed", exc_info=True)
    finally:
        _done()
