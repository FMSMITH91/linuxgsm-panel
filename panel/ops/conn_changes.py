"""How many times each remote's address or login has changed, so the SSH pool never keeps a replaced one.

A row read before a change (a monitor sweep's, a page's) still holds the old login after it, and connecting
takes seconds, so closing what is pooled at the moment of the change is not enough: a client opened with the
old login could be pooled just after it, under an unchanged key, and kept warm for days. Each RemoteServer
object is stamped with the count it was read at; ssh_manager/_core counts the changes (note) and asks before
it pools a client (refuse_replaced).
"""
from contextlib import suppress

from sqlalchemy import event
from sqlalchemy.orm import Session, object_session

from panel.db.models import RemoteServer

_COUNTS = {}            # remote row id -> changes since the panel started
_PENDING = "conn_changes"     # Session.info: {row id: object} changed in the open transaction


def note(target):
    """Count one change of `target`'s address or login (or its deletion); its own object is current.

    Called while the change is flushed, so it is counted again once committed (_recount): a row read between
    the two is still the old one, and was stamped with the first count.
    """
    _COUNTS[target.id] = target._conn_read_at = _COUNTS.get(target.id, 0) + 1
    session = object_session(target)
    if session is not None:
        session.info.setdefault(_PENDING, {})[target.id] = target


@event.listens_for(Session, "after_commit")
def _recount(session):
    """Count each change of this transaction once more, now that every later read returns the new row."""
    for rid, target in session.info.pop(_PENDING, {}).items():
        _COUNTS[rid] = target._conn_read_at = _COUNTS.get(rid, 0) + 1


@event.listens_for(Session, "after_rollback")
def _forget(session):
    """Drop what a rolled-back transaction had changed: the committed row is still the one that was read."""
    session.info.pop(_PENDING, None)


def read_at(server):
    """The count `server` was read at (the present one, for a stand-in that was never stamped)."""
    return getattr(server, "_conn_read_at", _COUNTS.get(getattr(server, "id", None), 0))


def refuse_replaced(server, seen, client):
    """Close `client` and raise ConnectionError when `server` has changed, or gone, since the count `seen`.

    It signed in with what was replaced. ConnectionError as for any host that could not be reached: the next
    call reads the row again (OWASP Secrets Management Cheat Sheet, "Secret Lifecycle (Rotation and Revocation)").
    """
    if seen == _COUNTS.get(getattr(server, "id", None), 0):
        return
    with suppress(Exception):
        client.close()
    raise ConnectionError("This host's connection settings changed while connecting. Try again.")


@event.listens_for(RemoteServer, "load")
@event.listens_for(RemoteServer, "refresh")
def _stamp(target, _context, _attrs=None):
    target._conn_read_at = _COUNTS.get(target.id, 0)
