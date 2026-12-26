"""How many times each remote's address or login has changed, so the SSH pool never keeps a replaced one.

A row read before a change (a monitor sweep's, a page's) still holds the old login after it, and connecting
takes seconds, so closing what is pooled at the moment of the change is not enough: a client opened with the
old login could be pooled just after it, under an unchanged key, and kept warm for days. Each RemoteServer
object is stamped with the count it was read at; ssh_manager/_core counts the changes (note) and asks before
it pools a client (refuse_replaced).
"""
from contextlib import suppress

from sqlalchemy import event

from panel.db.models import RemoteServer

_COUNTS = {}            # remote row id -> changes since the panel started


def note(target):
    """Count one change of `target`'s address or login (or its deletion); its own object is current."""
    _COUNTS[target.id] = target._conn_read_at = _COUNTS.get(target.id, 0) + 1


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
