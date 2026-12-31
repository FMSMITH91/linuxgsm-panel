"""Draining a remote command to its end, within bounds.

_core's paramiko transport reads a command through _drain_exec. Why the drain works the way it does is told
in _core, above _DRAIN_IDLE_FLOOR.
"""
import contextlib
import contextvars
import logging
import socket
import time

_log = logging.getLogger("panel.ssh")

# What is kept of one stream of a command's output; the rest is read and discarded.
KEEP_BYTES = 8 * 1024 * 1024

# Silence is not the only way to never answer. A LinuxGSM script is its game account's own file, and
# one that prints without end moved a stream on every pass, so the silence bound never began: its
# `check-update` held the one loop that runs every host's updates and website disk limits until the
# panel restarted. Two bounds on a talking command (OWASP Denial of Service Cheat Sheet, "Software
# Design Concepts": input must not decide how much is spent):
#
# * a SHORT READ (_short_read: LinuxGSM's check-update and details, and every read_as_game_user) ends at
#   its caller's timeout, as it does on the other two transports, and never before _SHORT_READ_FLOOR;
# * any other command, only once its output is past KEEP_BYTES, so nothing more of it is kept,
#   AND its caller's timeout (_DRAIN_IDLE_FLOOR at least) has passed. An update, a backup or an apt run
#   that takes hours is not touched: it passes a timeout of its own, or prints far less than that.
_SHORT_READ_FLOOR = 60
_SHORT_READ = contextvars.ContextVar("ssh_short_read", default=False)
# Blocks one stream is read for before the other stream and the clock get their turn.
_DRAIN_PASS_BLOCKS = 64


@contextlib.contextmanager
def _short_read(on=True):
    """Hold the commands run in the block to their timeout by the clock, on a direct SSH host too."""
    token = _SHORT_READ.set(bool(on))
    try:
        yield
    finally:
        _SHORT_READ.reset(token)


def _limits(timeout, silence):
    """_drain_exec's bounds for a command whose caller waits `timeout` seconds (None: no limit of its own)."""
    return {"idle_limit": silence, "full_deadline": silence,
            "deadline": max(timeout or 0, _SHORT_READ_FLOOR) if _SHORT_READ.get() else None}


def _drain_exec(chan, max_bytes=KEEP_BYTES, idle_limit=None, deadline=None, full_deadline=None):
    """Read stdout+stderr to EOF, then the exit status. Returns (out, err, rc, truncated).

    `idle_limit` (seconds): give up when neither stream has moved and no exit status has arrived
    for that long — close the channel and answer rc -1. None waits as long as the remote keeps the
    channel open, which is what the loop did before it had a bound.

    `deadline` (seconds): give up that long after the start, however much the command still prints.
    `full_deadline`: the same, but only once a stream is past `max_bytes`.
    """
    out, err = bytearray(), bytearray()
    state = {"truncated": False}
    chan.settimeout(0.0)          # non-blocking; we poll and yield rather than block on one stream
    started = last_moved = time.monotonic()
    while True:
        state["moved"] = False
        try:
            _drain_ready(chan.recv_ready, chan.recv, out, max_bytes, state)
            _drain_ready(chan.recv_stderr_ready, chan.recv_stderr, err, max_bytes, state)
        except (socket.timeout, OSError):
            pass                  # raced recv_ready(); the loop re-checks
        now = time.monotonic()
        last_moved = now if state["moved"] else last_moved
        if not state["moved"] and _drained(chan):
            break
        why = _over_limit(now - started, now - last_moved, idle_limit,
                          full_deadline if deadline is None and state["truncated"] else deadline)
        if why:
            return _drain_gave_up(chan, out, err, why, state["truncated"])
        # eventlet-patched, so this yields: a flood must not keep every other greenlet waiting either.
        time.sleep(0 if state["moved"] else 0.01)
    return bytes(out), bytes(err), chan.recv_exit_status(), state["truncated"]


def _drained(chan):
    """Whether the command has exited and nothing it printed is left to read."""
    return chan.exit_status_ready() and not chan.recv_ready() and not chan.recv_stderr_ready()


def _over_limit(ran, silent, idle_limit, deadline):
    """Why a command that ran `ran` seconds, the last `silent` of them without a byte, is given up on, or ""."""
    if deadline is not None and ran > deadline:
        return "still running after %ds" % int(deadline)
    if idle_limit is not None and silent > idle_limit:
        return "no output and no exit status for %ds" % int(idle_limit)
    return ""


def _drain_ready(ready, recv, buf, max_bytes, state):
    """Read one stream of an exec channel into `buf` while `ready()` says it has data, a pass's worth at most.

    Sets state["moved"] on any bytes and state["truncated"] once `buf` is full (the rest is read
    and discarded), each as it happens — so a recv that raises part-way, which the caller catches,
    still leaves what this pass had already seen.
    """
    for _ in range(_DRAIN_PASS_BLOCKS):
        if not ready():
            break
        b = recv(65536)
        if not b:
            break
        state["moved"] = True
        if len(buf) < max_bytes:
            buf += b[:max_bytes - len(buf)]
        else:
            state["truncated"] = True


def _drain_gave_up(chan, out, err, why, truncated):
    """Close a channel that will not be waited for any longer (`why`); the rc -1 "timed out" answer."""
    try:
        chan.close()
    except Exception:
        _log.debug("could not close an abandoned exec channel", exc_info=True)
    _log.warning("remote command given up on: %s", why)
    msg = b"command timed out: " + why.encode()
    return bytes(out), (bytes(err) + b"\n" + msg).lstrip(), -1, truncated
