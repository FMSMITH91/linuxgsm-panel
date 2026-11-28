"""Part 334 of the unit suite: polish and hardening (stdin writes, the row editor, upload sweeps, deadlines, websites).

1. A command's stdin on a direct-SSH remote (core/stdin_chunks.write_channel_stdin, through files.write_file and
   run_command): a write the channel timed out on fails the command instead of sending EOF early and reporting the
   cut-short copy saved; a command that exited without reading its stdin still answers with its own status. The
   file write itself (files._write_one_shot, run by bash over this part's own tree) renames its staged copy only
   when it holds every byte sent: a stdin cut short at a 4-character boundary leaves the file as it was.

HOW IT RUNS. The direct-SSH transport over a stand-in client (no network); the file writer's command by bash over a
temporary home of this part's own, with the stdin it would have read. Nothing reaches a host.
"""
import os
import shutil as _shutil334
import socket as _socket334
import subprocess as _sp334  # nosec B404 - runs bash over this part's own fixture tree
import tempfile as _tempfile334
import time as _time334
from types import SimpleNamespace as _NS334

from unit.part01 import check
from unit.part12 import (P9_ADMIN, P9_HOST, _P9_TRIPPED, _p9, _p9_arm, _p9_client, _p9_delete_server, _p9_new_server,
                         _p9_patch, _p9_patch_sm, _p9_restore_all)
from panel.db.models import GameServer as _GS334, db as _db334
from panel.ops.ssh_manager import _core as _core334, files as _files334

_TMP334 = _tempfile334.mkdtemp(prefix="p334-")
_SECTIONS334, _CLEANUPS334 = [], [lambda: _shutil334.rmtree(_TMP334, ignore_errors=True)]


# ════════════════════════════════════════════════════════════════════════════════════════════════
# 1. stdin on a direct-SSH remote, and the file write's byte count
# ════════════════════════════════════════════════════════════════════════════════════════════════
class _Chan334:
    """An exec channel: the command has ended already (`ended`), or ends once its stdin is shut."""

    def __init__(self, ended=False, rc=0):
        self.closed, self.ended, self.rc, self.shut = ended, ended, rc, False

    def exit_status_ready(self):
        return self.ended or self.shut

    def shutdown_write(self):
        self.shut = True

    def settimeout(self, _t):
        return None

    def recv_ready(self):
        return False

    def recv_stderr_ready(self):
        return False

    def recv(self, _n):
        return b""

    def recv_stderr(self, _n):
        return b""

    def recv_exit_status(self):
        return self.rc

    def close(self):
        self.closed = True


class _Stdin334:
    """A channel's stdin file: the second write raises `fails` (the first goes through)."""

    def __init__(self, chan, fails):
        self.channel, self.fails, self.writes = chan, fails, 0

    def write(self, _piece):
        self.writes += 1
        if self.writes >= 2:
            raise self.fails

    def flush(self):
        return None


class _Client334:
    def __init__(self, chan, fails):
        self.chan, self.fails, self.stdin = chan, fails, None

    def exec_command(self, _command, timeout=None):
        self.stdin = _Stdin334(self.chan, self.fails)
        return self.stdin, _NS334(channel=self.chan), _NS334(channel=self.chan)


def _ssh_write334(chan, fails):
    """files.write_file over the direct-SSH transport and a stand-in client: its answer, or the exception's class name."""
    client = _Client334(chan, fails)
    _p9_patch(_core334, "get_connection", lambda _server: client)
    remote = _NS334(is_local=False, auth_method="password", sudo_enabled=False, id=334)
    try:
        return _files334.write_file(remote, "p334u", "serverfiles/a.cfg", "x" * (200 * 1024)), client.stdin.writes
    except Exception as e:  # noqa: BLE001 - which exception is what the check reads
        return type(e).__name__, client.stdin.writes, str(e)[:300]
    finally:
        _p9_restore_all()


def _stdin_checks334():
    timed_out = _ssh_write334(_Chan334(), _socket334.timeout("timed out"))
    check("stdin (direct SSH): a write the channel timed out on (the remote stopped reading) fails the file write "
          "(ConnectionError from run_command) instead of sending EOF and reporting the file saved",
          timed_out[:2] == ("ConnectionError", 2), repr(timed_out))
    ended = _ssh_write334(_Chan334(ended=True, rc=1), OSError("Socket is closed"))
    check("stdin (direct SSH): ...while a command that exited without reading its stdin (a host-side refusal) "
          "still answers with its own status, no exception (control)", ended == ((False, ""), 2), repr(ended))


_HOME334 = os.path.join(_TMP334, "home", "p334u")


def _shell334(cut):
    """shell_as_game_user over bash and this part's home; the stdin cut to `cut` of its length (4-char boundary)."""
    def run(_server, _user, script, timeout=30, selfname=None, stdin_text=None):
        feed = b"".join(bytes(p) for p in stdin_text)
        n = int(len(feed) * cut) // 4 * 4
        r = _sp334.run(["/bin/bash", "-c", script.replace("/home/p334u", _HOME334)], capture_output=True,  # nosec B603
                       timeout=60, input=feed[:n], env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        return r.stdout.decode(), r.stderr.decode(), r.returncode
    return run


def _bytes_checks334():
    target = os.path.join(_HOME334, "serverfiles", "a.cfg")
    got = {}
    for name, cut in (("cut", 0.5), ("whole", 1)):
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "w", encoding="utf-8") as fh:
            fh.write("old\n")
        _p9_patch(_core334, "shell_as_game_user", _shell334(cut))
        try:
            ok = _files334.write_file(_NS334(), "p334u", "serverfiles/a.cfg", "n" * (120 * 1024))
        finally:
            _p9_restore_all()
        with open(target, encoding="utf-8") as fh:
            body = fh.read()
        got[name] = (ok[0], body if len(body) < 10 else len(body), sorted(os.listdir(os.path.dirname(target))))
    check("files: a stdin cut short at a 4-character boundary (base64 -d still exits 0) fails the write, and the "
          "file keeps its old text with no staged copy left", got["cut"] == (False, "old\n", ["a.cfg"]), repr(got))
    check("files: ...while the whole stdin replaces the file (control)",
          got["whole"] == (True, 120 * 1024, ["a.cfg"]), repr(got))


_SECTIONS334 += [_stdin_checks334, _bytes_checks334]


# ════════════════════════════════════════════════════════════════════════════════════════════════
# The run
# ════════════════════════════════════════════════════════════════════════════════════════════════
try:
    for _section334 in _SECTIONS334:
        try:
            _section334()
        except Exception:  # noqa: BLE001 - one section's crash is its failure, and the others still run
            import traceback as _tb334
            check("part334: %s ran to its end" % _section334.__name__, False, _tb334.format_exc()[-1500:])
        finally:
            _p9_restore_all()
finally:
    _p9_restore_all()
    for _cleanup334 in _CLEANUPS334:
        _cleanup334()
