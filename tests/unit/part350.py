"""Part 350 of the unit suite: text a game account controls, and jobs that stop a server.

1. Every pattern the panel runs over text a game account writes (LinuxGSM's output, its configs, its console) answers
   in time that grows with the text, not with its square: each is timed over the worst text at its real size limit.

HOW IT RUNS. On part12's app with its transport tripwire armed and every host call stubbed. A timed call is stopped by
a timer when it passes its limit, so a pattern that does not end fails its check instead of holding the suite.
"""
import signal as _sig350
import time as _time350

from unit.part01 import check, eq
from unit.part12 import (P9_HOST, _P9_TRIPPED, _p9, _p9_arm, _p9_delete_server, _p9_new_server,
                         _p9_patch, _p9_patch_sm, _p9_restore_all)
from panel.db.models import GameServer as _GS350, db as _db350
from panel.ops.ssh_manager import _core as _core350
from panel.routes import _shared as _sh350
from panel.services import game_updates as _gu350

_trips350 = len(_P9_TRIPPED)
_CAP350 = _core350._MAX_OUTPUT_BYTES        # what a command's output is cut at: the most one read can hand over


class _Late350(Exception):
    """The timer's: a call that passed its limit."""


def _timed350(fn, limit):
    """(seconds, what fn returned), or (None, None) when it passed `limit` seconds and was stopped."""
    def _stop(_sig, _frame):
        raise _Late350()
    old = _sig350.signal(_sig350.SIGALRM, _stop)
    _sig350.setitimer(_sig350.ITIMER_REAL, limit)
    t0 = _time350.monotonic()
    try:
        got = fn()
        return _time350.monotonic() - t0, got
    except _Late350:
        return None, None
    finally:
        _sig350.setitimer(_sig350.ITIMER_REAL, 0)
        _sig350.signal(_sig350.SIGALRM, old)


# ── 1. LinuxGSM's check-update output ──────────────────────────────────────────────────────────────
_LIMIT350 = 12          # seconds: many times what the linear patterns take, and nothing the old ones could meet
_STEAM350 = ("Checking for update: SteamCMD\n\nUpdate available\n* Local build: 12345678\n* Remote build: 12399999\n"
             "* Branch: public\nhttps://steamdb.info/app/4020/history\n")


def _checked350(gs, out):
    """What the daily check reads for `gs` when its host answers `out`: (seconds, the parsed result)."""
    _p9_patch_sm("run_as_game_user", lambda *a, **k: (out, "", 0))
    return _timed350(lambda: _gu350.check_server(gs), _LIMIT350)


def _check_update350():
    sid = _p9_new_server(P9_HOST, "p350upd", "gmod", 27150, name="p350-upd")
    _p9_arm(who="part350")
    try:
        with _p9.app_context():
            gs = _db350.session.get(_GS350, sid)
            _p9_patch(_sh350, "game_account_write_refusal", lambda *a, **k: None)
            hostile = {"blank lines": "x" + "\n" * (_CAP350 - 2) + "x",
                       "blank lines after a state line": "Update available\n*" + "\n" * (_CAP350 - 20) + "x",
                       "blanks in one line": "* Local build:" + " " * (_CAP350 - 20) + "!",
                       "state lines": "Update available \t!\n" * (_CAP350 // 20)}
            for name, out in hostile.items():
                took, got = _checked350(gs, out)
                check("check-update (game_updates.check_server): %s up to the transport's 8 MB are read within the "
                      "limit" % name, took is not None and got is not None, "took %r, read %r" % (took, got))
            want = {"state": "available", "local": "12345678", "remote": "12399999", "branch": "public", "appid": "4020"}
            eq("check-update (control): LinuxGSM's own lines are read as before, also with blanks and CRs around them",
               [_checked350(gs, o)[1] for o in (_STEAM350, _STEAM350.replace("\n", " \t\r\n").replace("* L", "  * L"))],
               [want, want])
            eq("check-update (control): an update's output longer than what is read still gives the builds printed "
               "before its download log, and the ones printed after one",
               [_checked350(gs, o)[1] for o in (_STEAM350 + "Update state (0x61) downloading\n" * 90000,
                                                "Update state (0x61) downloading\n" * 90000 + _STEAM350)], [want, want])
    finally:
        _gu350.forget(sid)
        _p9_restore_all()
        _p9_delete_server(sid)


_check_update350()


eq("part 350: nothing it drove reached a real transport (part12's tripwire, armed)", _P9_TRIPPED[_trips350:], [])
