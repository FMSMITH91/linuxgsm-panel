"""Part 350 of the unit suite: text a game account controls, and jobs that stop a server.

1. Every pattern the panel runs over text a game account writes (LinuxGSM's output, its configs, its console) answers
   in time that grows with the text, not with its square: each is timed over the worst text at its real size limit.
2. The same for its configs, the console's masking, a failed command's output, a log's carriage returns.

HOW IT RUNS. On part12's app with its transport tripwire armed and every host call stubbed. A timed call is stopped by
a timer when it passes its limit, so a pattern that does not end fails its check instead of holding the suite.
"""
import signal as _sig350
import time as _time350

from unit.part01 import check, eq
from unit.part12 import (P9_ADMIN, P9_HOST, _P9_TRIPPED, _p9, _p9_arm, _p9_client, _p9_delete_server, _p9_json, _p9_new_server,
                         _p9_patch, _p9_patch_sm, _p9_restore_all)
from panel.core import terminal as _term350
from panel.db.models import GameServer as _GS350, db as _db350
from panel.ops.ssh_manager import _core as _core350
from panel.routes import _shared as _sh350, server_files as _sf350
from panel.services import cod_mods as _cod350, console_secrets as _cs350, game_updates as _gu350, monitoring as _mon350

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


# ── 2. Configs, console text and a failed command's output ─────────────────────────────────────────
def _form350(sid, content):
    """The Settings tab's form of a config file that holds `content`: (seconds, {field key: kind})."""
    _p9_patch_sm("read_file", lambda *a, **k: (content, None))
    took, r = _timed350(lambda: _p9_client(P9_ADMIN).get("/api/server/%d/game-config/form?path=serverfiles/p350.ini" % sid), 60)
    form = (_p9_json(r) or {}).get("form") if r is not None else None
    return took, {f["key"]: f["kind"] for g in (form or {}).get("groups") or [] for f in g["fields"]}


def _config_form350(sid):
    _p9_patch(_sf350, "_read_refused", lambda *a, **k: None)
    field = "; %s1%sx\nk%%d=0\n" % ("0no " * 50, " " * 340)
    n = 1024 * 1024 // len(field % 1000)
    took, kinds = _form350(sid, "".join(field % i for i in range(n)))
    check("config form (GET game-config/form): a 1 MB file whose every 0/1 field has a help of long blank runs opens "
          "within the limit", took is not None and took < 25 and len(kinds) > 1000, "took %r for %d fields" % (took, len(kinds)))
    helps = {"a": "0 = off, 1 = on", "b": "1: enabled   0:   disabled", "c": "logfile - 0 = disabled, 1 = enabled",
             "d": "( 0 / 1 )", "e": "0no 1 yes", "f": "the player limit, 1 is one player", "g": "0 = off",
             "h": "10 = off, 21 = on"}
    kinds = _form350(sid, "".join("; %s\n%s=0\n\n" % (h, k) for k, h in helps.items()))[1]
    eq("config form (control): a 0/1 field is a switch when its help says which is off and which is on, else text",
       kinds, {"a": "bool", "b": "bool", "c": "bool", "d": "bool", "e": "bool", "f": "text", "g": "text", "h": "text"})


def _console350(sid):
    """The console's masking with a config of many secrets, through the page's window read (GET /api/console)."""
    log = "[12:00] a player said hi\n\nrcon_password hunter22 loaded, port 27015"
    cfg = {"text": ""}
    _p9_patch_sm("lgsm_cfg_texts", lambda *a, **k: ["", "", cfg["text"], "", ""])

    def _shown(text):
        with _p9.app_context():
            cfg["text"] = text
            _cs350.forget(sid)
            return _timed350(lambda: _cs350.mask_for(_db350.session.get(_GS350, sid), log * 800), _LIMIT350)
    many = "".join('k%d="secret%d"\n' % (i, i) for i in range(400000))
    for name, text in (("400,000 secret settings", many), ("501 secret settings", "".join(many.splitlines(True)[:501]))):
        took, got = _shown(text)
        check("console masking (mask_for): a secrets file of %s is answered within the limit, every line with text "
              "withheld and saying why" % name, took is not None and set(got.split("\n")) == {"", _cs350.WITHHELD}
              and got.count("\n") == (log * 800).count("\n"), "took %r, lines %r" % (took, sorted(set((got or "").split("\n")))[:3]))
    took, got = _shown("".join(many.splitlines(True)[:499]) + 'rconpassword="hunter22"\n')
    check("console masking (control): with 500 secret settings the text is shown, its secrets masked",
          took is not None and "hunter22" not in got and "a player said hi" in got and "port 27015" in got, repr(got)[:200])


def _outputs350():
    """A failed local command's own output, and a console log's line of carriage returns."""
    lines = "x" + "\n" * (_CAP350 - 2) + "x"
    took, got = _timed350(lambda: _core350.privileged_outcome("helper", lines, "", 1), _LIMIT350)
    eq("a failed command's 8 MB of blank lines is classed within the limit (privileged_outcome)", (took is not None, got),
       (True, "failed"))
    took, got = _timed350(lambda: _mon350._probe_reply_token(None, lines, 1), _LIMIT350)
    # Its own handler takes the timer's stop too, so a call that was stopped shows in the time alone.
    check("...and so is a host check's reply (monitoring._probe_reply_token)", took is not None and took < _LIMIT350 - 1,
          "took %r, %r" % (took, got))
    said = ["sudo: a password is required", "  sudo:  a password is required", "ok\n\n\tsudo: a password is required\n"]
    eq("...(control) a sudo refusal is still named, with blanks before it and after other lines",
       ([_core350.privileged_outcome("helper", "", s, 1) for s in said], [_mon350._probe_reply_token(None, s, 1) for s in said]),
       (["refused"] * 3, ["sudo_password_required"] * 3))
    cap = _CAP350 // 2
    took, got = _timed350(lambda: _term350.render_line("a" * (cap // 2) + "\rb" * (cap // 4)), _LIMIT350)
    check("a line of a million carriage returns in 4 MB of output renders within the limit", took is not None and got == "b" + "a" * (cap // 2 - 1),
          "took %r, %r" % (took, (got or "")[:20]))
    eq("...(control) a carriage return overwrites from the line's start and leaves the tail it does not cover",
       [_term350.apply_carriage_returns(t) for t in ("abcdef\rxy", "abc\rxyz1\r\rQ", "abc\r", "\r\r", "\rab\rc\r")],
       ["xycdef", "Qyz1", "abc", "", "cb"])


def _cod_mods350():
    """The fs_game switch over a start line of blanks as long as a config may be."""
    took, got = _timed350(lambda: _cod350.with_fs_game('"a' + " \t" * (_core350.LGSM_CFG_READ_MAX // 2 - 2) + 'b"', "mods/x"), _LIMIT350)
    check("mod switch (cod_mods.with_fs_game): a start line of 1 MB of blanks is edited within the limit",
          took is not None and got.startswith('"+set fs_game mods/x a'), "took %r" % took)
    eq("mod switch (control): the old fs_game is taken out, wherever it is, with its blanks",
       [_cod350.with_fs_game(r, v) for r, v in (('"+set a 1 \t +set fs_game mods/old"', "mods/new"),
                                                ('"+set fs_game mods/old  +set a 1"', ""), ('"+set a 1  +set fs_game x"', ""))],
       ['"+set fs_game mods/new +set a 1"', '"+set a 1"', '"+set a 1"'])


def _texts350():
    sid = _p9_new_server(P9_HOST, "p350txt", "gmod", 27151, name="p350-txt")
    _p9_arm(who="part350")
    try:
        _config_form350(sid)
        _console350(sid)
        _outputs350()
        _cod_mods350()
    finally:
        _cs350.forget(sid)
        _p9_restore_all()
        _p9_delete_server(sid)


_texts350()


eq("part 350: nothing it drove reached a real transport (part12's tripwire, armed)", _P9_TRIPPED[_trips350:], [])
