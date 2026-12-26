"""Part 350 of the unit suite: text a game account controls, and jobs that stop a server.

1. Every pattern the panel runs over text a game account writes (LinuxGSM's output, its configs, its console) answers
   in time that grows with the text, not with its square: each is timed over the worst text at its real size limit.
2. The same for its configs, the console's masking, a failed command's output, a log's carriage returns.
3. A server a wipe, a world reset or the nightly update stopped runs again whatever cut the job off (a dropped
   connection, a panel that restarted), its world is deleted at most once, and a reset that left it down is no success.
   The panel does not restart itself meanwhile, a person's Stop is kept, and three failed starts end in an alert.
4. JSON nested deeper than the parser goes reads as unreadable instead of raising.

HOW IT RUNS. On part12's app with its transport tripwire armed and every host call stubbed. A timed call is stopped by
a timer when it passes its limit, so a pattern that does not end fails its check instead of holding the suite.
"""
import signal as _sig350
import time as _time350
from types import SimpleNamespace as _NS350

from unit.part01 import check, eq
from unit.part12 import (P9_ADMIN, P9_HOST, _P9_TRIPPED, _p9, _p9_arm, _p9_client, _p9_delete_server, _p9_json, _p9_new_server,
                         _p9_patch, _p9_patch_sm, _p9_restore_all)
from panel.core import config as _cfg350, terminal as _term350
from panel.db.models import GameServer as _GS350, db as _db350
from panel.ops import system_ops as _so350
from panel.ops.ssh_manager import _core as _core350, cron as _cron350, game as _game350
from panel.routes import (_shared as _sh350, mc_lists as _ml350, server_detail as _sd350, server_files as _sf350,
                          wipe_schedule as _wr350)
from panel.services import (cod_mods as _cod350, console_secrets as _cs350, fctr_mods as _fm350, game_updates as _gu350,
                            game_updates_run as _gr350, host_reboot as _hr350, lgsm_players as _lgp350, mc_packs as _mcp350,
                            modrinth as _mr350, monitoring as _mon350, notifications as _nt350, stopped_servers as _ss350,
                            wipe_schedule as _ws350, world_reset as _wwr350)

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


# ── 3. A server a job stopped is started again, and nothing is deleted twice ───────────────────────
class _Killed350(BaseException):
    """The panel's process ending in the middle of a job: no handler of the job's runs."""


class _Host350:
    """A game host in memory: whether the server runs, what was run on it, how often its world was deleted.

    `on[command]` is a list of what the next runs of it meet: "unsent" (the connection did not open), "dropped" (it ran,
    the connection dropped under it), "died" (it ran, the panel's process ended), "failed" (it did nothing, rc 1).
    """

    def __init__(self, up=True, **on):
        self.up, self.log, self.deleted, self.on, self.alerts, self.busy = up, [], 0, on, [], []

    def _act(self, cmd):
        """Run `cmd` as its next planned way; True when it did its work and answered."""
        self.log.append(cmd)
        how = (self.on.get(cmd) or [None]).pop(0) if self.on.get(cmd) else None
        if how == "unsent":
            exc = ConnectionError("no connection")
            exc.command_started = False
            raise exc
        if how == "failed":
            return False
        if cmd in ("stop", "start"):
            self.up = cmd == "start"
        elif cmd in ("delete", "full-wipe"):
            self.deleted += 1
            self.up = self.up and how is None       # cut off after the wipe's stop, before its start
        if how == "dropped":
            exc = ConnectionError("Command failed: Socket is closed")
            exc.command_started = True
            raise exc
        if how == "died":
            raise _Killed350(cmd)
        return True

    def lgsm(self, remote, user, action, **k):
        ok = self._act(action)
        said = _WIPED350 if action == "full-wipe" else "[  OK  ] %s" % action
        return (said, "", 0) if ok else ("[ FAIL ] %s" % action, "", 1)

    def shell(self, remote, user, sh, **k):
        if "echo __WWR_UP__" in sh:
            return "__WWR_UP__\n" if self.up else "__WWR_DOWN__\n", "", 0
        ok = self._act("delete")
        return ("__WWR_GONE__\n__WWR_DELETED__\n", "", 0) if ok else ("__WWR_BUSY__\n", "", 4)

    def backup(self, *a, **k):
        self.busy.append(_hr350.panel_host_busy())
        ok = self._act("backup")
        return ok, "Backed up" if ok else "disk full", False

    def safe_start(self, remote, gs):
        if self.up:
            return "running", ""
        return ("started", "") if self._act("start") else ("failed", "no such file")

    def run_action(self, app, gs, remote, action, actor, **k):
        ok = self._act(action)
        k["on_done"](ok, "" if ok else "%s failed" % action)
        return True, "started"


_WIPED350 = "[  OK  ] Stopping rustserver: Rust Server\n[ START ] Wiping rustserver: Full wipe\nSuccess! Full wipe\n"
_CRON350 = "0 3 * * *"


def _stubs350(host):
    """Every host call of the wipes, the nightly update and the recovery, answered by `host`."""
    _p9_arm(who="part350")
    _p9_patch(_sh350, "_marked_backup", host.backup)
    _p9_patch(_sh350, "_alert_backup", lambda app, gs, title, text, *a, **k: host.alerts.append(title))
    _p9_patch(_sh350, "_reboot_holds", lambda gs: False)
    _p9_patch(_sh350, "game_account_write_refusal", lambda *a, **k: None)
    _p9_patch(_sh350, "get_server_status", lambda *a, **k: "online" if host.up else "offline")
    _p9_patch(_lgp350, "allowance_seconds", lambda *a, **k: 0)
    _p9_patch(_lgp350, "timeout_for", lambda *a, **k: 900)
    _p9_patch(_hr350, "probe_server", lambda remote, gs: {"session": 1 if host.up else 0})
    _p9_patch(_hr350, "safe_start", host.safe_start)
    _p9_patch(_nt350, "notify", lambda kind, title, text, *a, **k: host.alerts.append(title))
    _p9_patch(_sd350, "_run_action", host.run_action)
    _p9_patch(_wwr350, "plan_for", lambda gs: ({"world": True, "remove": ["world"]}, None))
    _p9_patch(_wwr350, "script", lambda *a, **k: "p350 delete")
    _p9_patch(_wwr350, "outcome", lambda text, rc, plan: ("done", "world deleted") if rc == 0 else ("refused", "in use"))
    _p9_patch_sm("run_as_game_user", host.lgsm)
    _p9_patch_sm("shell_as_game_user", host.shell)


def _pend350(sid, kind):
    """A wipe of server `sid` that came due an hour ago, its backup not taken yet."""
    with _p9.app_context():
        gs = _db350.session.get(_GS350, sid)
        now = _time350.time()
        _ws350.put(sid, dict(_ws350.identity(gs), kind=kind, preset="custom", at="", cron=_CRON350, tz="UTC", wait_empty=False,
                             anchor=now - 7200, pending_since=now - 3600, backed_up=0, tried=0, wait=""))


def _pass350(what):
    """One sweep or one recovery pass, whose process may end inside it."""
    try:
        what()
    except _Killed350:
        with _ss350._lock:
            _ss350._held.clear()        # a new process holds nothing


def _wipe350(sid, kind, host, passes=3):
    """`passes` rounds of the wipe sweep, each followed by a recovery pass, minutes apart. -> what became of it."""
    _pend350(sid, kind)
    _stubs350(host)
    try:
        now = _time350.time()
        for n in range(passes):
            _ss350._next.clear()
            if _ws350.get(sid):
                _ws350.patch(sid, tried=0)
            _pass350(lambda n=n: _wr350.sweep(_p9, now=now + n * 600))
            _pass350(lambda: _ss350.recover_pass(_p9))
        last = (_ws350.get(sid) or {}).get("last") or {}
        return {"up": host.up, "deleted": host.deleted, "ok": last.get("ok"), "said": last.get("detail") or "",
                "marked": bool((_cfg350.config_value("stopped_by_job") or {}).get(str(sid))), "log": host.log,
                "alerts": host.alerts, "pending": bool((_ws350.get(sid) or {}).get("pending_since"))}
    finally:
        _p9_restore_all()
        _ws350.put(sid, None)
        _ss350.clear(sid)
        _mon350._end_offline_window(sid)


def _facts350(got, *keys):
    return {k: got[k] for k in keys}


def _resets350(sid):
    want = {"up": True, "deleted": 1, "ok": True, "marked": False}
    got = _wipe350(sid, "reset", _Host350(backup=["dropped"]))
    eq("world reset (wipe_schedule.sweep): a connection that drops during the backup leaves the server running, and the next "
       "try deletes the world once and starts it again", (_facts350(got, *want), got["log"][:4]),
       (want, ["stop", "backup", "start", "stop"]))
    got = _wipe350(sid, "reset", _Host350(backup=["dropped"], start=["unsent"]))
    eq("world reset: ...also when that start cannot be sent either: the recovery pass (stopped_servers.recover_pass) starts it",
       _facts350(got, *want), want)
    got = _wipe350(sid, "reset", _Host350(backup=["died"]))
    eq("world reset: a panel that restarts during the backup starts the server it had stopped, then resets it once",
       _facts350(got, *want), want)
    got = _wipe350(sid, "reset", _Host350(delete=["died"]))
    eq("world reset: a panel that restarts while the world is deleted never deletes again; the server is started, and the "
       "reset is recorded as cut off", (_facts350(got, "up", "deleted", "ok", "marked", "pending"), "not run again" in got["said"]),
       ({"up": True, "deleted": 1, "ok": False, "marked": False, "pending": False}, True))
    got = _wipe350(sid, "reset", _Host350(start=["failed"]), passes=1)
    eq("world reset: one that deleted the world but did not get the server running again is not recorded as a success, its "
       "alert says the server is not running, and the recovery pass starts it",
       (got["ok"], got["alerts"], got["up"], got["deleted"], got["marked"]),
       (False, ["Scheduled wipe done, but the server is not running"], True, 1, False))
    got = _wipe350(sid, "reset", _Host350(up=False))
    eq("world reset (control): a server its operator had stopped is reset and stays stopped",
       (_facts350(got, "up", "deleted", "ok", "marked"), got["log"]),
       ({"up": False, "deleted": 1, "ok": True, "marked": False}, ["backup", "delete"]))
    host = _Host350()
    got = _wipe350(sid, "reset", host)
    eq("panel restart (host_reboot.panel_host_busy): refused while a reset holds a server, allowed once it has ended",
       ([str(b) for b in host.busy], _facts350(got, *want), _ss350.running()), ([str(_ss350.RESTART_REFUSED)], want, False))


def _unstored350(sid):
    """A config.json that takes no mark: the reset stops nothing."""
    host = _Host350()
    _pend350(sid, "reset")
    _stubs350(host)

    def _refuse(*a, **k):
        raise _cfg350.ConfigUnreadable("p350")
    _p9_patch(_ss350, "update_config", _refuse)
    try:
        _wr350.sweep(_p9)
        eq("world reset: when the mark cannot be stored nothing is stopped and the reset waits",
           (host.log, bool(_ws350.get(sid).get("pending_since"))), ([], True))
    finally:
        _p9_restore_all()
        _ws350.put(sid, None)


def _gives_up350(sid):
    host = _Host350(backup=["died"], start=["failed"] * 9)
    got = _wipe350(sid, "reset", host, passes=6)
    eq("a server that does not start: three tries, then an alert that it was left stopped, the wipe ended without deleting",
       (host.log.count("start"), host.deleted, got["ok"], sorted(host.alerts)),
       (3, 0, False, ["Scheduled wipe did not run", "Server left stopped"]))


def _rust350(sid):
    got = _wipe350(sid, "full", _Host350(**{"full-wipe": ["died"]}))
    eq("Rust wipe: a panel that restarts while LinuxGSM's wipe has the server stopped starts it again and never wipes twice",
       (_facts350(got, "up", "deleted", "ok", "marked", "pending"), "not run again" in got["said"]),
       ({"up": True, "deleted": 1, "ok": False, "marked": False, "pending": False}, True))
    got = _wipe350(sid, "full", _Host350(**{"full-wipe": ["unsent"]}))
    eq("Rust wipe (control): one never sent is tried again and wipes once",
       _facts350(got, "up", "deleted", "ok", "marked"), {"up": True, "deleted": 1, "ok": True, "marked": False})


def _nightly350(sid, host):
    """One nightly update of the server with a backup first, then a recovery pass."""
    _stubs350(host)
    try:
        with _p9.app_context():
            gs = _db350.session.get(_GS350, sid)
            _pass350(lambda: _gr350.update_game(_p9, gs, "p350 window", True))
        mid = bool((_cfg350.config_value("stopped_by_job") or {}).get(str(sid)))
        _ss350._next.clear()
        _pass350(lambda: _ss350.recover_pass(_p9))
        return host.up, mid, host.alerts, host.log
    finally:
        _p9_restore_all()
        _ss350.clear(sid)
        _mon350._end_offline_window(sid)


def _updates350(sid):
    up, mid, alerts, log = _nightly350(sid, _Host350(update=["died"]))
    eq("nightly update (game_updates_run.update_game): a panel that restarts during it starts the server it had stopped, and "
       "says so", (up, mid, len(alerts), "interrupted" in "".join(alerts), log), (True, True, 1, True, ["stop", "backup", "update", "start"]))
    up, mid, alerts, log = _nightly350(sid, _Host350(start=["failed"]))
    eq("nightly update: a server its own start left stopped is started by the recovery pass, with the one alert it already had",
       (up, mid, len(alerts), log[-2:]), (True, True, 1, ["start", "start"]))
    eq("nightly update (control): one that goes through leaves no mark and no alert; a stopped server is left stopped",
       (_nightly350(sid, _Host350())[:3], _nightly350(sid, _Host350(up=False))),
       ((True, False, []), (False, False, [], ["backup", "update"])))


def _person350(sid):
    """A person's Stop after a cut-off job, and the panel's own restart button during one."""
    host = _Host350(up=False)
    with _p9.app_context():
        gs = _db350.session.get(_GS350, sid)
        _ss350.mark(gs, _ss350.UPDATE, "p350")
    real = _sd350._run_action
    _stubs350(host)
    _p9_patch(_sd350, "_run_action", real)
    _p9_patch(_sd350, "_pck_power_refusal", lambda *a, **k: "p350: it is already stopped")
    asked = []
    _p9_patch(_so350, "panel_self_update", lambda *a, **k: asked.append(1) or (False, "p350 stand-in"))
    client = _p9_client(P9_ADMIN)
    try:
        client.post("/api/server/%d/action" % sid, json={"action": "stop"})
        _ss350._next.clear()
        _ss350.recover_pass(_p9)
        eq("a person's Stop (POST /api/server/<id>/action) of a server a job left stopped: nothing starts it again",
           (host.log, _cfg350.config_value("stopped_by_job")), ([], {}))
        with _ss350.job(sid):
            r = client.post("/api/panel/update")
            first = r.status_code, list(asked)
            _p9_patch(_ss350, "MAX_HOLD", 0)
            client.post("/api/panel/update")
        eq("Update panel (POST /api/panel/update): 409 while a job may have a server stopped; a job past the longest hold does "
           "not keep it out", (first, asked), ((409, []), [1]))
    finally:
        _p9_restore_all()
        _ss350.clear(sid)
        _mon350._end_offline_window(sid)


def _retry350(sid, answer, passes=12):
    """A cut-off job's server and `passes` recovery passes a minute apart: (the seconds it was asked at, mark left)."""
    clock, asked = [0], []

    def ask(remote, gs):
        asked.append(clock[0])
        return answer(clock[0])
    _stubs350(_Host350(up=False))
    _p9_patch(_hr350, "safe_start", ask)
    _p9_patch(_ss350, "_WINDOW_TRIES", 1)
    _p9_patch(_ss350, "time", _NS350(time=_time350.time, monotonic=lambda: 1000.0 + clock[0], sleep=lambda s: None))
    try:
        with _p9.app_context():
            _ss350.mark(_db350.session.get(_GS350, sid), _ss350.WIPE, "p350")
        for n in range(passes):
            clock[0] = n * 60
            _ss350.recover_pass(_p9)
        return asked, bool((_cfg350.config_value("stopped_by_job") or {}).get(str(sid)))
    finally:
        _p9_restore_all()
        _ss350._next.clear()
        _ss350.clear(sid)
        _mon350._end_offline_window(sid)


def _retries350(sid):
    eq("recovery (stopped_servers.recover_pass): a first try that meets LinuxGSM's 5-minute monitor is made again a minute "
       "later, not every 5 minutes into the monitor again",
       _retry350(sid, lambda at: ("wait", "inflight") if at % 300 < 15 else ("running", "")), ([0, 60], False))
    eq("recovery: ...also one that came outside safe_start's part of the minute",
       _retry350(sid, lambda at: ("wait", "window") if at < 60 else ("started", "")), ([0, 60], False))
    eq("recovery (control): a host that does not answer is asked every 5 minutes, and the mark stays",
       _retry350(sid, lambda at: ("wait", "the host did not answer")), ([0, 300, 600], True))


def _stopped350():
    mc = _p9_new_server(P9_HOST, "p350mc", "mc", 27152, name="p350-mc")
    rust = _p9_new_server(P9_HOST, "p350rust", "rust", 27153, name="p350-rust")
    try:
        _resets350(mc)
        _unstored350(mc)
        _gives_up350(mc)
        _retries350(mc)
        _rust350(rust)
        _updates350(mc)
        _person350(mc)
    finally:
        _p9_restore_all()
        _p9_delete_server(mc)
        _p9_delete_server(rust)


_stopped350()


# ── 4. JSON a game account or an outside service sent, nested deeper than the parser goes ──────────
def _nested350():
    deep = "[" * 400000
    asks = {"a world's pack list (mc_packs.world_list)": lambda: _mcp350.world_list(deep),
            "a server jar's version.json (mc_packs._jar_id)": lambda: _mcp350._jar_id(deep),
            "Factorio's mod-list.json (fctr_mods.mod_list)": lambda: _fm350.mod_list(deep),
            "Paper's version_history.json (modrinth.paper_mc_version)": lambda: _mr350.paper_mc_version(deep),
            "a whitelist (mc_lists.mcl_parse)": lambda: _ml350.mcl_parse(deep),
            "a player count's reply (cron._gamedig_reply)": lambda: _cron350._gamedig_reply(None, "p350", "x"),
            "a batch of them (cron._batch_reply)": lambda: _cron350._batch_reply(deep),
            "a player list's (game._gamedig_players_from_output)": lambda: _game350._gamedig_players_from_output('{"p":' + deep)}
    _p9_patch(_core350, "shell_as_game_user", lambda *a, **k: (deep, "", 0))
    got = {}
    for name, ask in asks.items():
        try:
            got[name] = ask()
        except RecursionError:
            got[name] = "RecursionError"
    _p9_restore_all()
    eq("JSON nested 400,000 deep reads as not readable, like any other text that is not the file's shape", got,
       dict.fromkeys(asks))
    eq("...(control) the same readers read a normal file",
       (_mcp350.world_list("[]"), _mcp350._jar_id('{"id": "1.21.4"}'),
        _mr350.paper_mc_version('{"currentVersion": "1.21.4-212-abc (MC: 1.21.4)"}')), ([], "1.21.4", "1.21.4"))


_nested350()


eq("part 350: nothing it drove reached a real transport (part12's tripwire, armed)", _P9_TRIPPED[_trips350:], [])
