"""Part 5 of the unit suite. Imported for its side effects."""
import subprocess as _sub
from unit.part01 import (N, NS, _R20dOver, _modsrc, _root, _sm_core, _sm_files, _sm_firewall, _ufw_raises, _ufw_raises_fnf, _ufw_raises_verb, check, eq, skip, json, os, sm, sys)  # noqa: F401,E402
from unit.part02 import (_time)  # noqa: F401,E402
from unit.part03 import (_io)  # noqa: F401,E402
from unit.part04 import (_SELF, _pl, _re)  # noqa: F401,E402
from unit import REPO_ROOT as _UNIT_ROOT  # noqa: E402
# ...and ordinary content is still deletable, or the file manager is useless.
for _p in ("addons/mymap.bsp", "./addons/mymap.bsp", "cfg/server.cfg", "logs", "lgsm2",
           "serverfiles-old", "my lgsm notes.txt"):
    check("file guard: ordinary path %r stays deletable" % _p,
          _sm_files._is_protected_path(_p, _SELF) is False)

# End-to-end through delete_path itself: the guard is worth nothing if the caller skips it, so
# assert no shell command is issued at all for a protected path.
_sent_rm = []
_orig_rc2 = _sm_core.run_command
try:
    _sm_core.run_command = lambda server, cmd, timeout=30, sudo=None: (_sent_rm.append(cmd), ("__OK__", "", 0))[1]
    _ok, _msg = _sm_files.delete_path(object(), _SELF, "./lgsm", selfname=_SELF)
    check("file guard: delete_path refuses './lgsm' and runs NOTHING",
          _ok is False and not _sent_rm, "ran: %s" % _sent_rm[:1])
    check("file guard: the refusal explains itself", "protected" in (_msg or "").lower(), _msg)
    _sent_rm.clear()
    _ok2, _ = _sm_files.delete_path(object(), _SELF, "x/../serverfiles", selfname=_SELF)
    check("file guard: delete_path refuses a traversal onto serverfiles",
          _ok2 is False and not _sent_rm, "ran: %s" % _sent_rm[:1])
    _sent_rm.clear()
    # Out of the home and back in by name: _safe_abspath resolves this to /home/<user>/lgsm, and
    # the guard used to normalise it against "/" into "<user>/lgsm", which is not protected.
    _ok4, _ = _sm_files.delete_path(object(), _SELF, "x/../../%s/lgsm" % _SELF, selfname=_SELF)
    check("file guard: delete_path refuses a path that climbs out and back in onto lgsm",
          _ok4 is False and not _sent_rm, "ran: %s" % _sent_rm[:1])
    _sent_rm.clear()
    _ok3, _ = _sm_files.delete_path(object(), _SELF, "addons/junk.txt", selfname=_SELF)
    # The parent is entered on the host (`cd -P`) and the name taken in it, so the command names
    # the two halves; part08 deletes through it for real.
    check("file guard: a real file still gets deleted, at its resolved path",
          _ok3 is True and len(_sent_rm) == 1
          and "cd -P -- /home/%s/addons " % _SELF in _sent_rm[0]
          and 't="$d"/junk.txt' in _sent_rm[0] and "rm -rf -- ./junk.txt" in _sent_rm[0],
          "ran: %s" % _sent_rm[:1])
finally:
    _sm_core.run_command = _orig_rc2

# ── The renderer's one guarantee: no control byte reaches the page ────────────────────────────
# Console text carries player names and chat, so these bytes are AUTHORED, not just accidental.
# A sequence that never completes matched none of the three grammars and used to survive.
from panel.core import terminal as _term
for _src in ("player \x1b", "chat: \x1b\t hi", "x\x1b\x00y", "\x1b[38;5;", "\x1b\x9b"):
    check("terminal: an incomplete escape %r leaves no ESC behind" % _src,
          "\x1b" not in _term.render(_src), repr(_term.render(_src)))
for _src, _want in (("\x1b[32mgreen\x1b[0m", "green"), ("a\x1b[Kb", "ab"), ("x\x1b>y", "xy"),
                    ("\x1b]0;title\x07hi", "hi"), ("ssa\b\b\bsay hi", "say hi"),
                    ("abcdef\rXY", "XYcdef"), ("done\r\nnext", "done\nnext")):
    eq("terminal: %r still renders as a terminal would" % _src, _term.render(_src), _want)

# ── File manager: the path resolver every read/write/upload/browse goes through ────────────────
# _is_protected_path stops you deleting the game install; _safe_abspath is the one that stops you
# leaving the game user's home at all, and it guards four more operations than delete does.
_HOME = "/home/csgoserver"
for _p in ("../etc/passwd", "..", "a/../../etc", "../../root/.ssh/id_rsa", "../csgoserver2/secrets",
           "cfg/../../../etc/shadow"):
    eq("path resolver: %r cannot escape the home dir" % _p,
       _sm_files._safe_abspath("csgoserver", _p), None)
# A leading slash is treated as home-relative, not as the filesystem root: "/etc/passwd" must land
# inside the home, never at the real /etc/passwd.
eq("path resolver: an absolute-looking path is clamped into the home dir",
   _sm_files._safe_abspath("csgoserver", "/etc/passwd"), _HOME + "/etc/passwd")
for _p, _want in (("cfg/server.cfg", _HOME + "/cfg/server.cfg"),
                  ("./cfg/server.cfg", _HOME + "/cfg/server.cfg"),
                  ("a//b", _HOME + "/a/b"),
                  ("cfg/./x/../y", _HOME + "/cfg/y"),
                  ("", _HOME)):
    eq("path resolver: %r resolves under the home dir" % _p, _sm_files._safe_abspath("csgoserver", _p), _want)
# Non-str input must not crash the file manager.
for _junk in (None, 0, 12, [], {}):
    _r = _sm_files._safe_abspath("csgoserver", _junk)
    check("path resolver: %r is handled, not raised on" % (_junk,),
          _r is None or _r.startswith(_HOME), repr(_r))

# ── Never echo an exception's text to the browser ─────────────────────────────────────────────
# models.py states the rule ("returning str(exc) to a client is how raw internals leak into API
# responses (CodeQL py/stack-trace-exposure), and this codebase's rule is never to do it"), and
# three flash() calls were doing exactly that. The audit log is where the detail belongs.
# app.py AND every panel module: the routes moved into panel/routes, and a gate reading app.py
# alone read zero flash() calls. The count of flash( calls read is the floor that says it read any.
import re as _re_fl
_leaky, _fl_calls = [], 0
for _fl_rel in sorted(os.path.relpath(os.path.join(_d, _f), _UNIT_ROOT)   # panel/install/app.py too
                                   for _d, _s, _fs in os.walk(os.path.join(_UNIT_ROOT, "panel"))
                                   for _f in _fs if _f.endswith(".py")):
    _app_src = open(os.path.join(_UNIT_ROOT, _fl_rel), encoding="utf-8").read()
    _fl_calls += len(_re_fl.findall(r"\bflash\(", _app_src))
    for _m in _re_fl.finditer(r"flash\(\s*f?[\"'][^\"']*\{\s*(e|exc|err|ex)\b[^}]*\}", _app_src):
        _leaky.append("%s:%d" % (_fl_rel, _app_src[:_m.start()].count("\n") + 1))
check("no route flashes an exception's text to the browser (py/stack-trace-exposure)",
      _fl_calls > 0 and not _leaky,
      ", ".join(_leaky) or "read %d flash( calls — the walk found nothing to judge" % _fl_calls)

# ── Alert delivery: Discord ────────────────────────────────────────────────────────────────────
# send_discord had never been executed by a test. It is the path a "server went offline" alert
# takes, and a broken one fails the same way as no alert at all — silence. The SSRF barrier around
# it matters too: the URL is rebuilt onto a constant host from regex-captured id/token, so no
# admin-supplied string can steer the request. Both properties are asserted here with the socket
# layer replaced, so nothing leaves the machine.
_sent = []


def _fake_post(url, data, headers, **_kw):
    _sent.append((url, json.loads(data.decode()), headers))
    return True, "sent"


_sv_post = N._post
try:
    N._post = _fake_post
    _WH = "https://discord.com/api/webhooks/12345/TESTONLY-not-a-real-webhook"
    _ok, _detail = N.send_discord(_WH, "codserver went offline unexpectedly.")
    check("discord: a valid webhook sends", _ok is True and _detail == "", repr(_detail))
    _url, _body, _hdr = _sent[-1]
    check("discord: the request goes to discord.com and nowhere else",
          _url.startswith("https://discord.com/api/webhooks/"), _url)
    check("discord: the message is the payload's content", _body.get("content", "").startswith("codserver went offline"))
    check("discord: it is sent as JSON", _hdr.get("Content-Type") == "application/json")

    # 1900 chars: Discord rejects over 2000, and a rejected alert is a missed alert.
    _sent.clear()
    N.send_discord(_WH, "x" * 5000)
    check("discord: an over-long message is truncated rather than rejected",
          len(_sent[-1][1]["content"]) == 1900, len(_sent[-1][1]["content"]))

    # Anything that is not a real discord webhook must not even reach _post.
    for _bad in ("https://evil.example/api/webhooks/1/x", "http://discord.com/api/webhooks/1/x",
                 "https://discord.com.evil.example/api/webhooks/1/x", "not a url", "", None,
                 "https://discord.com/api/webhooks/abc/xyz"):
        _sent.clear()
        _ok2, _d2 = N.send_discord(_bad, "hi")
        check("discord: %r is refused before any request" % (str(_bad)[:34],),
              _ok2 is False and not _sent, "sent=%s detail=%r" % (len(_sent), _d2))

    # The failure reasons must be distinguishable — "can't reach Discord" and "Discord said no" are
    # different problems for whoever is debugging why an alert never arrived.
    N._post = lambda u, d, h, **k: (False, "unreachable")
    _ok3, _d3 = N.send_discord(_WH, "hi")
    check("discord: an unreachable host says so", _ok3 is False and "couldn't reach" in _d3, _d3)
    N._post = lambda u, d, h, **k: (False, "rejected")
    _ok4, _d4 = N.send_discord(_WH, "hi")
    check("discord: a rejected webhook says so instead", _ok4 is False and "rejected it" in _d4, _d4)
finally:
    N._post = _sv_post

# The SSRF barrier itself: _post refuses anything outside the provider allow-list, before opening
# a socket. Passing a non-allow-listed URL must return 'blocked', not attempt a connection.
_blocked_ok, _blocked_reason = N._post("https://169.254.169.254/latest/meta-data/", b"{}", {})
check("alerts: _post blocks a URL outside the provider allow-list (SSRF barrier)",
      _blocked_ok is False and _blocked_reason == "blocked", _blocked_reason)

# ── Saving notification settings must not destroy the secrets ─────────────────────────────────
# The settings form never round-trips a real token back to the server — it posts None to mean
# "leave it alone". If save_settings took that literally it would wipe the bot token every time
# anyone touched an unrelated checkbox, and alerts would stop with nothing on screen to say why.
# update_config is stubbed throughout, so the real data/config.json is never written.
_saved_cfg = {}
_sv_cfgfn, _sv_update = N._cfg, N.update_config
try:
    N.update_config = lambda fn: fn(_saved_cfg)
    _existing_tok = N.encrypt_secret("12345:TESTONLYnotarealtoken00")
    _existing_wh = N.encrypt_secret("https://discord.com/api/webhooks/1/x")
    N._cfg = lambda: {"telegram": {"token": _existing_tok, "chat_id": "42"},
                      "discord": {"webhook": _existing_wh}}
    N.save_settings(telegram={"enabled": True, "chat_id": "42", "token": None},
                    discord={"enabled": True, "webhook": None}, events={})
    _n = _saved_cfg["notifications"]
    check("notify save: a None token KEEPS the stored one (the form never sends it back)",
          _n["telegram"]["token"] == _existing_tok)
    check("notify save: a None webhook keeps the stored one too",
          _n["discord"]["webhook"] == _existing_wh)

    _saved_cfg.clear()
    N.save_settings(telegram={"enabled": True, "chat_id": "42", "token": "67890:TESTONLYreplacementvalue"},
                    discord={"enabled": False, "webhook": ""}, events={})
    _n = _saved_cfg["notifications"]
    check("notify save: a new token replaces it", _n["telegram"]["token"] != _existing_tok)
    check("notify save: and is stored ENCRYPTED, not in the clear",
          "67890:TESTONLYreplacementvalue" not in _n["telegram"]["token"]
          and N.decrypt_secret(_n["telegram"]["token"]) == "67890:TESTONLYreplacementvalue")

    # Thresholds are clamped, and junk must not overwrite a good value.
    _saved_cfg.clear()
    _k = sorted(N._DEFAULT_THRESHOLDS)[0]
    _lo, _hi = N._THRESHOLD_BOUNDS[_k]
    N.save_settings(telegram={}, discord={}, events={}, thresholds={_k: _hi + 10_000})
    check("notify save: an out-of-range threshold is clamped to its bound",
          _saved_cfg["notifications"]["thresholds"][_k] == _hi,
          "%s -> %s" % (_k, _saved_cfg["notifications"]["thresholds"][_k]))
    _saved_cfg.clear()
    N.save_settings(telegram={}, discord={}, events={}, thresholds={_k: "not a number"})
    check("notify save: junk in a threshold is ignored, not written",
          isinstance(_saved_cfg["notifications"]["thresholds"][_k], int))
finally:
    N._cfg, N.update_config = _sv_cfgfn, _sv_update

# ── The Telegram command-watch loop ───────────────────────────────────────────────────────────
# Two properties, both load-bearing and neither previously executed by a test (telegram.py was at
# 31%). The loop is `while True`, so it is driven here by a scripted telegram_get_updates that
# raises a non-Exception sentinel when its script runs out — non-Exception on purpose, because the
# loop's own `except Exception` would otherwise swallow the thing ending it.
from panel.services.bots import telegram as _TG                                   # noqa: E402


class _StopWatch(BaseException):        # NOT an Exception: the watch loop catches those
    pass


class _FakeTime:
    """Records sleeps, and is ALSO the loop-breaker of last resort. The scripted get_updates can
    only end a run that reaches a poll — and the accept_commands-off path deliberately never polls,
    it just clears the menu and sleeps. Without a bound here that case runs forever (it did: the
    first version of this hung the suite until it was killed)."""
    def __init__(self, max_sleeps=4):
        self.slept, self._max = [], max_sleeps
    def sleep(self, n):
        self.slept.append(n)
        if len(self.slept) >= self._max:
            raise _StopWatch()


def _run_watch(scripted, cfg=None, max_sleeps=4):
    """Drive _telegram_command_watch over a scripted list of telegram_get_updates return values.
    Returns (handled_commands, get_updates_calls, fake_time, set_commands_clear_flags).

    set_commands is stubbed HERE rather than by the caller: this helper installs its own, so an
    outer stub would be silently overwritten and record nothing. (It was, and did.)"""
    handled, calls, script, setcmds = [], [], list(scripted), []
    # _tg_dispatch is the seam, not _handle_telegram_command: the loop hands work to the worker
    # rather than running it, so what this helper records is what the loop DISPATCHED. The handler
    # is stubbed too, and ran_inline below asserts the loop never reaches it directly — running a
    # command on the poll thread is the regression this whole change removes.
    ran_inline = []
    saved = (_TG.notifications._cfg, _TG.notifications.telegram_get_updates,
             _TG.notifications.telegram_set_commands, _TG.decrypt_secret,
             _TG._handle_telegram_command, _TG._tg_dispatch, _TG.time,
             _TG.notifications.telegram_get_me)
    ft = _FakeTime(max_sleeps)
    try:
        _default_cfg = {"telegram": {"enabled": True, "accept_commands": True,
                                     "token": "tok", "chat_id": "555"}}
        # A list means "one config per tick, last one repeats" — needed to model the operator
        # turning commands OFF while the poller is already running, which is the only path that
        # reaches the menu-clear branch (it is guarded on having registered the menu first).
        _cfgs = list(cfg) if isinstance(cfg, list) else [cfg if cfg is not None else _default_cfg]

        def _cfg_fn():
            return _cfgs[0] if len(_cfgs) == 1 else _cfgs.pop(0)
        _TG.notifications._cfg = _cfg_fn
        _TG.decrypt_secret = lambda v: v
        _TG.notifications.telegram_set_commands = \
            lambda tok, clear=False: (setcmds.append(clear), True)[1]
        _TG.notifications.telegram_get_me = lambda tok: "PanelBot"   # never the network
        _TG._handle_telegram_command = lambda app, tok, chat, text, sender=None: ran_inline.append(text)
        _TG._tg_dispatch = lambda app, tok, chat, text, sender=None: handled.append(text)
        _TG.time = ft

        def _get(token, offset=None, timeout=25):
            calls.append({"offset": offset, "timeout": timeout, "token": token})
            if not script:
                raise _StopWatch()
            return script.pop(0)
        _TG.notifications.telegram_get_updates = _get
        try:
            _TG._telegram_command_watch(None)
        except _StopWatch:
            pass  # the stub ends the watch loop by raising this
    finally:
        (_TG.notifications._cfg, _TG.notifications.telegram_get_updates,
         _TG.notifications.telegram_set_commands, _TG.decrypt_secret,
         _TG._handle_telegram_command, _TG._tg_dispatch, _TG.time,
         _TG.notifications.telegram_get_me) = saved
    return handled, calls, ft, setcmds, ran_inline


# 1. THE BACKLOG IS NEVER REPLAYED. A /update sent to the bot restarts the panel; if the poller
#    came back up and re-read that same update, it would update and restart again, forever. The
#    first poll is a priming read (offset=-1, timeout=0) whose results are DISCARDED.
_backlog = [{"update_id": 41, "message": {"text": "/update", "chat": {"id": "555"}}}]
_handled, _calls, _, _sc, _inline = _run_watch([_backlog])
check("telegram watch: the first poll primes with offset=-1 and timeout=0",
      _calls and _calls[0]["offset"] == -1 and _calls[0]["timeout"] == 0, str(_calls[:1]))
check("telegram watch: a backlog command is NOT replayed on (re)start",
      _handled == [], str(_handled))
check("telegram watch: and polling resumes PAST the backlog, not at it",
      len(_calls) > 1 and _calls[1]["offset"] == 42, str(_calls[:2]))

# 2. ONLY THE AUTHORISED CHAT DRIVES THE BOT. /stop and /restart are in the command set, so this
#    check is the whole access boundary for anyone who finds the bot.
_live = [{"update_id": 50, "message": {"text": "/stop prod", "chat": {"id": "999"}}},
         {"update_id": 51, "message": {"text": "/status", "chat": {"id": "555"}}},
         {"update_id": 52, "message": {"text": "not a command", "chat": {"id": "555"}}}]
_handled, _calls, _, _sc, _inline = _run_watch([[], _live])
check("telegram watch: a command from an UNAUTHORISED chat is ignored",
      "/stop prod" not in _handled, str(_handled))
check("telegram watch: a command from the authorised chat is handled",
      _handled == ["/status"], str(_handled))
# The poll thread must DISPATCH, never execute. It used to run each command inline, so one
# /console against an unreachable host held up every command sent behind it for the whole connect
# timeout — and on Discord's socket, long enough to miss heartbeats and lose the session.
check("telegram watch: the poll thread hands commands off instead of running them",
      _inline == [], "ran on the poll thread: %s" % (_inline,))
check("telegram watch: plain text in the authorised chat is not treated as a command",
      "not a command" not in _handled, str(_handled))

# 3. A poll ERROR (None — a 409 from a second poller, or a network failure). The FIRST one is
#    retried at once: every failure used to sleep 15s, so one dropped long-poll left a message
#    sent in that window unanswered for 15s more (owner, 2026-10-28: "a big delay sometimes").
#    A RUN of failures still escalates to 15s, so a dead network or a second poller on the same
#    token cannot spin the loop. The numbers are the design's, written as literals.
_handled, _calls, _ft, _sc, _inline = _run_watch([[], None])
check("telegram watch: the first failed poll is retried at once, not after 15s",
      _ft.slept == [0], str(_ft.slept))
_handled, _calls, _ft, _sc, _inline = _run_watch([[]] + [None] * 7, max_sleeps=8)
check("telegram watch: repeated failures back off 0, 1, 2, 4, 8 then hold at 15s",
      _ft.slept == [0, 1, 2, 4, 8, 15, 15], str(_ft.slept))
_handled, _calls, _ft, _sc, _inline = _run_watch([[], None, None, None, [], None])
check("telegram watch: an answered poll resets the backoff to an immediate retry",
      _ft.slept == [0, 1, 2, 0], str(_ft.slept))
_handled, _calls, _ft, _sc, _inline = _run_watch([None, None, []])
check("telegram watch: a failed PRIMING read is retried at once too, and never marks primed",
      _ft.slept == [0, 1] and [c["offset"] for c in _calls[:3]] == [-1, -1, -1], str((_ft.slept, _calls)))

# 4. Commands switched OFF. Two separate behaviours, and they differ by whether the '/' menu was
#    ever registered — on a cold start there is nothing to clear, so only the running-then-disabled
#    case reaches that branch. Asserting the cold-start case alone would have looked like coverage
#    of the clear and tested the opposite.
_off = {"telegram": {"enabled": True, "accept_commands": False, "token": "tok", "chat_id": "555"}}
_handled, _calls, _ft, _sc, _inline = _run_watch([], cfg=_off)
check("telegram watch: with accept_commands off, no update poll happens at all",
      _calls == [], str(_calls))

_on = {"telegram": {"enabled": True, "accept_commands": True, "token": "tok", "chat_id": "555"}}
# Tick 1 registers the menu and primes; from tick 2 commands are off.
_handled, _calls, _ft, _sc, _inline = _run_watch([[]], cfg=[_on, _off])
check("telegram watch: the '/' menu is registered while commands are on",
      False in _sc, str(_sc))
check("telegram watch: turning commands off CLEARS the '/' menu, not leaving it advertising them",
      True in _sc, str(_sc))

# 5. A NEW BOT TOKEN starts over. update_id sequences are per bot and unrelated, and offset,
#    primed and registered were reset only when commands were switched off — so after the token was
#    replaced the loop polled the new bot at the OLD bot's offset. Above its ids, every command was
#    confirmed and dropped with no reply until a restart; below them, the priming read was skipped
#    and a day of backlog replayed. And the new bot never got its '/' menu.
_on_b = {"telegram": {"enabled": True, "accept_commands": True, "token": "tokB", "chat_id": "555"}}
_handled, _calls, _ft, _sc, _inline = _run_watch(
    [[{"update_id": 500, "message": {"text": "/old", "chat": {"id": "555"}}}], [], []],
    cfg=[_on, _on, _on_b])
_b_calls = [c for c in _calls if c["token"] == "tokB"]
check("telegram watch: a replaced token is PRIMED afresh, not polled at the old bot's offset",
      _b_calls[:1] == [{"offset": -1, "timeout": 0, "token": "tokB"}], str(_calls))
check("telegram watch: ...and the new bot gets its own '/' menu",
      _sc.count(False) == 2, str(_sc))
check("telegram watch: ...while the old bot was polled past its backlog as before (control)",
      {"offset": 501, "timeout": 25, "token": "tok"} in _calls, str(_calls))

# 6. A command addressed to ANOTHER bot is that bot's. The '@target' was stripped and never read,
#    so in a group where this bot sees every message, '/update@MinecraftBot' updated and restarted
#    the panel. A command naming THIS bot, or none, still runs.
_at = [{"update_id": 60, "message": {"text": "/update@MinecraftBot", "chat": {"id": "555"}}},
       {"update_id": 61, "message": {"text": "/status@panelbot", "chat": {"id": "555"}}},
       {"update_id": 62, "message": {"text": "/servers", "chat": {"id": "555"}}}]
_handled, _calls, _, _sc, _inline = _run_watch([[], _at])
check("telegram watch: '/update@OtherBot' is not run by this bot",
      "/update@MinecraftBot" not in _handled, str(_handled))
check("telegram watch: ...while '/cmd@ThisBot' (any case) and a bare '/cmd' still run (control)",
      _handled == ["/status@panelbot", "/servers"], str(_handled))
check("telegram: an '@' naming a bot this one cannot identify yet is not assumed to be it",
      _TG._tg_addressed_elsewhere("/stop@AnyBot x", None) is True
      and _TG._tg_addressed_elsewhere("/stop x", None) is False)

# ── The ssh_manager package must keep resolving names at CALL time ────────────────────────────
# The whole split rests on one property: nothing inside the package binds another submodule's
# function by name. `from panel.ops.ssh_manager import run_command` inside, say, hosts.py would copy
# the object at import, and every stub on it would then assign cleanly and intercept nothing — the
# suites would make real SSH connections and still report green. It is the exact failure this repo
# has hit more than any other, and it leaves no trace, so it gets a gate rather than a comment.
import ast as _smg_ast                                                             # noqa: E402
import glob as _smg_glob                                                           # noqa: E402
_SMPKG = os.path.join(_root, "panel", "ops", "ssh_manager")
_smg_mods = {f[:-3] for f in os.listdir(_SMPKG) if f.endswith(".py") and f != "__init__.py"}


def _r29d_smg_by_name(f, text):
    """Each name submodule file `f` (source `text`) imports from the package by NAME, not as a module.

    A relative import is resolved against the package first (review 1016f: `from ._core import
    run_command` has module "_core" at level 1, and `from . import run_command` none at all, so
    only the absolute spelling was read and either binds a function with the gate green).
    """
    _bad = []
    for _n in _smg_ast.walk(_smg_ast.parse(text)):
        if not isinstance(_n, _smg_ast.ImportFrom):
            continue
        _mod = _n.module or ""
        if _n.level:
            _mod = "panel.ops.ssh_manager".rsplit(".", _n.level - 1)[0] + ("." + _mod if _mod else "")
        if _mod.startswith("panel.ops.ssh_manager"):
            _bad += ["%s imports %s by NAME (must go through the module)" % (f, _a.name)
                     for _a in _n.names if _a.name not in _smg_mods]
    return _bad


_smg_bad = []
for _f in sorted(os.listdir(_SMPKG)):
    if not _f.endswith(".py"):
        continue
    _smg_bad += _r29d_smg_by_name(_f, open(os.path.join(_SMPKG, _f), encoding="utf-8").read())
check("ssh_manager: no submodule binds another's function by name (the stub seam)",
      not _smg_bad, "; ".join(_smg_bad[:4]))
check("ssh_manager: ...a relative import is read as the package's, and binding a submodule is not "
      "binding a name (control)",
      [bool(_r29d_smg_by_name("x.py", _t)) for _t in (
          "from ._core import run_command", "from . import run_command", "from ..ssh_manager import run_command",
          "from panel.ops.ssh_manager import run_command", "from . import _core",
          "from panel.ops.ssh_manager import _core", "from .. import ssh_manager", "from os import path")]
      == [True] * 4 + [False] * 4)

# Nor may two submodules define the same top-level NAME differently. The package's __getattr__
# answers with the FIRST submodule in _MODULES order that has it, so a helper added to an earlier
# module under a name a later one already uses silently replaces the later one for every
# `ssh_manager.<name>` reader: no import error, no failed call, just a different function. A
# refactor gave cron.py an `_int_or_none` that only passes real ints through, and
# `ssh_manager._int_or_none("3")` went from 3 (game.py's, which parses) to None. A duplicate is
# allowed only when every definition is the same code (cron and gmod share one regex that way).
_smg_defs = {}
for _f in sorted(os.listdir(_SMPKG)):
    if not _f.endswith(".py") or _f == "__init__.py":
        continue
    for _n in _smg_ast.parse(open(os.path.join(_SMPKG, _f), encoding="utf-8").read()).body:
        if isinstance(_n, (_smg_ast.FunctionDef, _smg_ast.AsyncFunctionDef, _smg_ast.ClassDef)):
            _smg_named = [(_n.name, _n)]
        elif isinstance(_n, _smg_ast.Assign):
            _smg_named = [(_t.id, _n.value) for _t in _n.targets if isinstance(_t, _smg_ast.Name)]
        else:
            _smg_named = []
        for _x, _node in _smg_named:
            _smg_defs.setdefault(_x, []).append((_f, _smg_ast.dump(_node)))
_smg_dups = sorted("%s in %s" % (_k, ", ".join(_f for _f, _ in _v)) for _k, _v in _smg_defs.items()
                   if len({_d for _, _d in _v}) > 1)
check("ssh_manager: no top-level name is defined differently in two submodules (the first wins)",
      not _smg_dups, "; ".join(_smg_dups[:4]))
check("ssh_manager: ...and that scan read every submodule (control: the shared regex is seen twice)",
      [_f for _f, _ in _smg_defs.get("_NO_CRONTAB_RE", [])] == ["cron.py", "gmod.py"]
      and len(_smg_defs) > 300, "%d names" % len(_smg_defs))

# And the mirror of it on the test side: a stub assigned onto the PACKAGE shadows its __getattr__,
# so attribute-access callers would see it while the package's own 163 internal call sites would
# not. Half a stub, no error. Stubs belong on the defining submodule.
_smg_pkg_stubs = []
# Built here rather than reusing _STUB_FILES: that is defined further down the file, and a gate
# that silently depends on statement order is the kind of thing that starts passing vacuously.
#
# tools/nosudo_runner.py is in this list because it was the one that got it wrong, and the gate
# would have caught it the day it was written. It stubbed _run_local, subprocess and
# _real_subprocess onto the PACKAGE; _core kept the real ones, every internal caller resolved
# those, and a local privileged command ran REAL sudo while the run's own summary printed
# "0 refused — this run never tried to escalate". On a developer machine that is pam_faillock
# counting genuine auth failures against their account — the exact harm the wrapper exists to
# prevent, with its own reporting saying it had not happened.
#
# The unit suite is a runner plus tests/unit/part*.py, and its checks live in the PARTS. Naming only
# tests/unit_test.py here read the runner, which stubs nothing, so every unit check was outside the
# gate from the day the suite was split. Globbed, so a part added later is read too.
_UNIT_SUITE_FILES = ["tests/unit_test.py"] + sorted(
    "tests/unit/" + os.path.basename(_p)
    for _p in _smg_glob.glob(os.path.join(_root, "tests", "unit", "part*.py")))
check("suites: the file-list gates see the unit suite's parts, not only its runner",
      "tests/unit/part05.py" in _UNIT_SUITE_FILES, _UNIT_SUITE_FILES)
# The smoke suite has the same shape now (tests/smoke_test.py runs tests/smoke/part*.py, split so
# CodeQL can read it), and its checks are in ITS parts: naming the runner alone would read none.
_SMOKE_SUITE_FILES = ["tests/smoke_test.py"] + sorted(
    "tests/smoke/" + os.path.basename(_p)
    for _p in _smg_glob.glob(os.path.join(_root, "tests", "smoke", "part*.py")))
check("suites: the file-list gates see the smoke suite's parts, not only its runner",
      {"tests/smoke/part01.py", "tests/smoke/part02.py"} <= set(_SMOKE_SUITE_FILES), _SMOKE_SUITE_FILES)


def _smk_runner_parts():
    """The smoke runner's _PARTS tuple, read from its syntax tree (None when there is none)."""
    _tree = _smg_ast.parse(open(os.path.join(_root, "tests", "smoke_test.py"), encoding="utf-8").read())
    for _n in _tree.body:
        if (isinstance(_n, _smg_ast.Assign) and [_smg_ast.unparse(_t) for _t in _n.targets] == ["_PARTS"]
                and isinstance(_n.value, _smg_ast.Tuple)):
            return [getattr(_e, "value", None) for _e in _n.value.elts]
    return None


# Every smoke part runs. The runner imports part01 itself and the rest from its named _PARTS list; a
# part on disk that is not on it never runs, and the smoke tally still reads N / N over the checks
# that did. That cannot be seen from inside the smoke suite without adding a check to it, so it is
# checked here, against the files on disk, in the order they must run.
_smk_parts = _smk_runner_parts()
_smk_disk = [os.path.basename(_f)[:-3] for _f in _SMOKE_SUITE_FILES[1:]]
check("smoke suite: the runner runs every tests/smoke/part*.py, in order (part01 first, then _PARTS)",
      _smk_parts is not None and len(_smk_disk) >= 3 and ["part01"] + _smk_parts == _smk_disk,
      "runner %r, on disk %r" % (_smk_parts, _smk_disk))
_SMG_STUB_FILES = _UNIT_SUITE_FILES + _SMOKE_SUITE_FILES + ["tests/rbac_test.py",
                                       "tests/setup_wizard_test.py", "tools/perf_bench.py",
                                       "tools/nosudo_runner.py"]
# ...and every other test file: the unit suite's helper modules (reboot41_*.py hold ~260 checks, and
# reboot41_fixtures.py binds the package itself) were not read (review 1017a).
_r30d_smg_files = list(dict.fromkeys(_SMG_STUB_FILES + sorted(
    os.path.relpath(_p, _root).replace(os.sep, "/")
    for _p in _smg_glob.glob(os.path.join(_root, "tests", "**", "*.py"), recursive=True))))
_R21D_PATCHER = _re.compile(r"patch|setattr|swap|^_p\d+$")


def _r23d_shaped_patcher(node, fname):
    """Is call `node` shaped (module, "name", value), its value third or as new=?

    mock's patch.object(os, "replace", new=f) gives it by keyword (review 1015d). getattr only reads.
    """
    _n_args = len(node.args) + any(_k.arg == "new" for _k in node.keywords)
    return (_n_args >= 3 and len(node.args) >= 2
            and isinstance(node.args[1], (_smg_ast.Constant, _smg_ast.Name)) and fname != "getattr")


# The two ways a file binds the ssh_manager package: (node type, module it imports from, name).
_R30D_PKG_IMPORTS = ((_smg_ast.Import, None, "panel.ops.ssh_manager"), (_smg_ast.ImportFrom, "panel.ops", "ssh_manager"))


def _r30d_pkg_aliases(tree, exported=None):
    """The names `tree` binds the ssh_manager PACKAGE to (`import … as sm`, `from panel.ops import …`).

    ...and, given `exported` (test module name -> the names it binds the package to), a name it
    imports from another test module that binds it there (review 1017b: parts 16-98 get `_p9_sm` from
    unit.part12, and reboot41_a/b `_sm41` from unit.reboot41_fixtures, so their package stubs were
    never seen).
    """
    tree = _r31d_imports(tree)
    _own = {_a.asname or "ssh_manager"
            for _n in tree for _cls, _mod, _name in _R30D_PKG_IMPORTS
            if isinstance(_n, _cls) and getattr(_n, "module", None) == _mod
            for _a in _n.names if _a.name == _name}
    return _own | _r31d_imported_aliases(tree, exported or {})


def _r31d_imports(tree):
    """The import statements in `tree`: an AST, or a list already taken from one (handed back as it is).

    Only these bind the package, so the fixed point below reads each file's list, not its tree.
    """
    if isinstance(tree, list):
        return tree
    return [_n for _n in _smg_ast.walk(tree) if isinstance(_n, (_smg_ast.Import, _smg_ast.ImportFrom))]


def _r31d_imported_aliases(tree, exported):
    """The names `tree` imports from a test module in `exported` that binds the package to them there."""
    return {_a.asname or _a.name for _n in _r31d_imports(tree)
            if isinstance(_n, _smg_ast.ImportFrom) and _n.module in exported
            for _a in _n.names if _a.name in exported[_n.module]}


def _r31d_test_module(f):
    """The module name a test file is imported as (tests/ is on the path): unit.part12, smoke.part01."""
    return f[len("tests/"):-len(".py")].replace("/", ".") if f.startswith("tests/") else None


def _r31d_pkg_exported(trees):
    """Map each test module's name to the names it binds the package to, through other test modules too."""
    _exp, trees = {}, {_m: _r31d_imports(_t) for _m, _t in trees.items()}
    while True:
        _next = {_m: _r30d_pkg_aliases(_t, _exp) for _m, _t in trees.items()}
        if _next == _exp:
            return _exp
        _exp = _next


def _r30d_pkg_patcher(node, is_pkg):
    """Is `node` a patcher call handed the package first (_patch/setattr/_swap, or (module, "name", value))?"""
    if not (isinstance(node, _smg_ast.Call) and node.args and is_pkg(node.args[0])):
        return False
    _fn = getattr(node.func, "id", getattr(node.func, "attr", "")) or ""
    return _r23d_shaped_patcher(node, _fn) or (bool(_R21D_PATCHER.search(_fn)) and len(node.args) >= 2)


def _r30d_pkg_stubs(f, src, exported=None):
    """Each attribute file `f` (text `src`) sets on the ssh_manager PACKAGE, as `file:line alias.name`.

    Assigned (`sm.x = f`), or through a patcher call handed the package (review 1017a: `_patch(sm,
    "x", f)` and `setattr(sm, "x", f)` set it all the same, and were not seen): one named like
    _patch/setattr/_swap, or any call shaped (module, "name", value), as the stdlib gate reads them.
    """
    _nodes = list(_smg_ast.walk(_smg_ast.parse(src)))      # walked once: the imports, then the stores
    _aliases = _r30d_pkg_aliases([_n for _n in _nodes if isinstance(_n, (_smg_ast.Import, _smg_ast.ImportFrom))],
                                 exported)

    def _is_pkg(e):
        return ((isinstance(e, _smg_ast.Name) and e.id in _aliases)
                or _smg_ast.unparse(e) == "panel.ops.ssh_manager"
                # ...or reached through another module's name for it (`_p9_sd._sm`, review 1017c).
                or (isinstance(e, _smg_ast.Attribute) and e.attr in _R32D_PKG_ATTRS))

    _out = []
    for _n in _nodes:
        if isinstance(_n, _smg_ast.Attribute) and isinstance(_n.ctx, _smg_ast.Store) and _is_pkg(_n.value):
            _out.append("%s:%d %s.%s" % (f, _n.lineno, _smg_ast.unparse(_n.value), _n.attr))
        elif _r30d_pkg_patcher(_n, _is_pkg):
            _out.append("%s:%d %s(…)" % (f, _n.lineno, _smg_ast.unparse(_n.func)))
    return _out


_r31d_srcs = {_f: open(os.path.join(_root, _f), encoding="utf-8").read() for _f in _r30d_smg_files}
_r31d_exported = _r31d_pkg_exported({_r31d_test_module(_f): _r31d_imports(_smg_ast.parse(_s))
                                     for _f, _s in _r31d_srcs.items() if _r31d_test_module(_f)})
# Every name a module binds the package to (routes: `from panel.ops import ssh_manager as _sm`; the test
# modules': `_p9_sm`, `_sm41`, …). A check handed `<module>._sm` sets the attribute on the package all the
# same (review 1017c: 17 `_p9_patch(_p9_sd._sm, …)` sites went unseen, since only a bare name was read).
_R32D_PKG_ATTRS = set().union(*_r31d_exported.values(), *(
    _r30d_pkg_aliases(_smg_ast.parse(open(_p, encoding="utf-8").read()))
    for _p in [os.path.join(_root, "panel", "install", "app.py")]
    + _smg_glob.glob(os.path.join(_root, "panel", "**", "*.py"), recursive=True)
    + _smg_glob.glob(os.path.join(_root, "tools", "*.py"))))
for _f in _r30d_smg_files:
    _smg_pkg_stubs += _r30d_pkg_stubs(_f, _r31d_srcs[_f], _r31d_exported)
check("ssh_manager: no test stubs onto the PACKAGE (it would shadow __getattr__)",
      not _smg_pkg_stubs, "; ".join(_smg_pkg_stubs[:4]))
_r30d_pkg_ctl = [bool(_r30d_pkg_stubs("ctl.py", _c)) for _c in (
    "from panel.ops import ssh_manager as _sm41\n_patch(_sm41, 'run_command', f)",
    "import panel.ops.ssh_manager as sm\nsetattr(sm, 'run_command', f)",
    "from panel.ops import ssh_manager\nssh_manager.run_command = f",
    "import panel.ops.ssh_manager\npanel.ops.ssh_manager.run_command = f",
    "from panel.ops import ssh_manager as sm\n_set34(sm, 'run_command', f)",
    "from panel.ops import ssh_manager as sm\ngetattr(sm, 'run_command')",
    "from panel.ops import ssh_manager as sm\n_patch(sm.portscan, 'run_command', f)",
    "from panel.ops.ssh_manager import _core\nsetattr(_core, 'run_command', f)",
    "from panel.ops import ssh_manager as sm\n_held(sm, 'run_command')")]
check("ssh_manager: ...a patcher call or setattr handed the package counts, in any test file; a read, a "
      "submodule's stub and a plain call do not (control)",
      _r30d_pkg_ctl == [True] * 5 + [False] * 4 and "tests/unit/reboot41_fixtures.py" in _r30d_smg_files,
      repr(_r30d_pkg_ctl))
# ...and a package name imported from another test module, as the real files bind it (review 1017b).
_r31d_pkg_ctl = [bool(_r30d_pkg_stubs("ctl.py", _c, _r31d_exported)) for _c in (
    "from unit.part12 import _p9_patch, _p9_sm\n_p9_patch(_p9_sm, 'run_command', f)",
    "from unit.reboot41_fixtures import (_patch, _sm41)\n_patch(_sm41, 'run_command', f)",
    "from unit.part01 import sm as other\nother.run_command = f",
    "from unit.part12 import _p9_patch_sm\n_p9_patch_sm('run_command', f)",
    "from unit.part12 import _p9_patch, _p9_core\n_p9_patch(_p9_core, 'run_command', f)",
    # ...and through a route module's own name for the package (review 1017c).
    "from unit.part12 import _p9_patch\nfrom panel.routes import server_detail as _sd\n"
    "_p9_patch(_sd._sm, 'run_command', f)",
    "from panel.routes import server_detail as _sd\n_sd._sm.run_command = f",
    "from panel.routes import server_detail as _sd\n_p9_patch(_sd._core, 'run_command', f)")]
check("ssh_manager: ...a package name imported from another test module, or a module's own name for it "
      "(`_sd._sm`), counts too; a submodule's does not (control)",
      _r31d_pkg_ctl == [True] * 3 + [False] * 2 + [True] * 2 + [False] and "_sm" in _R32D_PKG_ATTRS,
      repr(_r31d_pkg_ctl))

# The positive half: the no-sudo wrapper must actually INTERCEPT, which the check above cannot
# say — "does not stub the package" is satisfied by stubbing nothing at all. Run its _install()
# and confirm the seams it claims. Real sudo is never invoked here: the assertion is that the
# stub is in place, and _is_sudo is a pure function.
_nsr_src = open(os.path.join(_root, "tools", "nosudo_runner.py"), encoding="utf-8").read()
_nsr_ns = {"__name__": "nsr_probe", "__file__": os.path.join(_root, "tools", "nosudo_runner.py")}
# nosemgrep: python.lang.security.audit.exec-detected.exec-detected -- this repo's own tools/nosudo_runner.py, minus its __main__ block
exec(compile(_nsr_src.split("if __name__ ==")[0], "nosudo_runner.py", "exec"), _nsr_ns)   # nosec
_nsr_ns["_install"]()
# ...and its egress guard, which only the runner's main() installed. The end-of-run gate in
# unit_test.py is named for sudo AND the network, and reads BLOCKED for both; with only _install()
# here nothing ever wrote a connection into it, so its network half read nothing on CI, which runs
# this suite directly. app.py's eventlet.monkey_patch() has run by now (part01 imports the app), so
# the guard patches the socket class the suite actually uses.
_nsr_ns["_install_egress_guard"]()
_nsr_connect = sys.modules["socket"].socket.connect
check("no-sudo runner: its egress guard is installed for the rest of the run",
      _nsr_connect.__qualname__.startswith("_install_egress_guard"),
      "socket.connect is %s" % _nsr_connect.__qualname__)
# ...and it refuses this machine's own SSH port on loopback, where the suites' "unreachable" fixture hosts
# (127.0.0.1:22) would otherwise log in with the developer's keys as root wherever an sshd listens
# (review 1017c); another loopback port is still reached (control: a listener of this check's own).
_r32d_sock = sys.modules["socket"]
_r32d_listen = _r32d_sock.socket()
_r32d_listen.bind(("127.0.0.1", 0))
_r32d_listen.listen(1)
_r32d_ssh, _r32d_other = [], None
for _r32d_how in ("connect", "connect_ex"):
    _r32d_c = _r32d_sock.socket()
    _r32d_c.settimeout(5)
    try:
        _r32d_ssh.append(getattr(_r32d_c, _r32d_how)(("127.0.0.1", 22)))
    except OSError as _r32d_ex:
        _r32d_ssh.append(str(_r32d_ex))
    finally:
        _r32d_c.close()
_r32d_c = _r32d_sock.socket()
try:
    _r32d_other = _r32d_c.connect_ex(_r32d_listen.getsockname())
finally:
    _r32d_c.close()
    _r32d_listen.close()
# The two refusals were recorded; taken back out, so the end-of-run "nothing reached the network" gate
# reads only what the parts did.
_r32d_rec = [_b for _b in _nsr_ns["BLOCKED"] if _b[1] == str(("127.0.0.1", 22))]
_nsr_ns["BLOCKED"][:] = [_b for _b in _nsr_ns["BLOCKED"] if _b not in _r32d_rec]
check("no-sudo runner: ...it refuses loopback's SSH port (connect and connect_ex) and records it, while "
      "another loopback port is reached (control)",
      len(_r32d_ssh) == 2 and "egress blocked" in str(_r32d_ssh[0]) and _r32d_ssh[1] == 111
      and len(_r32d_rec) == 2 and _r32d_other == 0, repr((_r32d_ssh, _r32d_rec, _r32d_other)))
from panel.ops.ssh_manager import _core as _nsr_core, cron as _nsr_cron, files as _nsr_files
from panel.ops import system_ops as _nsr_so
check("no-sudo runner: it stubs the DEFINITION site of _run_local, not just the package",
      _nsr_core._run_local.__qualname__.startswith("_install"),
      "_core._run_local is %s" % _nsr_core._run_local.__qualname__)
check("no-sudo runner: system_ops._run is stubbed too", _nsr_so._run.__qualname__.startswith("_install"))
# Held to the shim itself, not to "not a module" (review 1012c): the unit runner wraps
# tailscale_integration's and _core's handles in its own tailscale guard before every part, and
# that wrapper is not a module either, so an _install() that stopped shimming them passed while
# their sudo calls went to the real sudo.
_r18d_shim_cls = "_make_shim.<locals>._Shim"
_nsr_shim = _nsr_core.subprocess
_nsr_unshimmed = [m.__name__ for m in (_nsr_core, _nsr_cron, _nsr_files)
                  if getattr(m, "subprocess", None) is not _nsr_shim]
check("no-sudo runner: every ssh_manager submodule's subprocess is shimmed",
      type(_nsr_shim).__qualname__ == _r18d_shim_cls and not _nsr_unshimmed,
      "%s; still unshimmed in: %s" % (type(_nsr_shim).__qualname__, _nsr_unshimmed))
check("no-sudo runner: ...including _core's separate eventlet handle",
      type(_nsr_core._real_subprocess).__qualname__ == _r18d_shim_cls,
      type(_nsr_core._real_subprocess).__qualname__)
# ONE shim object across the modules, because the real `subprocess` is one object across them and
# tests reach for it that way: part01 patches _sm_core.subprocess.Popen and then asserts what
# files.py's Popen was handed. A shim PER MODULE made that assignment land on _core's instance
# while files.py kept its own, so the patch reached nothing and files.py ran the shim's passthrough
# against a `sudo -n panel-helper` argv — it got /bin/false back and the download checks failed
# with an empty argv list.
check("no-sudo runner: the submodules share ONE shim, as they shared one subprocess module",
      _nsr_core.subprocess is _nsr_files.subprocess is _nsr_cron.subprocess is _nsr_so.subprocess,
      "core=%r files=%r" % (id(_nsr_core.subprocess), id(_nsr_files.subprocess)))
# A module that imports subprocess ITSELF is reached by no other module's shim: the debug report's
# network.py ran a real `sudo -n ufw status verbose` past the runner while its summary printed
# "0 refused". So the runner's list is held to every panel module (and db_maintenance) that
# imports subprocess at its top level, found by the AST, not by a list kept by hand.
def _nsr_subprocess_importers():
    import importlib as _il
    out = []
    files = _smg_glob.glob(os.path.join(_root, "panel", "**", "*.py"), recursive=True)
    for path in sorted(files):
        tree = _smg_ast.parse(open(path, encoding="utf-8").read())
        if any(isinstance(n, _smg_ast.Import) and any(a.name == "subprocess" and not a.asname
                                                       for a in n.names) for n in tree.body):
            rel = os.path.relpath(path, _root)[:-3].replace(os.sep, ".")
            # panel/install/ is not a package: its modules are imported by their own names.
            rel = rel[len("panel.install."):] if rel.startswith("panel.install.") else rel
            out.append(_il.import_module(rel[:-len(".__init__")] if rel.endswith(".__init__")
                                         else rel))
    return out


_nsr_importers = _nsr_subprocess_importers()
_nsr_real = [m.__name__ for m in _nsr_importers if getattr(m, "subprocess", None) is not _nsr_shim]
check("no-sudo runner: every panel module that imports subprocess itself has it shimmed",
      len(_nsr_importers) >= 10 and not _nsr_real,
      "%d importers; still real in: %s" % (len(_nsr_importers), _nsr_real))
# ...but _real_subprocess is a DIFFERENT module (eventlet.patcher's ungreened original), so it
# needs its own shim over that one. Standing the greened module in for it dropped _POPEN_KW's
# errors="replace" — eventlet's Popen re-implements communicate() without it — and a game server
# printing latin-1 came back as ("", "command execution error", -1).
check("no-sudo runner: _real_subprocess's shim stands over the ORIGINAL module, not the greened one",
      _nsr_core._real_subprocess is not _nsr_core.subprocess)
_nsr_latin = _nsr_core._run_local(r"printf 'caf\351: x\n'", timeout=10, sudo=False)
check("no-sudo runner: ...so undecodable output still comes back as text",
      _nsr_latin[2] == 0 and _nsr_latin[0].startswith("caf") and "\ufffd" in _nsr_latin[0],
      repr(_nsr_latin))
# The shape that escaped: the local privileged path is bash -c "sudo bash -c ...", so a check on
# argv[0] alone never sees the sudo.
for _cmd, _want in ((["sudo", "id"], True),
                    (["/bin/bash", "-c", "sudo bash -c x"], True),
                    (["/usr/bin/sudo", "id"], True),
                    ("sudo -n true", True),
                    (["/bin/bash", "-c", "echo hi"], False),
                    (["echo", "pseudonym"], False)):
    check("no-sudo runner: _is_sudo(%r) is %s" % (_cmd, _want),
          _nsr_ns["_is_sudo"](_cmd) is _want)

# A module-level PRIVATE variable that nothing in its own module reads is dead code to CodeQL
# (py/unused-global-variable) however many sibling modules import it — `from x import _y` is not a
# use it can follow across an import cycle, and this package has cycles by construction
# (firewall <-> hosts, cron <-> files). It announced itself the hard way: the split merged, and two
# alerts opened on main within minutes, on Ubuntu Pro constants whose only consumers were in
# hosts.py. The fix is to move the name to its consumer, not to annotate it — same rule as
# panel/routes/__init__.py records for app.py. This keeps that from recurring silently.
_smv_bad = []
for _f in sorted(os.listdir(_SMPKG)):
    if not _f.endswith(".py"):
        continue
    _tree = _smg_ast.parse(open(os.path.join(_SMPKG, _f), encoding="utf-8").read())
    _defined = {}
    for _n in _tree.body:
        if isinstance(_n, _smg_ast.Assign):
            for _x in _n.targets:
                if isinstance(_x, _smg_ast.Name) and _x.id.startswith("_") \
                        and not _x.id.startswith("__"):
                    _defined[_x.id] = _n.lineno
    _readnames = {_n.id for _n in _smg_ast.walk(_tree)
                  if isinstance(_n, _smg_ast.Name) and isinstance(_n.ctx, _smg_ast.Load)}
    for _k, _ln in _defined.items():
        if _k not in _readnames:
            _smv_bad.append("%s:%d %s" % (_f, _ln, _k))
check("ssh_manager: every module-private variable is read in its OWN module (CodeQL counts it dead otherwise)",
      not _smv_bad, "; ".join(_smv_bad[:4]))

# ── Every test suite must actually be WIRED IN ────────────────────────────────────────────────
# Both places that run the suites keep a hand-written list: tools/run-tests.sh (which CI runs) and
# the `for suite in ...` loop in the coverage job. A suite added to tests/ and forgotten in either
# one is the quietest possible failure — the file exists, it passes when you run it by hand, and
# nothing ever runs it again. That is the same shape as manage_test silently skipping in CI for as
# long as it had been in the script. These two checks are cheap and make the lists self-policing.
import pathlib as _tp                                                              # noqa: E402
_repo = _tp.Path(_UNIT_ROOT)
_suites = sorted(p.name for p in (_repo / "tests").glob("*_test.py"))
# Both wiring checks below are "every suite is referenced somewhere". With _suites empty they pass
# having compared nothing — measured by emptying the glob. A floor, not an inventory.
check("sweep: the tests/*_test.py scan found suites", len(_suites) >= 6,
      "%d suites — the two wiring checks below would pass vacuously" % len(_suites))
_runner = (_repo / "tools" / "run-tests.sh").read_text(encoding="utf-8")
_missing_runner = [s for s in _suites if s not in _runner]
check("test wiring: every tests/*_test.py is referenced by tools/run-tests.sh",
      not _missing_runner, "not run by CI: %s" % _missing_runner)

_ci = (_repo / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
# The coverage job runs in parts (ci.yml): each part names its suites in a `suites=` word, and the loop
# runs `for suite in ${suites}`; the union of the parts' suites is what is measured.
_cov_line = [ln for ln in _ci.split("\n") if "for suite in ${suites}; do" in ln]
_cov_names = {_w for _ln in _ci.split("\n") for _m in [_re_fl.search(r'\bsuites=(?:"([^"]*)"|(\w+);)', _ln)] if _m
              for _w in (_m.group(1) or _m.group(2)).split()} if _cov_line else set()
# url_map is deliberately out of the coverage loop (it only reads the URL map), so compare against
# the suites the runner treats as DB-owning plus the pure-logic ones — i.e. everything but url_map.
_want_cov = {s[:-len("_test.py")] for s in _suites} - {"url_map"}
_missing_cov = sorted(_want_cov - _cov_names)
check("test wiring: every suite is measured by the coverage job",
      not _missing_cov, "unmeasured: %s" % _missing_cov)

# ── Per-server LinuxGSM alert providers ───────────────────────────────────────────────────────
# These key names are LinuxGSM's, not the panel's: the values are written straight into the game
# server's own config file, where LinuxGSM reads them by exact name. A key we invented would be
# written, saved, shown back in the UI as if it had taken effect — and ignored by every alert run.
# That is a silent failure with no error anywhere, so the names are pinned here against
# lgsm/config-default/config-lgsm/*/_default.cfg upstream. This surface had no test at all.
from app import ALERT_PROVIDERS as _AP                                            # noqa: E402
from panel.routes.server_files import _ALERT_KEYS as _AK, _ALERT_KEY_SET as _AKS   # noqa: E402

# len() first, both times: `all(... for x in [])` is True, so an emptied ALERT_PROVIDERS or
# _ALERT_KEYS would pass every structural claim below while the feature was gone.
check("alert providers: there ARE providers, so the claims below examine some", len(_AP) >= 1)
check("alert providers: ...and keys", len(_AK) >= 1)
check("alert providers: every entry has id, label, toggle and fields",
      _AP and all(p.get("id") and p.get("label") and p.get("toggle") and p.get("fields")
                  for p in _AP))
check("alert providers: every toggle is a LinuxGSM <name>alert flag",
      all(p["toggle"].endswith("alert") for p in _AP),
      str([p["toggle"] for p in _AP if not p["toggle"].endswith("alert")]))
_dupe = [k for k in _AK if _AK.count(k) > 1]
check("alert providers: no key is claimed by two providers", not _dupe, str(sorted(set(_dupe))))
check("alert providers: ids are unique", len({p["id"] for p in _AP}) == len(_AP))
check("alert providers: every declared key is accepted by the write path",
      all(k in _AKS for k in _AK))
# Keys are LinuxGSM config identifiers — they end up in a shell-sourced file, so anything outside
# this charset would be a config-injection question rather than a typo.
check("alert providers: keys are plain lowercase config identifiers",
      all(_re.fullmatch(r"[a-z][a-z0-9_]*", k) for k in _AK),
      str([k for k in _AK if not _re.fullmatch(r"[a-z][a-z0-9_]*", k)]))

_ntfy = [p for p in _AP if p["id"] == "ntfy"]
check("alert providers: ntfy is offered", len(_ntfy) == 1)
if _ntfy:
    _nk = [_ntfy[0]["toggle"]] + [f["key"] for f in _ntfy[0]["fields"]]
    # Verbatim from LinuxGSM's _default.cfg: ntfyalert / ntfytopic / ntfyserver / ntfytoken.
    check("alert providers: ntfy uses LinuxGSM's real key names, not invented ones",
          _nk == ["ntfyalert", "ntfytopic", "ntfyserver", "ntfytoken"], str(_nk))

# ── ntfy: the one provider whose server the operator picks ────────────────────────────────────
# Telegram and Discord URLs are rebuilt on a CONSTANT host, so _post's allow-list is the whole
# story for them. ntfy cannot work that way — a self-hosted instance is the normal case — so the
# exception is validated at the sink by _NTFY_URL_RE. These assert the shape of that hole: what it
# lets through, and that it is not wide enough to carry a path, credentials or a scheme change.
check("ntfy: the public server + a plain topic builds a URL",
      N._ntfy_url("https://ntfy.sh", "my-topic") == "https://ntfy.sh/my-topic")
check("ntfy: a trailing slash on the server is tolerated (operators type it)",
      N._ntfy_url("https://ntfy.sh/", "my-topic") == "https://ntfy.sh/my-topic")
check("ntfy: a self-hosted host and port is allowed \u2014 that is the point of the exception",
      N._ntfy_url("https://ntfy.example.com:8443", "alerts") == "https://ntfy.example.com:8443/alerts")
for _srv, _top, _why in (
        ("http://ntfy.sh", "t", "plain http"),
        ("https://ntfy.sh/extra", "t", "a path on the server"),
        ("https://user:pw@ntfy.sh", "t", "credentials in the URL"),
        ("https://ntfy.sh?x=1", "t", "a query string"),
        ("https://ntfy.sh#f", "t", "a fragment"),
        ("file:///etc/passwd", "t", "a non-http scheme"),
        ("https://ntfy.sh", "../../etc", "a traversing topic"),
        ("https://ntfy.sh", "two words", "a topic with a space"),
        ("https://ntfy.sh", "a/b", "a topic with a slash"),
        ("https://ntfy.sh", "", "an empty topic")):
    check("ntfy: refuses %s" % _why, N._ntfy_url(_srv, _top) is None,
          "%r + %r built a URL" % (_srv, _top))

# The sink must refuse the same things even if a caller hands it a raw URL directly \u2014 the check
# lives in _post precisely so it does not depend on the caller having been careful.
_nt_ok, _nt_reason = N._post("https://169.254.169.254/latest/meta-data/", b"x", {},
                             allow_configured_host=True)
check("ntfy: the metadata endpoint is still blocked at the sink with the ntfy exception ON",
      _nt_ok is False and _nt_reason == "blocked", _nt_reason)
_nt_ok2, _nt_reason2 = N._post("https://ntfy.sh/a/b/c", b"x", {}, allow_configured_host=True)
check("ntfy: a multi-segment path is blocked at the sink too",
      _nt_ok2 is False and _nt_reason2 == "blocked", _nt_reason2)

# ...and the allow-list is only worth as much as the request that FOLLOWS it. _post used the
# default opener, which follows a 3xx to a host no allow-list ever sees — and CPython's
# redirect_request strips only content-length/content-type, so an ntfy `Authorization: Bearer
# <token>` rode along to wherever the redirect pointed (http:// included). Asserted on the handler
# the opener actually holds, because a source-level grep would pass on a handler that never ran.
import urllib.request as _nt_ureq                                                  # noqa: E402
_nt_redir = [_h for _h in N._OPENER.handlers
             if isinstance(_h, _nt_ureq.HTTPRedirectHandler)]
_nt_req = _nt_ureq.Request("https://ntfy.example.org/alerts", data=b"x", method="POST",
                           headers={"Authorization": "Bearer SEKRET"})
check("ntfy: _post's opener refuses to follow a redirect",
      len(_nt_redir) == 1 and _nt_redir[0].redirect_request(
          _nt_req, None, 302, "Found", {}, "http://169.254.169.254/latest/") is None,
      "handlers=%s" % [type(_h).__name__ for _h in N._OPENER.handlers])
# Positive control: the stdlib default this replaces really would have followed it, carrying the
# token — without this the check above passes on a urllib that stopped redirecting by itself.
_nt_followed = _nt_ureq.HTTPRedirectHandler().redirect_request(
    _nt_req, None, 302, "Found", {}, "http://169.254.169.254/latest/")
check("ntfy: ...and the stdlib default WOULD have, carrying the Authorization header",
      _nt_followed is not None
      and _nt_followed.get_header("Authorization") == "Bearer SEKRET"
      and _nt_followed.full_url == "http://169.254.169.254/latest/", repr(_nt_followed))

# A token with a newline would split the request headers; send_ntfy must refuse rather than send.
_sv_post = N._post
try:
    _nt_calls = []
    N._post = lambda *a, **k: (_nt_calls.append(a) or (True, "sent"))
    _tok_ok, _tok_msg = N.send_ntfy("https://ntfy.sh", "topic", "bad\r\nX-Injected: 1", "hi")
    check("ntfy: a token containing CRLF is refused, and nothing is sent",
          _tok_ok is False and not _nt_calls, "%s / calls=%d" % (_tok_msg[:40], len(_nt_calls)))
    _hdr_ok, _ = N.send_ntfy("https://ntfy.sh", "topic", "GoodToken_123", "hi")
    check("ntfy: a well-formed token IS sent, as an Authorization header not in the URL",
          _hdr_ok and _nt_calls and "Bearer GoodToken_123" == _nt_calls[0][2].get("Authorization")
          and "GoodToken_123" not in _nt_calls[0][0], str(_nt_calls[:1])[:90])
finally:
    N._post = _sv_post

# save_settings must not wipe a configured ntfy channel just because a caller omitted the argument.
_sv_cfg3, _sv_upd3 = N._cfg, N.update_config
try:
    _nt_saved = {}
    N.update_config = lambda fn: fn(_nt_saved)
    _nt_tok = N.encrypt_secret("TESTONLYntfytoken")
    N._cfg = lambda: {"ntfy": {"enabled": True, "server": "https://ntfy.example.com",
                               "topic": "keepme", "token": _nt_tok}}
    N.save_settings(telegram={}, discord={}, events={})          # an older caller: no ntfy kwarg
    check("ntfy save: omitting the ntfy argument KEEPS the configured channel",
          _nt_saved["notifications"]["ntfy"]["topic"] == "keepme"
          and _nt_saved["notifications"]["ntfy"]["token"] == _nt_tok,
          str(_nt_saved["notifications"]["ntfy"]))
    _nt_saved.clear()
    N.save_settings(telegram={}, discord={}, events={},
                    ntfy={"enabled": True, "server": "", "topic": "t", "token": None})
    check("ntfy save: a blank server falls back to the public default",
          _nt_saved["notifications"]["ntfy"]["server"] == N.NTFY_DEFAULT_SERVER)
    check("ntfy save: a None token keeps the stored one",
          _nt_saved["notifications"]["ntfy"]["token"] == _nt_tok)
    _nt_saved.clear()
    N.save_settings(telegram={}, discord={}, events={},
                    ntfy={"enabled": True, "server": "https://n.example", "topic": "t",
                          "token": "TESTONLYnewntfytoken"})
    check("ntfy save: a new token is stored ENCRYPTED, not in the clear",
          "TESTONLYnewntfytoken" not in _nt_saved["notifications"]["ntfy"]["token"]
          and N.decrypt_secret(_nt_saved["notifications"]["ntfy"]["token"]) == "TESTONLYnewntfytoken")
finally:
    N._cfg, N.update_config = _sv_cfg3, _sv_upd3

# ── The Telegram poller ────────────────────────────────────────────────────────────────────────
check("telegram poll: a malformed token returns None without building a URL",
      N.telegram_get_updates("not-a-token") is None)
check("telegram poll: so does an empty one", N.telegram_get_updates("") is None)

# ── "Send test" must explain itself rather than fail silently ─────────────────────────────────
_sv_cfg2 = N._cfg
try:
    N._cfg = lambda: {}
    for _kind, _kw, _want in (("telegram", {}, "bot token"),
                              ("telegram", {"token": "nope"}, "expected format"),
                              ("telegram", {"token": "12345:TESTONLYnotarealtoken00"}, "chat ID"),
                              ("discord", {}, "webhook URL"),
                              ("discord", {"webhook": "https://evil.example/x"}, "Discord webhook URL"),
                              ("ntfy", {}, "topic"),
                              ("ntfy", {"topic": "has space"}, "letters, digits"),
                              ("ntfy", {"topic": "ok", "server": "http://insecure.example"}, "https")):
        _ok, _msg = N.test_send(_kind, **_kw)
        check("test send: %s with %s explains what is missing" % (_kind, list(_kw) or "nothing"),
              _ok is False and _want.lower() in _msg.lower(), _msg[:70])
finally:
    N._cfg = _sv_cfg2

# ── Tailscale address recognition ──────────────────────────────────────────────────────────────
# is_tailscale_ip decides whether the panel treats a host as being on the tailnet, which changes
# how it connects and what it exempts from fail2ban/UFW. A false positive would exempt a PUBLIC
# address from the security rules, so the near-misses matter as much as the hits.
from panel.ops import tailscale_integration as TS

for _h in ("100.64.0.1", "100.115.92.7", "fd7a:115c:a1e0::1",
           "node.taile00000.ts.net", "box.tail1234.ts.net",
           "BOX.TAILE00000.TS.NET"):     # MagicDNS names are case-insensitive
    check("tailnet: %r is recognised" % _h, TS.is_tailscale_ip(_h) is True)
# The near-misses. The first three used to answer True: `".taile" in host` is an UNANCHORED
# substring anywhere in the string, and `host.startswith("100.")` is a string prefix rather than
# a range — so a domain somebody else controls was reported as being on the tailnet, and so was
# 100.0.0.1, which is a PUBLIC address outside Tailscale's 100.64.0.0/10 CGNAT block.
# "host.taile00000.example" was in the recognised list above and should never have been: a
# MagicDNS name always ends .ts.net.
for _h in ("10.0.0.1", "192.168.1.5", "1.100.0.1", "203.0.113.9", "example.ts.net.evil.com",
           "fd7b:115c::1", "", None, "100abc.example.com",
           "host.taile00000.example", "evil.tailed-hosting.example",
           "100.telemetry.example.com", "100.0.0.1", "100.128.0.1"):
    check("tailnet: %r is NOT taken for a tailnet address" % (_h,), TS.is_tailscale_ip(_h) is False)

# get_magic_url: the port is omitted for the standard ones and appended otherwise, and there is no
# URL at all when the node has no MagicDNS name (rather than a broken "https://None").
_sv_info = TS.get_tailscale_info
try:
    class _Info(object):
        def __init__(self, dns): self.dns_name, self.tailscale_ips, self.peers = dns, [], []
    TS.get_tailscale_info = lambda *a, **k: _Info("box.taile00000.ts.net")
    eq("magic url: no port for https", TS.get_magic_url(), "https://box.taile00000.ts.net")
    eq("magic url: 443 is left off", TS.get_magic_url(443), "https://box.taile00000.ts.net")
    eq("magic url: 80 is left off too", TS.get_magic_url(80), "https://box.taile00000.ts.net")
    eq("magic url: any other port is appended", TS.get_magic_url(5000),
       "https://box.taile00000.ts.net:5000")
    eq("magic url: the protocol is honoured", TS.get_magic_url(8080, "http"),
       "http://box.taile00000.ts.net:8080")
    TS.get_tailscale_info = lambda *a, **k: _Info("")
    eq("magic url: no MagicDNS name means no URL, not a broken one", TS.get_magic_url(), None)
finally:
    TS.get_tailscale_info = _sv_info

check("tailnet: the panel can name the OS user it runs as", bool(TS._current_os_user()))

# ── Test fixtures must not be shaped like real credentials ────────────────────────────────────
# A synthetic Telegram token written in the EXACT real shape (9 digits : 35 chars) tripped GitHub
# secret scanning and opened an alert against this repo. A false positive there is not harmless:
# it trains whoever reads that dashboard to wave the next one through. The panel's own patterns
# are far looser than the real formats, so a fixture can stay valid AND be obviously fake.
import re as _re_fx
# The Telegram shape is bounded by "no digit before, no token character after", not by \b: a
# trailing \b needs a WORD character at the end, so a token ending in '-' (1 in 64 of them) passed,
# and a leading \b cannot sit between 'bot' and the id, so the Bot API URL form
# (api.telegram.org/bot<id>:<secret>/...) passed too. part37 holds both probes to this pattern.
_fixture_shapes = [
    ("Telegram bot token", r"(?<![0-9])\d{8,10}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])"),
    ("Discord webhook", r"https://discord\.com/api/webhooks/\d{17,19}/[A-Za-z0-9_-]{60,}"),
    ("GitHub token", r"\bgh[pousr]_[A-Za-z0-9]{36}\b"),
]
# The suite is several files now; a gate reading only one of them would stop covering the
# fixtures in the others while still passing.
_own_files = sorted(_pl.Path(_UNIT_ROOT, "tests").rglob("*.py"))
_own = "\n".join(open(_p, encoding="utf-8").read() for _p in _own_files)
# ...and this one is "no fixture anywhere looks like a real credential", which an empty sweep
# satisfies trivially. The suite is several files now, so the count is the thing to assert.
check("sweep: the tests/**/*.py scan found the suite's own source", len(_own_files) >= 10,
      "%d files — the credential-shape checks below would pass vacuously" % len(_own_files))
for _label, _pat in _fixture_shapes:
    _hits = _re_fx.findall(_pat, _own)
    check("fixtures: no test value is shaped like a real %s" % _label, not _hits,
          "%s" % (_hits[:1],))

# ── Supported-release claim vs what CI actually proves ──────────────────────────────────────────
# The README and docs/install.md tell people which Ubuntu releases the panel runs on; the CI
# matrix is the only thing that proves it. These drift apart silently — a release added to one and
# not the other is invisible until somebody installs onto it and finds out. Assert the claim and
# the proof agree.
# Parsed with regex rather than PyYAML so this gate needs no dependency CI doesn't already install.
_repo = _pl.Path(_UNIT_ROOT)
_ci_yml = (_repo / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
_readme = (_repo / "docs" / "README.md").read_text(encoding="utf-8")
_ci_pairs = set(zip(
    [m for m in _re_fx.findall(r"- os: ubuntu-([0-9]{2}\.[0-9]{2})", _ci_yml)],
    [m for m in _re_fx.findall(r"\n\s+python: \"([0-9]+\.[0-9]+)\"", _ci_yml)],
))
_ci_releases = {r for r, _ in _ci_pairs}
_readme_line = next((ln for ln in _readme.splitlines() if "LTS** for the panel" in ln), "")
_readme_releases = set(_re_fx.findall(r"([0-9]{2}\.[0-9]{2})", _readme_line))
check("supported releases: CI matrix has at least one entry", bool(_ci_releases), str(_ci_pairs))
eq("supported releases: README lists exactly what CI tests",
   sorted(_readme_releases), sorted(_ci_releases))
_install_md = (_repo / "docs" / "install.md").read_text(encoding="utf-8")
_install_line = next((ln for ln in _install_md.splitlines() if "LTS** for the panel" in ln), "")
eq("supported releases: docs/install.md's requirements list exactly what CI tests",
   sorted(set(_re_fx.findall(r"([0-9]{2}\.[0-9]{2})", _install_line))), sorted(_ci_releases))
# Each release must be paired with the Python IT ships — testing 26.04 on 3.12 would prove nothing
# about the interpreter people will actually run the panel under.
_EXPECTED_PY = {"22.04": "3.10", "24.04": "3.12", "26.04": "3.14"}
_wrong = sorted("%s->py%s (ships %s)" % (r, py, _EXPECTED_PY[r])
                for r, py in _ci_pairs if r in _EXPECTED_PY and _EXPECTED_PY[r] != py)
check("supported releases: each is tested on the Python that release ships", not _wrong, str(_wrong))


# A chat-bot command can stop a game server or update the panel. Every one used to be recorded
# with actor=None — i.e. "system" — so the audit log showed the effect and nothing about the
# cause. The origin string is what makes a bot-initiated action attributable.
from panel.services.bots.commands import _bot_origin
# The NUMERIC id leads and the username follows in brackets. These used to expect the username
# alone ("telegram:fred") — a name the sender picks and can change, so the row could not be tied
# to an account; the id is what the allowed-user list matches and what an admin revokes.
eq("bot origin: telegram sender by numeric id, then username", _bot_origin("telegram", {"username": "fred", "id": 7}), "telegram:7 (fred)")
eq("bot origin: falls back to the numeric id", _bot_origin("telegram", {"id": 4242}), "telegram:4242")
eq("bot origin: discord is labelled as discord", _bot_origin("discord", {"username": "ann", "id": "81"}), "discord:81 (ann)")
eq("bot origin: an absent sender is still recorded, not blank",
   _bot_origin("telegram", None), "telegram:unknown")
check("bot origin: capped so a hostile display name can't flood the audit column",
      len(_bot_origin("discord", {"username": "x" * 500})) <= 64)


# ── API-token brute-force throttle ──────────────────────────────────────────────────────────────
# /login has been throttled for years; the bearer path — the panel's OTHER way in — had nothing.
from panel.security import auth as _authmod
_authmod._TOKEN_FAILS.clear()
for _i in range(_authmod.TOKEN_MAX_FAILS - 1):
    _authmod._token_auth_record("10.0.0.9", ok=False)
check("token throttle: under the limit an IP is still allowed to try",
      not _authmod._token_auth_blocked("10.0.0.9"))
_authmod._token_auth_record("10.0.0.9", ok=False)
check("token throttle: the limit blocks further attempts",
      _authmod._token_auth_blocked("10.0.0.9"))
check("token throttle: a DIFFERENT IP is unaffected",
      not _authmod._token_auth_blocked("10.0.0.10"))
# A success must clear the counter, or one bad script would lock out the good token behind it.
_authmod._token_auth_record("10.0.0.9", ok=True)
check("token throttle: a successful auth clears the counter",
      not _authmod._token_auth_blocked("10.0.0.9"))
# Entries must age out, or the map grows one row per IP that ever mistyped a token.
_authmod._TOKEN_FAILS["10.0.0.11"] = [_time.time() - (_authmod.TOKEN_WINDOW + 5)] * 50
_authmod._token_auth_blocked("10.0.0.12")          # any call prunes
check("token throttle: stale IPs are pruned, so the map cannot grow forever",
      "10.0.0.11" not in _authmod._TOKEN_FAILS, str(list(_authmod._TOKEN_FAILS))[:60])
_authmod._TOKEN_FAILS.clear()


# ── Deprecations the panel must be able to hear ────────────────────────────────────────────────
# app.py used to open with `filterwarnings("ignore", category=DeprecationWarning)` — no module, no
# message, never lifted. Two consequences, both proven before this was changed:
#
#   1. It did NOT silence what its comment claimed. EventletDeprecationWarning subclasses Warning,
#      not DeprecationWarning, so eventlet's banner printed on every single start regardless.
#   2. It DID silence everything else, and it won the race against the operator: running the panel
#      under `-W always::DeprecationWarning` heard nothing, because a filterwarnings() call inserts
#      at the FRONT of the filter list and so overrides -W and PYTHONWARNINGS.
#
# What was hidden: 22 calls to datetime.utcnow(), deprecated in 3.12 and scheduled for removal —
# exactly the class of warning that predicts the next Python breaking the panel.
import re as _re
import shutil as _shutil
import subprocess as _sp
import tempfile as _tempfile
import time as _time
from panel.core import clock as _clock
from datetime import datetime as _dtm, timezone as _tz

_n = _clock.utcnow()
check("clock.utcnow() is naive, so it can go straight into a db.DateTime column",
      _n.tzinfo is None, repr(_n.tzinfo))
check("clock.utcnow() still reads UTC, like datetime.utcnow() did",
      abs((_dtm.now(_tz.utc).replace(tzinfo=None) - _n).total_seconds()) < 5)
_a = _clock.aware_utcnow()
check("clock.aware_utcnow() is timezone-aware, for libraries that require it",
      _a.tzinfo is not None and _a.utcoffset().total_seconds() == 0, repr(_a.tzinfo))

# Source gate: the deprecated spellings must not come back. A single `datetime.utcnow()` reintroduced
# in a later PR would be invisible again the day CPython removes it.
_root = _UNIT_ROOT
# Read as code (review 1123): a line skip for any line naming "clock" also passed
# `x_clock = datetime.utcnow()`. Now every call of either helper counts unless its receiver is
# panel.core.clock itself: `clock`, `_clock`, `_clock212`, or `mod("panel.core.clock")`. Comments and
# strings that name the old spelling are not calls.
# Called or not (review 1124): `db.Column(db.DateTime, default=datetime.utcnow)` hands the helper to
# SQLAlchemy, which calls it on every insert, and `now = datetime.utcnow` calls it later; both count.
# A receiver that is a panel module imported under a name (`import panel.routes.x as _m`, then
# `_m.utcnow`) holds clock's helper as that module imported it, never datetime's.
_R35T_DEPRECATED_UTC = ("utc" + "now", "utc" + "fromtimestamp")
_R35T_CLOCK_RECV = _re.compile(r"(?:^|\.)_?clock\d*$|\(['\"]panel\.core\.clock['\"]\)$")


def _r35t_panel_bound(node):
    """The names one import statement binds to a panel module (none for any other node)."""
    if isinstance(node, _smg_ast.Import):
        return {_a.asname for _a in node.names if _a.asname and _a.name.startswith("panel.")}
    if isinstance(node, _smg_ast.ImportFrom) and (node.module or "").startswith("panel"):
        return {_a.asname or _a.name for _a in node.names}
    return set()


def _r35t_panel_modules(tree):
    """The names `tree` binds to a panel module by import."""
    return set().union(*(_r35t_panel_bound(_n) for _n in _smg_ast.walk(tree)))


def _r35t_old_utc_calls(text):
    """Line numbers of the references in `text` to datetime's deprecated UTC helpers (clock's are not)."""
    tree = _smg_ast.parse(text)
    own = _r35t_panel_modules(tree)
    return [_n.lineno for _n in _smg_ast.walk(tree)
            if isinstance(_n, _smg_ast.Attribute) and _n.attr in _R35T_DEPRECATED_UTC
            and _smg_ast.unparse(_n.value) not in own
            and not _R35T_CLOCK_RECV.search(_smg_ast.unparse(_n.value))]


_offenders = []
for _dirpath, _dirnames, _files in os.walk(_root):
    _dirnames[:] = [d for d in _dirnames
                    if d not in {".git", ".claude", ".venv", "venv", "__pycache__", "node_modules", "data"}]
    for _f in _files:
        if not _f.endswith(".py") or _f == "clock.py":
            continue
        _fp = os.path.join(_dirpath, _f)
        _offenders += ["%s:%d" % (os.path.relpath(_fp, _root), _i)
                       for _i in _r35t_old_utc_calls(open(_fp, encoding="utf-8", errors="replace").read())]
_r35t_utc_ctl = [_r35t_old_utc_calls(_c) for _c in (
    "t0_clock = datetime.datetime." + _R35T_DEPRECATED_UTC[0] + "()",
    "self.clock_at = datetime." + _R35T_DEPRECATED_UTC[1] + "(x)",
    "_dt." + _R35T_DEPRECATED_UTC[0] + "()",
    "a = mod('panel.core.clock')." + _R35T_DEPRECATED_UTC[0] + "()",
    "b = _clock212." + _R35T_DEPRECATED_UTC[0] + "()\nc = clock." + _R35T_DEPRECATED_UTC[0] + "()",
    "# datetime." + _R35T_DEPRECATED_UTC[0] + "()\nx = 'datetime." + _R35T_DEPRECATED_UTC[0] + "()'",
    "created = db.Column(db.DateTime, default=datetime." + _R35T_DEPRECATED_UTC[0] + ")",
    "f = _dt." + _R35T_DEPRECATED_UTC[1] + "\ny = f(0)",
    "g = clock." + _R35T_DEPRECATED_UTC[0],
    "import panel.routes.users as _m\nh = _m." + _R35T_DEPRECATED_UTC[0] + "\n_m." + _R35T_DEPRECATED_UTC[0] + " = h")]
check("...the deprecated-UTC reader takes a call on datetime beside a name holding 'clock', and not "
      "panel.core.clock's own nor a comment or string naming the old spelling (control)",
      _r35t_utc_ctl[:6] == [[1], [1], [1], [], [], []], repr(_r35t_utc_ctl))
check("...and takes the helper passed uncalled (a column default, an alias called later), not clock's "
      "nor a panel module's own (control)", _r35t_utc_ctl[6:] == [[1], [1], [], []], repr(_r35t_utc_ctl))
check("no module calls the datetime UTC helpers that are scheduled for removal",
      not _offenders, ", ".join(_offenders[:5]))

# Source gate: no unscoped DeprecationWarning suppression anywhere. `module=` or `message=` is fine;
# a bare category filter silences the whole process.
# EVERY module of the panel and its tools, read as code: this read six named files, so a filter
# added under panel/routes/ — where most of the panel now lives, imported lazily by
# register_routes, which the import probe below never calls — passed both checks. A filter with
# no category ("ignore" everything) silences deprecations too; one inside `with
# warnings.catch_warnings():` is scoped to that block (manage.py's app import) and is fine.
_dw_ast = _smg_ast


def _r14d_call_name(node):
    """The called name of a Call node (`warnings.x(...)` or `x(...)`), else ""."""
    if not isinstance(node, _dw_ast.Call):
        return ""
    return getattr(node.func, "attr", getattr(node.func, "id", ""))


def _r14d_is_catch_warnings(node):
    """Is `node` a `with ...catch_warnings():` block?"""
    return isinstance(node, (_dw_ast.With, _dw_ast.AsyncWith)) and any(
        _r14d_call_name(_it.context_expr) == "catch_warnings" for _it in node.items)


def _r14d_ignores_deprecations(call, aliases=None, fn=None):
    """Does filterwarnings/simplefilter `call` ignore DeprecationWarnings with no module/message?"""
    _fn = fn or _r14d_call_name(call)
    _kw = {_k.arg: _k.value for _k in call.keywords}
    # category is positional 3rd in filterwarnings(action, message, category), 2nd in
    # simplefilter(action, category)
    _cat = _r20d_arg(call, _kw, "category", 2 if _fn == "filterwarnings" else 1)
    _act = _r20d_arg(call, _kw, "action", 0)
    _scope = _r16d_scope_args(call, _kw) if _fn == "filterwarnings" else []
    return (isinstance(_act, _dw_ast.Constant) and _act.value == "ignore"
            and not any(_r16d_scopes(_v) for _v in _scope)
            and _r15d_category_covers_deprecations(_cat, aliases))


def _r20d_arg(call, kw, name, i):
    """`call`'s argument `name`: by keyword, else its i-th positional, else None."""
    return kw.get(name, call.args[i] if len(call.args) > i else None)


def _r16d_scope_args(call, kw):
    """A filterwarnings call's message and module: positional 2nd and 4th, or by keyword."""
    return [kw.get(_k, call.args[_i] if len(call.args) > _i else None)
            for _k, _i in (("message", 1), ("module", 3))]


def _r16d_scopes(node):
    """Does a filter's message= or module= (an AST node, or None) narrow it to some warnings?

    Only a pattern that fails to match an unrelated text does: "" and ".*" match every message and
    every module, so a filter given either is as blanket as one given neither. Only the key was read
    (review 1012a), so message="" passed this gate while silencing every DeprecationWarning. A
    pattern the gate cannot read (a variable) cannot be shown to narrow anything.
    """
    if not (isinstance(node, _dw_ast.Constant) and isinstance(node.value, str)):
        return False
    try:
        return _re.match(node.value, "zz unrelated probe 0", _re.I) is None
    except _re.error:
        return False


# DeprecationWarning and every class it inherits from: ignoring any of them silences it. Only the
# exact name was read (review 1011e), so `category=Warning` — the natural spelling for quieting
# eventlet's banner, which subclasses Warning — passed this gate while deafening the panel.
_R15D_DW_BASES = {"DeprecationWarning", "Warning", "Exception", "BaseException"}


def _r15d_category_covers_deprecations(cat, aliases=None):
    """Does a filter's category (an AST node, or None for none given) cover DeprecationWarning?

    `aliases` is {name: node} of the module's own `Name = <class>` bindings: `BaseWarning =
    Warning` then `category=BaseWarning` read as an unknown warning class (review 1012a).
    """
    aliases = aliases or {}
    if isinstance(cat, _dw_ast.Tuple):
        return any(_r15d_category_covers_deprecations(_e, aliases) for _e in cat.elts)
    if isinstance(cat, _dw_ast.Name) and cat.id in aliases:
        return _r15d_category_covers_deprecations(aliases[cat.id], {k: v for k, v in aliases.items()
                                                                     if k != cat.id})
    return _r16d_names_a_deprecation_base(cat)


def _r16d_names_a_deprecation_base(cat):
    """_r15d_category_covers_deprecations for one category that is not a tuple or a module alias."""
    if cat is None:
        return True
    _name = getattr(cat, "attr", getattr(cat, "id", None))
    if not isinstance(cat, (_dw_ast.Name, _dw_ast.Attribute)) or _name is None:
        return True                       # computed: cannot be shown not to cover it
    # A name that is not a warning class is a variable holding one, which could be any of them.
    return _name in _R15D_DW_BASES or not _name.endswith("Warning")


def _r19d_bound_classes(tree):
    """{name: [the nodes it is bound to]} for every plain or annotated binding, and import alias."""
    _bound = {}
    for _a in _dw_ast.walk(tree):
        for _name, _value in _r19d_assigned(_a) + _r19d_import_aliases(_a):
            _bound.setdefault(_name, []).append(_value)
    return _bound


def _r19d_assigned(node):
    """[(name, the class node)] a plain or annotated assignment binds to a name or attribute."""
    _ts = (node.targets if isinstance(node, _dw_ast.Assign)
           else [node.target] if isinstance(node, _dw_ast.AnnAssign) and node.value is not None else [])
    if not isinstance(getattr(node, "value", None), (_dw_ast.Name, _dw_ast.Attribute)):
        return []
    return [(_t.id, node.value) for _t in _ts if isinstance(_t, _dw_ast.Name)]


def _r19d_import_aliases(node):
    """[(alias, Name(original))] for each `import … as` alias: an import binds a name too.

    Review 1012d: `from builtins import Warning as BaseWarning` read as an unknown warning class.
    """
    if not isinstance(node, _dw_ast.ImportFrom):
        return []
    return [(_al.asname, _dw_ast.Name(id=_al.name, ctx=_dw_ast.Load())) for _al in node.names if _al.asname]


_R20D_FILTER_FNS = ("filterwarnings", "simplefilter")


def _r20d_filter_fn(node, bound):
    """Which warnings filter function the Call `node` calls, through any name bound to one, else "".

    Only the literal names were read (review 1013a): `from warnings import simplefilter as sf`, or
    `f = warnings.simplefilter`, installed a process-wide ignore the gate never saw.
    """
    return _r21d_filter_of(node.func, bound) if isinstance(node, _dw_ast.Call) else ""


def _r21d_filter_of(expr, bound, seen=frozenset()):
    """The warnings filter function `expr` names, through name aliases to any depth, else "".

    An alias of an alias (`f = warnings.simplefilter; g = f`) was read one level only (review 1015a).
    """
    _n = getattr(expr, "attr", getattr(expr, "id", ""))
    if _n in _R20D_FILTER_FNS:
        return _n
    if isinstance(expr, _dw_ast.Name) and expr.id not in seen:
        for _v in bound.get(expr.id, []):
            _f = _r21d_filter_of(_v, bound, seen | {expr.id})
            if _f:
                return _f
    return ""


def _r22d_partial_names(tree):
    """The names functools.partial is called by.

    `partial`, and `from functools import partial as P` (review 1015c: only the name `partial` was
    read, so `P(warnings.simplefilter, "ignore")()` passed).
    """
    return {"partial"} | {_a.asname for _n in _dw_ast.walk(tree) if isinstance(_n, _dw_ast.ImportFrom)
                          and _n.module == "functools" for _a in _n.names if _a.name == "partial" and _a.asname}


def _r21d_partials(tree, names=("partial",)):
    """{name: the functools.partial(...) Call it is bound to} for `p = partial(...)` anywhere."""
    return {_t.id: _a.value for _a in _dw_ast.walk(tree) if isinstance(_a, _dw_ast.Assign)
            and _r14d_call_name(_a.value) in names and _a.value.args
            for _t in _a.targets if isinstance(_t, _dw_ast.Name)}


def _r21d_unpartial(node, partials, names=("partial",)):
    """Call `node` as the call it makes, when it calls a functools.partial; else `node` itself.

    `partial(warnings.simplefilter, "ignore")()` installs the filter with the partial's arguments
    first, and the gate read no filter there at all (review 1015a).
    """
    if not isinstance(node, _dw_ast.Call):
        return node
    _p = node.func if _r14d_call_name(node.func) in names and node.func.args else partials.get(
        getattr(node.func, "id", None))
    if _p is None:
        return node
    _merged = _dw_ast.Call(func=_p.args[0], args=list(_p.args[1:]) + list(node.args),
                           keywords=list(_p.keywords) + list(node.keywords))
    return _dw_ast.copy_location(_merged, node)


def _r14d_blanket_filters(tree):
    """Lines of filterwarnings/simplefilter calls that ignore deprecations outside catch_warnings."""
    out = []
    # Every binding anywhere, not only module-level plain ones: a function-local or annotated
    # `BaseWarning: type = Warning` read as an unknown class and passed (review 1012b). A name bound
    # more than once stands for ALL its values (a tuple of them), so a later rebinding cannot hide
    # the one in effect at the call.
    _bound = _r19d_bound_classes(tree)
    _aliases = {_k: _v[0] if len(_v) == 1 else _dw_ast.Tuple(elts=_v, ctx=_dw_ast.Load())
                for _k, _v in _bound.items()}
    _pnames = _r22d_partial_names(tree)
    _partials = _r21d_partials(tree, _pnames)

    def _walk(node, scoped):
        scoped = scoped or _r14d_is_catch_warnings(node)
        _call = _r21d_unpartial(node, _partials, _pnames)
        _fn = _r20d_filter_fn(_call, _bound)
        if not scoped and _fn and _r14d_ignores_deprecations(_call, _aliases, _fn):
            out.append(node.lineno)
        for _ch in _dw_ast.iter_child_nodes(node):
            _walk(_ch, scoped)
    _walk(tree, False)
    return out


_blanket, _dw_read = [], 0
for _dirpath, _dirnames, _files in os.walk(_root):
    _dirnames[:] = [d for d in _dirnames if d not in {
        ".git", ".venv", "venv", "__pycache__", "node_modules", "data", "tests", ".claude"}]
    for _f in _files:
        if _f.endswith(".py"):
            _fp1 = os.path.join(_dirpath, _f)
            with open(_fp1, encoding="utf-8") as _dw_fh:
                _dw_tree = _dw_ast.parse(_dw_fh.read())
            _dw_read += 1
            _blanket += ["%s:%d" % (os.path.relpath(_fp1, _root), _n)
                         for _n in _r14d_blanket_filters(_dw_tree)]
check("no module installs a process-wide DeprecationWarning filter",
      _dw_read >= 100 and not _blanket, "%d files read; %s" % (_dw_read, ", ".join(_blanket)))
_dw_ctl = {_src: _r14d_blanket_filters(_dw_ast.parse(_src)) for _src in (
    'import warnings\nwarnings.filterwarnings("ignore", category=DeprecationWarning)',
    'import warnings as w\nw.filterwarnings(\n    "ignore",\n    category=DeprecationWarning)',
    'import warnings\nwarnings.simplefilter("ignore", DeprecationWarning)',
    'import warnings\nwarnings.simplefilter("ignore")',
    'from warnings import filterwarnings\nfilterwarnings("ignore", "", DeprecationWarning)',
    # Review 1011e: a base class of DeprecationWarning, or a category the gate cannot read.
    'import warnings\nwarnings.filterwarnings("ignore", category=Warning)',
    'import warnings\nwarnings.simplefilter("ignore", Warning)',
    'import warnings\nwarnings.filterwarnings("ignore", ".*", Warning)',
    'import warnings\nwarnings.filterwarnings("ignore", category=builtins.Exception)',
    'import warnings\ncat = DeprecationWarning\nwarnings.filterwarnings("ignore", category=cat)',
    'import warnings\nwarnings.simplefilter("ignore", (UserWarning, DeprecationWarning))',
    # Review 1012a: a message or module pattern that matches everything narrows nothing.
    'import warnings\nwarnings.filterwarnings("ignore", message="", category=DeprecationWarning)',
    'import warnings\nwarnings.filterwarnings("ignore", message=".*", category=DeprecationWarning)',
    'import warnings\nwarnings.filterwarnings("ignore", module="", category=DeprecationWarning)',
    'import warnings\nwarnings.filterwarnings("ignore", "", DeprecationWarning, ".*")',
    'import warnings\nBaseWarning = Warning\nwarnings.simplefilter("ignore", BaseWarning)',
    # Review 1012b: an alias bound in a function, annotated, or rebound later.
    'import warnings\ndef f():\n    BaseWarning = Warning\n    warnings.simplefilter("ignore", BaseWarning)',
    'import warnings\nBaseWarning: type = Warning\nwarnings.simplefilter("ignore", BaseWarning)',
    'import warnings\nBaseWarning = Warning\nwarnings.simplefilter("ignore", BaseWarning)\nBaseWarning = UserWarning',
    # Review 1012d: an alias bound by an import.
    'import warnings\nfrom builtins import Warning as BaseWarning\nwarnings.simplefilter("ignore", BaseWarning)',
    # Review 1013a: the filter function itself renamed, by an import or an assignment.
    'from warnings import simplefilter as sf\nsf("ignore", DeprecationWarning)',
    'import warnings\nf = warnings.simplefilter\nf("ignore")',
    'from warnings import filterwarnings as fw\nfw("ignore", "", DeprecationWarning)',
    # Review 1015a: an alias of an alias, and the filter called through functools.partial.
    'import warnings\nf = warnings.simplefilter\ng = f\ng("ignore")',
    'import functools, warnings\nfunctools.partial(warnings.simplefilter, "ignore")()',
    'import functools, warnings\np = functools.partial(warnings.filterwarnings, "ignore")\np(category=Warning)',
    # Review 1015c: partial itself imported under another name.
    'import warnings\nfrom functools import partial as P\nP(warnings.simplefilter, "ignore")()',
    'import warnings\nfrom functools import partial as P\nq = P(warnings.simplefilter, "ignore")\nq()')}
_dw_ok = {_src: _r14d_blanket_filters(_dw_ast.parse(_src)) for _src in (
    'import warnings\nwarnings.filterwarnings("ignore", message="x", category=DeprecationWarning)',
    'import warnings\nwith warnings.catch_warnings():\n    warnings.simplefilter("ignore")',
    'import warnings\nwarnings.filterwarnings("ignore", category=UserWarning)',
    'import warnings\nwarnings.filterwarnings("ignore", category=eventlet.EventletDeprecationWarning)',
    'import warnings\nwarnings.simplefilter("default", DeprecationWarning)',
    'import warnings\nwarnings.filterwarnings("ignore", "x", DeprecationWarning)',
    'import warnings\nwarnings.filterwarnings("ignore", module="eventlet", category=DeprecationWarning)',
    'import warnings\nQuiet = UserWarning\nwarnings.simplefilter("ignore", Quiet)',
    'import warnings\nfrom builtins import UserWarning as Quiet\nwarnings.simplefilter("ignore", Quiet)',
    'from warnings import filterwarnings as fw\nfw("ignore", "x", DeprecationWarning)',
    'import warnings\nf = print\nf("ignore")',
    'import functools, warnings\nfunctools.partial(warnings.simplefilter, "default")()',
    'import warnings\nf = g\ng = f\nf("ignore")')}
check("...the filter gate names each blanket spelling, and passes the scoped ones (controls)",
      all(_dw_ctl.values()) and not any(_dw_ok.values()), repr((_dw_ctl, _dw_ok)))

# Behavioural proof, not just a grep: with the operator asking for DeprecationWarnings on the command
# line, importing app must leave them audible. This is the check that actually failed before the fix.
_probe = (
    "import sys, warnings; sys.path.insert(0, %r);"
    "import app;"
    "heard=[];"
    "warnings.showwarning=lambda m,c,f,l,file=None,line=None: heard.append(c.__name__);"
    "warnings.warn('probe', DeprecationWarning);"
    "print('HEARD' if heard else 'DEAF')" % os.path.join(_root, "panel", "install")
)
# skip(), not check(..., True, "skipped: ..."). The handler set _heard = True on ANY exception —
# including the 120s TimeoutExpired and any OSError — which is verbatim the pattern skip()'s own
# docstring forbids: "a green line for a check that never executed". Proven by raising before the
# subprocess: PASS, 1888/1888, rc=0, no SKIP reported. The except is narrowed to what it claims to
# be for (a sandbox that forbids subprocess), so a timeout or a crash is a real failure again.
_probe_ran, _heard, _detail = True, False, ""
try:
    _out = _sp.run([sys.executable, "-W", "always::DeprecationWarning", "-c", _probe],
                   capture_output=True, text=True, timeout=120, cwd=_root)
    _heard = "HEARD" in _out.stdout
    _detail = (_out.stdout.strip()[-60:] + " " + _out.stderr.strip()[-120:])
except (OSError, ValueError) as _e:   # no subprocess at all in this sandbox — not a code failure
    _probe_ran, _detail = False, repr(_e)
if _probe_ran:
    check("importing app leaves -W always::DeprecationWarning working", _heard, _detail)
else:
    skip("importing app leaves -W always::DeprecationWarning working", _detail)

# eventlet's own banner IS silenced now — by message, since it is not a DeprecationWarning at all.
_quiet = _sp.run([sys.executable, "-c", "import sys; sys.path.insert(0, %r); import app" % os.path.join(_root, "panel", "install")],
                 capture_output=True, text=True, timeout=120, cwd=_root)
check("eventlet's deprecation banner no longer prints on every start",
      "Eventlet is deprecated" not in _quiet.stderr, _quiet.stderr.strip()[:120])

# ── The privileged helper: verbs instead of shell strings ──────────────────────────────────────
# The panel escalates local work as `sudo bash -c '<command>'`, and a sudoers rule permitting
# /bin/bash is exactly NOPASSWD:ALL — so the grant cannot be narrowed while a shell string crosses
# the boundary. privileged.py names each operation as a verb with separated arguments;
# tools/panel-helper is the root-owned end that re-validates them and execs a fixed argv.
import importlib.machinery as _machinery
import importlib.util as _ilu
from panel.security import privileged as _priv
# (duplicate import removed in the split: import shutil as _shutil already bound above)
import tarfile as _tarfile
# (duplicate import removed in the split: import tempfile as _tempfile already bound above)

_helper_path = os.path.join(_root, "tools", "panel-helper")
_spec = _ilu.spec_from_loader("panel_helper", _machinery.SourceFileLoader("panel_helper", _helper_path))
_helper = _ilu.module_from_spec(_spec)
_spec.loader.exec_module(_helper)
# The enrolment guard hands the question to `sudo -l` when THIS machine's nsswitch.conf names an
# LDAP or SSSD source for sudoers. No check here means that: every one reads a sandbox policy, and
# the ones about non-file sources point this at a sandbox file of their own.
_helper.NSSWITCH_FILE = os.path.join(_root, "tests", "no-such-nsswitch.conf")

# Sample arguments per verb. Every verb must appear here — a new verb with no sample is a gap in
# the parity check below, so the test fails rather than silently skipping it.
_VERB_SAMPLES = {
    "ufw-status": ["numbered"],
    "ufw-enable": [],
    "ufw-default": ["deny", "incoming"],
    "ufw-allow-port": ["27015", "Game"],
    "ufw-allow-proto-port": ["tcp", "27015", "Game"],
    "ufw-limit-port": ["22/tcp"],
    "ufw-allow-iface": ["tailscale0"],
    "ufw-delete-allow-port": ["22/tcp"],
    "ufw-delete-allow-proto-port": ["udp", "27015"],
    "ufw-delete-limit-port": ["22/tcp"],
    "ufw-delete-allow-app": ["OpenSSH"],
    "ufw-allow-from-port": ["10.0.0.0/8", "27015", "udp", "lan only"],
    "ufw-delete-allow-from-port": ["10.0.0.0/8", "27015", "udp"],
    "ufw-deny-ip": ["203.0.113.5", "panel-autoblock"],
    "ufw-delete-deny-ip": ["203.0.113.5"],
    "ufw-delete-num": ["3"],
    "ufw-delete-num-if": ["3", "22/tcp ALLOW IN Anywhere # ssh"],
    "ufw-show-added": [],
    "f2b-status": [],
    "f2b-status-jail": ["sshd"],
    "f2b-unban": ["sshd", "203.0.113.5"],
    "f2b-reload": [],
    "service-restart": ["ssh"],
    "panel-restart": ["2"],
    "panel-port-record": ["5055"],
    "tls-le-copy": ["panel.example.com"],
    "tailscale-release-operator": ["ubuntu"],
    "tailscale-ssh": ["on"],
    "tailscale-serve": ["serve", "modern", "/", "http", "5000"],
    "tailscale-serve-off": ["https", "443", "/lgsm/"],
    "tailscale-serve-status": [],
    "service-reload": ["fail2ban"],
    "service-enable-now": ["fail2ban"],
    "service-disable-now": ["cups"],
    "apt-update": [],
    "apt-full-upgrade": [],
    "apt-upgrade": [],
    "apt-autoremove": [],
    "apt-install": ["curl", "lib32gcc-s1", "libsdl2-2.0-0:i386"],
    "apt-add-repo": ["universe"],
    "dpkg-add-arch": ["i386"],
    "apt-any-running": [],
    "apt-upgrade-running": [],
    "os-update-own-running": [],
    "dpkg-lock-held": [],
    "reboot": [],
    "journal": ["ssh", "400"],
    "log-tail": ["fail2ban", "4000"],
    "os-update-log": [],
    "crontab-list": ["codserver"],
    "crontab-remove": ["codserver"],
    "user-create": ["codserver"],
    "user-lock-password": ["codserver"],
    "user-delete": ["codserver"],
    "user-delete-force": ["codserver"],
    "user-kill-processes": ["codserver"],
    "user-remove-home": ["codserver"],
    "write-file": ["fail2ban-jail-local"],
    "root-crontab-read": [],
    "root-crontab-write": ["0" * 64],
    "sysctl-reload": ["tailscale"],
    "sshd-backup-dropin": [],
    "sshd-restore-dropin": [],
    "sshd-socket-backup": [],
    "sshd-socket-restore": [],
    "sshd-socket-discard": [],
    "sshd-socket-active": [],
    "systemd-daemon-reload": [],
    "sshd-discard-backup": [],
    "sshd-validate": [],
    "listening-sockets": [],
    "listening-sockets-owner": [],
    "f2b-set-sshd-ports": ["2222,22"],
    "reboot-delayed": [],
    "pro-status": [],
    "pro-attach": ["A1b2C3d4E5f6G7h8"],
    "pro-service": ["enable", "esm-infra"],
    "pro-detach": [],
    "renice-users": ["-1", "codserver"],
    "set-timezone": ["America/Chicago"],
    "sshd-effective-config": [],
    "disk-free": ["/home"],
    "content-dir-create": ["gmodcontent"],
    "content-game-present": ["gmodcontent", "cstrike"],
    "content-script-present": ["gmodcontent", "cssserver"],
    "content-game-remove": ["gmodcontent", "cstrike", "cssserver"],
    "content-cron-write": ["gmodcontent"],
    "content-cron-remove": ["gmodcontent"],
    "content-grant-read": ["gmodcontent", "gmodcontent", "gmodserver", "cstrike"],
    "gmod-mount-read": ["gmodserver"],
    "f2b-log-lines": ["2026-09-02"],
    "sshd-set-directive": ["ClientAliveInterval", "300"],
    "create-swapfile": [],
    "database-archive-prune": [],
    "gamedig-install": [],
    "nodesource-setup": [],
    "journal-cron": [],
    "journal-cron-account": ["codserver", "hour"],
    "tailscale-up-key": ["tskey-auth-abc123def", "yes", "10.0.0.0/24", "tag:server"],
    "tailscale-up-login": ["yes", "-"],
    "os-update-run": [],
    "panel-db-repair": [],
    "panel-restore": [],
    "panel-self-update": ["-", "-"],
    "tailscale-install": [],
    "game-backup-read": ["ubuntu", "csgoserver-2026-01-01.tar.gz"],
    "game-file-read": ["codserver", "serverfiles/cfg/server.cfg"],
    "game-dir-tar": ["codserver", "serverfiles/addons"],
    "lgsm-discover": [],
    "lgsm-command": ["gmodserver", "gmodserver", "details", "-", "no"],
    "cron-run-now": ["gmodserver", "0123456789ab", "L2hvbWUvZ20vYmFja3VwLnNo"],
    "adopt-game-processes": [],
    "terminal-scope": ["4242"],
    "restart-flags": [],
    "gameuser-group": ["gmodserver"],
    "addon-account-prepare": ["cod4server"],
    "addon-account-release": ["cod4server", "forget"],
    "steam-dumps-sweep": ["gmodserver"],
    "apt-install-minimal": ["libc6:i386", "curl"],
    "steamcmd-install": [],
    "content-scan": ["cstrike", "hl2"],
    # The Firewall settings card and Add a rule's Block (fw-more).
    "ufw-disable": [],
    "ufw-logging": ["medium"],
    "ufw-stored-rules": [],
    "ufw-block-port": ["deny", "27015:27020", "udp", "v4", "blk"],
    "ufw-delete-block-port": ["reject", "27015", "tcp", "both"],
    "ufw-allow-port-family": ["v6", "27015", "any", "game"],
    # The game databases (part207 drives them).
    "db-probe": [],
    "db-harden": ["mariadb"],
    "db-create": ["mariadb", "socket", "gs12_luckperms", "native", "30"],
    "db-password": ["mysql", "tcp3306", "gs12_luckperms", "sha2"],
    "db-sizes": ["mariadb", "socket", "gmodserver", "gs12_luckperms", "gs12_data"],
    "db-dump": ["mariadb", "socket", "game", "gmodserver", "gs12_luckperms"],
    "db-import": ["mariadb", "3306", "gmodserver", "gs12_luckperms"],
    "db-drop": ["mysql", "socket", "gs12_luckperms"],
    "db-admin-check": ["mysql", "tcp3306"],
    "db-rehost": ["mysql", "socket", "gs12_luckperms", "100.70.1.2", "100.70.1.3"],
    "db-query": ["mariadb", "3306@100.70.1.2", "gs12_luckperms", "ro"],
    # The websites (part299 drives them).
    "website-account-create": ["ws12"],
    "website-account-remove": ["ws12"],
    "website-proxy-install": ["2.11.9", "amd64", "a" * 64],
    "website-proxy-apply": ["start"],
    "website-proxy-stop": [],
    "website-proxy-rebind": ["check"],
    "website-proxy-status": [],
    "website-egress-guard": ["on"],
    "website-quota-set": ["ws12", "2048"],
    "website-proxy-install-cache": ["2.11.9", "docker.io/library/caddy@sha256:" + "c" * 64,
                                    "docker.io/library/caddy@sha256:" + "d" * 64, "v0.17.0"],
    "website-cpu-limit": ["ws12", "1500"],
    "website-guard-ban": ["203.0.113.9", "lgsm-web-login", "600"],
    "website-guard-ban-at": ["203.0.113.9", "lgsm-web-login", "1795840578.897", "240", "0"],
    "website-guard-prolong": ["203.0.113.9", "lgsm-web-scan", "1795840578", "480"],
    "website-guard-unban": ["2001:db8::9", "lgsm-web-scan"],
    "website-guard-flush": ["lgsm-web-login"],
    "website-guard-list": ["0"],
    "website-guard-release": ["203.0.113.9"],
    "website-guard-release-if": ["203.0.113.9", "lgsm-web-login,lgsm-web-scan", "a.example.org,b.example.org/forums"],
}
check("privileged: every verb has a sample (new verbs cannot skip the parity check)",
      set(_VERB_SAMPLES) == set(_priv.verbs()),
      "panel-only=%s helper-only=%s" % (sorted(set(_priv.verbs()) - set(_VERB_SAMPLES)),
                                        sorted(set(_VERB_SAMPLES) - set(_priv.verbs()))))
check("privileged: the helper knows exactly the same verbs as the panel",
      sorted(_helper.VERBS) == _priv.verbs(),
      "helper=%s panel=%s" % (sorted(_helper.VERBS)[:3], _priv.verbs()[:3]))

# THE anti-drift gate. The helper deliberately keeps its own copy of the table — it must not import
# panel code, because root running panel-writable code is the thing this is trying to prevent. The
# copies are only safe while something checks they agree.
_drift = []
for _v, _a in _VERB_SAMPLES.items():
    if _v not in _helper.VERBS or _v not in _priv.verbs():
        continue
    # What the helper is actually handed: helper_argv's arguments, which for a SECRET_STDIN verb
    # leave the secret out (it goes on stdin).
    # A helper that refuses what the panel sends (an arity drift) is drift too — reported by name,
    # not left to crash the part.
    try:
        _hv = _helper.VERBS[_v][1](_helper.validate(_v, _priv.helper_argv(_v, _a)[4:]))
    except ValueError as _e:
        _hv = "refused: %s" % _e
    # ...and so is a panel table that refuses its own sample (its arity changed under it).
    try:
        _pv = _priv.tool_argv(_v, _a)
    except ValueError as _e:
        _pv = "panel refused its own sample: %s" % _e
    if _hv != _pv:
        _drift.append("%s: helper=%r panel=%r" % (_v, _hv, _pv))
check("privileged: helper and panel build an identical argv for every verb",
      not _drift, "; ".join(_drift[:2]))

# ── a package name that makes `apt-get install` do something else is refused (Aikido 745379155) ──
# apt-get reads a trailing `-` on an install argument as "REMOVE this package" and a trailing `+`
# as "install it", so `openssh-server-` went through all three validators and would have removed
# sshd, as root, from the install verb. Every name in LinuxGSM's package lists ends alphanumeric
# (checked against all of ubuntu-20.04..26.04 and debian-11..13), so the positives below are real
# names from them.
def _pk_verb_ok(side, name):
    """Does `side`'s apt-install-minimal verb accept `name`? — the validator, through its caller."""
    try:
        if side == "helper":
            _helper.validate("apt-install-minimal", [name])
        else:
            _priv.tool_argv("apt-install-minimal", [name])
        return True
    except ValueError:
        return False


_PK_BAD = ("openssh-server-", "sudo-", "curl+", "libc6.", "lib32gcc-s1-", "g-")
_PK_GOOD = ("curl", "xz-utils", "lib32stdc++6", "libstdc++5:i386", "libsdl2-2.0-0:i386",
            "dotnet-runtime-8.0", "openjdk-25-jre", "libc++1")
for _pk_side in ("helper", "panel"):
    _pk_let = [n for n in _PK_BAD if _pk_verb_ok(_pk_side, n)]
    check("apt verbs (%s): a name ending in - + or . is refused" % _pk_side, not _pk_let,
          "accepted %r" % _pk_let)
    _pk_lost = [n for n in _PK_GOOD if not _pk_verb_ok(_pk_side, n)]
    check("apt verbs (%s): ...while LinuxGSM's real names still pass (positive control)" % _pk_side,
          not _pk_lost, "refused %r" % _pk_lost)
check("apt names (hosts.APT_PKG_RE): the same trailing characters are refused before any verb",
      not [n for n in _PK_BAD if sm.APT_PKG_RE.fullmatch(n)]
      and all(sm.APT_PKG_RE.fullmatch(n) for n in _PK_GOOD),
      repr([n for n in _PK_BAD if sm.APT_PKG_RE.fullmatch(n)]))

# ── a secret is never on a command line ───────────────────────────────────────────────────────
# The Ubuntu Pro token and the Tailscale auth key were argv elements on every path: `sudo -n
# panel-helper pro-attach <token>` then `pro attach <token>` locally, `sudo bash -c 'pro attach
# <token>'` and `tailscale up --auth-key <key>` over SSH. /proc/<pid>/cmdline is world-readable
# without hidepid, so any local account (a game-server user) could read them while the command ran.
# They now travel on stdin only. Checked on every rendering, then driven: the helper's main(), each
# run_privileged path, each run_command transport, and the remote rendering run for real.
_SEC_ARGS = {"pro-attach": ["Zq7Tok3nSecretX9"],
             "tailscale-up-key": ["tskey-auth-SeCrEtKeY42", "yes", "10.0.0.0/24", "tag:server"]}
check("secrets: exactly the two secret-carrying verbs are declared, on both sides",
      set(_priv.SECRET_STDIN) == set(_SEC_ARGS) == set(getattr(_helper, "SECRET_STDIN", {})),
      "panel=%s helper=%s" % (sorted(_priv.SECRET_STDIN), sorted(getattr(_helper, "SECRET_STDIN", {}))))
_sec_on_argv, _sec_in_stdin, _sec_doc_drift = [], [], []
for _v, _a in _SEC_ARGS.items():
    _secret = _a[0]
    for _label, _cmd in (("helper argv", " ".join(_priv.helper_argv(_v, _a))),
                         ("tool argv", " ".join(_priv.tool_argv(_v, _a))),
                         ("remote", _priv.remote_command(_v, _a)),
                         ("remote unmerged", _priv.remote_command(_v, _a, merge_stderr=False))):
        if _secret in _cmd:
            _sec_on_argv.append("%s %s" % (_v, _label))
    for _label, _in in (("helper stdin", _priv.helper_stdin(_v, _a)),
                        ("tool stdin", _priv.stdin_for(_v, _a)),
                        ("remote stdin", _priv.remote_stdin(_v, _a))):
        if _secret not in (_in or ""):
            _sec_in_stdin.append("%s %s" % (_v, _label))
    if _v in getattr(_helper, "SECRET_STDIN", {}):
        _hchk, _hdoc = _helper.SECRET_STDIN[_v]
        if _hdoc(_hchk(_secret)) != _priv.stdin_for(_v, _a):
            _sec_doc_drift.append(_v)
check("secrets: the token and the auth key are on no argv and in no remote command line",
      not _sec_on_argv, repr(_sec_on_argv))
check("secrets: ...they travel on stdin instead, on every path (the positive control)",
      not _sec_in_stdin, repr(_sec_in_stdin))
check("secrets: the helper hands the tool the same bytes a remote gets",
      not _sec_doc_drift, repr(_sec_doc_drift))
check("secrets: the other tailscale arguments are still ARGUMENTS",
      _priv.helper_argv("tailscale-up-key", _SEC_ARGS["tailscale-up-key"])[4:]
      == ["yes", "10.0.0.0/24", "tag:server"]
      and "--advertise-routes=10.0.0.0/24" in _priv.remote_command(
          "tailscale-up-key", _SEC_ARGS["tailscale-up-key"]))
check("secrets: a non-secret verb sends nothing extra on stdin",
      _priv.remote_stdin("ufw-status", ["plain"]) is None
      and _priv.helper_stdin("ufw-delete-num", ["3"]) == _priv.stdin_for("ufw-delete-num"))

# The helper's side, through its real main(): the secret is read from stdin and checked, and the
# tool gets it on ITS stdin; a bad one is refused without being echoed; and the old shape, with the
# secret as an argument, is refused rather than run.
import io as _sec_io
import types as _sec_types
_sec_runs = []
_sec_saved = (_helper.subprocess, _helper.resolve, sys.stdin, sys.stderr, sys.stdout)


def _sec_run(argv, kw):
    """Stand in for subprocess.run in the helper.

    The joined-node read (tailscale-up-key's precheck) answers a node that has never joined; every
    other run is recorded and succeeds.
    """
    if list(argv[1:]) == ["status", "--json"]:
        return _sub.CompletedProcess(argv, 0, '{"BackendState": "NeedsLogin", "HaveNodeKey": false}', "")
    _sec_runs.append((list(argv), kw.get("input")))
    return _sub.CompletedProcess(argv, 0, "", "")


def _sec_helper(argv, stdin):
    del _sec_runs[:]
    sys.stdin, sys.stderr, sys.stdout = _sec_io.StringIO(stdin), _sec_io.StringIO(), _sec_io.StringIO()
    try:
        rc = _helper.main(["panel-helper"] + argv)
        return rc, sys.stderr.getvalue()
    finally:
        sys.stdin, sys.stderr, sys.stdout = _sec_saved[2], _sec_saved[3], _sec_saved[4]


try:
    _helper.subprocess = _sec_types.SimpleNamespace(
        run=lambda argv, **kw: _sec_run(argv, kw), TimeoutExpired=_sub.TimeoutExpired,
        DEVNULL=_sub.DEVNULL)
    _helper.resolve = lambda n: "/usr/bin/" + n
    _sec_pro = _sec_helper(["pro-attach"], "Zq7Tok3nSecretX9\n")
    check("secrets: the helper runs pro attach with the token on pro's stdin, not its argv",
          _sec_pro[0] == 0 and len(_sec_runs) == 1
          and _sec_runs[0][0] == ["/usr/bin/pro", "attach", "--attach-config", "-"]
          # Built, not written out: a `token: "<16 alnum>"` literal is what gitleaks'
          # generic-api-key rule flags, and the history it scans is not rewritten.
          and _sec_runs[0][1] == 'token: "%s"\n' % _SEC_ARGS["pro-attach"][0],
          repr((_sec_pro, _sec_runs)))
    # SSH "no": with "yes" the helper first asks whether the operator chose Tailscale SSH at install
    # (part93), and this check is about where the key travels.
    _sec_ts = _sec_helper(["tailscale-up-key", "no", "-", "-"], "tskey-auth-SeCrEtKeY42\n")
    check("secrets: the helper runs tailscale up reading the key from stdin, not its argv",
          _sec_ts[0] == 0 and len(_sec_runs) == 1
          and "file:/dev/stdin" in _sec_runs[0][0]
          and not any("SeCrEt" in _x for _x in _sec_runs[0][0])
          and _sec_runs[0][1] == "tskey-auth-SeCrEtKeY42\n", repr((_sec_ts, _sec_runs)))
    _sec_bad = _sec_helper(["pro-attach"], "Zq7Tok3n;SecretX9\n")
    check("secrets: a malformed token on stdin is refused, runs nothing, and is not echoed",
          _sec_bad[0] == 2 and not _sec_runs and "SecretX9" not in _sec_bad[1], repr(_sec_bad))
    _sec_old = _sec_helper(["pro-attach", "Zq7Tok3nSecretX9"], "")
    check("secrets: the token as an ARGUMENT (the old shape) is refused, not run",
          _sec_old[0] == 2 and not _sec_runs, repr(_sec_old))
finally:
    _helper.subprocess, _helper.resolve = _sec_saved[0], _sec_saved[1]

# ...and the panel's side: every run_privileged path sends the secret on stdin and no command line
# carries it. The transports are stubbed on _core, where run_privileged looks them up.
_sec_core_saved = (_sm_core.run_command, _sm_core._exec_local_argv, _sm_core._run_local,
                   _sm_core.is_local_server, _sm_core.helper_present)
_sec_seen = []
try:
    _sm_core.run_command = lambda s, c, **k: (_sec_seen.append(("remote", c, k.get("stdin_text"))),
                                              ("", "", 0))[1]
    _sm_core._exec_local_argv = lambda argv, **k: (
        _sec_seen.append(("argv", " ".join(argv), k.get("stdin_text"))), ("", "", 0))[1]
    _sm_core._run_local = lambda c, **k: (_sec_seen.append(("fallback", c, k.get("stdin_text"))),
                                          ("", "", 0))[1]
    for _v, _a in _SEC_ARGS.items():
        _sm_core.is_local_server = lambda s: False
        _sm_core.run_privileged(object(), _v, _a)
        _sm_core.is_local_server = lambda s: True
        _sm_core.helper_present = lambda: True
        _sm_core.run_privileged(object(), _v, _a)
        _sm_core.run_privileged(object(), _v, _a, sudo=False)
        _sm_core.helper_present = lambda: False
        _sm_core.run_privileged(object(), _v, _a)
    _sm_core.is_local_server = lambda s: False
    _sm_core.run_privileged(object(), "ufw-status", ["plain"])
finally:
    (_sm_core.run_command, _sm_core._exec_local_argv, _sm_core._run_local,
     _sm_core.is_local_server, _sm_core.helper_present) = _sec_core_saved
_sec_paths = [(_k, _c, _i) for _k, _c, _i in _sec_seen if "ufw" not in _c]
check("secrets: run_privileged took all four paths for both verbs (the gate has a subject)",
      sorted(_k for _k, _c, _i in _sec_paths)
      == sorted(["remote", "argv", "argv", "fallback"] * 2), repr([_k for _k, _c, _i in _sec_paths]))
check("secrets: run_privileged puts the secret on no command line, on any path",
      not [_k for _k, _c, _i in _sec_paths if "Zq7Tok3nSecretX9" in _c or "SeCrEtKeY42" in _c],
      repr([(_k, _c) for _k, _c, _i in _sec_paths]))
check("secrets: ...and hands it to every one of them on stdin",
      all(_i and ("Zq7Tok3nSecretX9" in _i or "SeCrEtKeY42" in _i) for _k, _c, _i in _sec_paths),
      repr([(_k, _i) for _k, _c, _i in _sec_paths]))
check("secrets: a verb with no secret passes no stdin to the remote transport",
      [(_k, _i) for _k, _c, _i in _sec_seen if "ufw" in _c] == [("remote", None)],
      repr([(_k, _i) for _k, _c, _i in _sec_seen if "ufw" in _c]))

# The transports carry it. Local: a real shell, with `cat` as the command, so what comes back IS
# what reached its stdin. The paramiko path, with a recording client: written, then EOF, in that
# order. The ssh CLI path, with Popen swapped for `cat`, so the stdin it pipes comes back out.
_sec_t_saved = (_sm_core.is_local_server, _sm_core.get_connection, _sm_core._drain._drain_exec,
                _sm_core.subprocess, _sm_core._resolve_ts_host, _sm_core._ssh_mux_opts,
                _sm_core._ssh_connect_timeout)
try:
    _sm_core.is_local_server = lambda s: True
    _sec_local = _sm_core.run_command(object(), "cat", sudo=False, stdin_text="s3cret-on-stdin\n")
    _sec_local0 = _sm_core.run_command(object(), "cat", sudo=False)
    check("secrets: the local transport feeds stdin_text to the command",
          _sec_local == ("s3cret-on-stdin", "", 0), repr(_sec_local))
    check("secrets: ...and without it the command still gets EOF, not the panel's stdin",
          _sec_local0 == ("", "", 0), repr(_sec_local0))
    _sm_core.is_local_server = lambda s: False
    _sec_order = []

    class _SecChan:
        def shutdown_write(self):
            _sec_order.append("eof")

    class _SecIn:
        channel = _SecChan()

        def write(self, d):
            _sec_order.append(("write", d))

        def flush(self):
            pass

    class _SecClient:
        def exec_command(self, cmd, timeout=None):
            _sec_order.append(("exec", cmd))
            return _SecIn(), NS(channel=None), NS(channel=None)

    _sm_core.get_connection = lambda s: _SecClient()
    _sm_core._drain._drain_exec = lambda ch, **k: (b"", b"", 0, False)
    _sec_srv = NS(auth_method="key", sudo_enabled=True, port=22, username="u", host="h")
    _sm_core.run_command(_sec_srv, "cat > /dev/null", sudo=True, stdin_text="s3cret-on-stdin\n")
    check("secrets: the paramiko transport writes stdin_text, THEN sends EOF",
          [_x if isinstance(_x, str) else _x[0] for _x in _sec_order] == ["exec", "write", "eof"]
          and _sec_order[1] == ("write", "s3cret-on-stdin\n")
          and "s3cret" not in _sec_order[0][1], repr(_sec_order))
    del _sec_order[:]
    _sm_core.run_command(_sec_srv, "true", sudo=True)
    check("secrets: ...and with none, only the EOF (the control)",
          [_x if isinstance(_x, str) else _x[0] for _x in _sec_order] == ["exec", "eof"],
          repr(_sec_order))

    class _SecSub:
        PIPE, DEVNULL, TimeoutExpired = _sub.PIPE, _sub.DEVNULL, _sub.TimeoutExpired

        @staticmethod
        def Popen(argv, **kw):
            _sec_order.append(("ssh", list(argv), kw.get("stdin")))
            return _sub.Popen(["cat"], **kw)

    _sm_core.subprocess = _SecSub
    _sm_core._resolve_ts_host = lambda s: "h"
    _sm_core._ssh_mux_opts = lambda: []
    _sm_core._ssh_connect_timeout = lambda: 5
    del _sec_order[:]
    _sec_ts_srv = NS(auth_method="tailscale", sudo_enabled=True, port=22, username="u", host="h")
    _sec_cli = _sm_core.run_command(_sec_ts_srv, "cat", sudo=True, stdin_text="s3cret-on-stdin\n")
    check("secrets: the ssh CLI transport pipes stdin_text to ssh, and not in its argv",
          _sec_cli == ("s3cret-on-stdin", "", 0)
          and not any("s3cret" in _x for _x in _sec_order[0][1]), repr((_sec_cli, _sec_order)))
    del _sec_order[:]
    _sec_cli0 = _sm_core.run_command(_sec_ts_srv, "cat", sudo=True)
    check("secrets: ...and without it ssh still gets /dev/null, never the panel's stdin",
          _sec_cli0 == ("", "", 0) and _sec_order[0][2] == _sub.DEVNULL, repr((_sec_cli0, _sec_order)))
finally:
    (_sm_core.is_local_server, _sm_core.get_connection, _sm_core._drain._drain_exec,
     _sm_core.subprocess, _sm_core._resolve_ts_host, _sm_core._ssh_mux_opts,
     _sm_core._ssh_connect_timeout) = _sec_t_saved

# And the remote rendering, RUN: through the real local transport, with fake `pro` and `tailscale`
# first on PATH that record their argv and read the file they were pointed at. The secret must reach
# the tool through a root-only temp FILE (an SSH session's fd 0 can be a socket, which /dev/stdin
# cannot reopen), never its argv, and the file must be gone afterwards.
import tempfile as _sec_tf
_sec_dir = _sec_tf.mkdtemp(prefix="panel-secret-")
try:
    _sec_bin = os.path.join(_sec_dir, "bin")
    os.makedirs(_sec_bin)
    for _tool in ("pro", "tailscale"):
        with open(os.path.join(_sec_bin, _tool), "w") as _fh:
            _fh.write('#!/bin/bash\nprintf "%s\\n" "$@" > "$OUT/argv"\nprev=\n'
                      'for a in "$@"; do case "$a" in file:*) f="${a#file:}";; esac\n'
                      '  [ "$prev" = --attach-config ] && f="$a"; prev="$a"; done\n'
                      'echo "$f" > "$OUT/path"; stat -c %a "$f" > "$OUT/mode"; cat "$f" > "$OUT/got"\n')
        # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- a stand-in program in this test's temp dir
        os.chmod(os.path.join(_sec_bin, _tool), 0o755)  # nosec B103 - a stand-in program in this test's temp dir
    _sm_core_isl = _sm_core.is_local_server
    _sm_core.is_local_server = lambda s: True
    _sec_ran = {}
    try:
        for _v, _a in _SEC_ARGS.items():
            for _n in ("argv", "path", "got", "mode"):
                if os.path.exists(os.path.join(_sec_dir, _n)):
                    os.remove(os.path.join(_sec_dir, _n))
            _pre = "export PATH=%s:\"$PATH\" OUT=%s TMPDIR=%s; " % (_sec_bin, _sec_dir, _sec_dir)
            _r = _sm_core.run_command(object(), _pre + _priv.remote_command(_v, _a), sudo=False,
                                      stdin_text=_priv.remote_stdin(_v, _a))
            _rd = lambda n: open(os.path.join(_sec_dir, n)).read() if os.path.exists(
                os.path.join(_sec_dir, n)) else ""
            _sec_ran[_v] = (_r[2], _rd("argv"), _rd("path").strip(), _rd("got"), _rd("mode").strip())
    finally:
        _sm_core.is_local_server = _sm_core_isl
    for _v, (_rc, _argv, _path, _got, _mode) in _sec_ran.items():
        check("secrets: the %s remote rendering runs, and the tool reads the secret from a file" % _v,
              _rc == 0 and _SEC_ARGS[_v][0] in _got and _path.startswith(_sec_dir + "/")
              and _mode == "600", repr((_rc, _path, _got, _mode)))
        check("secrets: ...which is not on the tool's argv, and is removed afterwards (%s)" % _v,
              _SEC_ARGS[_v][0] not in _argv and _path and not os.path.exists(_path),
              repr((_argv, _path)))
finally:
    import shutil as _sec_sh
    _sec_sh.rmtree(_sec_dir, ignore_errors=True)


# ── a verb must not render to an EMPTY command on a remote host ───────────────────────────────
# run_privileged sends `_priv.remote_command(verb, args)` over SSH. For a verb the helper performs
# itself (empty argv, an ACTIONS entry) with no _REMOTE_ACTIONS rendering, that string is just
# " 2>&1" — which runs, prints nothing, exits 0, and tells the caller the verb SUCCEEDED.
#
# steam-dumps-sweep shipped that way. Its whole purpose is to stop a host wedging at ten Steam
# crash-dump slots, and on every remote host — the normal case for this panel — it did nothing at
# all while reporting success. steamcmd-install had the same hole.
#
# So the gate is on the SHAPE, not on those two names: every verb whose argv is empty must either
# have a remote rendering or be declared local-only, with a reason. A new action verb cannot be
# added without choosing.
_empty_remote = []
for _v in _priv.verbs():
    try:
        _argv = _priv.tool_argv(_v, _VERB_SAMPLES.get(_v, []))
    except Exception:
        continue
    if not _argv and _v not in _priv._REMOTE_ACTIONS and _v not in _priv.LOCAL_ONLY_VERBS:
        _empty_remote.append(_v)
check("privileged: no verb silently renders to an empty command over SSH",
      not _empty_remote,
      "these run as ' 2>&1' on a remote host and report success: %s" % _empty_remote)

# The local sweep and the remote sweep are two implementations of one list. If they drift, the
# slots that only one of them knows about fill up on exactly one kind of host — which is the
# shape of the bug this whole section exists to stop.
check("privileged: the panel and the helper sweep the same Steam dump slots",
      tuple(_priv.STEAM_DUMP_SLOTS) == tuple(_helper.STEAM_DUMP_SLOTS),
      "panel=%r helper=%r" % (_priv.STEAM_DUMP_SLOTS, _helper.STEAM_DUMP_SLOTS))
_sweep_sh = _priv.remote_command("steam-dumps-sweep", ["gmodserver"])
check("privileged: the remote sweep names every slot in that list",
      all((" %s;" % _p) in _sweep_sh or (" %s " % _p) in _sweep_sh
          for _p in _priv.STEAM_DUMP_SLOTS),
      "missing from the rendered command: %s"
      % [_p for _p in _priv.STEAM_DUMP_SLOTS if _p not in _sweep_sh])

# ...and the two that were broken really do send something now.
check("privileged: steam-dumps-sweep has a remote rendering that names the account",
      "gmodserver" in _priv.remote_command("steam-dumps-sweep", ["gmodserver"])
      and "/tmp/dumps" in _priv.remote_command("steam-dumps-sweep", ["gmodserver"]))  # nosec B108 - the helper's slot names; I/O stubbed
# Fail CLOSED remotely, exactly as the helper does locally: `getent` answers 2 for "no such key"
# and other codes for "could not look", so only 2 may delete a slot.
check("privileged: ...and only a definite 'no such uid' frees a slot remotely",
      'rc" = 2 ' in _priv.remote_command("steam-dumps-sweep", ["gmodserver"]),
      "an unreadable passwd database would delete every slot")
check("privileged: ...and it never follows a symlink",
      '[ -L "$d" ] && continue' in _priv.remote_command("steam-dumps-sweep", ["gmodserver"]))
check("privileged: steamcmd-install preseeds the licence remotely too",
      "debconf-set-selections" in _priv.remote_command("steamcmd-install", []))

# ── the remote rendering has to answer the same QUESTION the helper answers ───────────────────
# Both content-present verbs are exit-status-only in the helper (do_content_game_present /
# do_content_script_present return 0 or 1 and print nothing). The remote renderings used to end in
# `&& echo Y || echo N`, which ALWAYS EXITS 0 — the `|| echo N` succeeds — so the callers'
# `rc == 0 or "Y" in out` was unconditionally true on every remote host.
for _v, _a in (("content-game-present", ["gmodcontent", "cstrike"]),
               ("content-script-present", ["gmodcontent", "csserver"])):
    _sh = _priv.remote_command(_v, _a)
    check("privileged: %s answers by exit status, not by echoing a letter" % _v,
          "echo Y" not in _sh and "echo N" not in _sh, _sh)
    check("privileged: %s can actually FAIL (it does not end in a succeeding ||)" % _v,
          "||" not in _sh, _sh)

# f2b-log-lines used to end in a grep, and grep exits 1 when it matches NOTHING. Both callers answer
# None on a non-zero rc ("the log could not be read"), so a quiet, healthy host reported a failed
# read forever and _autoblock_reconcile — which skips its tick on None — never released that host's
# expired auto-blocks. It ends in the awk that filters now (and stops at the helper's ceiling — see
# part16), which exits 0 on no matches and non-zero on a real failure. Proved by RUNNING the
# rendered pipeline, rather than trusting the string. Three cases: lines present, no lines (a quiet
# week), and a genuine failure of the last command.
import shutil as _f2b_shutil                                                       # noqa: E402
import tempfile as _f2b_tmp                                                        # noqa: E402
if _f2b_shutil.which("bash") and _f2b_shutil.which("zcat") and _f2b_shutil.which("awk"):
    # Run the SHIPPED rendering, not a copy of it: take the real command and point its log glob
    # at a temp dir. A hand-written copy of the pipeline would keep passing if the rendering
    # regressed, which is the one thing these checks exist to catch.
    with _f2b_tmp.TemporaryDirectory() as _f2b_dir:
        _busy = os.path.join(_f2b_dir, "busy.log")
        _quiet = os.path.join(_f2b_dir, "quiet.log")
        with open(_busy, "w", encoding="utf-8") as _fh:
            _fh.write("2026-09-20 10:00:00 fail2ban.actions [sshd] Ban 198.51.100.4\n")
        with open(_quiet, "w", encoding="utf-8") as _fh:
            _fh.write("2026-09-20 10:00:00 fail2ban.actions nothing of interest\n")

        def _f2b_rc(path):
            _cmd = _priv.remote_command("f2b-log-lines", ["2026-09-01"]).replace(
                _priv.F2B_LOG_GLOB, path)
            _p = _sub.run(["bash", "-c", _cmd], stdout=_sub.DEVNULL, stderr=_sub.DEVNULL)
            return _p.returncode

        check("privileged: f2b pipeline — a host WITH bans exits 0",
              _f2b_rc(_busy) == 0, str(_f2b_rc(_busy)))
        check("privileged: f2b pipeline — a QUIET host exits 0 too (it used to exit 1)",
              _f2b_rc(_quiet) == 0, str(_f2b_rc(_quiet)))
        # ...and the guard must not have been bought by swallowing every status: an awk that
        # genuinely FAILS (here, a program it cannot parse) still has to come back non-zero.
        _good_cmd = _priv.remote_command("f2b-log-lines", ["2026-09-01"]).replace(
            _priv.F2B_LOG_GLOB, _quiet)
        _bad_cmd = _good_cmd.replace(
            "/\\[[A-Za-z0-9._-]+\\] (Ban|Found) [0-9a-fA-F:.]+/", "/[/")
        check("privileged: f2b pipeline — a real failure of the last command is still non-zero",
              _bad_cmd != _good_cmd
              and _sub.run(["bash", "-c", _bad_cmd], stdout=_sub.DEVNULL,
                           stderr=_sub.DEVNULL).returncode != 0,
              "an unreadable/failed read must not read as 'no bans' (or the break did not land)")
else:
    skip("privileged: f2b pipeline exit statuses", "bash/zcat/awk not available")

# ── Steam's ten crash-dump slots, and the panel filling them ────────────────────────────────────
# Steam will only use a crash-dump directory the running user OWNS, and it tries exactly ten names:
# /tmp/dumps, then /tmp/dumps01..09. One slot per Linux account, permanently. The panel makes one
# account per game server and `userdel` leaves the directory behind, so every uninstall cost the
# host a slot — and at ten, SteamCMD stopped working for EVERY server on that host, installed or
# not, with LinuxGSM reporting "No appmanifest_<appid>.acf found". Reproduced on the test box; four
# of its ten slots belonged to accounts that no longer existed, and freeing one fixed it at once.
#
# The decision this verifies is which slots the sweep will remove. It must free the orphans and the
# named account's own, keep every live account's, and fail CLOSED on a lookup it cannot make.
_sd_orig = (_helper.os, _helper.pwd, _helper.shutil)
try:
    _sd_removed = []
    # /tmp/dumps..09 by index: uid 500 = the account being swept, 501 = another LIVE account,
    # 502 = an account that no longer exists, 503 = one whose lookup BREAKS, and a symlink.
    # dumps04 is a SYMLINK owned by the same gone-account uid as dumps02, so ownership gives it no
    # protection at all: only the directory test can save it. (Owned by a live account it passed
    # whether or not the guard was there — a check that proves nothing.)
    _sd_owner = {"/tmp/dumps": 500, "/tmp/dumps01": 501, "/tmp/dumps02": 502,  # nosec B108 - the helper's slot names; I/O stubbed
                 "/tmp/dumps03": 503, "/tmp/dumps04": 502}  # nosec B108 - the helper's slot names; I/O stubbed
    _sd_link = "/tmp/dumps04"  # nosec B108 - the helper's slot names; I/O stubbed

    class _SdStat(object):
        def __init__(self, uid, isdir): self.st_uid, self.st_mode = uid, (0o040755 if isdir else 0o120777)

    def _sd_lstat(path):
        if path not in _sd_owner:
            raise OSError("no such slot")
        return _SdStat(_sd_owner[path], path != _sd_link)

    def _sd_getpwuid(uid):
        if uid == 502:
            raise KeyError(uid)                 # the account is gone
        if uid == 503:
            raise OSError("passwd database unreadable")
        return NS(pw_uid=uid)

    _helper.os = _R20dOver(_sd_orig[0], lstat=_sd_lstat)
    _helper.pwd = _R20dOver(_sd_orig[1], getpwuid=_sd_getpwuid, getpwnam=lambda n: NS(pw_uid=500))
    _helper.shutil = _R20dOver(_sd_orig[2], rmtree=_sd_removed.append)

    _helper.do_steam_dumps_sweep(["gmodserver"], None)
    check("steam dumps: the swept account's own slot is freed",
          "/tmp/dumps" in _sd_removed, _sd_removed)  # nosec B108 - the helper's slot names; I/O stubbed
    check("steam dumps: a slot whose owner no longer exists is freed",
          "/tmp/dumps02" in _sd_removed, _sd_removed)  # nosec B108 - the helper's slot names; I/O stubbed
    check("steam dumps: a LIVE account's slot is left alone",
          "/tmp/dumps01" not in _sd_removed, _sd_removed)  # nosec B108 - the helper's slot names; I/O stubbed
    # Fail closed: an unreadable passwd database must not make every slot look orphaned.
    check("steam dumps: a slot whose owner cannot be looked up is kept",
          "/tmp/dumps03" not in _sd_removed, _sd_removed)  # nosec B108 - the helper's slot names; I/O stubbed
    # A symlink wearing one of the ten names is never followed out of /tmp.
    check("steam dumps: a symlink in a slot's place is not removed",
          _sd_link not in _sd_removed, _sd_removed)

    # Called for an account that is ALREADY gone (a sweep that lost the race with userdel): the
    # orphan rule still has to free its slot, or the host stays wedged.
    _sd_removed[:] = []
    def _sd_missing(n): raise KeyError(n)
    # A new proxy over the real module, not an attribute set on the current one: the gate exempted
    # `_helper.pwd.getpwnam = …` by its text, which a later such line on the REAL pwd would share
    # (review 1016b).
    _helper.pwd = _R20dOver(_sd_orig[1], getpwuid=_sd_getpwuid, getpwnam=_sd_missing)
    _helper.do_steam_dumps_sweep(["gmodserver"], None)
    check("steam dumps: an already-deleted account's slot is still freed, as an orphan",
          "/tmp/dumps02" in _sd_removed and "/tmp/dumps01" not in _sd_removed, _sd_removed)  # nosec B108 - the helper's slot names; I/O stubbed
finally:
    (_helper.os, _helper.pwd, _helper.shutil) = _sd_orig

# The paths must be a constant in the helper, not anything a caller can influence.
check("steam dumps: the ten slot paths are fixed, and only those ten",
      _helper.STEAM_DUMP_SLOTS == ("/tmp/dumps",) + tuple("/tmp/dumps%02d" % i for i in range(1, 10)),  # nosec B108 - the helper's slot names; I/O stubbed
      _helper.STEAM_DUMP_SLOTS)


# ── what the panel TELLS you when an install fails ──────────────────────────────────────────────
# Every failed install answered "the download may be corrupt or the mirror unreachable. Try again
# shortly." — after three full re-downloads. For these causes that is wrong twice over: the advice
# is wrong and the retries cannot help.
from panel.ops.ssh_manager.hosts import classify_install_failure as _cif

check("install failure: the Steam crash-dump wedge is named",
      (_cif("FATAL: Steam cannot run. Please delete some /tmp/dumps* directories or change "
            "their ownership to the local user.") or (None,))[0] == "steam_dumps")
check("install failure: a game needing a real Steam account is named",
      (_cif("[ FAIL ] Installing bsserver: Steam login not set. Update steamuser in "
            "/home/g_bs/lgsm/config-lgsm/bsserver") or (None,))[0] == "steam_login")
check("install failure: ...including the 'No License' wording SteamCMD uses",
      (_cif("release state: unknown (No License)") or (None,))[0] == "steam_login")
check("install failure: an app SteamCMD has no build of for this platform is named",
      (_cif("ERROR! Failed to install app '222860' (Invalid platform)") or (None,))[0]
      == "steam_platform")
# ...and says the thing that is actually true, which took two wrong answers to reach. It is NOT
# "Steam dropped Linux support": app 222860 has both depots (222862 windows, 222863 LINUX) and one
# launch entry, oslist=windows, which is what SteamCMD checks. It is a SteamCMD bug, and LinuxGSM's
# maintainer published the way through it in GameServerManagers/LinuxGSM#4754 — install with
# steamcmdforcewindows=yes, unset it, validate. Proven on the test host: both steps reported
# "Success! App '222860' fully installed", srcds_linux came out an ELF 32-bit LSB executable, and
# the server started and listened. So this cause IS retryable, and the message must not tell
# anyone to give up.
_cif_plat = (_cif("ERROR! Failed to install app '222860' (Invalid platform)") or (None, ""))[1]
check("install failure: ...as a SteamCMD bug, not as a game that cannot run on Linux",
      "SteamCMD bug" in _cif_plat and "does have a Linux server" in _cif_plat, _cif_plat[:100])
check("install failure: ...and says the panel works around it rather than telling you to give up",
      "automatically" in _cif_plat and "give up" not in _cif_plat.lower(), _cif_plat[-100:])
check("install failure: a game LinuxGSM caps at an older Ubuntu is named",
      (_cif("Failure! BATTALION: Legacy is not supported on Ubuntu 24.04.5 LTS "
            "(requires 22.04)") or (None,))[0] == "os_unsupported")
# ── Every place the install opens a firewall port must respect the refusal ────────────────────
# Step 6 refuses to adopt a port something else already holds, and narrows what it opens so the
# panel does not put a hole in the firewall in front of another process. Ninety seconds later the
# post-start re-detect re-read the same config, got the same port back, and opened it anyway —
# undoing the refusal one statement after making it.
#
# It is worse than re-opening it. `ufw allow <port> comment <name>` REPLACES a rule that differs
# only by its comment: verified on the test host, two allows for one port leave ONE rule carrying
# the second name. So this rewrote the other server's rule to this server's name, and uninstalling
# this server would then delete the firewall rule protecting the other, still-running one.
#
# Read from the AST, because both call sites sit under long comments that mention every word this
# check cares about — a substring gate would pass on the prose alone.
import ast as _ast                                                               # noqa: E402
_ms_ast = _ast.parse(open(os.path.join(_root, "panel", "routes", "manage_servers.py"),
                          encoding="utf-8").read())


def _uses_name(node, name):
    return any(isinstance(n, _ast.Name) and n.id == name for n in _ast.walk(node))


# Parent map, so each call is judged against the statement list it ACTUALLY sits in. Walking
# every ancestor body instead reports the same call once per enclosing block and checks the guard
# against the wrong siblings.
_parent = {}
for _n in _ast.walk(_ms_ast):
    for _ch in _ast.iter_child_nodes(_n):
        _parent[_ch] = _n


def _enclosing_bodies(node):
    """Every (list, index) this node sits under, innermost first.

    All of them, not just the innermost: the call is inside `if extra:`, while the guard that
    narrows `extra` is a sibling of that `if` one level out. A guard anywhere up the chain, before
    the statement that leads to the call, dominates it."""
    out, cur = [], node
    while cur in _parent:
        par = _parent[cur]
        for _field in ("body", "orelse", "finalbody"):
            _lst = getattr(par, _field, None)
            if isinstance(_lst, list) and cur in _lst:
                out.append((_lst, _lst.index(cur)))
                break
        cur = par
    return out


_open_calls, _unguarded = 0, []
for _c in _ast.walk(_ms_ast):
    if not (isinstance(_c, _ast.Call)
            and getattr(_c.func, "id", getattr(_c.func, "attr", "")) == "remote_ufw_allow_game_ports"):
        continue
    _arg = _c.args[1] if len(_c.args) > 1 else None
    _opened = getattr(_arg, "id", None)
    if _opened is None:
        # A literal list of constants is not derived from the re-read config. Anything else the
        # gate cannot judge (`extra + [p]`, `cfg.ports`, a keyword argument) is named, not skipped
        # — and only a call it judged counts toward the floor below.
        if not (isinstance(_arg, (_ast.List, _ast.Tuple))
                and all(isinstance(_e, _ast.Constant) for _e in _arg.elts)):
            _unguarded.append("line %d opens %s, which this gate cannot judge (not a bare name)"
                              % (_c.lineno, _ast.dump(_arg)[:60] if _arg else "no port argument"))
        continue
    _open_calls += 1
    _levels = _enclosing_bodies(_c)
    if not _levels:
        _unguarded.append("line %d: could not place the call" % _c.lineno)
        continue
    _guarded = any(
        isinstance(_p, _ast.If) and _uses_name(_p.test, "port_conflict")
        and any(isinstance(_a, _ast.Assign)
                and any(getattr(_t, "id", None) == _opened for _t in _a.targets)
                for _a in _ast.walk(_p))
        for _body, _idx in _levels for _p in _body[:_idx])
    if not _guarded:
        _unguarded.append("line %d opens %r with no port_conflict guard before it"
                          % (_c.lineno, _opened))

check("install: the firewall opens are AST-visible at all", _open_calls >= 2,
      "judged %d remote_ufw_allow_game_ports calls" % _open_calls)
check("install: no firewall open ignores the port the panel refused to adopt",
      not _unguarded, "; ".join(_unguarded))

# ── uninstall must not hand you to a page your permission cannot open ────────────────────────
# uninstall_server needs UNINSTALL_SERVER; /servers/manage needs MANAGE_SERVERS or INSTALL_SERVER.
# An uninstall-only operator has neither, and the dashboard's Uninstall form is a native POST, so
# the browser FOLLOWS the redirect: the uninstall succeeded and the page they landed on said "You
# do not have permission to do that."
#
# The rbac suite drives one of the four exits. This covers the other three, which differ only in
# which failure got them there.
_uninstall_bad = []
for _n in _ast.walk(_ms_ast):
    if not (isinstance(_n, _ast.FunctionDef) and _n.name == "uninstall_server"):
        continue
    for _c in _ast.walk(_n):
        if (isinstance(_c, _ast.Call) and getattr(_c.func, "id", getattr(_c.func, "attr", "")) == "url_for"
                and _c.args and isinstance(_c.args[0], _ast.Constant)
                and _c.args[0].value == "manage_servers"):
            _uninstall_bad.append("line %d" % _c.lineno)
check("uninstall: the function was found to check at all",
      any(isinstance(_n, _ast.FunctionDef) and _n.name == "uninstall_server"
          for _n in _ast.walk(_ms_ast)),
      "uninstall_server was renamed — this check is now looking at nothing")
check("uninstall: no exit sends the operator to a page their permission cannot open",
      not _uninstall_bad,
      "redirects to /servers/manage at: %s" % ", ".join(_uninstall_bad))

# ── The Invalid-platform workaround must always be unwound ───────────────────────────────────
# It writes steamcmdforcewindows=yes into the INSTANCE config, runs the download, and writes it
# back to "no". The key outlives the install: left at "yes", every later update and validate for
# that server fetches the Windows depot, so a server that installed fine breaks months later for
# a reason nothing on screen connects to this install. The download raising — an SSH drop, a
# timeout — skipped the reset, and the enclosing `except Exception` swallowed it.
#
# AST again: the words "steamcmdforcewindows" and "finally" both appear in the comments around
# this code, so a substring check proves nothing. Assert the reset is in a finalbody.
_prime_resets, _prime_unprotected = 0, []
for _n in _ast.walk(_ms_ast):
    if not (isinstance(_n, _ast.Call) and getattr(_n.func, "id", getattr(_n.func, "attr", "")) == "lgsm_write_config"):
        continue
    _src = _ast.dump(_n)
    if "'steamcmdforcewindows'" not in _src or "'no'" not in _src:
        continue                     # the "yes" write, or some other config write
    _prime_resets += 1
    # walk up: is any ancestor statement list a Try's finalbody?
    _cur, _in_finally = _n, False
    while _cur in _parent:
        _par = _parent[_cur]
        if isinstance(_par, _ast.Try) and any(_cur is _st for _st in _par.finalbody):
            _in_finally = True
            break
        _cur = _par
    if not _in_finally:
        _prime_unprotected.append("line %d" % _n.lineno)

check("install: the Windows-prime reset is present at all", _prime_resets >= 1,
      "found %d steamcmdforcewindows=no writes" % _prime_resets)
check("install: ...and runs in a finally, so a failed download cannot leave it set",
      not _prime_unprotected,
      "unprotected at: %s" % ", ".join(_prime_unprotected))


# ── Being classified is not the same as being hopeless ───────────────────────────────────────
# The first version marked EVERY classified cause non-retryable (`retryable=not why`), which took
# the Retry button away from three causes whose own message ends by telling you to try again. The
# steam_platform message is the sharpest case: it says "The panel does that automatically on a
# retry" above a row that offered only Remove.
from panel.ops.ssh_manager.hosts import INSTALL_FAILURE_FINAL as _iff   # noqa: E402

_CIF_CASES = {
    "steam_dumps": "FATAL: Steam cannot run. Please delete some /tmp/dumps* directories.",
    "steam_login": "Steam login not set. Update steamuser in /home/g_bs/lgsm/config-lgsm/bsserver",
    "steam_platform": "ERROR! Failed to install app '222860' (Invalid platform)",
    "os_unsupported": "Failure! BATTALION: Legacy is not supported on Ubuntu 24.04.5 LTS",
}
check("install failure: the only cause beyond a retry is the one the host cannot change",
      set(_iff) == {"os_unsupported"},
      "marked final: %s" % sorted(_iff))
check("install failure: ...and every case the classifier names is accounted for",
      set(_CIF_CASES) >= set(_iff) and
      all((_cif(_o) or (None,))[0] == _c for _c, _o in _CIF_CASES.items()),
      "a cause was renamed or a new one added without saying whether a retry can get past it")
# The message and the button have to agree: if the sentence tells the operator to act and try
# again, the row must offer Retry.
_cif_says_retry = {
    _c for _c, _o in _CIF_CASES.items()
    if any(_w in (_cif(_o) or (None, ""))[1].lower()
           for _w in ("install again", "on a retry", "try again", "and install"))
}
check("install failure: no cause tells you to try again while refusing to let you",
      not (_cif_says_retry & set(_iff)),
      "these say to retry but are marked final: %s" % sorted(_cif_says_retry & set(_iff)))
check("install failure: ...and the retry decision is taken from that set, not from 'was it named'",
      "retryable=not (why and why[0] in INSTALL_FAILURE_FINAL)"
      in open(os.path.join(_root, "panel", "routes", "manage_servers.py"),
              encoding="utf-8").read(),
      "the call site went back to marking every classified cause non-retryable")

# The one we must NOT name. LinuxGSM prints "Not enough disk space" for SteamCMD app state 0x202,
# and on the test host 0x202 came back for games the account had no licence for, with 27 GB free.
# A confident wrong diagnosis is worse than the generic one.
check("install failure: SteamCMD 0x202 is left generic, not reported as a disk problem",
      _cif("Error! App '740' state is 0x202 after update job.\n"
           "Failure! Installing csgoserver: SteamCMD: Not enough disk space to download server "
           "files") is None)
check("install failure: unrecognised output stays generic",
      _cif("some unrelated noise") is None and _cif("") is None and _cif(None) is None)

# The install flow has to ACT on it: sweep before downloading, and stop retrying a cause a retry
# cannot fix. Both are one line each and both were the actual bug.
_ms_src = open(os.path.join(_root, "panel", "routes", "manage_servers.py"), encoding="utf-8").read()
check("install flow: a stale crash-dump slot is swept before the download",
      '"steam-dumps-sweep"' in _ms_src and _ms_src.count('"steam-dumps-sweep"') == 2, 
      _ms_src.count('"steam-dumps-sweep"'))
check("install flow: a classified failure breaks the retry loop instead of re-downloading",
      "why = classify_install_failure(last_out)" in _ms_src and "if why:" in _ms_src)
check("uninstall flow: the account's slot is freed before the account is deleted",
      _ms_src.index('"steam-dumps-sweep"', _ms_src.index("user-delete-force") - 900)
      < _ms_src.index('"user-delete-force"'))

# ── Per-process CPU sampling reads the RIGHT /proc/<pid>/stat fields ──────────────────────────
# The samplers split a stat line on the LAST ')' (comm can contain spaces and parens) and then sum
# two fields. They summed b[13]+b[14] = stime + CUTIME. cutime only counts REAPED CHILDREN, and a
# game server spends almost all its time in USER time, so every game reported ~0% CPU however hard
# it was working — a plausible small number rather than a visible error, which is why it survived.
# awk's split(s, b, " ") drops the leading blank, so after the comm b[1] is STATE and utime lands
# at 12, stime at 13.
#
# Asserted against a synthetic line with DISTINCT values in every position, so an off-by-one cannot
# coincide with the right answer, and by running the real awk expression the code builds.
_STAT_FIELDS = ["R", "222", "333", "444", "555", "666", "777", "888", "999", "1010", "1111",
                "70000",   # b[12] utime
                "3000",    # b[13] stime
                "500",     # b[14] cutime
                "60"]      # b[15] cstime
_STAT_LINE = "4242 (my game (server)) " + " ".join(_STAT_FIELDS)
_awk_prog = ("{n=split($0,a,\")\"); split(a[n],b,\" \"); print %s}" % _sm_core._STAT_JIFFIES_EXPR)
_jiff = _sub.run(["awk", _awk_prog], input=_STAT_LINE, capture_output=True, text=True)
check("metrics: the jiffie expression sums utime+stime, not stime+cutime",
      _jiff.stdout.strip() == "73000",
      "got %r from %r (utime+stime=73000; stime+cutime would be 3500)"
      % (_jiff.stdout.strip(), _sm_core._STAT_JIFFIES_EXPR))
check("metrics: ...and a comm containing spaces and parens does not shift the fields",
      _sub.run(["awk", _awk_prog], input="1 (weird ) name) " + " ".join(_STAT_FIELDS),
               capture_output=True, text=True).stdout.strip() == "73000")
# Both samplers must use it — the per-game one and the batched per-host one.
check("metrics: the batched host sampler and the one-game sampler use the same expression",
      _sm_core._STAT_JIFFIES_EXPR in _sm_core._HOST_SAMPLE_AWK
      and _sm_core._STAT_JIFFIES_EXPR in _sm_core._GAME_SAMPLE_AWK)

# ── The helper must refuse uid 0, wherever a name reaches it ──────────────────────────────────
# USERNAME_RE accepts "root", and nothing downstream asked WHO the name was. The download verbs'
# whole safety argument is the credential drop — and setgid(0)/setuid(0) are no-ops when you are
# already root, while the self-check `getuid() != pw.pw_uid` compares 0 with 0 and passes. So
# `game-file-read root .ssh/id_rsa` read /root/.ssh/id_rsa AS ROOT, through the code path whose
# docstring explains why reading as root must never happen. The same name reached `userdel -r`,
# `pkill -9 -u`, `crontab -u … -l` and `usermod -aG`.
_uid0_verbs = [("game-file-read", ["root", ".ssh/id_rsa"]), ("game-dir-tar", ["root", "./"]),
               ("game-backup-read", ["root", "x.tar.gz"]), ("crontab-list", ["root"]),
               ("user-delete", ["root"]), ("user-delete-force", ["root"]),
               ("user-kill-processes", ["root"]), ("user-remove-home", ["root"]),
               ("user-lock-password", ["root"]), ("renice-users", ["-1", "root"]),
               ("content-grant-read", ["root", "root", "somegmod", "cstrike"]),
               ("content-cron-write", ["root"]), ("gmod-mount-read", ["root"]),
               ("tailscale-release-operator", ["root"])]
# A refusal counts only when it is refused for the reason under test. These loops caught Exception,
# so an unknown verb (a rename), a wrong argument count or a crash read as "refused", and the check
# passed without testing the name at all.
_uid0_through, _uid0_why = [], []
for _v, _a in _uid0_verbs:
    try:
        _helper.validate(_v, _a)
        _uid0_through.append(_v)
    except ValueError as _e:
        if "rejected (refusing a uid-0 account)" not in str(_e):
            _uid0_why.append("%s: %s" % (_v, _e))
check("helper: no verb accepts a uid-0 account", not _uid0_through,
      "still accepted: %s" % _uid0_through)
check("helper: ...each refused as a uid-0 account, not for a wrong verb or argument count",
      not _uid0_why, "; ".join(_uid0_why[:3]))

# ...and the PANEL's copy of the table must refuse the same names. It did not: twenty slots still
# held _username, so `remote_command("user-delete", ["root"])` rendered `userdel -r root` and sent
# it. Locally the helper is the second check; a REMOTE host has no helper, so this copy is the
# only one there is. The argv-comparison gate above cannot see this — every content verb builds []
# on both sides, so identical argv says nothing about which names were let through.
_uid0_panel, _uid0_pwhy = [], []
for _v, _a in _uid0_verbs:
    try:
        _priv.check_args(_v, _a)
        _uid0_panel.append(_v)
    except _priv.VerbError as _e:
        if str(_e) != "refusing a uid-0 account":
            _uid0_pwhy.append("%s: %s" % (_v, _e))
check("privileged: the panel's table refuses a uid-0 account everywhere the helper does",
      not _uid0_panel, "still accepted: %s" % _uid0_panel)
check("privileged: ...each refused as a uid-0 account, not for a wrong verb or argument count",
      not _uid0_pwhy, "; ".join(_uid0_pwhy[:3]))
# The general form, so a verb added later cannot drift the same way: for EVERY verb and every
# argument slot, if the helper refuses "root" there, the panel must too.
_slot_drift = []
for _v in sorted(_helper.VERBS):
    if _v not in _priv.verbs():
        continue
    _hs, _ps = _helper.VERBS[_v][0], _priv.verb_validators(_v)
    for _i, (_hc, _pc) in enumerate(zip(_hs, _ps)):
        _hc = _hc.check if isinstance(_hc, _helper.Rest) else _hc
        _pc = _pc.check if isinstance(_pc, _priv.Rest) else _pc
        def _takes(_f):
            try:
                _f("root")
                return True
            except Exception:
                return False
        if not _takes(_hc) and _takes(_pc):
            _slot_drift.append("%s arg%d" % (_v, _i + 1))
check("privileged: no argument slot is stricter in the helper than in the panel",
      not _slot_drift, "helper refuses 'root' but the panel does not at: %s" % _slot_drift[:6])
# The remote grant renders `usermod -aG <group> <user>` from a group name READ OFF THE HOST. The
# helper checks it against the content user's real primary group; the remote form cannot, so the
# groups that hand out privilege are refused by name.
_grp_ok = _priv.remote_command("content-grant-read", ["cu", "cu", "gm", "cstrike"])
_grp_bad, _grp_why = [], []
for _g in ("root", "sudo", "wheel", "docker", "shadow"):
    try:
        _priv.remote_command("content-grant-read", ["cu", _g, "gm", "cstrike"])
        _grp_bad.append(_g)
    except _priv.VerbError as _e:
        if str(_e) != "refusing to grant membership of that group":
            _grp_why.append("%s: %s" % (_g, _e))
check("privileged: the remote content grant refuses a privileged group", not _grp_bad,
      "rendered usermod -aG for: %s" % _grp_bad)
check("privileged: ...refused for the group, not for a wrong verb or argument count",
      not _grp_why, "; ".join(_grp_why[:3]))
check("privileged: ...and still renders the real one", "usermod -aG cu gm" in _grp_ok, _grp_ok[:60])
check("helper: _game_home_path refuses uid 0 even if a name got past the validator",
      _helper._game_home_path("root", ".ssh/id_rsa") == (None, None),
      repr(_helper._game_home_path("root", ".ssh/id_rsa")))
# A uid FLOOR would be the tidier rule and is the wrong one: install.sh creates the panel's own
# account with `useradd --system`, so the panel user is legitimately uid < 1000 and is the argument
# to tailscale-release-operator. Only uid 0 has no legitimate caller.
# Recorded on every machine (review 1022a lead: with no such account the check was silently left out
# of the tally); every supported host has one (daemon, bin, ...), so its absence fails by name.
_sys_name = next((_p.pw_name for _p in __import__("pwd").getpwall() if 0 < _p.pw_uid < 1000), None)
_sys_why = "this machine has no account with 0 < uid < 1000 to try"
if _sys_name:
    try:
        _helper.validate("tailscale-release-operator", [_sys_name])
        _sys_why = ""
    except Exception as _sys_exc:
        _sys_why = repr(_sys_exc)
check("helper: a NON-root system account (uid<1000) is still accepted", not _sys_why,
      "refused %s, which is the shape of the panel's own user: %s" % (_sys_name, _sys_why))

# ── The offline DB repair runs as ROOT and must not be steerable through a symlink ────────────
# db_maintenance.repair() is exec'd as root by panel-helper's panel-db-repair. Both paths it
# touches live in the panel's own data/ directory, which the panel user owns: os.path.exists()
# follows links, shutil.copy2() opens its DESTINATION "wb" and writes THROUGH one, and `backup` is
# just `<db_path>.backup`. Aim panel.db at a root-owned file, put a healthy SQLite database (which
# can carry any bytes you like inside a TEXT value) at panel.db.backup, and root overwrote that
# file — the rebuild branch fails first on a non-database target, which is what routes execution
# to the copy. Driven for real against a sandbox, not asserted from the source text.
import sqlite3 as _dbr_sqlite                                                      # noqa: E402
import db_maintenance as _dbr                                                      # noqa: E402

_dbr_tmp = _tempfile.mkdtemp(prefix="dbrepair-sym-")
_dbr_target = os.path.join(_dbr_tmp, "target.txt")
_dbr_db = os.path.join(_dbr_tmp, "panel.db")
_dbr_bak = _dbr_db + ".backup"
with open(_dbr_target, "w", encoding="utf-8") as _fh:
    _fh.write("ORIGINAL ROOT-OWNED CONTENT")
_dbr_c = _dbr_sqlite.connect(_dbr_bak)
_dbr_c.execute("create table t(x)")
_dbr_c.execute("insert into t values('ssh-ed25519 AAAAPAYLOAD attacker')")
_dbr_c.commit()
_dbr_c.close()
os.symlink(_dbr_target, _dbr_db)
_dbr_ok, _dbr_msg = _dbr.repair(path=_dbr_db, backup=_dbr_bak)
check("db repair: refuses a symlinked database path", _dbr_ok is False, _dbr_msg)
# Read BYTES: if the guard ever fails, what lands here is a SQLite file, and decoding it as UTF-8
# raises out of the module and takes the rest of the suite with it instead of failing this check.
with open(_dbr_target, "rb") as _fh:
    _dbr_after = _fh.read()
check("db repair: ...and the symlink's target is untouched",
      _dbr_after == b"ORIGINAL ROOT-OWNED CONTENT", repr(_dbr_after[:60]))
# It must still repair a genuinely corrupt database, or the guard has broken the feature.
os.remove(_dbr_db)
with open(_dbr_db, "wb") as _fh:
    _fh.write(b"this is not a sqlite database at all")
_dbr_ok2, _dbr_msg2 = _dbr.repair(path=_dbr_db, backup=_dbr_bak)
check("db repair: a real corrupt database is still restored", _dbr_ok2 is True, _dbr_msg2)
check("db repair: ...to a healthy file", _dbr.integrity_check(_dbr_db)[0], "not healthy")
check("db repair: ...leaving no .restoring temp behind",
      not os.path.exists(_dbr_db + ".restoring"))

# The names repair() CREATES beside the database are just as plantable as the two it reads. The
# aside copy was `<db>.corrupt-<unix time>` written with shutil.copy2, which follows a symlink at
# its destination, so one link per second of the window (all aimed at a root path) made root write
# panel.db's bytes there — with no corruption needed, because the aside step is unconditional.
# `.restoring` and `.rebuilt` had the same shape, and _silent_rm kept a DANGLING link in place
# because os.path.exists() follows it. Planted here as real links; the targets must never appear.
import time as _dbr_time                                                           # noqa: E402
_dbr_pl = _tempfile.mkdtemp(prefix="dbrepair-plant-")
_dbr_pl_db = os.path.join(_dbr_pl, "panel.db")
_dbr_pl_bak = _dbr_pl_db + ".backup"
_dbr_pl_tgt = {k: os.path.join(_dbr_pl, "root-owned-" + k) for k in ("aside", "restoring", "rebuilt")}
with open(_dbr_pl_db, "wb") as _fh:
    _fh.write(b"* * * * * root id > /tmp/pwned\n")
_dbr_now = int(_dbr_time.time())
for _t in range(_dbr_now - 2, _dbr_now + 30):
    os.symlink(_dbr_pl_tgt["aside"], "%s.corrupt-%d" % (_dbr_pl_db, _t))
_dbr_aside = _dbr._aside(_dbr_pl_db)
check("db repair: the aside copy never writes through a planted symlink",
      not os.path.exists(_dbr_pl_tgt["aside"]), "the link's target was created")
_dbr_aside_bytes = b""
if _dbr_aside and not os.path.islink(_dbr_aside):
    with open(_dbr_aside, "rb") as _fh:
        _dbr_aside_bytes = _fh.read()
check("db repair: ...and still makes the aside copy, as a real file of the database's bytes",
      _dbr_aside_bytes == b"* * * * * root id > /tmp/pwned\n", repr(_dbr_aside))
# Now the two temps, through a whole repair: a corrupt database and a healthy, fuller backup, so
# both the rebuild branch and the restore branch run.
_dbr_c = _dbr_sqlite.connect(_dbr_pl_bak)
_dbr_c.execute("create table t(x)")
_dbr_c.executemany("insert into t values(?)", [("row%d" % _i,) for _i in range(50)])
_dbr_c.commit()
_dbr_c.close()
os.symlink(_dbr_pl_tgt["restoring"], _dbr_pl_db + ".restoring")
os.symlink(_dbr_pl_tgt["rebuilt"], _dbr_pl_db + ".rebuilt")
_dbr_pl_ok, _dbr_pl_msg = _dbr.repair(path=_dbr_pl_db, backup=_dbr_pl_bak)
check("db repair: a planted .restoring link is not written through",
      not os.path.exists(_dbr_pl_tgt["restoring"]), _dbr_pl_msg)
check("db repair: a planted .rebuilt link is not written through",
      not os.path.exists(_dbr_pl_tgt["rebuilt"]), _dbr_pl_msg)
check("db repair: ...and the repair still restores a healthy, real database file",
      _dbr_pl_ok is True and not os.path.islink(_dbr_pl_db)
      and _dbr.integrity_check(_dbr_pl_db)[0], _dbr_pl_msg)

# Refusing a link at each name is not enough on its own: sqlite opens the database, its -wal and
# its -shm companions following links, and a name checked a moment ago can be swapped before use.
# So as ROOT, main() pins the database's directory by descriptor and becomes the account that owns
# it before any file work — for every command, since install.sh's update step runs this as root
# too. Driven through main() with the euid and the drop stubbed on the module.
import pwd as _dbr_pwd                                                             # noqa: E402
_dbr_cf = _tempfile.mkdtemp(prefix="dbrepair-confine-")
_dbr_cf_db = os.path.join(_dbr_cf, "panel.db")
with open(_dbr_cf_db, "wb") as _fh:
    _fh.write(b"not a database")
_dbr_c = _dbr_sqlite.connect(_dbr_cf_db + ".backup")
_dbr_c.execute("create table t(x)")
_dbr_c.execute("insert into t values(1)")
_dbr_c.commit()
_dbr_c.close()
os.symlink(_dbr_cf, _dbr_cf + "-link")
_dbr_o = (_dbr._euid, _dbr._become, _dbr.repair, _dbr._reclaim_db_files)
_dbr_became, _dbr_repaired, _dbr_reclaimed = [], [], []
_dbr_cwd = os.getcwd()
try:
    _dbr._euid = lambda: 0
    _dbr._become = lambda uid, gid: _dbr_became.append((uid, gid))
    _dbr._reclaim_db_files = lambda fd, name, uid, gid: (
        _dbr_reclaimed.append((name, uid, list(_dbr_became))), _dbr_o[3](fd, name, uid, gid))
    _dbr_rc = _dbr.main(["db_maintenance.py", "repair", _dbr_cf_db])
    os.chdir(_dbr_cwd)
    check("db repair as root: main() drops to the database directory's owner first",
          _dbr_became == [(os.getuid(), _dbr_pwd.getpwuid(os.getuid()).pw_gid)], repr(_dbr_became))
    check("db repair as root: ...after handing the database's own files back to that owner",
          _dbr_reclaimed == [("panel.db", os.getuid(), [])], repr(_dbr_reclaimed))
    check("db repair as root: ...and the repair still works from inside that directory",
          _dbr_rc == 0 and _dbr.integrity_check(_dbr_cf_db)[0], "rc=%r" % _dbr_rc)
    _dbr.repair = lambda p, b: (_dbr_repaired.append(p), (True, ""))[1]
    del _dbr_became[:]
    _dbr_rc = _dbr.main(["db_maintenance.py", "repair", os.path.join(_dbr_cf + "-link", "panel.db")])
    os.chdir(_dbr_cwd)
    os.unlink(_dbr_cf + "-link")    # beside the temp dir, not in it: the run's cleanup would miss it
    check("db repair as root: a symlinked database directory is refused, and nothing runs",
          _dbr_rc == 1 and not _dbr_repaired and not _dbr_became,
          "rc=%r repaired=%r became=%r" % (_dbr_rc, _dbr_repaired, _dbr_became))
    if os.stat("/").st_uid == 0 and not os.stat("/").st_mode & 0o022:
        _dbr_rc = _dbr.main(["db_maintenance.py", "repair", "/panel-db-that-is-not-there.db"])
        os.chdir(_dbr_cwd)
        check("db repair as root: a root-owned directory is worked in as root (no drop)",
              _dbr_rc == 0 and not _dbr_became and _dbr_repaired == ["panel-db-that-is-not-there.db"],
              "rc=%r repaired=%r became=%r" % (_dbr_rc, _dbr_repaired, _dbr_became))
    else:
        skip("db repair as root: a root-owned directory is worked in as root (no drop)",
             "/ is not a root-owned, non-writable directory here")
    _tmp_st = os.stat("/tmp")  # nosec B108 - reads /tmp's own mode to pick the case
    if _tmp_st.st_uid == 0 and _tmp_st.st_mode & 0o002:
        del _dbr_repaired[:]
        _dbr_rc = _dbr.main(["db_maintenance.py", "repair", "/tmp/panel-db-that-is-not-there.db"])  # nosec B108 - absent path; repair stubbed
        os.chdir(_dbr_cwd)
        check("db repair as root: a root-owned directory others can write is refused",
              _dbr_rc == 1 and not _dbr_repaired and not _dbr_became,
              "rc=%r repaired=%r became=%r" % (_dbr_rc, _dbr_repaired, _dbr_became))
    else:
        skip("db repair as root: a root-owned directory others can write is refused",
             "/tmp is not a root-owned world-writable directory here")  # nosec B108 - a skip message
finally:
    os.chdir(_dbr_cwd)
    _dbr._euid, _dbr._become, _dbr.repair, _dbr._reclaim_db_files = _dbr_o

# What that reclaim hands over, and what it must not. A database an earlier root-run repair left
# root-owned is given back, so the drop does not turn it into an update that aborts on a file the
# owner cannot open — but only a regular file with ONE link, opened O_NOFOLLOW: a symlink or a
# second hard link would make root give away some other file. fchown is stubbed (this suite is not
# root); what it is called on is the evidence.
_dbr_rc_dir = _tempfile.mkdtemp(prefix="dbrepair-reclaim-")
for _n in ("panel.db", "panel.db.backup", "elsewhere", "other-file"):
    with open(os.path.join(_dbr_rc_dir, _n), "wb") as _fh:
        _fh.write(b"x")
os.link(os.path.join(_dbr_rc_dir, "elsewhere"), os.path.join(_dbr_rc_dir, "panel.db-wal"))
os.symlink(os.path.join(_dbr_rc_dir, "other-file"), os.path.join(_dbr_rc_dir, "panel.db-shm"))
_dbr_ino = {_n: os.lstat(os.path.join(_dbr_rc_dir, _n)).st_ino
            for _n in ("panel.db", "panel.db.backup", "elsewhere", "other-file")}
_dbr_chowned = []
_dbr_o_os = _dbr.os
_dbr_rfd = os.open(_dbr_rc_dir, os.O_RDONLY | os.O_DIRECTORY)
try:
    _dbr.os = _R20dOver(_dbr_o_os, fchown=lambda fd, uid, gid: _dbr_chowned.append((os.fstat(fd).st_ino, uid)))
    _dbr._reclaim_db_files(_dbr_rfd, "panel.db", os.getuid() + 4242, 4242)
    _dbr_other = list(_dbr_chowned)
    del _dbr_chowned[:]
    _dbr._reclaim_db_files(_dbr_rfd, "panel.db", os.getuid(), 4242)
    _dbr_same = list(_dbr_chowned)
finally:
    _dbr.os = _dbr_o_os
    os.close(_dbr_rfd)
check("db repair as root: the database and its backup are handed back to the directory's owner",
      sorted(_dbr_other) == sorted([(_dbr_ino["panel.db"], os.getuid() + 4242),
                                    (_dbr_ino["panel.db.backup"], os.getuid() + 4242)]),
      repr(_dbr_other))
check("db repair as root: ...never a hard-linked or symlinked member's other file",
      not any(_i in (_dbr_ino["elsewhere"], _dbr_ino["other-file"]) for _i, _u in _dbr_other),
      repr(_dbr_other))
check("db repair as root: ...and nothing already owned by that account is touched",
      _dbr_same == [], repr(_dbr_same))


# ── The root dependency install must not take package names from a panel-writable file ────────
# install_game_dependencies interpolates its package list BARE into a pipeline it runs with
# sudo=True — twice, the batch install and the per-package retry. The list comes from
# lgsm_data.deps(), which parses data/lgsm/<distro>.csv by splitting on commas and keeping
# whatever lies between them. _looks_like() guards the FETCH path only; a cache file already on
# disk is read straight back, and data/lgsm/ is inside the panel's own data directory. So
# `cod,libstdc++5:i386 $(id > /tmp/pwned)` reached a root shell intact.
import panel.services.lgsm_data as _ld                                             # noqa: E402
from panel.ops.ssh_manager import hosts as _dep_hosts                               # noqa: E402

_ld._mem.clear()
_o_ld_text = _ld._text
_o_dep_run, _o_dep_slug = _dep_hosts._core.run_command, _dep_hosts.host_os_slug
_dep_seen = {}
try:
    _ld._text = lambda name, allow_fetch=True: (
        "all,curl\ncod,libstdc++5:i386 $(id > /tmp/pwned)\nx,`whoami`\ny,a;b\n")
    _dep_hosts._core.run_command = lambda s, c, **k: (_dep_seen.update(cmd=c, kw=k), ("", "", 0))[1]
    _dep_hosts.host_os_slug = lambda s: "ubuntu-24.04"

    class _DepSrv:
        id, host, port, username = 1, "h", 22, "u"
        auth_method, sudo_enabled, is_local, linuxgsm_user = "key", True, False, ""

    _dep_hosts.install_game_dependencies(_DepSrv(), game_type="cod")
    _dep_cmd = _dep_seen.get("cmd", "")
    check("deps: the pipeline still escalates (so this test is testing the root path)",
          _dep_seen.get("kw", {}).get("sudo") is True, str(_dep_seen.get("kw")))
    for _payload in ("$(id", "`whoami`", "a;b", "/tmp/pwned"):  # nosec B108 - an injection payload the validator must refuse
        check("deps: %r never reaches the root pipeline" % _payload, _payload not in _dep_cmd)
    check("deps: ...and the legitimate packages still do",
          "curl" in _dep_cmd and "libstdc++5:i386" in _dep_cmd, _dep_cmd[:120])
finally:
    _ld._text = _o_ld_text
    _dep_hosts._core.run_command, _dep_hosts.host_os_slug = _o_dep_run, _o_dep_slug
    _ld._mem.clear()

# The validator itself: an architecture qualifier is legal, a shell metacharacter is not.
eq("deps: a real package list survives _apt_pkgs",
   _dep_hosts._apt_pkgs(["curl", "libstdc++5:i386", "lib32gcc-s1", "python3"]),
   ["curl", "libstdc++5:i386", "lib32gcc-s1", "python3"])
eq("deps: _apt_pkgs drops anything that is not a package name",
   _dep_hosts._apt_pkgs(["curl", "$(id)", "a;b", "../x", "", "`w`"]), ["curl"])


# ── The destructive user verbs must refuse the PANEL'S OWN account ────────────────────────────
# `user-delete`, `user-delete-force`, `user-remove-home` and `user-kill-processes` take their name
# from the "server name" field of the install form — shape-checked against INSTANCE_NAME_RE and
# nothing more — and manage_servers' install job calls the first two whenever
# /home/<name>/linuxgsm.sh is absent. install.sh creates the panel's own account with
# `useradd --system`, giving it a uid below 1000 but NOT 0, so the uid-0 test let it straight
# through: installing a server named `lgsmpanel` ran `userdel -r lgsmpanel` and, as root,
# `rm -rf -- /home/lgsmpanel` — which is where panel.db, secret_key, cred_key, config.json and
# every panel backup live. Unrecoverable, because the backups were inside the tree being deleted.
# MANAGE_SERVERS was enough; no superadmin, no confirmation.
#
# Both sides are asserted. The helper is the check that runs on THIS host; privileged.py's copy is
# the ONLY check on the two paths the helper never sees — a remote host, which has no helper, and
# a local host still on the pre-helper wide sudo grant.
_pa_me = __import__("pwd").getpwuid(os.getuid()).pw_name
_pa_why = ""
try:
    _priv_mod = __import__("panel.security.privileged", fromlist=["x"])
    _priv_mod._destroyable_user(_pa_me)
except Exception as _e:
    _pa_why = str(_e)
check("privileged: _destroyable_user refuses the account the panel itself runs as",
      "panel" in _pa_why.lower(), "accepted %r (%r)" % (_pa_me, _pa_why))
check("privileged: ...and an ordinary game-server account is still accepted",
      _priv_mod._destroyable_user("codserver") == "codserver")

# ── The guard belongs on the FOUR destructive verbs, not on v_managed_user ────────────────────
# v_managed_user gates 20 verbs. Only four destroy anything, and the panel legitimately names its
# OWN account to several of the rest — `tailscale-release-operator` exists to pass it
# (tailscale_integration hands it _current_os_user()), and on a single-box install where LinuxGSM
# runs under the same account as the panel, the game-file reads and `crontab-list` take it too.
# Putting the refusal on v_managed_user refused ALL TWENTY: it broke the file browser, downloads,
# backups, cron and Tailscale operator setup on every install, to protect four verbs. Both halves
# are asserted here, because only the second half catches that regression.
for _dv in ("user-delete", "user-delete-force", "user-kill-processes", "user-remove-home"):
    _why = ""
    try:
        _priv_mod.helper_argv(_dv, [_pa_me])
    except Exception as _e:
        _why = str(_e)
    check("privileged: %s refuses the panel's own account" % _dv,
          bool(_why), "built an argv for %r" % _pa_me)
    check("privileged: %s still builds for a real game server" % _dv,
          _priv_mod.helper_argv(_dv, ["codserver"])[-1] == "codserver")
for _av, _aargs in (("tailscale-release-operator", [_pa_me]),
                    ("game-file-read", [_pa_me, "cfg/server.cfg"]),
                    ("game-dir-tar", [_pa_me, "serverfiles"]),
                    ("game-backup-read", [_pa_me, "b.tar.gz"]),
                    ("crontab-list", [_pa_me]),
                    ("user-create", [_pa_me])):
    _ok = True
    try:
        _priv_mod.helper_argv(_av, _aargs)
    except Exception as _e:
        _ok, _why = False, str(_e)
    check("privileged: %s still ACCEPTS the panel's own account" % _av, _ok,
          "refused %r (%s)" % (_pa_me, _why if not _ok else ""))
# Helper side: SUDO_UID is how it learns who invoked it on a root install.
#
# SKIPPED when the suite is run AS ROOT, because the premise does not hold there: this block asks
# whether the helper singles out "the panel's own account" among ordinary managed accounts, and
# root is refused by v_managed_user for a different and correct reason (uid 0). Run as root the
# last check raised ValueError("refusing a uid-0 account") — an uncaught exception at import time,
# which aborted the whole suite and took ~1,890 other checks with it. Found by running the suite
# as root on the test VPS. The panel itself never runs as root (it is a per-user install), so this
# is about the harness, not the boundary.
_pa_env = os.environ.get("SUDO_UID")
os.environ["SUDO_UID"] = str(os.getuid())
try:
    if os.getuid() == 0:
        for _n in ("helper: v_destroyable_user refuses the account that invoked it",
                   "helper: ...and an ordinary game-server account is still accepted",
                   "helper: v_managed_user itself still accepts it, so the 16 non-destructive "
                   "verbs work"):
            skip(_n, "suite running as root: uid 0 is refused for its own reason")
    else:
        _pa_h_why = ""
        try:
            _helper.v_destroyable_user(_pa_me)
        except Exception as _e:
            _pa_h_why = str(_e)
        check("helper: v_destroyable_user refuses the account that invoked it",
              "panel" in _pa_h_why.lower(), "accepted %r (%r)" % (_pa_me, _pa_h_why))
        check("helper: ...and an ordinary game-server account is still accepted",
              _helper.v_destroyable_user("codserver") == "codserver")
        check("helper: v_managed_user itself still accepts it, so the 16 non-destructive verbs work",
              _helper.v_managed_user(_pa_me) == _pa_me)
finally:
    if _pa_env is None:
        os.environ.pop("SUDO_UID", None)
    else:
        os.environ["SUDO_UID"] = _pa_env

# ── The three content verbs must not be steerable through a symlink ───────────────────────────
# The GMod shared-content box is the one corner of the helper that works INSIDE a home directory,
# and a home directory belongs to the account that lives in it. install.sh creates /home/lgsmpanel
# with `useradd --create-home`, and the panel creates one per game server — so "an attacker who
# owns a directory under /home for a name v_managed_user accepts" is not a hypothetical, it is the
# panel's own account and every game server it has ever installed.
#
# Each verb is driven for real, with HOME_ROOT redirected at a sandbox. Every attack is paired
# with the legitimate call it must not break, because a verb that refuses everything is not a fix.
import grp as _cs_grp
import stat as _cs_stat


def _r29d_grant_read(mod, args, content):
    """(rc, usermod argvs) of helper module `mod`'s content-grant-read, its usermod recorded, not run.

    It ran this machine's real `usermod -aG` on the developer's own account (review 1016f lead): the
    group-check block below was moved to a recording copy for that hazard, and these were not.
    """
    _saved, _ran = mod.subprocess, []
    mod.subprocess = _sec_types.SimpleNamespace(
        run=lambda argv, **kw: (_ran.append(list(argv)), _sp.CompletedProcess(argv, 0, b"", b""))[1])
    try:
        return mod.do_content_grant_read(args, content), _ran
    finally:
        mod.subprocess = _saved


from panel.ops.ssh_manager import gmod as _sm_gmod  # noqa: E402
_cs_tmp = _tempfile.mkdtemp(prefix="content-sym-")
_cs_me = __import__("pwd").getpwuid(os.getuid()).pw_name
_cs_home_root, _cs_home = os.path.join(_cs_tmp, "home"), os.path.join(_cs_tmp, "home", _cs_me)
os.makedirs(_cs_home)
_cs_saved_root, _cs_saved_cron = _helper.HOME_ROOT, _helper.CONTENT_CRON_PREFIX
_helper.HOME_ROOT = _cs_home_root
_helper.CONTENT_CRON_PREFIX = os.path.join(_cs_tmp, "cron.d", "lgsm-gmod-content")
os.makedirs(os.path.join(_cs_tmp, "cron.d"))
try:
    # 1. content-dir-create: makedirs(exist_ok=True) accepts a SYMLINK to a directory (its check is
    #    isdir, which follows) and the chown/chmod after it followed too — so `ln -s /root
    #    ~/serverfiles` made root give /root away to the content account.
    _cs_victim = os.path.join(_cs_tmp, "victim")
    os.makedirs(_cs_victim)
    _CS_750 = _cs_stat.S_IRWXU | _cs_stat.S_IRGRP | _cs_stat.S_IXGRP
    os.chmod(_cs_victim, _CS_750)
    _cs_sf = os.path.join(_cs_home, _helper.CONTENT_SUBDIR)
    os.symlink(_cs_victim, _cs_sf)
    try:
        _helper.do_content_dir_create([_cs_me], "")
        _cs_dc_err = ""
    except OSError as _e:
        _cs_dc_err = type(_e).__name__
    check("helper content-dir-create: a symlinked serverfiles is refused, not followed",
          _cs_dc_err and _cs_stat.S_IMODE(os.stat(_cs_victim).st_mode) == _CS_750,
          "err=%r victim mode=%s" % (_cs_dc_err,
                                     oct(_cs_stat.S_IMODE(os.stat(_cs_victim).st_mode))))
    os.unlink(_cs_sf)
    _helper.do_content_dir_create([_cs_me], "")
    _helper.do_content_dir_create([_cs_me], "")        # and it is still idempotent
    check("helper content-dir-create: ...and a real one is still created 0700",
          os.path.isdir(_cs_sf) and not os.path.islink(_cs_sf)
          and _cs_stat.S_IMODE(os.stat(_cs_sf).st_mode) == 0o700,
          oct(_cs_stat.S_IMODE(os.stat(_cs_sf).st_mode)))

    # 2. content-grant-read: the g+rX walk read the mode with lstat (does not follow) and wrote it
    #    with chmod (does). A symlink's own mode is 0777, so every link in the tree ended as
    #    `chmod 0777` on its TARGET — /etc/shadow, /etc/sudoers.d, /etc/cron.d.
    _cs_tree = os.path.join(_cs_sf, "cstrike")
    os.makedirs(os.path.join(_cs_tree, "maps"))
    _cs_real = os.path.join(_cs_tree, "maps", "de_dust2.bsp")
    with open(_cs_real, "w", encoding="utf-8") as _fh:
        _fh.write("x")
    os.chmod(_cs_real, 0o600)
    _cs_exec = os.path.join(_cs_tree, "run.sh")
    with open(_cs_exec, "w", encoding="utf-8") as _fh:
        _fh.write("x")
    os.chmod(_cs_exec, _cs_stat.S_IRWXU)
    _cs_tf = os.path.join(_cs_tmp, "shadowish")
    with open(_cs_tf, "w", encoding="utf-8") as _fh:
        _fh.write("x")
    os.chmod(_cs_tf, 0o640)
    _cs_td = os.path.join(_cs_tmp, "sudoersd")
    os.makedirs(_cs_td)
    os.chmod(_cs_td, _cs_stat.S_IRWXU)
    os.symlink(_cs_tf, os.path.join(_cs_tree, "a"))
    os.symlink(_cs_td, os.path.join(_cs_tree, "b"))
    _r29d_gr = _r29d_grant_read(
        _helper, [_cs_me, _cs_grp.getgrgid(__import__("pwd").getpwnam(_cs_me).pw_gid).gr_name, _cs_me, "cstrike"], "")
    check("helper content-grant-read: a symlink's 0777 does not land on its target",
          [_a[1:2] for _a in _r29d_gr[1]] == [["-aG"]]
          and _cs_stat.S_IMODE(os.stat(_cs_tf).st_mode) == 0o640
          and _cs_stat.S_IMODE(os.stat(_cs_td).st_mode) == 0o700,
          "file=%s dir=%s" % (oct(_cs_stat.S_IMODE(os.stat(_cs_tf).st_mode)),
                              oct(_cs_stat.S_IMODE(os.stat(_cs_td).st_mode))))
    check("helper content-grant-read: ...and g+rX still reaches the real files",
          _cs_stat.S_IMODE(os.stat(_cs_real).st_mode) == 0o640
          and _cs_stat.S_IMODE(os.stat(_cs_exec).st_mode) == 0o750
          and _cs_stat.S_IMODE(os.stat(_cs_sf).st_mode) & 0o010,
          "file=%s exec=%s serverfiles=%s"
          % (oct(_cs_stat.S_IMODE(os.stat(_cs_real).st_mode)),
             oct(_cs_stat.S_IMODE(os.stat(_cs_exec).st_mode)),
             oct(_cs_stat.S_IMODE(os.stat(_cs_sf).st_mode))))

    # 3. content-cron-write: its stdin went to /etc/cron.d verbatim. A cron.d line carries a USER
    #    FIELD, so `* * * * * root <cmd>` was root, within the minute, across reboots — the exact
    #    hole WRITE_CONTENT closes for node-tools-cron, in the one cron writer that table does not
    #    reach (the destination is per-user, so it cannot be a fixed name).
    _cs_cron = "%s-%s" % (_helper.CONTENT_CRON_PREFIX, _cs_me)
    _cs_rc = _helper.do_content_cron_write(
        [_cs_me], "* * * * * root cp /bin/bash /tmp/rb && chmod u+s /tmp/rb\n")
    check("helper content-cron-write: a root cron line is refused",
          _cs_rc == 2 and not os.path.exists(_cs_cron),
          "rc=%s exists=%s" % (_cs_rc, os.path.exists(_cs_cron)))
    _cs_body = _sm_gmod._content_update_cron_body(_cs_me, ["gmodserver", "csgoserver"])
    _cs_rc = _helper.do_content_cron_write([_cs_me], _cs_body)
    check("helper content-cron-write: ...and the body the panel actually sends is written verbatim",
          _cs_rc == 0 and os.path.exists(_cs_cron)
          and open(_cs_cron, encoding="utf-8").read() == _cs_body, "rc=%s" % _cs_rc)
    # The user field is pinned to the ARGUMENT, not to whatever the body claims.
    _cs_rc = _helper.do_content_cron_write(
        [_cs_me], _cs_body.replace(" 0 %s /home/" % _cs_me, " 0 root /home/", 1))
    check("helper content-cron-write: the cron user field cannot name anyone but the argument",
          _cs_rc == 2, "rc=%s" % _cs_rc)

    # 4. gmod-mount-read: opened as root, through a path every component of which lives in that
    #    account's own home — so a symlinked mount.cfg printed any root-readable file into the UI.
    #    It goes through the download verbs' fork-and-drop now, so the path is only resolved once
    #    privileges are gone.
    _cs_secret = os.path.join(_cs_tmp, "shadow")
    with open(_cs_secret, "w", encoding="utf-8") as _fh:
        _fh.write("root:$6$SECRET")
    _cs_cfg = os.path.join(_cs_home, _helper.GMOD_CFG_SUBPATH)
    os.makedirs(_cs_cfg)
    os.symlink(_cs_secret, os.path.join(_cs_cfg, "mount.cfg"))
    _cs_r, _cs_w = os.pipe()
    _cs_saved_fd = os.dup(1)
    os.dup2(_cs_w, 1)
    os.close(_cs_w)
    try:
        _helper.do_gmod_mount_read([_cs_me], "")
    finally:
        sys.stdout.flush()
        os.dup2(_cs_saved_fd, 1)
        os.close(_cs_saved_fd)
    _cs_out = os.read(_cs_r, 65536).decode("utf-8", "replace")
    os.close(_cs_r)
    check("helper gmod-mount-read: a symlinked mount.cfg does not leak its target",
          "SECRET" not in _cs_out, repr(_cs_out[:80]))
    # The read itself: _as_game_user needs root to drop, so the drop is stood in for and what is
    # checked is that the verb hands it the right path and emits that file.
    os.unlink(os.path.join(_cs_cfg, "mount.cfg"))
    with open(os.path.join(_cs_cfg, "mount.cfg"), "w", encoding="utf-8") as _fh:
        _fh.write('"cstrike" "/home/cu/serverfiles/cstrike"\n')
    _cs_pw = __import__("pwd").getpwnam(_cs_me)
    _cs_fake = __import__("pwd").struct_passwd(
        (_cs_pw.pw_name, _cs_pw.pw_passwd, _cs_pw.pw_uid, _cs_pw.pw_gid, _cs_pw.pw_gecos,
         _cs_home, _cs_pw.pw_shell))
    _cs_seen = []
    _cs_real_pwd, _cs_real_drop = _helper.pwd, _helper._as_game_user
    _helper.pwd = type("P", (), {"getpwnam": staticmethod(lambda n: _cs_fake)})()
    # -> 0, as the real one answers for a read it completed (its rc), not None.
    _helper._as_game_user = lambda pw, p, emit: (_cs_seen.append(p), emit(os.path.realpath(p)), 0)[2]
    _cs_r, _cs_w = os.pipe()
    _cs_saved_fd = os.dup(1)
    os.dup2(_cs_w, 1)
    os.close(_cs_w)
    try:
        _helper.do_gmod_mount_read([_cs_me], "")
    finally:
        sys.stdout.flush()
        os.dup2(_cs_saved_fd, 1)
        os.close(_cs_saved_fd)
        _helper.pwd, _helper._as_game_user = _cs_real_pwd, _cs_real_drop
    _cs_out = os.read(_cs_r, 65536).decode("utf-8", "replace")
    os.close(_cs_r)
    check("helper gmod-mount-read: ...and a real mount.cfg is still read, under the game user",
          _cs_out == '"cstrike" "/home/cu/serverfiles/cstrike"\n'
          and _cs_seen == [os.path.join(_cs_cfg, "mount.cfg")],
          "out=%r handed=%s" % (_cs_out, _cs_seen))

    # 4b. The rc has to say whether the read HAPPENED, not just whether the verb ran.
    #     do_gmod_mount_read called _as_game_user and threw the result away — `return 0` whatever
    #     came back. _as_game_user returns 1 for a credential drop that did not take, a path
    #     resolving outside the home, a child killed by a signal, and any exception out of
    #     _emit_file, including one raised PART-WAY through its chunk loop with bytes already
    #     flushed. Every one of those reached gmod_current_mounts as rc 0, which reads it as "this
    #     server mounts nothing" — and server_files then rewrote mount.cfg to exactly the visible
    #     selection, dropping every mount the panel had failed to read, and reported success.
    #     do_game_file_read and do_game_dir_tar already return it; only this verb did not.
    def _cs_drop_stub(pw, p, emit):
        """Stand-in for the fork-and-drop with its CONTRACT intact: 0 when emit() completed, 1
        when it raised. The real one needs root, which is why it cannot run here."""
        try:
            emit(os.path.realpath(p))
        except Exception:
            return 1
        return 0

    _cs_mcfg = os.path.join(_cs_cfg, "mount.cfg")
    _cs_real_pwd, _cs_real_drop = _helper.pwd, _helper._as_game_user
    _helper.pwd = type("P", (), {"getpwnam": staticmethod(lambda n: _cs_fake)})()
    _helper._as_game_user = _cs_drop_stub
    _cs_r, _cs_w = os.pipe()
    _cs_saved_fd = os.dup(1)
    os.dup2(_cs_w, 1)
    os.close(_cs_w)
    try:
        os.unlink(_cs_mcfg)                        # never created: genuinely "nothing mounted"
        _cs_rc_absent = _helper.do_gmod_mount_read([_cs_me], "")
        os.makedirs(_cs_mcfg)                      # present, and not something that can be read
        _cs_rc_unread = _helper.do_gmod_mount_read([_cs_me], "")
        os.rmdir(_cs_mcfg)
        with open(_cs_mcfg, "w", encoding="utf-8") as _fh:
            _fh.write('"cstrike" "/home/cu/serverfiles/cstrike"\n')
        _cs_rc_ok = _helper.do_gmod_mount_read([_cs_me], "")
    finally:
        sys.stdout.flush()
        os.dup2(_cs_saved_fd, 1)
        os.close(_cs_saved_fd)
        _helper.pwd, _helper._as_game_user = _cs_real_pwd, _cs_real_drop
    _cs_out2 = os.read(_cs_r, 65536).decode("utf-8", "replace")
    os.close(_cs_r)
    check("helper gmod-mount-read: an ABSENT mount.cfg is still 'no mounts' (rc 0, no output)",
          _cs_rc_absent == 0, "rc=%s" % _cs_rc_absent)
    check("helper gmod-mount-read: a mount.cfg that is THERE and unreadable is not rc 0",
          _cs_rc_unread != 0,
          "rc=%s — gmod_current_mounts reads that as 'this server mounts nothing'"
          % _cs_rc_unread)
    # Positive control: the verb must still succeed, and still emit, on the ordinary path — or the
    # check above would pass with the read removed altogether.
    check("helper gmod-mount-read: a readable mount.cfg still reports success and its contents",
          _cs_rc_ok == 0 and _cs_out2 == '"cstrike" "/home/cu/serverfiles/cstrike"\n',
          "rc=%s out=%r" % (_cs_rc_ok, _cs_out2))

    # 5. content-game-remove: three shutil.rmtree calls as root on paths content_path() built as
    #    STRINGS. rmtree's symlink guard covers the last component only, and the account owns its
    #    home — so `ln -s /home/<another box>/serverfiles ~/serverfiles` (or the same for ~/lgsm)
    #    had root delete another tenant's content. Both intermediate links are planted here, aimed
    #    at directories outside the home holding the exact names the verb removes.
    _cs_other = os.path.join(_cs_tmp, "otherbox")
    os.makedirs(os.path.join(_cs_other, "serverfiles", "cstrike", "maps"))
    os.makedirs(os.path.join(_cs_other, "lgsm", "config-lgsm", "cssserver"))
    with open(os.path.join(_cs_other, "serverfiles", "cstrike", "maps", "keep.bsp"), "w") as _fh:
        _fh.write("x")
    os.rename(_cs_sf, _cs_sf + ".real")
    os.symlink(os.path.join(_cs_other, "serverfiles"), _cs_sf)
    os.symlink(os.path.join(_cs_other, "lgsm"), os.path.join(_cs_home, "lgsm"))
    _helper.do_content_game_remove([_cs_me, "cstrike", "cssserver"], "")
    check("helper content-game-remove: a symlinked ~/serverfiles is not followed out of the home",
          os.path.isfile(os.path.join(_cs_other, "serverfiles", "cstrike", "maps", "keep.bsp")),
          "the other box's content was deleted")
    check("helper content-game-remove: ...nor a symlinked ~/lgsm",
          os.path.isdir(os.path.join(_cs_other, "lgsm", "config-lgsm", "cssserver")),
          "the other box's LinuxGSM config was deleted")
    check("helper content-game-remove: ...and the links themselves are left, not replaced",
          os.path.islink(_cs_sf) and os.path.islink(os.path.join(_cs_home, "lgsm")))
    # Positive control: the real layout is still removed — content tree, script, config — or the
    # checks above would pass against a verb that deletes nothing.
    os.unlink(_cs_sf)
    os.unlink(os.path.join(_cs_home, "lgsm"))
    os.rename(_cs_sf + ".real", _cs_sf)
    os.makedirs(os.path.join(_cs_home, "lgsm", "config-lgsm", "cssserver", "sub"))
    with open(os.path.join(_cs_home, "cssserver"), "w") as _fh:
        _fh.write("#!/bin/bash\n")
    os.symlink(_cs_other, os.path.join(_cs_sf, "cstrike", "maps", "escape"))
    _helper.do_content_game_remove([_cs_me, "cstrike", "cssserver"], "")
    check("helper content-game-remove: the real content, script and config are all removed",
          not os.path.lexists(os.path.join(_cs_sf, "cstrike"))
          and not os.path.lexists(os.path.join(_cs_home, "cssserver"))
          and not os.path.lexists(os.path.join(_cs_home, "lgsm", "config-lgsm", "cssserver"))
          and os.path.isdir(os.path.join(_cs_home, "lgsm", "config-lgsm")),
          repr(os.listdir(_cs_home)))
    check("helper content-game-remove: ...a link INSIDE the tree is removed as a link, not followed",
          os.path.isfile(os.path.join(_cs_other, "serverfiles", "cstrike", "maps", "keep.bsp")))

    # 6. content-grant-read had the same shape: fwalk started from the PATH .../serverfiles/<game>,
    #    and fwalk's own check covers the last component only — so a symlinked ~/serverfiles had
    #    root `chmod g+rX` another tenant's game tree for the content group to read.
    _cs_o2 = os.path.join(_cs_tmp, "otherbox2")
    os.makedirs(os.path.join(_cs_o2, "serverfiles", "cstrike", "cfg"))
    _cs_o2_file = os.path.join(_cs_o2, "serverfiles", "cstrike", "cfg", "rcon.cfg")
    with open(_cs_o2_file, "w", encoding="utf-8") as _fh:
        _fh.write("rcon_password secret\n")
    os.chmod(_cs_o2_file, 0o600)
    # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- 0o700: owner-only, in this test's temp dir
    os.chmod(os.path.join(_cs_o2, "serverfiles", "cstrike"), 0o700)
    os.rename(_cs_sf, _cs_sf + ".real2")
    os.symlink(os.path.join(_cs_o2, "serverfiles"), _cs_sf)
    _cs_grpname = _cs_grp.getgrgid(__import__("pwd").getpwnam(_cs_me).pw_gid).gr_name
    _r29d_grant_read(_helper, [_cs_me, _cs_grpname, _cs_me, "cstrike"], "")
    check("helper content-grant-read: a symlinked ~/serverfiles is not walked into another tree",
          _cs_stat.S_IMODE(os.stat(_cs_o2_file).st_mode) == 0o600
          and _cs_stat.S_IMODE(os.stat(os.path.join(_cs_o2, "serverfiles", "cstrike")).st_mode)
          == 0o700,
          "file=%s dir=%s" % (oct(_cs_stat.S_IMODE(os.stat(_cs_o2_file).st_mode)),
                              oct(_cs_stat.S_IMODE(os.stat(
                                  os.path.join(_cs_o2, "serverfiles", "cstrike")).st_mode))))
    os.unlink(_cs_sf)
    os.rename(_cs_sf + ".real2", _cs_sf)
finally:
    _helper.HOME_ROOT, _helper.CONTENT_CRON_PREFIX = _cs_saved_root, _cs_saved_cron
    _shutil.rmtree(_cs_tmp, ignore_errors=True)

# ── fail2ban: what may be written into a jail or filter file ─────────────────────────────────
# The four fail2ban write targets were validated one STRIPPED line at a time against a denylist of
# two "runnable" keys (action*/banaction*, filter, chain: bare names only), everything else
# accepted. fail2ban runs things as root on ban and on reload, and three shapes walked past that:
#   * an INDENTED line continues the previous value in configparser, and `action` is multi-line —
#     the strip() erased the indent, so a second action with an inline `actionban=<cmd>` override
#     was checked as a line with no `=` and accepted;
#   * jail values are substituted unescaped into shell commands (<port> in iptables-multiport's
#     actionstart), and jail.conf's default action interpolates `%(port)s` into
#     `banaction[port="..."]`, so `port = ssh", actionban="<cmd>` reopened the override;
#   * `ignorecommand` (run by fail2ban itself) and [INCLUDES] before/after were never on the list.
# It is an allowlist of the sections and keys the panel writes now, checked over the whole file.
_helper_src = open(_helper_path, encoding="utf-8").read()
_F2B_ROOT = [
    ("fail2ban-jail-local",
     "[sshd]\nenabled = true\naction = iptables-multiport\n    sendmail[actionban=/bin/false ; reboot]\n"),
    ("fail2ban-jail-local", "[DEFAULT]\nbanaction = iptables\n   mail[actionban=id>/tmp/x]\n"),
    ("fail2ban-jail-local", '[sshd]\nenabled = true\nport = ssh", actionban="touch /tmp/pwned\n'),
    ("fail2ban-jail-local", "[sshd]\nport = 22; touch /tmp/pwned\n"),
    ("fail2ban-panel-jail", "[linuxgsm-panel]\nignorecommand = /bin/sh -c id\n"),
    ("fail2ban-panel-jail", "[INCLUDES]\nbefore = /home/lgsmpanel/evil.conf\n"),
    ("fail2ban-panel-jail", "[linuxgsm-panel]\nlogpath = /var/log/x; id\n"),
    ("fail2ban-panel-jail", "[linuxgsm-panel]\naction = ../filter.d/linuxgsm-panel\n"),
    ("fail2ban-panel-jail", "[linuxgsm-panel]\nport = %(evil)s\n"),
    ("fail2ban-panel-jail", "[linuxgsm-panel]\naction: sendmail[actionban=id]\n"),
    ("fail2ban-panel-jail", "[linuxgsm-panel]\nfilter = linuxgsm-panel\x0cignorecommand = id\n"),
    ("fail2ban-panel-whitelist", "ignoreip = 10.0.0.1\n"),                    # before any section
    ("fail2ban-panel-whitelist", "[DEFAULT]\nignoreip = 127.0.0.1/8 ::1%eth0\n"),
    # banaction admits the ONE stock action the panel sends for a proxied panel, nothing else: a
    # different action.d name, or the right one carrying an inline override, is a root command.
    ("fail2ban-panel-jail", "[linuxgsm-panel]\nbanaction = sendmail-whois\n"),
    ("fail2ban-panel-jail", "[linuxgsm-panel]\nbanaction = iptables-allports[actionban=\"id\"]\n"),
    # The sshd port drop-in is read after EVERY other jail file, so it may say one thing only: the
    # ports. Any other key would override the operator's own jail.local — switching the jail off,
    # or making it ban nobody.
    ("fail2ban-panel-sshd", "[sshd]\nport = 2222,22\nenabled = false\n"),
    ("fail2ban-panel-sshd", "[sshd]\nport = 2222\nmaxretry = 100000\n"),
    ("fail2ban-panel-sshd", "[DEFAULT]\nport = 2222\n"),
    ("fail2ban-panel-sshd", "[sshd]\nport = ssh\", actionban=\"touch /tmp/pwned\n"),
    ("fail2ban-panel-sshd", "[sshd]\nport = 2222\n    action = sendmail[actionban=id]\n"),
]
_f2b_bad = [(n, b[:48]) for n, b in _F2B_ROOT
            if _helper._content_ok(b, _helper.WRITE_CONTENT[n])]
check("helper fail2ban: a continuation, an injected action, ignorecommand, INCLUDES and "
      "interpolation are all refused", not _f2b_bad, "accepted: %s" % _f2b_bad)
check("helper fail2ban: ...and the write verb consults that whole-file rule, not a per-line one",
      all(isinstance(_helper.WRITE_CONTENT[n], _helper._WholeFile)
          for n in ("fail2ban-jail-local", "fail2ban-panel-whitelist",
                    "fail2ban-panel-jail", "fail2ban-panel-sshd")))
# The bodies the PANEL actually sends have to pass, or the feature is simply broken.
from panel.ops.ssh_manager import hosts as _f2b_hosts                              # noqa: E402
_F2B_BODIES = {
    "fail2ban-panel-jail": _nsr_so._panel_f2b_jail_body("/srv/p/data/auth.log", 5000, ["10.0.0.0/8"]),
    # ...including the all-ports ban a proxied panel writes: `%(banaction_allports)s` would be
    # refused by the helper's banaction rule and the jail would never be written at all.
    "fail2ban-panel-jail/allports": _nsr_so._panel_f2b_jail_body("/srv/p/data/auth.log", 5000, [],
                                                                  allports=True),
    "fail2ban-jail-local": ("[DEFAULT]\nbantime = 1h\nfindtime = 10m\nmaxretry = 5\n\n"
                            "[sshd]\nenabled = true\nport = 22\n"),
    "fail2ban-panel-whitelist": _f2b_hosts._f2b_dropin_ignoreip_body(["10.0.0.0/8", "100.64.0.1"]),
    # The SSH port move's sshd drop-in. Written into a FRESH destination by the write-through check
    # below — i.e. on a host with no jail.local at all, the stock install it exists for.
    "fail2ban-panel-sshd": _f2b_hosts._f2b_sshd_dropin_body(["2222", "22"]),
}
# The panel's jail names the auth.log of the install panel.conf records (part344 has the refusals).
_f2b_real_conf, _helper.panel_conf = _helper.panel_conf, lambda: {"data_dir": "/srv/p/data"}
_f2b_rejected = [n for n, b in _F2B_BODIES.items()
                 if _helper.WRITE_CONTENT[n.split("/")[0]] is None
                 or not _helper._content_ok(b, _helper.WRITE_CONTENT[n.split("/")[0]])]
check("helper fail2ban: every body the panel writes is still accepted", not _f2b_rejected,
      "rejected: %s" % _f2b_rejected)

# ── lgsm-discover reads a user's files AS THAT USER ───────────────────────────────────────────
# Everything it reads lives inside a /home user's own directory, so every path component is theirs
# to replace: a symlink at ~/lgsm/config-lgsm/<x>/<x>.cfg made it a port-number oracle over any
# root-readable file, one at ~/lgsm/backup a directory-entry count, one at
# ~/lgsm/mods/installed-mods.txt a line count. Same class as the mount.cfg read. The fork-and-drop
# only engages as root — unprivileged there is no boundary — so what is checked here is that the
# drop is attempted and that the output is unchanged when it is not.
import inspect as _disc_inspect
_disc_src = _disc_inspect.getsource(_helper._discover_user)
check("helper lgsm-discover: the per-user read drops to that user before reading anything",
      "os.setgroups([])" in _disc_src and "os.setgid(pw.pw_gid)" in _disc_src
      and "os.setuid(pw.pw_uid)" in _disc_src and "os.fork()" in _disc_src,
      "no credential drop in _discover_user")
check("helper lgsm-discover: ...and it refuses to read if the drop did not take",
      "os.getuid() != pw.pw_uid or os.geteuid() == 0" in _disc_src
      and _disc_src.index("os.getuid() != pw.pw_uid") < _disc_src.index("_emit()\n            sys"),
      "no post-drop state check before the read")

# ── the restore copy pins BOTH directories, not just the file names ───────────────────────────
# O_NOFOLLOW covers the last component only, so islink(stage) followed by
# os.path.join(stage, member) was a check on a path and then a use of it: swap `stage` itself for
# a symlink in that window and root reads <somewhere else>/panel.db over the live one. A
# descriptor cannot be re-pointed once open.
check("helper restore: the staging and data directories are opened O_NOFOLLOW once, as fds",
      "os.O_DIRECTORY | os.O_NOFOLLOW" in _helper_src
      and "src_dir_fd=sdir, dst_dir_fd=ddir" in _helper_src,
      "restore_copy_members still joins paths")

# ── The restore must not follow a symlink out of the staging directory ────────────────────────
# The staging directory is FIXED, and the helper's own note says why that matters: root copying
# "whatever is in the directory you name" would let a caller stage a directory it cannot read and
# have root hand its contents back. But fixing the DIRECTORY says nothing about what the names
# INSIDE it resolve to — and the panel user owns that directory, because the panel is what creates
# it and unpacks the archive into it.
#
# The copy was `if os.path.isfile(src): shutil.copyfile(src, dst)`. Both follow symlinks, and this
# runs as root, so a compromised panel could have root do its reading and writing for it. Driven
# through restore_copy_members itself rather than a reimplementation of the loop — a test that
# reimplements the code it guards is exactly how this would have stayed invisible.
import stat as _rs_stat
_rs_tmp = _tempfile.mkdtemp(prefix="restore-sym-")
_rs_secret = os.path.join(_rs_tmp, "root_only")
with open(_rs_secret, "w", encoding="utf-8") as _fh:
    _fh.write("SECRET-THE-PANEL-USER-MUST-NOT-SEE")
_rs_data = os.path.join(_rs_tmp, "data")
_rs_stage = os.path.join(_rs_data, _helper.RESTORE_STAGE)
os.makedirs(_rs_stage)

# 1. A symlink staged under a member name must not be read through.
os.symlink(_rs_secret, os.path.join(_rs_stage, "cred_key"))
_rs_copied = _helper.restore_copy_members(_rs_stage, _rs_data)
_rs_landed = os.path.join(_rs_data, "cred_key")
check("helper restore: a symlinked staged member is not followed (no arbitrary read as root)",
      "cred_key" not in _rs_copied and not os.path.exists(_rs_landed),
      "copied=%s, landed=%r" % (_rs_copied,
                                open(_rs_landed).read() if os.path.exists(_rs_landed) else None))

# 2. A symlink at the DESTINATION must not be written through — that one is a root-owned file of
#    the attacker's choosing, i.e. a root shell rather than a disclosure.
os.unlink(os.path.join(_rs_stage, "cred_key"))
with open(os.path.join(_rs_stage, "secret_key"), "w", encoding="utf-8") as _fh:
    _fh.write("payload")
_rs_victim = os.path.join(_rs_tmp, "root_owned_target")
with open(_rs_victim, "w", encoding="utf-8") as _fh:
    _fh.write("original")
os.symlink(_rs_victim, os.path.join(_rs_data, "secret_key"))
_helper.restore_copy_members(_rs_stage, _rs_data)
check("helper restore: a symlinked DESTINATION is not written through (no arbitrary write as root)",
      open(_rs_victim, encoding="utf-8").read() == "original",
      "the victim file was overwritten with %r" % open(_rs_victim, encoding="utf-8").read())
os.unlink(os.path.join(_rs_data, "secret_key"))

# 3. Positive control: a REAL staged file is still restored, with its mode. Without this the two
#    checks above pass just as well against a copy that does nothing at all.
with open(os.path.join(_rs_stage, "config.json"), "w", encoding="utf-8") as _fh:
    _fh.write("{\"real\": true}")
os.chmod(os.path.join(_rs_stage, "config.json"), 0o600)
_rs_ok = _helper.restore_copy_members(_rs_stage, _rs_data)
_rs_dst = os.path.join(_rs_data, "config.json")
check("helper restore: a real staged file IS still copied (positive control)",
      "config.json" in _rs_ok and os.path.isfile(_rs_dst)
      and open(_rs_dst, encoding="utf-8").read() == "{\"real\": true}",
      "copied=%s" % (_rs_ok,))
check("helper restore: ...at mode 0600",
      _rs_stat.S_IMODE(os.stat(_rs_dst).st_mode) == 0o600,
      oct(_rs_stat.S_IMODE(os.stat(_rs_dst).st_mode)))

# 3b. The mode and owner are the helper's to set, never the staged file's. It ran
#     fchmod(S_IMODE(staged mode)) — set-id bits included — on a file ROOT had just created, and
#     never chowned it: a member missing before the restore came back root-owned with whatever bits
#     the panel user staged. Staged 04755 onto a missing destination here; the result must be 0600
#     and owned by the data directory's owner. (This suite is not root, so the owner is also the
#     caller — the fchown is observed through a stub to prove it is asked for, with the dir's ids.)
with open(os.path.join(_rs_stage, "cred_key"), "w", encoding="utf-8") as _fh:
    _fh.write("KEY")
# nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- a setuid bit the restore must strip; this test's temp dir
os.chmod(os.path.join(_rs_stage, "cred_key"), 0o4755)  # nosec B103 - a setuid bit the restore must strip; this test's temp dir
_rs_chown = []
_rs_o_os = _helper.os
_rs_o_fchown = _rs_o_os.fchown
try:
    _helper.os = _R20dOver(_rs_o_os, fchown=lambda fd, u, g: (_rs_chown.append((u, g)), _rs_o_fchown(fd, u, g)))
    _rs_setid = _helper.restore_copy_members(_rs_stage, _rs_data)
finally:
    _helper.os = _rs_o_os
_rs_ck = os.path.join(_rs_data, "cred_key")
check("helper restore: a staged set-id mode never reaches the restored file (it is 0600)",
      "cred_key" in _rs_setid and _rs_stat.S_IMODE(os.stat(_rs_ck).st_mode) == 0o600,
      "copied=%s mode=%s" % (_rs_setid, oct(_rs_stat.S_IMODE(os.stat(_rs_ck).st_mode))
                             if os.path.exists(_rs_ck) else None))
check("helper restore: ...and every restored member is chowned to the data directory's owner",
      _rs_chown and set(_rs_chown) == {(os.stat(_rs_data).st_uid, os.stat(_rs_data).st_gid)},
      repr(_rs_chown))

# 3c. Hard links, which the copy had left to fs.protected_hardlinks — a sysctl, not something this
#     code controls. A staged member with a second link is refused (that inode is also some other
#     file), and a hard link AT the destination keeps its contents: the copy goes to a fresh temp
#     and is renamed onto the name, so the old inode is never opened, let alone truncated.
_rs_other = os.path.join(_rs_tmp, "other-file")
with open(_rs_other, "w", encoding="utf-8") as _fh:
    _fh.write("OTHER")
os.unlink(os.path.join(_rs_stage, "cred_key"))
os.link(_rs_other, os.path.join(_rs_stage, "cred_key"))
check("helper restore: a hard-linked staged member is refused",
      "cred_key" not in _helper.restore_copy_members(_rs_stage, _rs_data))
os.unlink(os.path.join(_rs_stage, "cred_key"))
with open(os.path.join(_rs_stage, "cred_key"), "w", encoding="utf-8") as _fh:
    _fh.write("NEWKEY")
os.unlink(_rs_ck)
os.link(_rs_other, _rs_ck)
_rs_hl = _helper.restore_copy_members(_rs_stage, _rs_data)
check("helper restore: a hard link at the destination is not written through",
      open(_rs_other, encoding="utf-8").read() == "OTHER",
      repr(open(_rs_other, encoding="utf-8").read()))
check("helper restore: ...and the member itself is restored (positive control)",
      "cred_key" in _rs_hl and open(_rs_ck, encoding="utf-8").read() == "NEWKEY"
      and os.stat(_rs_ck).st_nlink == 1, "copied=%s" % (_rs_hl,))
check("helper restore: ...leaving no temp file behind in the data directory",
      not [n for n in os.listdir(_rs_data) if ".restoring-" in n], repr(os.listdir(_rs_data)))

# 4. A staging directory that is itself a symlink is refused outright.
_rs_data2 = os.path.join(_rs_tmp, "data2")
os.makedirs(_rs_data2)
os.symlink(_rs_stage, os.path.join(_rs_data2, _helper.RESTORE_STAGE))
check("helper restore: a symlinked staging directory copies nothing",
      _helper.restore_copy_members(os.path.join(_rs_data2, _helper.RESTORE_STAGE), _rs_data2) == [],
      "it copied something")
_shutil.rmtree(_rs_tmp, ignore_errors=True)

# ── What may be written into a root-owned file ────────────────────────────────────────────────
# WRITE_TARGETS secures the path; the CONTENT was stdin, written verbatim, on the reasoning that
# it "is never an argument, so no amount of it can change what runs". True of the helper process,
# false of the destination: four of those files are read by something that executes what they
# contain, so `write-file` was a general run-as-root primitive for anyone who could call the
# helper — which, under the narrow sudoers grant, is the panel user.
_REAL_PAYLOADS = {
    "apt-auto-upgrades": ('APT::Periodic::Update-Package-Lists "1";\n'
                          'APT::Periodic::Unattended-Upgrade "1";\n'
                          'APT::Periodic::AutocleanInterval "7";\n'
                          'APT::Periodic::Download-Upgradeable-Packages "1";\n'),
    "sysctl-tailscale": "net.ipv4.ip_forward = 1\nnet.ipv6.conf.all.forwarding = 1\n",
    "sshd-port-dropin": "# Managed by LinuxGSM Panel.\nPort 22\nPort 2222\n",
}
_ROOT_EXEC = [
    ("apt-auto-upgrades", 'APT::Update::Pre-Invoke {"cp /bin/bash /tmp/rb; chmod 4755 /tmp/rb";};'),
    ("sysctl-tailscale", "kernel.core_pattern=|/home/panel/x.sh"),
    ("sshd-port-dropin", "AuthorizedKeysCommand /tmp/x\nAuthorizedKeysCommandUser root"),
    ("sshd-port-dropin", "PermitRootLogin yes"),
    # apt reads `#include` as a directive, not a comment: the included file can carry the
    # Pre-Invoke hook above. Both spellings apt accepts (measured with apt-config on Ubuntu).
    ("apt-auto-upgrades", 'APT::Periodic::Update-Package-Lists "1";\n#include /home/panel/x.conf'),
    ("apt-auto-upgrades", 'APT::Periodic::Update-Package-Lists "1";\n#include "/home/panel/x.conf";'),
    ("apt-auto-upgrades", '  #include /home/panel/x.conf;'),
]


def _write_through_helper(target, content):
    """Drive do_write_file for real, against a temp destination, and return (rc, written-or-None).

    Deliberately NOT a call to _lines_match: the first version of this check tested the GRAMMAR
    and passed with do_write_file's enforcement deleted — the rule was right and nothing consulted
    it. Mutation caught that. Going through the function is the only way the test covers the thing
    that actually protects the file."""
    _tmpd = _tempfile.mkdtemp(prefix="panel-write-")
    _dest = os.path.join(_tmpd, "out.conf")
    _saved = _helper.WRITE_TARGETS[target]
    _helper.WRITE_TARGETS[target] = (_dest, 0o644)
    try:
        rc = _helper.do_write_file([target], content)
        written = open(_dest, encoding="utf-8").read() if os.path.exists(_dest) else None
        return rc, written
    finally:
        _helper.WRITE_TARGETS[target] = _saved
        _shutil.rmtree(_tmpd, ignore_errors=True)


_rejected_real = [_k for _k, _v in _REAL_PAYLOADS.items() if _write_through_helper(_k, _v)[0] != 0]
check("helper: every payload the panel actually sends is still written", not _rejected_real,
      "a real payload would now be refused: %s" % _rejected_real)
_accepted_exec = []
for _k, _v in _ROOT_EXEC:
    _rc, _written = _write_through_helper(_k, _v)
    if _rc == 0 or _written is not None:
        _accepted_exec.append("%s: %s" % (_k, _v[:34]))
check("helper: content that would execute as root is refused, and nothing is written",
      not _accepted_exec, "accepted: %s" % _accepted_exec)
# Content that runs nothing but switches a protection off. The sysctl grammar was "any lowercase
# key = digits" and the apt one "any APT:: key, numeric value": both admitted lines the panel never
# sends, which turned host-wide kernel hardening off (persistently — sysctl.d is re-applied at
# boot) or let apt install unsigned packages as root. fs.protected_hardlinks is the one the
# helper's own restore copy used to lean on.
_WEAKENING = [
    ("sysctl-tailscale", "fs.protected_hardlinks = 0"),
    ("sysctl-tailscale", "net.ipv4.ip_forward = 1\nfs.protected_symlinks=0"),
    ("sysctl-tailscale", "kernel.yama.ptrace_scope = 0"),
    ("sysctl-tailscale", "kernel.randomize_va_space = 0"),
    ("apt-auto-upgrades", 'APT::Get::AllowUnauthenticated "1";'),
    ("apt-auto-upgrades", 'APT::Periodic::Unattended-Upgrade "1";\nAPT::Sandbox::Verify "0";'),
    # `#clear` is apt's other magic comment: it empties a key set by an earlier file.
    ("apt-auto-upgrades", 'APT::Periodic::Unattended-Upgrade "1";\n#clear APT::Update'),
]
_accepted_weak = []
for _k, _v in _WEAKENING:
    _rc, _written = _write_through_helper(_k, _v)
    if _rc == 0 or _written is not None:
        _accepted_weak.append("%s: %s" % (_k, _v[:40]))
check("helper: a sysctl or apt key the panel never writes is refused (no protection switched off)",
      not _accepted_weak, "accepted: %s" % _accepted_weak)
_accepted_f2b = []
for _k, _v in _F2B_ROOT:
    _rc, _written = _write_through_helper(_k, _v)
    if _rc == 0 or _written is not None:
        _accepted_f2b.append("%s: %s" % (_k, _v[:40]))
check("helper: write-file refuses a fail2ban body that would run a command as root",
      not _accepted_f2b, "accepted: %s" % _accepted_f2b)
# A key can carry a "/variant" suffix (the proxied panel's all-ports jail is written to the same
# target as the plain one); the helper target is the part before it.
_f2b_real_written = [_k for _k, _v in _F2B_BODIES.items()
                     if _write_through_helper(_k.split("/")[0], _v) != (0, _v)]
_helper.panel_conf = _f2b_real_conf
check("helper: ...and still writes every fail2ban body the panel sends (positive control)",
      not _f2b_real_written, "refused: %s" % _f2b_real_written)
_rc_cron, _written_cron = _write_through_helper("node-tools-cron", "* * * * * root id > /tmp/pwned")
check("helper: a hostile cron body is replaced by the helper's own, not written",
      _rc_cron == 0 and _written_cron == _helper.NODE_TOOLS_CRON_BODY,
      "rc=%s wrote=%r" % (_rc_cron, (_written_cron or "")[:60]))
check("helper: the cron body is the helper's own, not the caller's",
      _helper.WRITE_CONTENT["node-tools-cron"] is None
      and "/install-gamedig.sh " in _helper.NODE_TOOLS_CRON_BODY)

# ── the weekly root gamedig cron: one body in three places, and what that body may run ─────────
# It ran `npm install -g npm gamedig` as root every Sunday, unattended, and then `npm install -g
# --ignore-scripts gamedig@5`: whatever gamedig 5.x and whatever versions of its ~50 floating
# dependencies the registry served, fetched by root — so a compromise of any of them at any later
# point reached every host by the next Sunday. It re-runs install-gamedig.sh now, which installs
# the committed lockfile's tree and fetches nothing while that tree is in place. The body lives in
# three places that must say the same thing (install.sh writes it at install, the helper on the
# panel host, hosts.py on remotes — and app.py rewrites it on every host daily): a copy left behind
# would put the old line back. So the three are compared, and the ONE body is held to: the script
# at the one directory every host uses, guarded so it is a no-op until the script is there, and no
# npm on the line at all.
import re as _re_ntc
from panel.ops.ssh_manager import hosts as _ntc_hosts
_ntc_sh = open(os.path.join(_UNIT_ROOT, "install.sh"), encoding="utf-8").read()
_ntc_fn = _ntc_sh[_ntc_sh.index("\nensure_nodejs() {"):]
_ntc_fn = _ntc_fn[:_ntc_fn.index("\n}\n")]
_ntc_blk = _ntc_fn[_ntc_fn.index('local cf="/etc/cron.d/lgsm-node-tools"'):]
_ntc_blk = _ntc_blk[:_ntc_blk.index("| ${S} tee")]
_ntc_install = "".join(_l + "\n" for _l in _re_ntc.findall(r"^\s*'([^']*)' \\$", _ntc_blk, _re_ntc.M))
check("node-tools cron: install.sh, the helper and hosts.py write the SAME body",
      _ntc_install == _helper.NODE_TOOLS_CRON_BODY == _ntc_hosts._NODE_TOOLS_CRON,
      "install.sh=%r helper=%r hosts=%r" % (_ntc_install[-90:], _helper.NODE_TOOLS_CRON_BODY[-90:],
                                            _ntc_hosts._NODE_TOOLS_CRON[-90:]))
_ntc_cmd = [_l for _l in _helper.NODE_TOOLS_CRON_BODY.splitlines() if _l.startswith("30 4 * * 0 root ")]
_ntc_script = _priv.GAMEDIG_DIR + "/install-gamedig.sh"
check("node-tools cron: root re-runs install-gamedig.sh from GAMEDIG_DIR, guarded, and never npm",
      len(_ntc_cmd) == 1
      and _ntc_cmd[0] == ("30 4 * * 0 root [ -x %s ] && %s >/var/log/lgsm-node-tools.log 2>&1"
                          % (_ntc_script, _ntc_script))
      and "npm" not in _helper.NODE_TOOLS_CRON_BODY,
      repr(_ntc_cmd))
# One directory, four spellings: install.sh places the files there on the panel host, the remote
# rendering writes them there, the cron runs the script from there, and uninstall.sh removes only
# links pointing there. A copy that drifted would leave a host whose cron runs nothing.
_ntc_hd = _re_ntc.search(r'^HELPER_DIR="([^"]+)"$', _ntc_sh, _re_ntc.M)
_ntc_un = open(os.path.join(_UNIT_ROOT, "panel", "install", "uninstall.sh"), encoding="utf-8").read()
check("gamedig: install.sh, privileged.py, the cron and uninstall.sh name ONE directory",
      _ntc_hd is not None and '\nGAMEDIG_DIR="${HELPER_DIR}/gamedig"\n' in _ntc_sh
      and _ntc_hd.group(1) + "/gamedig" == _priv.GAMEDIG_DIR
      and "        %s/*) return 0 ;;" % _priv.GAMEDIG_DIR in _ntc_un,
      "HELPER_DIR=%r privileged=%r" % (_ntc_hd and _ntc_hd.group(1), _priv.GAMEDIG_DIR))
# ensure_nodejs is Node and npm now. The npm install -g that was here ran before fetch_code on the
# update path; gamedig is install_gamedig's, from the lockfile, after install_root_tools.
_ntc_fn_code = "\n".join(_l for _l in _ntc_fn.splitlines() if not _l.lstrip().startswith("#"))
check("install.sh: ensure_nodejs installs no gamedig itself",
      bool(_ntc_fn_code)
      and not _re_ntc.search(r"(?<![^\s;&|(){}])npm\s+(install|i|ci|update)\b", _ntc_fn_code)
      and "gamedig@" not in _ntc_fn_code, _ntc_fn_code[-200:])

# ── the verb a remote gets gamedig through ─────────────────────────────────────────────────────
# gamedig-install replaced npm-install-global (`npm install -g --ignore-scripts gamedig@5`). Zero
# arguments: what it installs is the checkout's tools/gamedig, never a caller's. The helper REFUSES
# it — on the panel host the lockfile and the script would come from the panel-owned checkout and
# run as root, the hole the helper exists to close; install.sh places them from root's own source.
check("gamedig-install: takes no argument at all",
      _ufw_raises_verb(lambda: _priv.check_args("gamedig-install", ["gamedig"]))
      and _priv.check_args("gamedig-install", []) == [])
check("gamedig-install: npm-install-global is gone from both tables",
      "npm-install-global" not in _priv.verbs() and "npm-install-global" not in _helper.VERBS
      and not hasattr(_priv, "NPM_GLOBAL_SPECS") and not hasattr(_helper, "NPM_GLOBAL_SPECS")
      and "npm" not in _helper.TOOLS)
import contextlib as _gdi_ctx
import io as _gdi_io
_gdi_err = _gdi_io.StringIO()
with _gdi_ctx.redirect_stderr(_gdi_err):
    _gdi_hrc = _helper.main(["panel-helper", "gamedig-install"])
check("gamedig-install: the helper refuses it on the panel host, and says why",
      _gdi_hrc == 2 and "install.sh" in _gdi_err.getvalue()
      and _helper.ACTIONS.get("gamedig-install") is _helper.do_gamedig_install,
      "rc=%r %r" % (_gdi_hrc, _gdi_err.getvalue()[-200:]))

# ── gamedig's lockfile: the whole tree every host installs, so what it must hold ───────────────
# `npm ci` verifies each tarball against the lockfile's `integrity`, and fetches it from `resolved`.
# An entry with no sha512 is a package installed unchecked, and one resolved anywhere but the npm
# registry (a git URL, a tarball on some host) is a source nobody reviewed. Scorecard counts
# `npm ci` as pinned without ever opening the lockfile, so this is the check that it IS. Dependabot
# rewrites this file, and CI runs on its pull requests: a bump that breaks either rule fails here.
import base64 as _gdl_b64
import glob as _gdl_glob
from shlex import quote as _gd_q
_GDL_DIR =os.path.join(_UNIT_ROOT, "tools", "gamedig")
try:
    with open(os.path.join(_GDL_DIR, "package.json"), encoding="utf-8") as _fh:
        _gdl_pkg = json.load(_fh)
    with open(os.path.join(_GDL_DIR, "package-lock.json"), encoding="utf-8") as _fh:
        _gdl_lock = json.load(_fh)
except (OSError, ValueError):
    _gdl_pkg, _gdl_lock = {}, {}
_gdl_pk = _gdl_lock.get("packages") or {}


def _gdl_sha512(v):
    """True when `v` is an SRI sha512: the prefix and exactly 64 bytes of base64."""
    if not isinstance(v, str) or not v.startswith("sha512-"):
        return False
    try:
        return len(_gdl_b64.b64decode(v[len("sha512-"):], validate=True)) == 64
    except ValueError:
        return False


_gdl_bad = sorted(_k for _k, _v in _gdl_pk.items() if _k != "" and (
    not _k.startswith("node_modules/") or not _gdl_sha512(_v.get("integrity"))
    or not str(_v.get("resolved", "")).startswith("https://registry.npmjs.org/")))
check("gamedig lockfile: every package has a sha512 integrity and a registry.npmjs.org tarball",
      _gdl_lock.get("lockfileVersion") == 3 and len(_gdl_pk) > 1 and not _gdl_bad,
      "lockfileVersion=%r entries=%d bad=%r" % (_gdl_lock.get("lockfileVersion"), len(_gdl_pk),
                                                _gdl_bad[:5]))
check("gamedig lockfile: ...and the check rejects an entry without one (control)",
      not _gdl_sha512("sha1-" + "A" * 28) and not _gdl_sha512("sha512-abc")
      and not _gdl_sha512(None)
      and _gdl_sha512((_gdl_pk.get("node_modules/gamedig") or {}).get("integrity")))
_gdl_want = (_gdl_pkg.get("dependencies") or {}).get("gamedig", "")
check("gamedig lockfile: package.json pins gamedig 5 to one exact version, and the lock installs it",
      set(_gdl_pkg.get("dependencies") or {}) == {"gamedig"}
      and _re_ntc.fullmatch(r"5\.\d+\.\d+", _gdl_want) is not None
      and (_gdl_pk.get("") or {}).get("dependencies") == {"gamedig": _gdl_want}
      and (_gdl_pk.get("node_modules/gamedig") or {}).get("version") == _gdl_want,
      "package.json=%r lock root=%r lock gamedig=%r"
      % (_gdl_want, (_gdl_pk.get("") or {}).get("dependencies"),
         (_gdl_pk.get("node_modules/gamedig") or {}).get("version")))
check("gamedig lockfile: package.json is private and has no scripts or dev dependencies",
      _gdl_pkg.get("private") is True and "scripts" not in _gdl_pkg
      and not _gdl_pkg.get("devDependencies"), repr(sorted(_gdl_pkg)))

# ── CI installs the lockfile and runs gamedig on every Node the hosts run ──────────────────────
# The lockfile moves only through Dependabot pull requests, and install-gamedig.sh never switches
# to a tree that does not run: a bump that needs a newer Node than 24.04's 18.19 would pass every
# other check and leave a fresh 24.04 install with no gamedig. install.sh's NodeSource major is
# read from install.sh, so bumping it without the job fails here.
with open(os.path.join(_UNIT_ROOT, ".github", "workflows", "ci.yml"), encoding="utf-8") as _fh:
    _gdci = _fh.read()
_gdci_job = _gdci[_gdci.find("\n  gamedig-lockfile:\n"):] if "\n  gamedig-lockfile:\n" in _gdci else ""
_gdci_ns = _re_ntc.search(r'^NODESOURCE_NODE_MAJOR="([0-9]+)"$',
                          open(os.path.join(_UNIT_ROOT, "install.sh"), encoding="utf-8").read(),
                          _re_ntc.M)
_gdci_nodes = _re_ntc.search(r'node: \[([^\]]*)\]', _gdci_job)
_gdci_nodes = [_x.strip().strip('"') for _x in _gdci_nodes.group(1).split(",")] if _gdci_nodes else []
check("CI: the gamedig lockfile is installed with npm ci and run on Node 18.19, 22 and "
      "install.sh's NodeSource major",
      bool(_gdci_job) and bool(_gdci_ns)
      and {"18.19", "22", _gdci_ns.group(1)} <= set(_gdci_nodes)
      and "npm ci --ignore-scripts --omit=dev" in _gdci_job
      and "tools/gamedig/package-lock.json" in _gdci_job
      and "--type minecraft 127.0.0.1:1" in _gdci_job,
      "job found=%s nodes=%r nodesource=%r" % (bool(_gdci_job), _gdci_nodes,
                                               _gdci_ns and _gdci_ns.group(1)))

# ── root never `npm install`s: the only npm install in any shell script is install-gamedig's ci ──
# Scorecard's rule (Pinned-Dependencies, shell_download_validate.go) and this project's agree: any
# `npm install`/`i`/`install-test`/`update` is the registry deciding what runs, and `npm ci` against
# a committed lockfile is the only pinned form. Scanned: every shell script, the helper, and the
# remote renderings root runs over SSH. `npm` counts where a command can start (line start, after
# whitespace or ; & | ( ) { }), not inside a message: `warn "npm install failed"` runs nothing.
_GD_NPM_RE = _re_ntc.compile(
    r"(?<![^\s;&|(){}])npm\s+(?:-\S+\s+)*(install|i|install-test|it|update|up|ci)\b")
_gd_npm_seen = []
# Hidden directories too (review 1015c): glob's `**` skips them, so .clusterfuzzlite/build.sh went
# unread. A second pattern rooted at the hidden top-level directories, since include_hidden needs 3.11.
# Judged on the path INSIDE the checkout: a checkout that itself lives under .claude/worktrees/ (where
# worktrees are made) had every script left out by an absolute "/.claude/" test (review 1118 T3).
_GD_NPM_SKIP = (".venv", "node_modules", ".git", ".claude")   # .claude: other worktrees (review 1015d)


def _gd_npm_keep(path, root):
    """Whether the npm scan reads `path`: no directory of it below `root` is a skipped one."""
    return not set(os.path.relpath(path, root).split(os.sep)[:-1]) & set(_GD_NPM_SKIP)


_gd_npm_files = sorted(_f for _p in (os.path.join(_UNIT_ROOT, "**", "*.sh"), os.path.join(_UNIT_ROOT, ".*", "**", "*.sh"))
                       for _f in _gdl_glob.glob(_p, recursive=True) if _gd_npm_keep(_f, _UNIT_ROOT))
_gd_wt = os.path.join(os.sep, "home", "x", "repo", ".claude", "worktrees", "w1")
eq("npm: the scan's skip is judged inside the checkout, so a checkout under .claude/worktrees/ still reads its "
   "own scripts and skips its own .claude, .venv and node_modules (control)",
   [_gd_npm_keep(os.path.join(_gd_wt, *_rel.split("/")), _gd_wt) for _rel in
    ("install.sh", ".clusterfuzzlite/build.sh", ".claude/worktrees/w2/install.sh", ".venv/bin/a.sh",
     "panel/node_modules/x/b.sh", "tools/sub/c.sh")],
   [True, True, False, False, False, True])
_gd_npm_files.append(os.path.join(_UNIT_ROOT, "tools", "panel-helper"))
for _f in _gd_npm_files:
    with open(_f, encoding="utf-8") as _fh:
        for _n, _l in enumerate(_fh, 1):
            if _l.lstrip().startswith("#"):
                continue
            for _m in _GD_NPM_RE.finditer(_l):
                _gd_npm_seen.append((os.path.relpath(_f, _UNIT_ROOT), _m.group(1)))
def _r13d_run_redirected(cmd, real_dir, anchored, timeout=30):
    """Run `cmd` in bash ONLY when no path under `real_dir` is left in it; else refuse (rc -1).

    These drives point a root-capable rendering at a temp dir by replacing its destination's text.
    A replace that matched nothing (the rendering spelled the path another way) ran it against the
    REAL path: as root on CI's root leg, and on any box the suite is run on as root, that wrote
    fixture bytes over the installed gamedig and ran a stand-in script there, or `sed -i`'d the
    host's sshd_config. The checks that follow then fail by name on the refusal's output.

    `anchored` is the caller's word that the ORIGINAL rendering named its destination exactly as
    the replace expects (review 1011d): a rendering that built the path in the shell
    (`h=/usr/local/lib/linuxgsm-panel; d="$h/gamedig"`) leaves no full path for the replace to
    match and none for the substring test above to see, and would run against the real one.
    """
    if not anchored:
        return _sp.CompletedProcess(["bash", "-c"], -1, "",
                                    "not run: the rendering does not name %s the way the redirect "
                                    "expects" % real_dir)
    if real_dir in cmd:
        return _sp.CompletedProcess(["bash", "-c"], -1, "",
                                    "not run: %s is still in the rendering" % real_dir)
    return _sp.run(["bash", "-c", cmd], capture_output=True, text=True, timeout=timeout)


def _r14d_sshd_anchored(rendering):
    """Is every sshd_config PATH the rendering names a whole SSHD_CONFIG the redirect replaces?

    One built in the shell (`e=/etc; "$e/ssh/sshd_config"`) is not, and would edit the host's
    file. (`sshd_config[.]d` in the Include grep is a pattern, not a path: no slash before it.)
    """
    return 0 < rendering.count(_priv.SSHD_CONFIG) == rendering.count("/sshd_config")


def _gd_render(verb, args):
    """remote_command, or "" when the verb refuses these arguments — an arity drift is reported by
    name by the checks that own it, and must not end this part with a traceback."""
    try:
        return _priv.remote_command(verb, args)
    except ValueError:
        return ""


_gd_npm_remote = [_v for _v in sorted(_priv._REMOTE_ACTIONS)
                  if _GD_NPM_RE.search(_gd_render(_v, _VERB_SAMPLES.get(_v, [])))]
check("npm: no shell script installs from the registry — the one npm install is install-gamedig's ci "
      "(scripts in hidden directories read too)",
      _gd_npm_seen == [("tools/gamedig/install-gamedig.sh", "ci")] and not _gd_npm_remote
      and os.path.join(_UNIT_ROOT, ".clusterfuzzlite", "build.sh") in _gd_npm_files,
      "scripts=%r remote renderings=%r read=%r" % (_gd_npm_seen, _gd_npm_remote, _gd_npm_files))

# ── gamedig-install, as a remote receives it ───────────────────────────────────────────────────
# One root shell: tools/gamedig's three files into GAMEDIG_DIR, each through a temp file and a
# rename, then the script. Read from the checkout when the command is built, never from a caller.
_gdr_cmd = _gd_render("gamedig-install", [])
_gdr_want, _gdr_missing = [], []
for _name, _mode in _priv.GAMEDIG_FILES:
    try:
        with open(os.path.join(_GDL_DIR, _name), "rb") as _fh:
            _gdr_want.append((_name, _gdl_b64.b64encode(_fh.read()).decode()))
    except OSError:
        _gdr_missing.append(_name)
_gdr_pos = [_gdr_cmd.find('mv -f "$t" "$d/%s"' % _n) for _n, _ in _priv.GAMEDIG_FILES]
_gdr_run = _gdr_cmd.find('"$d/install-gamedig.sh" 2>&1')
check("gamedig-install (remote): the checkout's three files, byte for byte, written before the "
      "script runs",
      os.path.realpath(_priv.GAMEDIG_SRC) == os.path.realpath(_GDL_DIR) and not _gdr_missing
      and all(("printf %%s %s | base64 -d" % _gd_q(_b)) in _gdr_cmd for _, _b in _gdr_want)
      and all(_p >= 0 for _p in _gdr_pos) and _gdr_run > max(_gdr_pos)
      and [_n for _n, _ in _priv.GAMEDIG_FILES] == ["package.json", "package-lock.json",
                                                   "install-gamedig.sh"],
      "missing=%r positions=%r run=%r" % (_gdr_missing, _gdr_pos, _gdr_run))
# It travels as ONE argument: `sudo bash -c '<this>'`. Linux caps a single argument at
# MAX_ARG_STRLEN, 131072 bytes, and a lockfile that outgrew it would fail on every remote with
# "Argument list too long" — a Dependabot bump is what would grow it.
check("gamedig-install (remote): fits in one execve argument (MAX_ARG_STRLEN, 131072 bytes)",
      0 < len(_gdr_cmd.encode()) < 131072, "%d bytes" % len(_gdr_cmd.encode()))

_gdr_tmp = _tempfile.mkdtemp(prefix="gamedig-remote-")
_gdr_saved_src = _priv.GAMEDIG_SRC
try:
    # Driven in bash with GAMEDIG_SRC pointed at a fixture whose script only reports what it found,
    # and the destination moved into the temp dir. The real script is driven on its own below.
    _gdr_src = os.path.join(_gdr_tmp, "src")
    os.makedirs(_gdr_src)
    _gdr_bytes = {"package.json": b'{"x": "\xc3\xa9 %s $(id) `id`"}\n',
                  "package-lock.json": bytes(range(256)),
                  "install-gamedig.sh": b"#!/bin/sh\necho \"RAN $0: $(ls -A \"$(dirname \"$0\")\" "
                                        b"| tr '\\n' ' ')\"\nexit 3\n"}
    for _n, _b in _gdr_bytes.items():
        with open(os.path.join(_gdr_src, _n), "wb") as _fh:
            _fh.write(_b)
    _priv.GAMEDIG_SRC = _gdr_src
    _gdr_dest = os.path.join(_gdr_tmp, "lib", "gamedig")
    _gdr_fx = _gd_render("gamedig-install", [])
    _gdr_anchor = "d=%s" % _gd_q(_priv.GAMEDIG_DIR)
    _gdr_fx_n = _gdr_fx.count(_gdr_anchor)
    _gdr_fx = _gdr_fx.replace(_gdr_anchor, "d=%s" % _gd_q(_gdr_dest))
    _r = _r13d_run_redirected(_gdr_fx, _priv.GAMEDIG_DIR, _gdr_fx_n == 1, timeout=60)
    _gdr_got = {}
    for _n in _gdr_bytes:
        try:
            with open(os.path.join(_gdr_dest, _n), "rb") as _fh:
                _gdr_got[_n] = (_fh.read(), os.stat(os.path.join(_gdr_dest, _n)).st_mode & 0o777)
        except OSError:
            _gdr_got[_n] = None
    check("gamedig-install (remote), driven: every byte lands, 0644/0644/0755, and the script runs",
          _gdr_fx_n == 1
          and _gdr_got == {"package.json": (_gdr_bytes["package.json"], 0o644),
                           "package-lock.json": (_gdr_bytes["package-lock.json"], 0o644),
                           "install-gamedig.sh": (_gdr_bytes["install-gamedig.sh"], 0o755)}
          and ("RAN %s/install-gamedig.sh" % _gdr_dest) in _r.stdout,
          "anchor=%d rc=%d out=%r got=%r" % (_gdr_fx_n, _r.returncode, _r.stdout[-200:],
                                            {k: (v and v[1]) for k, v in _gdr_got.items()}))
    check("gamedig-install (remote), driven: the script's exit status is the verb's, and no temp "
          "file is left",
          _r.returncode == 3 and os.path.isdir(_gdr_dest)
          and not [_x for _x in os.listdir(_gdr_dest) if _x.startswith(".push.")],
          "rc=%d %r" % (_r.returncode,
                        os.listdir(_gdr_dest) if os.path.isdir(_gdr_dest) else "no directory"))
    # A checkout missing one of the files sends a command that fails and says so — it must not
    # raise out of the bootstrap, and it must not run a script beside a lockfile it did not write.
    os.unlink(os.path.join(_gdr_src, "package-lock.json"))
    try:
        _gdr_fx2 = _priv.remote_command("gamedig-install", [])
        _r2 = _r13d_run_redirected(_gdr_fx2.replace(_gdr_anchor, "d=%s" % _gd_q(_gdr_dest)),
                                   _priv.GAMEDIG_DIR,
                                   # a refusal that writes nothing has no destination to redirect
                                   _gdr_fx2.count(_gdr_anchor) == 1 or not _re.search(
                                       r"\b(?:mkdir|mv|cp|tee|chmod|base64)\b", _gdr_fx2), timeout=60)
        _gdr_why = "rc=%d %r" % (_r2.returncode, _r2.stdout[-200:])
    except Exception as _e:        # reported by name below, not left to end the part
        _r2, _gdr_why = None, "remote_command raised %r" % _e
    check("gamedig-install (remote): a file missing from the checkout fails, runs nothing, and says so",
          _r2 is not None and _r2.returncode == 1 and "package-lock.json" in _r2.stdout
          and "RAN" not in _r2.stdout, _gdr_why)
finally:
    _priv.GAMEDIG_SRC = _gdr_saved_src
    _shutil.rmtree(_gdr_tmp, ignore_errors=True)

# ── install-gamedig.sh itself, driven ──────────────────────────────────────────────────────────
# The script runs as root on every host, weekly and from install.sh. What it promises is in its
# header: `npm ci` never in the live tree (ci deletes node_modules before downloading, so an outage
# mid-install would leave no gamedig), the new tree switched in only once it RUNS, both links, no
# fetch while the lockfile's tree is in place, and npm's old global gamedig removed only once
# there is a working one to replace it. Driven with npm and id as stubs on PATH and the two link
# directories moved into a sandbox; flock, sha256sum, mktemp and timeout are the real ones.
_GDS_SCRIPT = open(os.path.join(_GDL_DIR, "install-gamedig.sh"), encoding="utf-8").read()
_GDS_LINKS = "LINK_DIRS=(/usr/local/bin /usr/bin)"
_GDS_NPM = r'''#!/bin/bash
echo "NPM $* @ $PWD" >> "$GDS/calls"
case "$1" in
  ci)
    [ "${GDS_CI:-ok}" = fail ] && { echo "npm ERR! network ETIMEDOUT"; exit 1; }
    { [ -f package.json ] && [ -f package-lock.json ]; } || exit 9
    mkdir -p node_modules/.bin node_modules/gamedig/bin
    printf '{\n  "name": "gamedig",\n  "version": "5.9.9"\n}\n' > node_modules/gamedig/package.json
    if [ "${GDS_CI:-ok}" = broken ]; then
      printf '#!/bin/sh\necho "Error [ERR_MODULE_NOT_FOUND]: got" >&2\nexit 1\n' \
        > node_modules/gamedig/bin/gamedig.js
    elif [ "${GDS_CI:-ok}" = silent ]; then
      printf '#!/bin/sh\nexit 0\n' > node_modules/gamedig/bin/gamedig.js
    else
      printf '#!/bin/sh\necho "{\\"error\\":\\"Failed all 1 attempts\\"}"\n' \
        > node_modules/gamedig/bin/gamedig.js
    fi
    chmod 755 node_modules/gamedig/bin/gamedig.js
    ln -s ../gamedig/bin/gamedig.js node_modules/.bin/gamedig ;;
  root) echo "$GDS/npm-global" ;;
  uninstall)
    rm -rf "$GDS/npm-global/gamedig"
    [ "$(readlink "$GDS/usr-bin/gamedig")" = ../lib/node_modules/gamedig/bin/gamedig.js ] \
      && rm -f "$GDS/usr-bin/gamedig" ;;
esac
exit 0
'''


def _gds_new(npm_global=True):
    """A sandbox: <root>/gamedig holding the real package.json, lock and script (link dirs moved
    in), stub npm and id, and — when npm_global — npm's own global gamedig with its /usr/bin link."""
    root = _tempfile.mkdtemp(prefix="install-gamedig-")
    gd = os.path.join(root, "gamedig")
    for _d in (gd, os.path.join(root, "usr-local-bin"), os.path.join(root, "usr-bin"),
               os.path.join(root, "stub")):
        os.makedirs(_d)
    for _n in ("package.json", "package-lock.json"):
        _shutil.copy(os.path.join(_GDL_DIR, _n), os.path.join(gd, _n))
    with open(os.path.join(gd, "install-gamedig.sh"), "w", encoding="utf-8") as fh:
        fh.write(_GDS_SCRIPT.replace(_GDS_LINKS, "LINK_DIRS=(%s %s)" % (
            _gd_q(os.path.join(root, "usr-local-bin")), _gd_q(os.path.join(root, "usr-bin")))))
    # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- a stand-in program in this test's temp dir
    os.chmod(os.path.join(gd, "install-gamedig.sh"), 0o755)  # nosec B103 - a stand-in program in this test's temp dir
    with open(os.path.join(root, "stub", "npm"), "w", encoding="utf-8") as fh:
        fh.write(_GDS_NPM)
    with open(os.path.join(root, "stub", "id"), "w", encoding="utf-8") as fh:
        fh.write("#!/bin/sh\necho \"${GDS_UID:-0}\"\n")
    for _n in ("npm", "id"):
        # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- a stand-in program in this test's temp dir
        os.chmod(os.path.join(root, "stub", _n), 0o755)  # nosec B103 - a stand-in program in this test's temp dir
    if npm_global:
        os.makedirs(os.path.join(root, "npm-global", "gamedig"))
        os.symlink("../lib/node_modules/gamedig/bin/gamedig.js", os.path.join(root, "usr-bin", "gamedig"))
    return root


def _gds_run(root, **env):
    e = {"PATH": os.path.join(root, "stub") + ":/usr/bin:/bin", "GDS": root}
    e.update(env)
    r = _sp.run([os.path.join(root, "gamedig", "install-gamedig.sh")], capture_output=True,
                text=True, env=e, timeout=120)
    try:
        with open(os.path.join(root, "calls"), encoding="utf-8") as fh:
            calls = fh.read().splitlines()
    except OSError:
        calls = []
    return r, calls


def _gds_hash(root):
    import hashlib as _gds_hl
    with open(os.path.join(root, "gamedig", "package-lock.json"), "rb") as fh:
        return _gds_hl.sha256(fh.read()).hexdigest()


def _gds_mode(p):
    """The permission bits of `p`, or None when it is not there (a mutation can remove it)."""
    try:
        return os.stat(p).st_mode & 0o777
    except OSError:
        return None


def _gds_rm(p):
    """Remove a file or link that may not exist — the driven sequence must report, not crash."""
    try:
        os.unlink(p)
    except FileNotFoundError:
        pass  # already gone


def _gds_read(p):
    try:
        with open(p, encoding="utf-8") as fh:
            return fh.read()
    except OSError:
        return None


def _gds_state(root):
    """(current's target, the two links' targets, the hash dirs, any staging dirs left)."""
    gd = os.path.join(root, "gamedig")

    def _rl(p):
        return os.readlink(p) if os.path.islink(p) else ("FILE" if os.path.exists(p) else None)
    ents = sorted(os.listdir(gd))
    return (_rl(os.path.join(gd, "current")),
            _rl(os.path.join(root, "usr-local-bin", "gamedig")), _rl(os.path.join(root, "usr-bin", "gamedig")),
            [_x for _x in ents if _re_ntc.fullmatch(r"[0-9a-f]{64}", _x)],
            [_x for _x in ents if _x.startswith(".stage.")])


if _GDS_SCRIPT.count(_GDS_LINKS) != 1:
    check("install-gamedig.sh: its link directories are /usr/local/bin and /usr/bin", False,
          "LINK_DIRS line not found exactly once — the driven checks below could not run")
elif not _shutil.which("flock") or not _shutil.which("timeout"):
    skip("install-gamedig.sh, driven", "no flock/timeout on this machine")
else:
    check("install-gamedig.sh: its link directories are /usr/local/bin and /usr/bin", True)
    _gds = _gds_new()
    try:
        _gdt = os.path.join(_gds, "gamedig", "current", "node_modules", ".bin", "gamedig")
        _r, _c = _gds_run(_gds)
        _h1 = _gds_hash(_gds)
        _st = _gds_state(_gds)
        _ci = [_x for _x in _c if _x.startswith("NPM ci ")]
        check("install-gamedig.sh: a first run installs, and exits 0",
              _r.returncode == 0 and "gamedig 5.9.9 ready: %s" % _gdt in _r.stdout,
              "rc=%d %r" % (_r.returncode, (_r.stdout + _r.stderr)[-300:]))
        check("install-gamedig.sh: npm ci runs ONCE, in a fresh staging directory — never the live tree",
              len(_ci) == 1 and (" @ %s/.stage." % os.path.join(_gds, "gamedig")) in _ci[0]
              and not _ci[0].endswith(" @ " + os.path.join(_gds, "gamedig", _h1)), repr(_c))
        check("install-gamedig.sh: npm ci has a wall-clock bound (npm has no overall deadline)",
              "timeout -k 30 600 npm ci " in _GDS_SCRIPT, "no `timeout -k 30 600 npm ci` in the script")
        check("install-gamedig.sh: ...with --ignore-scripts and --omit=dev, and its cache inside the stage",
              len(_ci) == 1 and all(_x in _ci[0].split() for _x in ("--ignore-scripts", "--omit=dev"))
              and ("--cache %s/.stage." % os.path.join(_gds, "gamedig")) in _ci[0], repr(_ci))
        check("install-gamedig.sh: current -> the lockfile's sha256, no staging directory left",
              _st[0] == _h1 and _st[3] == [_h1] and _st[4] == [], repr(_st))
        check("install-gamedig.sh: the tree is 0755, so every game account can run it",
              _gds_mode(os.path.join(_gds, "gamedig", _h1)) == 0o755,
              repr(_gds_mode(os.path.join(_gds, "gamedig", _h1))))
        check("install-gamedig.sh: BOTH /usr/local/bin/gamedig and /usr/bin/gamedig -> current",
              _st[1] == _gdt and _st[2] == _gdt, repr(_st[1:3]))
        # Removed by deleting its directory, never `npm uninstall -g`: that also deletes the command
        # at npm's bin path, whatever it points at, and `gamedig` stopped resolving until the links
        # were made. And only after they were (the root -g lookup comes after the ci).
        _rg = [_i for _i, _x in enumerate(_c) if _x.startswith("NPM root -g")]
        check("install-gamedig.sh: npm's own global gamedig is removed AFTER the new tree was built, "
              "without `npm uninstall`",
              len(_rg) == 1 and _c.index(_ci[0]) < _rg[0]
              and not any(_x.startswith("NPM uninstall") for _x in _c)
              and not os.path.exists(os.path.join(_gds, "npm-global", "gamedig")), repr(_c))
        # The weekly cron's normal case: nothing changed, nothing fetched.
        _r, _c2 = _gds_run(_gds)
        check("install-gamedig.sh: unchanged lockfile, working tree: nothing is fetched",
              _r.returncode == 0 and [_x.split(" @ ")[0] for _x in _c2[len(_c):]] == ["NPM root -g"]
              and "nothing to fetch" in _r.stdout and _gds_state(_gds) == _st,
              "rc=%d new calls=%r" % (_r.returncode, _c2[len(_c):]))
        # ...and what makes it a REPAIR job: a tree that is gone is put back.
        _shutil.rmtree(os.path.join(_gds, "gamedig", _h1), ignore_errors=True)
        _r, _c3 = _gds_run(_gds)
        check("install-gamedig.sh: a deleted tree is rebuilt on the next run",
              _r.returncode == 0 and sum(_x.startswith("NPM ci ") for _x in _c3) == 2
              and _gds_state(_gds) == _st, "rc=%d %r" % (_r.returncode, _gds_state(_gds)))
        # ...and so is one that is still THERE but broken (a file gone from node_modules): the new
        # tree has to replace the old directory, not be moved onto it.
        _gds_bin = os.path.join(_gds, "gamedig", _h1, "node_modules", "gamedig", "bin", "gamedig.js")
        _gds_rm(_gds_bin)
        _r, _c4 = _gds_run(_gds)
        check("install-gamedig.sh: a tree that is there but broken is rebuilt in its place",
              _r.returncode == 0 and sum(_x.startswith("NPM ci ") for _x in _c4) == 3
              and _gds_state(_gds) == _st and os.path.exists(_gds_bin),
              "rc=%d %r %r" % (_r.returncode, _gds_state(_gds), _r.stdout[-200:]))
        # A new lockfile (what a Dependabot bump is): a new tree, switched to; the old one goes.
        with open(os.path.join(_gds, "gamedig", "package-lock.json"), "a", encoding="utf-8") as _fh:
            _fh.write("\n")
        _h2 = _gds_hash(_gds)
        _r, _ = _gds_run(_gds)
        _st2 = _gds_state(_gds)
        check("install-gamedig.sh: a new lockfile gets a new tree, and the old tree is removed",
              _r.returncode == 0 and _h2 != _h1 and _st2 == (_h2, _gdt, _gdt, [_h2], []),
              "rc=%d %r" % (_r.returncode, _st2))
        # The failures. Each leaves the tree in use, current and both links exactly as they were.
        with open(os.path.join(_gds, "gamedig", "package-lock.json"), "a", encoding="utf-8") as _fh:
            _fh.write("\n")
        _r, _ = _gds_run(_gds, GDS_CI="fail")
        check("install-gamedig.sh: npm ci failing (a registry outage) leaves the working tree in use",
              _r.returncode != 0 and _gds_state(_gds) == _st2
              and "left as it was" in _r.stdout
              and os.path.exists(os.path.join(_gds, "gamedig", _h2, "node_modules", ".bin", "gamedig")),
              "rc=%d %r %r" % (_r.returncode, _gds_state(_gds), _r.stdout[-200:]))
        _r, _ = _gds_run(_gds, GDS_CI="broken")
        check("install-gamedig.sh: a new tree that does not RUN is never switched to",
              _r.returncode != 0 and _gds_state(_gds) == _st2 and "does not run" in _r.stdout,
              "rc=%d %r %r" % (_r.returncode, _gds_state(_gds), _r.stdout[-200:]))
        _r, _ = _gds_run(_gds, GDS_CI="silent")
        check("install-gamedig.sh: ...nor one that exits 0 without gamedig's own answer (no output)",
              _r.returncode != 0 and _gds_state(_gds) == _st2 and "does not run" in _r.stdout,
              "rc=%d %r %r" % (_r.returncode, _gds_state(_gds), _r.stdout[-200:]))
        # Somebody else's gamedig: a real file, or a link to a gamedig that is not npm's or ours.
        _foreign = os.path.join(_gds, "operator-gamedig")
        with open(_foreign, "w", encoding="utf-8") as _fh:
            _fh.write("#!/bin/sh\n")
        _gds_rm(os.path.join(_gds, "usr-local-bin", "gamedig"))
        with open(os.path.join(_gds, "usr-local-bin", "gamedig"), "w", encoding="utf-8") as _fh:
            _fh.write("mine\n")
        _gds_rm(os.path.join(_gds, "usr-bin", "gamedig"))
        os.symlink(_foreign, os.path.join(_gds, "usr-bin", "gamedig"))
        _r, _ = _gds_run(_gds)
        _st3 = _gds_state(_gds)
        check("install-gamedig.sh: an operator's own gamedig (a file, or a link elsewhere) is left, "
              "and the run says so",
              _r.returncode == 2 and _st3[1] == "FILE" and _st3[2] == _foreign
              and _r.stdout.count("left ") == 2
              and _gds_read(os.path.join(_gds, "usr-local-bin", "gamedig")) == "mine\n",
              "rc=%d %r %r" % (_r.returncode, _st3, _r.stdout[-300:]))
        # ...while a link whose target is gone is nobody's, and is replaced.
        _gds_rm(_foreign)
        _r, _ = _gds_run(_gds)
        check("install-gamedig.sh: ...but a dangling link is replaced",
              _gds_state(_gds)[2] == _gdt, repr(_gds_state(_gds)))
        _gds_err = None
    except Exception as _e:          # a sequence cut short fails by name, never ends the suite
        _gds_err = _e
    finally:
        _shutil.rmtree(_gds, ignore_errors=True)
    check("install-gamedig.sh, driven: the whole sequence ran to its end", _gds_err is None,
          "stopped at: %r" % (_gds_err,))
    # The links are swapped BEFORE npm's package goes, and it goes only when every link is the
    # panel's: one left alone (a file here) may still be npm's command, and would dangle.
    _gds = _gds_new()
    try:
        with open(os.path.join(_gds, "usr-local-bin", "gamedig"), "w", encoding="utf-8") as _fh:
            _fh.write("somebody else's\n")
        _r, _c = _gds_run(_gds)
        check("install-gamedig.sh: npm's global gamedig stays while any link is not the panel's",
              _r.returncode == 2 and os.path.isdir(os.path.join(_gds, "npm-global", "gamedig"))
              and _gds_state(_gds)[2] == os.path.join(_gds, "gamedig", "current", "node_modules",
                                                      ".bin", "gamedig"),
              "rc=%d state=%r calls=%r" % (_r.returncode, _gds_state(_gds), _c))
    except Exception as _e:
        check("install-gamedig.sh: npm's global gamedig stays while any link is not the panel's",
              False, repr(_e))
    finally:
        _shutil.rmtree(_gds, ignore_errors=True)
    # npm's global gamedig is the one working gamedig a host has until the new tree runs.
    _gds = _gds_new()
    try:
        _r, _c = _gds_run(_gds, GDS_CI="fail")
        check("install-gamedig.sh: a failed first install leaves npm's global gamedig and its link",
              _r.returncode != 0 and not any(_x.startswith("NPM uninstall") for _x in _c)
              and os.path.isdir(os.path.join(_gds, "npm-global", "gamedig"))
              and _gds_state(_gds)[2] == "../lib/node_modules/gamedig/bin/gamedig.js"
              and _gds_state(_gds)[0] is None,
              "rc=%d calls=%r state=%r" % (_r.returncode, _c, _gds_state(_gds)))
        _r, _c2 = _gds_run(_gds, GDS_UID="1000")
        check("install-gamedig.sh: refuses to run as anyone but root, before touching anything",
              _r.returncode == 1 and "as root" in _r.stdout and _c2 == _c,
              "%r new calls=%r" % (_r.stdout[-200:], _c2[len(_c):]))
        _gds_err = None
    except Exception as _e:
        _gds_err = _e
    finally:
        _shutil.rmtree(_gds, ignore_errors=True)
    check("install-gamedig.sh, driven: the failed-first-install sequence ran to its end",
          _gds_err is None, "stopped at: %r" % (_gds_err,))

# ── NodeSource: its repository, with the signing key pinned — never its setup script run as root ──
# ensure_gamedig (now ensure_nodejs) downloaded https://deb.nodesource.com/setup_lts.x and ran it as root with nothing
# checked, so whoever could serve that URL ran code as root on every host installing Node.
# nodesource_setup fetches only the signing key, and trusts it only if the file holds exactly ONE
# primary key with the pinned fingerprint. Driven in bash with curl, dpkg and apt-get as shell
# functions and the three destinations in a temp dir, against throwaway keys made here.
import shlex as _shlex_ns
import shutil as _shutil_ns
import subprocess as _sp_ns
_shlex_q = _shlex_ns.quote


def _ns_fn(name):
    """The function's text, or "" when install.sh has no such function (the checks below then fail
    by name rather than crashing the part)."""
    _i = _ntc_sh.find("\n%s() {" % name)
    return "" if _i < 0 else _ntc_sh[_i:_ntc_sh.index("\n}\n", _i) + 3]


_ns_code_lines = [_l for _l in _ntc_sh.splitlines() if not _l.lstrip().startswith("#")]
# nodesource_setup's apt-get goes through _r30a_apt_ni, with the settings it uses.
_ns_apt_ni = "".join(_l + "\n" for _l in _ns_code_lines if _l.startswith("APT_NI_ENV=(")) \
    + _ns_fn("_r30a_apt_ni")
_ns_code = "\n".join(_ns_code_lines)
check("install.sh: no downloaded script is run — NodeSource's setup script is gone",
      "setup_lts.x" not in _ns_code and not _re_ntc.search(r'bash "\$\{?ns\}?"', _ns_code)
      and not _re_ntc.search(r"\bcurl\b[^\n]*\|\s*(sudo\s+)?(ba)?sh\b", _ns_code))
check("install.sh: ensure_nodejs configures NodeSource through the pinned-key setup",
      any(_re_ntc.fullmatch(r'\s*if nodesource_setup "\$\{S\}"; then', _l)
          for _l in _ntc_fn.splitlines()))
# The key fetch follows redirects (-L). Without --proto =https a redirect could send it to plain
# http, so the file the fingerprint check reads could come from anyone on the path. The pin
# still refuses a wrong key, but only https is an answer at all. Driven: curl is a shell function
# that records its argv one word per line, so the check sees the flag after bash's quote removal.
# The fetch then fails, so nothing is trusted and gpg is never reached.
_ns_argv_dir = _tempfile.mkdtemp(prefix="panel-nodesource-argv-")
try:
    _ns_argv_log = os.path.join(_ns_argv_dir, "argv")
    _ns_argv_p = _sp_ns.run(["bash", "-c", "\n".join([
        "\n".join(_l for _l in _ns_code_lines if _l.startswith("NODESOURCE_")),
        _ns_fn("nodesource_key_ok"), _ns_fn("nodesource_setup"), _ns_apt_ni,
        "dpkg() { echo amd64; }", "apt-get() { :; }",
        "curl() { printf '%%s\\n' \"$@\" > %s; return 22; }" % _shlex_q(_ns_argv_log),
        "nodesource_setup ''; echo \"RC=$?\""])], capture_output=True, text=True, timeout=60)
    try:
        with open(_ns_argv_log, encoding="utf-8") as _fh:
            _ns_argv = _fh.read().splitlines()
    except OSError:
        _ns_argv = []
    _ns_url = _re_ntc.search(r'^NODESOURCE_KEY_URL="([^"]+)"$', _ntc_sh, _re_ntc.M)
    check("install.sh: the NodeSource key fetch refuses anything but https, redirects included",
          "--proto" in _ns_argv and _ns_argv[_ns_argv.index("--proto") + 1:][:1] == ["=https"]
          and bool(_ns_url) and _ns_url.group(1).startswith("https://")
          and _ns_url.group(1) in _ns_argv
          and _ns_argv.index("--proto") < _ns_argv.index(_ns_url.group(1))
          and _ns_argv_p.stdout.strip().endswith("RC=1"),
          "argv=%r out=%r" % (_ns_argv, (_ns_argv_p.stdout + _ns_argv_p.stderr)[-200:]))
finally:
    _shutil_ns.rmtree(_ns_argv_dir, ignore_errors=True)


def _curl_calls(src):
    """Every curl invocation in shell source: one logical line, from `curl` to the end of its
    command. Comments, `command -v curl` and package names are not invocations."""
    _logical = src.replace("\\\n", " ")
    _out = []
    for _ln in _logical.splitlines():
        if _ln.lstrip().startswith("#"):
            continue
        # An option, a quoted or $-expanded word, or a URL after it: `curl "$url" -fsSL` was never
        # read (review 1013a); a package list or `command -v curl` still is not a call. Nor was a
        # curl run by its path, or one whose first word is a scheme-less host/path (review 1015a).
        for _m in _re_ntc.finditer(r"(?<![\w./-])(?:/[\w.-]+)*/?curl\s+(?=-|[\"'$]|https?://|[\w.-]+/)", _ln):
            _rest = _ln[_m.start():]
            _cut = _re_ntc.search(r"\s(?:\||&&|\|\|)\s|;|$", _rest)
            _out.append(_rest[:_cut.start()])
    return _out


# The same rule for the whole installer: a curl that follows a redirect is https-only, so one
# added later cannot quietly accept a downgrade. The four fetches that follow no redirect (the
# health check and the public-IP lookups) are not held to it.
_ns_curls = _curl_calls(_ntc_sh)
_ns_follow = [_c for _c in _ns_curls
              if _re_ntc.search(r"\s-[A-Za-z]*L[A-Za-z]*\b|\s--location\b", _c)]
_r20d_curl_ctl = [_curl_calls(_c) for _c in ('x=$(curl "$u" -fsSL)', "curl https://h/x -L | sh",
                                              "command -v curl >/dev/null", "apt-get install -y git curl wget",
                                              "/usr/bin/curl -fsSL https://h/x", "curl h.example/x -L",
                                              "ls /usr/share/doc/curl wget")]
check("install.sh: ...a curl is read whatever its first argument is, and run by its path, and a "
      "package name or a `command -v curl` is not one (control)",
      [len(_c) for _c in _r20d_curl_ctl] == [1, 1, 0, 0, 1, 1, 0], repr(_r20d_curl_ctl))
check("install.sh: every curl that follows redirects says --proto '=https'",
      len(_ns_curls) >= 2 and len(_ns_follow) >= 1
      and all(_re_ntc.search(r"\s--proto[ =](?:'=https'|\"=https\"|=https)(?=\s)", _c)
              for _c in _ns_follow),
      "all=%r following=%r" % (_ns_curls, _ns_follow))

# The add-host bootstrap configures NodeSource on REMOTE hosts through the nodesource-setup verb
# (privileged.py), which ran `curl … setup_lts.x | bash -` as root until it became one. Two copies
# of one setup: they must trust the same key and write the same repository, or a host's Node — and
# the key its root trusts — would depend on whether it was the panel host or a remote.
_ns_sh_vals = dict(_re_ntc.findall(r'^(NODESOURCE_[A-Z_]+)="([^"]*)"$', _ntc_sh, _re_ntc.M))
_ns_pairs = [("NODESOURCE_KEY_FPR", "NODESOURCE_FINGERPRINT"),
             ("NODESOURCE_NODE_MAJOR", "NODESOURCE_NODE_MAJOR"),
             ("NODESOURCE_KEY_URL", "NODESOURCE_KEY_URL"),
             ("NODESOURCE_KEYRING", "NODESOURCE_KEYRING"),
             ("NODESOURCE_SOURCES", "NODESOURCE_SOURCES"),
             ("NODESOURCE_PREFS", "NODESOURCE_PREFS")]
_ns_diff = [(_sh, _ns_sh_vals.get(_sh), getattr(_priv, _py, None)) for _sh, _py in _ns_pairs
            if _ns_sh_vals.get(_sh) is None or _ns_sh_vals.get(_sh) != getattr(_priv, _py, None)]
check("nodesource: the remote bootstrap's key, major and paths are install.sh's",
      len(_ns_sh_vals) >= len(_ns_pairs) and not _ns_diff, repr(_ns_diff))
# The helper REFUSES it: the verb is for remotes (the bootstrap refuses the panel host), install.sh
# does the panel host, and implementing it here would give the root helper a network fetch and
# writes into apt's trust store, reachable by the panel user, for no caller.
import contextlib as _ns_ctx
import io as _ns_io
_ns_err = _ns_io.StringIO()
with _ns_ctx.redirect_stderr(_ns_err):
    _ns_hrc = _helper.main(["panel-helper", "nodesource-setup"])
check("nodesource: the helper refuses nodesource-setup on the panel host, and says why",
      _ns_hrc == 2 and "install.sh" in _ns_err.getvalue()
      and _helper.ACTIONS.get("nodesource-setup") is _helper.do_nodesource_setup,
      "rc=%r %r" % (_ns_hrc, _ns_err.getvalue()[-200:]))
_ns_rcmd = _priv.remote_command("nodesource-setup", [])
check("nodesource: the remote rendering fetches only the key — no setup script, nothing piped to a shell",
      "setup_lts" not in _ns_rcmd and "deb.nodesource.com/setup" not in _ns_rcmd
      and not _re_ntc.search(r"\|\s*(sudo\s+)?(ba)?sh\b", _ns_rcmd)
      and _shlex_q(_priv.NODESOURCE_KEY_URL) in _ns_rcmd, _ns_rcmd[:300])
# The remote rendering's key fetch is https-only too. It has two shells to get through: bash, and
# first the SSH login shell whenever the host runs commands without `sudo bash -c` (sudo off, a root
# login), which can be zsh, where an unquoted =https is an =command lookup that fails before curl
# runs. Driven like install.sh's check above: curl is a shell function that writes its argv one
# word per line and fails, so the setup stops there having trusted nothing.


def _nsr_argv(shell):
    _d = _tempfile.mkdtemp(prefix="panel-nodesource-rargv-")
    try:
        _log = os.path.join(_d, "argv")
        _p = _sp_ns.run([shell, "-c", "\n".join([  # nosec B603 - bash or zsh, running our own render
            "dpkg() { echo amd64; }", "gpg() { :; }", "apt-get() { :; }",
            "curl() { printf '%%s\\n' \"$@\" > %s; return 22; }" % _shlex_q(_log),
            _priv.remote_command("nodesource-setup", [])])], capture_output=True, text=True, timeout=60)
        try:
            with open(_log, encoding="utf-8") as _fh:
                return _fh.read().splitlines(), _p
        except OSError:
            return [], _p
    finally:
        _shutil_ns.rmtree(_d, ignore_errors=True)


def _nsr_https_only(argv, proc):
    _url = _priv.NODESOURCE_KEY_URL
    return ("--proto" in argv and argv[argv.index("--proto") + 1:][:1] == ["=https"]
            and _url.startswith("https://") and _url in argv
            and argv.index("--proto") < argv.index(_url)
            and proc.returncode != 0 and "Could not download" in proc.stdout)


_nsr_av, _nsr_p = _nsr_argv("bash")
check("nodesource (remote): the key fetch refuses anything but https, redirects included",
      _nsr_https_only(_nsr_av, _nsr_p),
      "argv=%r out=%r" % (_nsr_av, (_nsr_p.stdout + _nsr_p.stderr)[-200:]))
# Quoted in the text itself, so no shell sees a bare =https. This one needs no zsh, so it runs on
# CI's runners too, which do not ship it; the drive below is the proof on a machine that has it.
check("nodesource (remote): ...with the =https quoted, for a login shell that is zsh",
      bool(_re_ntc.search(r"""\scurl\s+--proto\s+(?:"=https"|'=https')\s""", " " + _ns_rcmd)),
      _ns_rcmd[:200])
if not _shutil_ns.which("zsh"):
    skip("nodesource (remote): ...and the flag survives a zsh login shell", "no zsh on this machine")
else:
    _nsr_av, _nsr_p = _nsr_argv("zsh")
    check("nodesource (remote): ...and the flag survives a zsh login shell",
          _nsr_https_only(_nsr_av, _nsr_p),
          "argv=%r out=%r" % (_nsr_av, (_nsr_p.stdout + _nsr_p.stderr)[-200:]))
if not _shutil_ns.which("gpg"):
    skip("install.sh: NodeSource key pinning, driven", "no gpg on this machine")
else:
    _ns_dir = _tempfile.mkdtemp(prefix="panel-nodesource-")
    try:
        _ns_gh = os.path.join(_ns_dir, "gnupg")
        os.mkdir(_ns_gh, 0o700)

        def _ns_gpg(*a):
            return _sp_ns.run(["gpg", "--batch", "--homedir", _ns_gh] + list(a),
                              capture_output=True, text=True, timeout=60)

        for _uid in ("ns-a <a@example.invalid>", "ns-b <b@example.invalid>"):
            _ns_gpg("--pinentry-mode", "loopback", "--passphrase", "", "--quick-gen-key", _uid,
                    "ed25519", "sign", "never")
        _ns_fprs, _ns_after_pub = [], False
        for _l in _ns_gpg("--with-colons", "--list-keys").stdout.splitlines():
            if _l.startswith("pub:"):
                _ns_after_pub = True
            elif _l.startswith("fpr:") and _ns_after_pub:
                _ns_fprs.append(_l.split(":")[9])
                _ns_after_pub = False
        _ns_keys = {}
        for _nm, _which in (("a", _ns_fprs[:1]), ("ab", _ns_fprs[:2])):
            _ns_keys[_nm] = os.path.join(_ns_dir, _nm + ".asc")
            with open(_ns_keys[_nm], "w") as _fh:
                _fh.write(_ns_gpg("--armor", "--export", *_which).stdout)
        _ns_keys["empty"] = os.path.join(_ns_dir, "empty.asc")
        open(_ns_keys["empty"], "w").close()
        _ns_globals = "\n".join(_l for _l in _ns_code_lines if _l.startswith("NODESOURCE_"))

        def _ns_run(keyfile, fpr):
            _out = os.path.join(_ns_dir, "out")
            _shutil_ns.rmtree(_out, ignore_errors=True)
            os.makedirs(os.path.join(_out, "sources.list.d"))
            os.makedirs(os.path.join(_out, "preferences.d"))
            _q = _shlex_ns.quote
            _script = "\n".join([
                _ns_globals, _ns_fn("nodesource_key_ok"), _ns_fn("nodesource_setup"), _ns_apt_ni,
                "NODESOURCE_KEY_FPR=%s" % _q(fpr),
                "NODESOURCE_KEYRING=%s" % _q(os.path.join(_out, "keyrings", "nodesource.gpg")),
                "NODESOURCE_SOURCES=%s" % _q(os.path.join(_out, "sources.list.d", "nodesource.sources")),
                "NODESOURCE_PREFS=%s" % _q(os.path.join(_out, "preferences.d", "nodejs")),
                "dpkg() { echo amd64; }",
                'curl() { cp %s "${@: -1}"; }' % _q(keyfile),
                'apt-get() { echo "$*" >> %s; }' % _q(os.path.join(_out, "apt.log")),
                "nodesource_setup ''; echo \"RC=$?\"",
            ])
            _p = _sp_ns.run(["bash", "-c", _script], capture_output=True, text=True, timeout=120)

            def _rd(*parts):
                try:
                    with open(os.path.join(_out, *parts), "rb") as _f:
                        return _f.read()
                except OSError:
                    return None
            return (_p.stdout.strip().endswith("RC=0"), _rd("keyrings", "nodesource.gpg"),
                    _rd("sources.list.d", "nodesource.sources"), _rd("preferences.d", "nodejs"),
                    _rd("apt.log"), _p.stdout[-300:] + _p.stderr[-300:])

        _ok, _kr, _src, _pref, _apt, _dbg = _ns_run(_ns_keys["a"], _ns_fprs[0])
        check("nodesource: the pinned key is trusted, the source written, apt updated (positive control)",
              _ok and bool(_kr) and _apt is not None and b"update" in _apt
              and _src is not None and b"URIs: https://deb.nodesource.com/node_" in _src
              and b"Architectures: amd64\n" in _src
              and ("Signed-By: %s" % os.path.join(_ns_dir, "out", "keyrings", "nodesource.gpg")).encode() in _src
              and _pref == b"Package: nodejs\nPin: origin deb.nodesource.com\nPin-Priority: 600\n",
              _dbg)
        for _nm, _keyf, _fpr in (("a key that is not the pinned one", _ns_keys["a"], _ns_fprs[1]),
                                 ("the pinned key plus a second key", _ns_keys["ab"], _ns_fprs[0]),
                                 ("an empty download", _ns_keys["empty"], _ns_fprs[0])):
            _ok, _kr, _src, _pref, _apt, _dbg = _ns_run(_keyf, _fpr)
            check("nodesource: %s is refused, and nothing is trusted or written" % _nm,
                  not _ok and _kr is None and _src is None and _pref is None and _apt is None, _dbg)

        # ── the REMOTE rendering, driven the same way ──
        # privileged.py's nodesource-setup, as the bootstrap sends it over SSH, run in bash with
        # the same shims and the same throwaway keys. Its destinations are module constants read
        # at call time, so they are pointed into a temp dir for the render and put back after.
        _NSR_NAMES = ("NODESOURCE_FINGERPRINT", "NODESOURCE_KEYRING", "NODESOURCE_SOURCES",
                      "NODESOURCE_PREFS")

        def _nsr_run(keyfile, fpr, arch="amd64", extra=""):
            _out = os.path.join(_ns_dir, "rout")
            _shutil_ns.rmtree(_out, ignore_errors=True)
            os.makedirs(os.path.join(_out, "sources.list.d"))
            os.makedirs(os.path.join(_out, "preferences.d"))
            # The one-line source an older NodeSource setup script wrote: it names the same repo,
            # so a setup that succeeds removes it (and one that fails must leave it alone).
            _old_list = os.path.join(_out, "sources.list.d", "nodesource.list")
            with open(_old_list, "w") as _fh:
                _fh.write("deb https://deb.nodesource.com/node_20.x nodistro main\n")
            _saved = {_n: getattr(_priv, _n) for _n in _NSR_NAMES}
            try:
                _priv.NODESOURCE_FINGERPRINT = fpr
                _priv.NODESOURCE_KEYRING = os.path.join(_out, "keyrings", "nodesource.gpg")
                _priv.NODESOURCE_SOURCES = os.path.join(_out, "sources.list.d", "nodesource.sources")
                _priv.NODESOURCE_PREFS = os.path.join(_out, "preferences.d", "nodejs")
                _cmd = _priv.remote_command("nodesource-setup", [])
            finally:
                for _n, _v in _saved.items():
                    setattr(_priv, _n, _v)
            _q = _shlex_ns.quote
            _script = "\n".join([
                "dpkg() { echo %s; }" % arch,
                extra,
                'curl() { echo "$*" >> %s; cp %s "${@: -1}"; }'
                % (_q(os.path.join(_out, "curl.log")), _q(keyfile)),
                'apt-get() { echo "$*" >> %s; }' % _q(os.path.join(_out, "apt.log")),
                _cmd,
            ])
            _p = _sp_ns.run(["bash", "-c", _script], capture_output=True, text=True, timeout=120)

            def _rd(*parts):
                try:
                    with open(os.path.join(_out, *parts), "rb") as _f:
                        return _f.read()
                except OSError:
                    return None
            return {"rc": _p.returncode, "keyring": _rd("keyrings", "nodesource.gpg"),
                    "src": _rd("sources.list.d", "nodesource.sources"),
                    "pref": _rd("preferences.d", "nodejs"), "apt": _rd("apt.log"),
                    "curl": _rd("curl.log"), "old_list": os.path.exists(_old_list),
                    "out": _out, "stdout": _p.stdout,
                    "dbg": _p.stdout[-300:] + _p.stderr[-300:]}

        # install.sh's output for the same key, to compare against byte for byte.
        _ok, _kr_sh, _src_sh, _pref_sh, _apt_sh, _dbg = _ns_run(_ns_keys["a"], _ns_fprs[0])
        _r = _nsr_run(_ns_keys["a"], _ns_fprs[0])
        _sh_out = os.path.join(_ns_dir, "out")
        check("nodesource (remote): the pinned key is trusted, the source written, apt updated",
              _r["rc"] == 0 and bool(_r["keyring"]) and _r["apt"] is not None
              and b"update" in _r["apt"] and _r["src"] is not None and _r["pref"] is not None
              and _r["curl"] is not None and _priv.NODESOURCE_KEY_URL.encode() in _r["curl"]
              and not _r["old_list"], repr(_r)[:600])
        check("nodesource (remote): ...writing exactly what install.sh writes on the panel host",
              _ok and _r["keyring"] == _kr_sh and _r["pref"] == _pref_sh
              and _src_sh is not None and _r["src"] is not None
              and _r["src"] == _src_sh.replace(_sh_out.encode(), _r["out"].encode())
              and b"Architectures: amd64\n" in _r["src"]
              and ("URIs: https://deb.nodesource.com/node_%s.x\n"
                   % _priv.NODESOURCE_NODE_MAJOR).encode() in _r["src"],
              "remote=%r install.sh=%r" % (_r["src"], _src_sh))
        for _nm, _keyf, _fpr in (("a key that is not the pinned one", _ns_keys["a"], _ns_fprs[1]),
                                 ("the pinned key plus a second key", _ns_keys["ab"], _ns_fprs[0]),
                                 ("an empty download", _ns_keys["empty"], _ns_fprs[0])):
            _r = _nsr_run(_keyf, _fpr)
            check("nodesource (remote): %s is refused, and nothing is trusted or written" % _nm,
                  _r["rc"] != 0 and _r["keyring"] is None and _r["src"] is None
                  and _r["pref"] is None and _r["apt"] is None and _r["old_list"],
                  repr(_r)[:600])
        _r = _nsr_run(_ns_keys["a"], _ns_fprs[0], arch="i386")
        check("nodesource (remote): an architecture NodeSource does not build for fetches nothing",
              _r["rc"] != 0 and _r["curl"] is None and _r["src"] is None and _r["apt"] is None,
              repr(_r)[:400])
        # A host with no gpg, where installing gnupg also failed: without gpg EVERY key fails the
        # check, so the failure must name gpg rather than claim the key was not the pinned one.
        _r = _nsr_run(_ns_keys["a"], _ns_fprs[0], extra=(
            'command() { if [ "$1" = -v ] && [ "$2" = gpg ]; then return 1; fi; builtin command "$@"; }'))
        check("nodesource (remote): no gpg (and none installable) is reported as that, trusting nothing",
              _r["rc"] != 0 and "gpg is missing" in _r["stdout"]
              and "not the pinned key" not in _r["stdout"] and _r["curl"] is None
              and _r["keyring"] is None and _r["src"] is None
              and _r["apt"] is not None and b"install -y gnupg" in _r["apt"], repr(_r)[:500])
    finally:
        _shutil_ns.rmtree(_ns_dir, ignore_errors=True)
check("helper: every write destination has a content rule (a new one cannot inherit 'anything')",
      set(_helper.WRITE_TARGETS) == set(_helper.WRITE_CONTENT),
      "targets without a rule: %s" % sorted(set(_helper.WRITE_TARGETS) - set(_helper.WRITE_CONTENT)))

# ── The download verbs' own halves, exercised directly ────────────────────────────────────────
# _as_game_user forks and drops credentials, which needs root and so cannot run here. The two
# halves that CAN be checked without it are the ones that decide what gets opened: the lexical
# containment check, and the two emitters.
_dl_root = _tempfile.mkdtemp()
try:
    _fake_home = os.path.join(_dl_root, "home", "codserver")
    os.makedirs(os.path.join(_fake_home, "addons", "sub"))
    open(os.path.join(_fake_home, "server.cfg"), "w").write("hostname x\n")
    open(os.path.join(_fake_home, "addons", "a.vpk"), "wb").write(b"\x00\x01binary")
    open(os.path.join(_fake_home, "addons", "sub", "b.txt"), "w").write("deep\n")
    os.symlink("/etc/passwd", os.path.join(_fake_home, "addons", "escape"))

    _pw = NS(pw_dir=_fake_home, pw_uid=os.getuid(), pw_gid=os.getgid())
    _orig_pwd = _helper.pwd
    try:
        _helper.pwd = _R20dOver(_orig_pwd, getpwnam=lambda u: _pw if u == "codserver" else _orig_pwd.getpwnam(u))
        eq("helper: a relative path resolves under the game user's home",
           _helper._game_home_path("codserver", "addons/a.vpk")[1],
           os.path.join(_fake_home, "addons", "a.vpk"))
        # The home directory comes from the PASSWD ENTRY, so these are refused by the join itself
        # and not by string-matching what the caller sent.
        for _esc in ("../../etc/passwd", "addons/../../../etc/shadow"):
            check("helper: %r does not resolve into the home dir" % _esc,
                  _helper._game_home_path("codserver", _esc) == (None, None))
        check("helper: an unknown user resolves to nothing",
              _helper._game_home_path("nosuchuser-zz", "server.cfg") == (None, None))

        _buf = _io.BytesIO()
        _helper._emit_file(os.path.join(_fake_home, "addons", "a.vpk"), _buf)
        eq("helper: _emit_file copies bytes verbatim, binary included",
           _buf.getvalue(), b"\x00\x01binary")
        check("helper: _emit_file refuses a directory rather than emitting something odd",
              _ufw_raises(lambda: _helper._emit_file(_fake_home, _io.BytesIO())))

        _tarbuf = _io.BytesIO()
        _helper._emit_dir_tar(os.path.join(_fake_home, "addons"), _tarbuf)
        _tarbuf.seek(0)
        with _tarfile.open(fileobj=_tarbuf, mode="r|gz") as _tf:
            _members = {m.name: m for m in _tf}
        check("helper: the archive is not empty, so the layout claim examines members",
              len(_members) >= 1, "no tar members — the next check would pass vacuously")
        check("helper: the archive has ONE root named after the folder, not the whole host path",
              _members and all(n == "addons" or n.startswith("addons/") for n in _members),
              str(sorted(_members)))
        eq("helper: nested files keep their relative layout",
           sorted(n for n in _members if n.endswith((".vpk", ".txt"))),
           ["addons/a.vpk", "addons/sub/b.txt"])
        # A symlink is STORED as a symlink. If it were followed, an archive of any folder would be
        # a way to read files the walk never entered — /etc/passwd here.
        _link = _members.get("addons/escape")
        check("helper: a symlink is stored as a link, never followed into its target",
              _link is not None and _link.issym() and _link.size == 0, str(_link))
        check("helper: _emit_dir_tar refuses a plain file",
              _ufw_raises(lambda: _helper._emit_dir_tar(
                  os.path.join(_fake_home, "server.cfg"), _io.BytesIO())))
    finally:
        _helper.pwd = _orig_pwd
finally:
    _shutil.rmtree(_dl_root, ignore_errors=True)

# The helper can only ever run tools it names. bash is the whole point: if it resolved, the boundary
# would be decorative.
# Judged on whichever of the helper's own candidates this machine has, and SKIPPED, not passed, when
# it has none (review 1012c: it read only /usr/sbin/ufw and passed as the literal True without it).
# A raise is a failure BY NAME, not a traceback that ends the part (review 1012d).
def _r19d_resolve(name):
    try:
        return _helper.resolve(name)
    except FileNotFoundError as _e:
        return "raised %r" % (_e,)


if any(os.path.isfile(_c) and os.access(_c, os.X_OK) for _c in _helper.TOOLS["ufw"]):
    check("helper: resolves ufw", _r19d_resolve("ufw") in _helper.TOOLS["ufw"], _r19d_resolve("ufw"))
else:
    skip("helper: resolves ufw", "no ufw at any of %s on this machine" % (_helper.TOOLS["ufw"],))
# ...and resolve() itself, on planted candidates any machine has: the first that is an executable
# file wins, a missing or non-executable one is passed over, and a name outside TOOLS never resolves.
_r18d_rs_dir = _tempfile.mkdtemp(prefix="helper-resolve-")
_r18d_rs_was = _helper.TOOLS.get("ufw")
try:
    for _r18d_rs_n, _r18d_rs_mode in (("noexec", 0o600), ("exec", 0o700)):
        with open(os.path.join(_r18d_rs_dir, _r18d_rs_n), "w", encoding="utf-8") as _r18d_rs_fh:
            _r18d_rs_fh.write("#!/bin/sh\n")
        # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- 0o700: an owner-only stand-in in a private temp dir
        os.chmod(os.path.join(_r18d_rs_dir, _r18d_rs_n), _r18d_rs_mode)  # nosec B103 - a stand-in in a private temp dir
    _helper.TOOLS["ufw"] = tuple(os.path.join(_r18d_rs_dir, _n) for _n in ("missing", "noexec", "exec"))
    _r18d_rs_got = _r19d_resolve("ufw")
    try:
        _helper.resolve("bash")
        _r18d_rs_bash = "resolved"
    except FileNotFoundError:
        _r18d_rs_bash = "refused"
finally:
    _helper.TOOLS["ufw"] = _r18d_rs_was
    _shutil.rmtree(_r18d_rs_dir, ignore_errors=True)
check("helper: resolve() takes the first executable candidate and never a name outside TOOLS",
      _r18d_rs_got == os.path.join(_r18d_rs_dir, "exec") and _r18d_rs_bash == "refused",
      repr((_r18d_rs_got, _r18d_rs_bash)))
check("helper: knows exactly the tools its verbs need, and no more",
      sorted(_helper.TOOLS) == ["add-apt-repository", "apt-get", "bash_installer", "busctl",
                                "crontab",
                                "curl", "debconf-set-selections", "df", "dpkg", "dpkg-query",
                                "fail2ban-client", "fallocate", "fuser", "groupadd", "ionice", "ip",
                                "journalctl", "loginctl", "mariadb", "mariadb-dump", "mkswap", "mysql",
                                "mysqldump", "nft", "openssl",
                                "passwd", "pgrep", "pkill", "podman", "pro", "reboot", "renice", "rm", "setquota",
                                "sh_installer", "ss", "sshd", "sudo_list", "swapoff", "swapon", "sysctl",
                                "systemctl", "systemd-run",
                                "tail", "tailscale", "timedatectl", "ufw", "useradd", "userdel",
                                "usermod"],
      sorted(_helper.TOOLS))
# sudo_list exists for ONE read: `sudo -l -U <account>` when the policy has LDAP or SSSD sources.
# Plain `sudo` must stay unresolvable, and the one use must stay that argv.
_hsrc = open(_helper_path, encoding="utf-8").read()
check("helper: sudo resolves only as sudo_list, read in one place, for `sudo -l -U <account>`",
      "sudo" not in _helper.TOOLS and _hsrc.count('TOOLS["sudo_list"]') == 1
      and 'resolve("sudo_list")' not in _hsrc and 'resolve("sudo")' not in _hsrc
      and _hsrc.count("[binary, \"-l\", \"-U\", user]") == 1
      and _helper.TOOLS["sudo_list"] == ("/usr/bin/sudo.ws", "/usr/bin/sudo"),
      "TOOLS reads: %d" % _hsrc.count('TOOLS["sudo_list"]'))
# bash_installer exists so the self-update can run ONE fixed root-owned file. The general shell
# must stay unresolvable under its own name, or any future verb could build ["bash", "-c", ...].
check("helper: bash_installer points at a real shell, and only INSTALLER_PATH uses it",
      _helper.TOOLS["bash_installer"] == ("/bin/bash", "/usr/bin/bash"))
for _prog in ("bash", "sh", "python3", "env"):
    check("helper: refuses to resolve %s" % _prog, _ufw_raises_fnf(_helper.resolve, _prog))

# Validators. Each of these reached a root shell as text before; now they are rejected outright.
_BAD = {
    "ufw-delete-deny-ip": ["1.2.3.4; rm -rf /", "$(id)", "any", "", "1.2.3.4 -x", "0"],
    "ufw-limit-port": ["22; reboot", "0", "65536", "22/sctp", "-1", "$(id)"],
    "ufw-allow-iface": ["eth0; id", "../../etc", "a" * 16, "$(id)"],
    "ufw-delete-allow-app": ["OpenSSH; id", "Nginx", "openssh"],
    "ufw-default": ["allow; id", "drop"],
    "ufw-delete-num": ["0", "1; id", "-1", "abc"],
    "ufw-delete-num-if": ["0", "1; id", "-1", "abc", "10000"],
    # The unit list is exhaustive on purpose: the panel may restart these six services and nothing
    # else, so a real service name it was never meant to touch is refused like an injection is.
    "service-restart": ["nginx", "docker", "ssh; id", "ssh.service", ""],
    # The delay is the ONLY caller input to a verb that restarts the panel itself.
    "panel-restart": ["0", "301", "-1", "2; reboot", "", "abc", "1e3"],
    # The port the helper's Serve may publish: one the panel itself may listen on, nothing below 1024.
    "panel-port-record": ["80", "1023", "0", "65536", "5055; id", "", "-1", "5055 "],
    # The certbot name becomes a path component under /etc/letsencrypt/live as root.
    "tls-le-copy": ["..", "a/b", "-x", "", "x; id", ".example.com", "a..b", "a" * 254, "../../etc"],
    # These two are exported into a ROOT-run installer's environment.
    "panel-self-update": ["--upload-pack=x", "main; id", "a/../b", "HEAD~1", "'"],
    # The operator is a Linux user name; anything shaped like a flag or a shell fragment is out.
    "tailscale-release-operator": ["root; id", "--operator=x", "", "a" * 40, "has space"],
    # Tailscale SSH takes on/off and nothing else; a `set` flag smuggled in is refused.
    "tailscale-ssh": ["yes", "true", "--operator=x", "on; id", ""],
    "f2b-status-jail": ["sshd; id", "$(id)", "a" * 65, ""],
    # Package names reach `apt-get install` as separate argv entries, but a name is still the one
    # place an attacker-supplied string gets to be a whole argument — so it is charset-checked.
    "apt-install": ["curl; id", "$(id)", "--reinstall", "-o", "Curl", "pkg name", ""],
    "dpkg-add-arch": ["amd64", "i386; id", ""],
    "apt-add-repo": ["ppa:someone/ppa", "universe; id", "restricted"],
    # The log verbs take a SOURCE NAME, never a path or a unit — so a traversal is not rejected by
    # a filter, it is simply not expressible.
    "log-tail": ["/etc/shadow", "../../etc/shadow", "syslog", "auth; id", ""],
    "journal": ["nginx", "ssh; id", "linuxgsm-panel", ""],
    # user-remove-home runs `rm -rf` as root. These are the names that must never become a path.
    "user-remove-home": ["..", ".", "", "-rf", "/home/x", "root; rm -rf /", "a" * 33, "1abc"],
    "user-create": ["-o root", "a b", "$(id)", ""],
    # write-file takes a destination NAME. A path is not "escaped" here, it is not accepted.
    "write-file": ["/etc/shadow", "/etc/passwd", "../../etc/shadow", "fail2ban-jail-local; id", ""],
    "sysctl-reload": ["../../etc", "tailscale; id", ""],
    "f2b-set-sshd-ports": ["22; id", "0", "99999", "a,b", "", "1,2,3,4,5,6,7,8,9,10,11"],
    "set-timezone": ["../../etc/passwd", "UTC; id", "$(id)", "", "A" * 40],
    "disk-free": ["relative", "/home/../etc", "/home; id", "", "/home/$(id)"],
    "pro-attach": ["short", "tok en", "tok;id", ""],
    "renice-users": ["-99", "20", "abc", ""],
}
_leaked = []
for _v, _bads in _BAD.items():
    _nargs = len(_VERB_SAMPLES[_v])
    for _b in _bads:
        # Padded with the verb's own VALID sample, never "x": for log-tail, journal and
        # ufw-default the second argument refuses "x" itself, so every bad first value was
        # refused by the padding and their source-name and action validators went untested.
        _args = [_b] + list(_VERB_SAMPLES[_v][1:]) if _nargs else [_b]
        try:
            _priv.check_args(_v, _args[:_nargs] if _nargs else [])
            _leaked.append("%s <- %r" % (_v, _b))
        except _priv.VerbError:
            pass  # refused: the outcome wanted
check("privileged: injection and out-of-range arguments are refused, not quoted",
      not _leaked, "; ".join(_leaked[:3]))

# _BAD above only ever puts the bad value in argument ONE, which silently leaves later arguments
# untested: widening PRO_SERVICES to accept any string passed the whole suite, because
# pro-service's first argument is the action and its own _choice rejected the probe first. These
# are full argument vectors, so a validator in any position is actually exercised.
_BAD_VECTORS = [
    ("pro-service", ["enable", "nginx"]),
    ("pro-service", ["enable", "esm-infra; id"]),
    ("pro-service", ["enable", ""]),
    ("pro-service", ["restart", "esm-infra"]),
    # The download verbs' path is argument TWO, and it is the only caller-chosen path in the whole
    # table that is not built from an identifier — so every shape that could leave the game user's
    # home, or split a line for something reading the value later, is probed here.
    ("game-file-read", ["codserver", ""]),
    ("game-file-read", ["codserver", "/etc/passwd"]),
    ("game-file-read", ["codserver", "../../etc/passwd"]),
    ("game-file-read", ["codserver", "cfg/../../../etc/passwd"]),
    ("game-file-read", ["codserver", ".."]),
    ("game-file-read", ["codserver", "cfg/x\nX: 1"]),
    ("game-file-read", ["codserver", "cfg/x\x00.cfg"]),
    ("game-file-read", ["codserver", "a" * 1025]),
    ("game-dir-tar", ["codserver", ""]),
    ("game-dir-tar", ["codserver", "../.ssh"]),
    ("game-dir-tar", ["codserver", "/root"]),
    ("renice-users", ["-1", "root; id"]),
    ("renice-users", ["-1", "-oProxyCommand=x"]),
    ("renice-users", ["-1", "codserver", "bad;user"]),
    ("ufw-allow-port", ["27015", "comment; id"]),
    ("ufw-deny-ip", ["203.0.113.5", "tag$(id)"]),
    ("f2b-unban", ["sshd", "not-an-ip"]),
    ("ufw-allow-proto-port", ["tcp", "22", "a;b"]),
    ("ufw-default", ["allow", "sideways"]),
    # The expected rule text is argument two: data the host compares, never a command, and still
    # held to the characters ufw prints for the rules the panel makes, one space apart.
    ("ufw-delete-num-if", ["3", ""]),
    ("ufw-delete-num-if", ["3", "-oProxyCommand=x"]),
    ("ufw-delete-num-if", ["3", "22/tcp ALLOW IN Anywhere; id"]),
    ("ufw-delete-num-if", ["3", "22/tcp $(id)"]),
    ("ufw-delete-num-if", ["3", "22/tcp  ALLOW IN Anywhere"]),
    ("ufw-delete-num-if", ["3", " 22/tcp ALLOW IN Anywhere"]),
    ("ufw-delete-num-if", ["3", "22/tcp ALLOW IN Anywhere "]),
    ("ufw-delete-num-if", ["3", "22/tcp ALLOW\nIN Anywhere"]),
    ("ufw-delete-num-if", ["3", "a" * 201]),
    ("apt-install", ["curl", "--reinstall"]),
    ("write-file", ["/etc/shadow"]),
    # The backup NAME is argument two, so _BAD above never aims at it — it pads position two
    # with the verb's valid sample. These aim at the validator that actually guards the path
    # segment.
    ("game-backup-read", ["ubuntu", "../../etc/shadow"]),
    ("game-backup-read", ["ubuntu", "a/b.tar.gz"]),
    ("game-backup-read", ["ubuntu", "x.tar.gz; id"]),
    ("game-backup-read", ["ubuntu", "plain.txt"]),
    ("game-backup-read", ["ubuntu", ""]),
    ("panel-self-update", ["-", "main; id"]),
    ("panel-self-update", ["-", "--upload-pack=x"]),
    ("panel-self-update", ["-", "a/../b"]),
    ("panel-self-update", ["nothex", "-"]),
    # The content box: three of these verbs end in `rm -rf` as root, so the identifiers must be
    # refused in every position, not just the first.
    ("content-game-remove", ["gmodcontent", "../../etc", "cssserver"]),
    ("content-game-remove", ["gmodcontent", "cstrike", "../../etc"]),
    ("content-game-remove", ["..", "cstrike", "cssserver"]),
    ("content-game-remove", ["gmodcontent", "", "cssserver"]),
    ("content-game-present", ["gmodcontent", "a;b"]),
    ("content-grant-read", ["gmodcontent", "root; id", "gmodserver", "cstrike"]),
    ("content-grant-read", ["gmodcontent", "gmodcontent", "gmodserver", "../../etc"]),
    ("gmod-mount-read", ["../../etc"]),
    ("content-cron-remove", [".."]),
    ("content-scan", ["../../etc"]),
    ("content-scan", ["a;b"]),
    ("content-scan", [""]),
    ("f2b-log-lines", ["2026-09-02; id"]),
    ("f2b-log-lines", ["$(id)"]),
    ("f2b-log-lines", [""]),
    ("f2b-log-lines", ["/var/log/anything"]),
    # sshd-set-directive is the one verb where an argument constrains another: the panel may set
    # four directives, each only to values from its OWN set. "PermitRootLogin yes" is individually
    # well-formed and must still be refused.
    ("sshd-set-directive", ["Banner", "x"]),
    ("sshd-set-directive", ["PermitRootLogin", "yes"]),
    ("sshd-set-directive", ["ClientAliveInterval", "0"]),
    ("sshd-set-directive", ["PasswordAuthentication", "maybe"]),
    ("sshd-set-directive", ["ClientAliveInterval", "300; id"]),
    ("gamedig-install", ["gamedig"]),
    # tailscale: routes are PARSED as networks and tags must be `tag:name`, so a shell
    # metacharacter in either is refused rather than quoted.
    ("tailscale-up-key", ["tskey-abc123def45", "yes", "1.2.3.0/24; reboot", "-"]),
    ("tailscale-up-key", ["tskey-abc123def45", "yes", "-", "tag:x; rm -rf /"]),
    ("tailscale-up-key", ["tskey; touch /tmp/x", "yes", "-", "-"]),
    ("tailscale-up-key", ["tskey-abc123def45", "maybe", "-", "-"]),
    ("tailscale-up-key", ["short", "yes", "-", "-"]),
    ("tailscale-up-login", ["yes", "notacidr"]),
    ("tailscale-up-login", ["sure", "-"]),
]
_leaked2 = ["%s %r" % (v, a) for v, a in _BAD_VECTORS
            if not _ufw_raises_verb(lambda v=v, a=a: _priv.check_args(v, a))]
check("privileged: a bad argument is refused wherever it sits in the vector, not just first",
      not _leaked2, "; ".join(_leaked2[:3]))

# Arguments stay ARGUMENTS. The local transport never produces a string for a shell to parse, so a
# metacharacter is inert rather than escaped-and-hoped-for.
_argv = _priv.helper_argv("ufw-allow-port", ["27015", "cod server"])
check("privileged: local transport passes argv, with the comment as ONE element",
      "cod server" in _argv and not any(" -c" == x for x in _argv), repr(_argv))
check("privileged: local transport invokes the helper, never a shell",
      _argv[:3] == ["sudo", "-n", _priv.HELPER_PATH] and "bash" not in " ".join(_argv), repr(_argv))

# The remote transport must keep sending what it always sent — a host upgrading to this code should
# not see its firewall commands change shape.
_REMOTE_EXPECTED = {
    ("ufw-status", ("numbered",)): "ufw status numbered 2>&1",
    ("ufw-status", ("plain",)): "ufw status 2>&1",
    ("ufw-enable", ()): "ufw --force enable 2>&1",
    ("ufw-show-added", ()): "ufw show added 2>&1",
    ("ufw-default", ("deny", "incoming")): "ufw default deny incoming 2>&1",
    ("ufw-allow-port", ("27015", "Game")): "ufw allow 27015 comment Game 2>&1",
    ("ufw-allow-proto-port", ("tcp", "27015", "")): "ufw allow proto tcp to any port 27015 2>&1",
    ("ufw-limit-port", ("22/tcp",)): "ufw limit 22/tcp 2>&1",
    ("ufw-allow-iface", ("tailscale0",)): "ufw allow in on tailscale0 2>&1",
    ("ufw-delete-num", ("3",)): "yes | ufw delete 3 2>&1",
    ("ufw-deny-ip", ("203.0.113.5", "panel-autoblock")):
        "ufw prepend deny from 203.0.113.5 comment panel-autoblock 2>&1",
    ("f2b-status", ()): "fail2ban-client status 2>&1",
    ("f2b-status-jail", ("sshd",)): "fail2ban-client status sshd 2>&1",
    ("f2b-unban", ("sshd", "203.0.113.5")): "fail2ban-client set sshd unbanip 203.0.113.5 2>&1",
    ("f2b-reload", ()): "fail2ban-client reload 2>&1",
    ("service-restart", ("ssh",)): "systemctl restart ssh 2>&1",
    ("service-enable-now", ("fail2ban",)): "systemctl enable --now fail2ban 2>&1",
    ("service-disable-now", ("cups",)): "systemctl disable --now cups 2>&1",
    ("apt-update", ()): "apt-get update -qq -o APT::Update::Error-Mode=any 2>&1",
    ("apt-autoremove", ()): "apt-get autoremove -y 2>&1",
    ("apt-install", ("curl",)):
        "DEBIAN_FRONTEND=noninteractive apt-get install -y curl 2>&1",
    ("apt-install", ("python3", "libsdl2-2.0-0:i386")):
        "DEBIAN_FRONTEND=noninteractive apt-get install -y python3 libsdl2-2.0-0:i386 2>&1",
    # Under bash, after the keep-installed step (review 1022a; part119 runs it): `$po` straight after
    # apt-get, the verb's own argv after that.
    ("apt-full-upgrade", ()):
        "bash -c " + _shlex_ns.quote(
            _priv._R34A_KEEP_SH + _priv._R34J_KEEP_SKIPPED + "; [ -n \"$kept\" ] && echo \""
            + _priv._R34A_KEPT_SAID + ":${kept%,}\"; "
            "DEBIAN_FRONTEND=noninteractive apt-get $po full-upgrade -y "
            "-o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold; "
            "rc=$?; [ -n \"$kd\" ] && rm -rf \"$kd\"; exit $rc") + " 2>&1",
    ("dpkg-add-arch", ("i386",)): "dpkg --add-architecture i386 2>&1",
    ("apt-add-repo", ("universe",)): "add-apt-repository -y universe 2>&1",
    ("apt-upgrade-running", ()):
        "pgrep -f '[a]pt-get( (-[^s -][^ ]*|--[^ ]+|[^- ][^ ]*))* (upgrade|dist-upgrade|full-upgrade)( |$)"
        "|[p]anel-helper( [^ ]+)* os-update-run( |$)|[O]S update started' 2>&1",
    ("reboot", ()): "reboot 2>&1",
    ("journal", ("ssh", "400")): "journalctl -u ssh -u sshd --no-pager -n 400 2>&1",
    ("journal", ("fail2ban", "4000")): "journalctl -u fail2ban --no-pager -n 4000 2>&1",
    ("journal", ("panel", "400")): "journalctl -u linuxgsm-panel --no-pager -n 400 2>&1",
    ("log-tail", ("fail2ban", "4000")): "tail -n 4000 /var/log/fail2ban.log 2>&1",
    ("log-tail", ("auth", "200")): "tail -n 200 /var/log/auth.log 2>&1",
    ("os-update-log", ()): "tail -c 20000 /run/panel-os-update.log 2>&1",
    ("journal-cron", ()):
        "journalctl SYSLOG_IDENTIFIER=CRON _UID=0 --since '-14 days' -o short-unix --no-pager 2>&1",
    ("content-game-remove", ("gmodcontent", "cstrike", "cssserver")):
        "runuser -u gmodcontent -- rm -rf /home/gmodcontent/serverfiles/cstrike"
        " ; runuser -u gmodcontent -- rm -rf /home/gmodcontent/cssserver"
        " ; runuser -u gmodcontent -- rm -rf /home/gmodcontent/lgsm/config-lgsm/cssserver",
    ("content-game-remove", ("srcds", "hl2", "-")):
        "runuser -u srcds -- rm -rf /home/srcds/serverfiles/hl2",
    ("content-cron-remove", ("gmodcontent",)):
        "rm -f /etc/cron.d/lgsm-gmod-content-gmodcontent",
    # A failed read keeps its rc unless the file is absent (review 1016f: `|| true` was "no mounts"),
    # and ends within its bound (review 1017a: a FIFO there blocked it past the caller).
    ("gmod-mount-read", ("gmodserver",)):
        "runuser -u gmodserver -- timeout 8 cat /home/gmodserver/serverfiles/garrysmod/cfg/mount.cfg"
        " 2>/dev/null || { _r=$?; [ ! -e /home/gmodserver/serverfiles/garrysmod/cfg/mount.cfg ]"
        " && [ ! -L /home/gmodserver/serverfiles/garrysmod/cfg/mount.cfg ] || (exit $_r); }",
    ("crontab-list", ("codserver",)): "crontab -u codserver -l 2>&1",
    ("user-create", ("codserver",)): "useradd -m -s /bin/bash codserver 2>&1",
    ("user-lock-password", ("codserver",)): "passwd -l codserver 2>&1",
    ("user-delete-force", ("codserver",)): "userdel -r -f codserver 2>&1",
    ("user-kill-processes", ("codserver",)): "pkill -9 -u codserver 2>&1",
    ("user-remove-home", ("codserver",)): "rm -rf -- /home/codserver 2>&1",
}
_wrong = []
for (_v, _a), _want in _REMOTE_EXPECTED.items():
    _got = _priv.remote_command(_v, list(_a))
    if _got != _want:
        _wrong.append("%s: %r != %r" % (_v, _got, _want))
check("privileged: the remote transport renders the same commands the SSH path always sent",
      not _wrong, "; ".join(_wrong[:2]))

# ── ufw-deny-ip must PREPEND, never `insert 1` ────────────────────────────────────────────────
# ufw numbers IPv4 user rules before IPv6 ones and refuses an IPv6 rule at a position that is an
# IPv4 slot (ufw/frontend.py set_rule: "Invalid position '1'"), which position 1 is whenever ANY
# IPv4 rule exists — `allow OpenSSH` alone makes one. So every IPv6 block, auto or manual, failed on
# a firewalled host. `prepend` tops the rule's own family. Helper, panel, and the remote rendering,
# for an IPv6 address; the IPv4 row beside it is the control that the verb still renders at all.
_ud_h6 = _helper.VERBS["ufw-deny-ip"][1](_helper.validate("ufw-deny-ip", ["2001:db8::5", "panel-autoblock"]))
_ud_p6 = _priv.tool_argv("ufw-deny-ip", ["2001:db8::5", "panel-autoblock"])
_ud_r6 = _priv.remote_command("ufw-deny-ip", ["2001:db8::5", "panel-autoblock"])
check("privileged: ufw-deny-ip prepends an IPv6 block (insert 1 is refused for IPv6 while IPv4 rules exist)",
      _ud_h6[1:] == ["prepend", "deny", "from", "2001:db8::5", "comment", "panel-autoblock"]
      and _ud_p6 == _ud_h6 and _ud_r6.startswith("ufw prepend deny from 2001:db8::5 "),
      "helper=%r panel=%r remote=%r" % (_ud_h6, _ud_p6, _ud_r6))
check("privileged: ufw-deny-ip still renders an IPv4 block the same way (control)",
      _priv.tool_argv("ufw-deny-ip", ["203.0.113.5", ""])[1:] == ["prepend", "deny", "from", "203.0.113.5"],
      repr(_priv.tool_argv("ufw-deny-ip", ["203.0.113.5", ""])))

# ── the remote rendering of sshd-set-directive must mean what the HELPER's does ───────────────
# It was `sed -i 's/^#\?<Key>.*/<Key> <value>/'`. `sed -i` exits 0 when its pattern matches
# nothing and leaves the file untouched, so on a host whose sshd_config does not already carry the
# directive — a CIS-hardened image, a config-management-written file, a distro that keeps these
# keys only in sshd_config.d — the verb did nothing and reported success: the setup log recorded
# PermitRootLogin and PasswordAuthentication as locked down while root password login stayed
# whatever the host shipped with. The helper's do_sshd_set_directive appends in that case, so the
# two halves of one operation disagreed and only the remote half lied.
#
# Driven for real against files rather than matched as a string: a rendering test would pass for
# any command that merely CONTAINS an append, including one whose shell precedence never runs it.
_sd_dir = _tempfile.mkdtemp(prefix="sshd-directive-")
try:
    _sd_cmd = _priv.remote_command("sshd-set-directive", ["PasswordAuthentication", "no"])
    # ("case name", starting file, what must be in the file afterwards, what must NOT be)
    _sd_cases = [
        ("absent", "# nothing here\nPort 22\n", "PasswordAuthentication no\n", None),
        ("hash-space", "#   PasswordAuthentication yes\n", "PasswordAuthentication no\n",
         "yes"),
        ("already set", "PasswordAuthentication yes\n", "PasswordAuthentication no\n", "yes"),
        # No trailing newline: an append would otherwise be glued onto the last line and leave an
        # sshd_config that does not parse.
        ("no trailing newline", "Port 22", "\nPasswordAuthentication no\n", None),
        # \b, so a LONGER key that merely starts with this one is left alone.
        ("longer key nearby", "PasswordAuthenticationFoo yes\n",
         "PasswordAuthenticationFoo yes\n", None),
    ]
    _sd_bad = []
    for _name, _body, _want, _unwanted in _sd_cases:
        _f = os.path.join(_sd_dir, _name.replace(" ", "-"))
        with open(_f, "w", encoding="utf-8") as _fh:
            _fh.write(_body)
        _r = _r13d_run_redirected(_sd_cmd.replace(_priv.SSHD_CONFIG, _f),
                                  os.path.dirname(_priv.SSHD_CONFIG), _r14d_sshd_anchored(_sd_cmd))
        _after = open(_f, encoding="utf-8").read()
        if _r.returncode != 0 or _want not in _after or (_unwanted and _unwanted in _after):
            _sd_bad.append("%s: rc=%d -> %r" % (_name, _r.returncode, _after))
    check("privileged: the remote sshd-set-directive applies in every shape the helper handles",
          not _sd_bad, "; ".join(_sd_bad[:3]))
    # POSITIVE CONTROL for the whole block: the command really is the one under test, and it
    # really does edit the file it is pointed at (so the sweep above cannot pass on a no-op).
    check("privileged: ...and that command is the rendering the SSH path sends",
          "sshd_config" in _sd_cmd and "sed -i" in _sd_cmd and "printf" in _sd_cmd,
          _sd_cmd[:160])
finally:
    _shutil.rmtree(_sd_dir, ignore_errors=True)

# ── ...and it must write the panel's drop-in where sshd reads one, as the helper does ─────────────
# Editing sshd_config is a no-op on a stock Ubuntu cloud image: sshd_config Includes sshd_config.d
# FIRST, sshd keeps the first value it obtains, and 50-cloud-init.conf says PasswordAuthentication
# yes. The helper writes a 00- drop-in on the panel host; every REMOTE host still got only the
# sshd_config edit, so bootstrap's own sshd -T check found the hardening not in effect and password
# SSH stayed open. Driven for real, and compared BYTE FOR BYTE with the helper's own drop-in write
# from the same starting file — the two transports write one file, so they must agree on it.
import stat as _stat_dr
_dr_dir = _tempfile.mkdtemp(prefix="sshd-dropin-")
try:
    _dr_cfg = os.path.join(_dr_dir, "sshd_config")
    _dr_d = os.path.join(_dr_dir, "sshd_config.d")
    _dr_f = os.path.join(_dr_d, os.path.basename(_priv.SSHD_HARDENING_DROPIN))
    _dr_cmd = (_priv.remote_command("sshd-set-directive", ["PasswordAuthentication", "no"])
               .replace(_priv.SSHD_HARDENING_DROPIN, _dr_f)
               .replace(os.path.dirname(_priv.SSHD_HARDENING_DROPIN), _dr_d)
               .replace(_priv.SSHD_CONFIG, _dr_cfg))
    # What an earlier run left: one directive held, a line the drop-in must not keep, a stale value
    # for the one being set, and whitespace the helper normalises.
    _dr_prior = (_priv.SSHD_HARDENING_HEADER + "PermitRootLogin   no  \n"
                 + "Match all\nPasswordAuthentication yes\n")
    os.makedirs(_dr_d)
    with open(_dr_cfg, "w", encoding="utf-8") as _fh:
        _fh.write("Include /etc/ssh/sshd_config.d/*.conf\n#PasswordAuthentication yes\nPort 22\n")
    with open(_dr_f, "w", encoding="utf-8") as _fh:
        _fh.write(_dr_prior)
    _dr_r = _r13d_run_redirected(_dr_cmd, os.path.dirname(_priv.SSHD_CONFIG),
                                 _r14d_sshd_anchored(_priv.remote_command(
                                     "sshd-set-directive", ["PasswordAuthentication", "no"])))
    _dr_remote = open(_dr_f, encoding="utf-8").read()
    # The helper, on a module copy whose drop-in path is a second temp file with the same content.
    _spec_dr = _ilu.spec_from_loader("ph_dropin", _machinery.SourceFileLoader("ph_dropin", _helper_path))
    _hdr = _ilu.module_from_spec(_spec_dr)
    _spec_dr.loader.exec_module(_hdr)
    _hdr.SSHD_HARDENING_DROPIN = os.path.join(_dr_dir, "helper.d", "00-panel-hardening.conf")
    os.makedirs(os.path.dirname(_hdr.SSHD_HARDENING_DROPIN))
    with open(_hdr.SSHD_HARDENING_DROPIN, "w", encoding="utf-8") as _fh:
        _fh.write(_dr_prior)
    _hdr._write_sshd_hardening_dropin("PasswordAuthentication", "no")
    _dr_helper = open(_hdr.SSHD_HARDENING_DROPIN, encoding="utf-8").read()
    check("privileged: the remote sshd-set-directive writes the panel's drop-in, byte-identical "
          "to the helper's",
          _dr_r.returncode == 0 and _dr_remote == _dr_helper
          and "PasswordAuthentication no\n" in _dr_remote and "Match" not in _dr_remote
          and _stat_dr.S_IMODE(os.stat(_dr_f).st_mode) == 0o600,
          "rc=%d remote=%r helper=%r err=%r" % (_dr_r.returncode, _dr_remote, _dr_helper,
                                               _dr_r.stderr[:120]))
    check("privileged: ...and it keeps the directive an earlier run held (positive control)",
          "PermitRootLogin no\n" in _dr_remote, repr(_dr_remote))
    check("privileged: the remote and helper drop-in path and header are the same",
          (_priv.SSHD_HARDENING_DROPIN, _priv.SSHD_HARDENING_HEADER)
          == (_helper.SSHD_HARDENING_DROPIN, _helper.SSHD_HARDENING_HEADER))
    # A host whose sshd_config does NOT Include sshd_config.d gets no inert file that looks like
    # hardening — the helper's rule too.
    _dr_d2 = os.path.join(_dr_dir, "noinclude.d")
    _dr_cfg2 = os.path.join(_dr_dir, "sshd_config_noinclude")
    with open(_dr_cfg2, "w", encoding="utf-8") as _fh:
        _fh.write("#PasswordAuthentication yes\nPort 22\n")
    _dr_cmd2 = (_priv.remote_command("sshd-set-directive", ["PasswordAuthentication", "no"])
                .replace(_priv.SSHD_HARDENING_DROPIN, os.path.join(_dr_d2, "00-x.conf"))
                .replace(os.path.dirname(_priv.SSHD_HARDENING_DROPIN), _dr_d2)
                .replace(_priv.SSHD_CONFIG, _dr_cfg2))
    _dr_r2 = _r13d_run_redirected(_dr_cmd2, os.path.dirname(_priv.SSHD_CONFIG),
                                  _r14d_sshd_anchored(_priv.remote_command(
                                      "sshd-set-directive", ["PasswordAuthentication", "no"])))
    check("privileged: ...and a host with no Include gets no drop-in, only the sshd_config edit",
          _dr_r2.returncode == 0 and not os.path.exists(_dr_d2)
          and "PasswordAuthentication no" in open(_dr_cfg2, encoding="utf-8").read(),
          "rc=%d" % _dr_r2.returncode)
finally:
    _shutil.rmtree(_dr_dir, ignore_errors=True)

# A comment with a space must survive shell-quoting on the remote side.
check("privileged: remote rendering quotes a comment containing a space",
      _priv.remote_command("ufw-allow-port", ["27015", "cod server"])
      == "ufw allow 27015 comment 'cod server' 2>&1",
      _priv.remote_command("ufw-allow-port", ["27015", "cod server"]))

# End-to-end through the real script: unknown verbs and wrong arity are refused before anything runs.
_hp = _sp.run([sys.executable, _helper_path, "definitely-not-a-verb"],
              capture_output=True, text=True, timeout=60)
check("helper: an unknown verb exits 2 and runs nothing", _hp.returncode == 2, _hp.stderr.strip()[:80])
_hp = _sp.run([sys.executable, _helper_path, "ufw-status", "numbered", "extra"],
              capture_output=True, text=True, timeout=60)
check("helper: the wrong number of arguments exits 2", _hp.returncode == 2, _hp.stderr.strip()[:80])
_hp = _sp.run([sys.executable, _helper_path, "ufw-deny-ip", "1.2.3.4; id", "tag"],
              capture_output=True, text=True, timeout=60)
check("helper: a rejected argument exits 2", _hp.returncode == 2, _hp.stderr.strip()[:80])
check("helper: the rejected value is NOT echoed back (this runs as root, its stderr reaches the UI)",
      "1.2.3.4; id" not in _hp.stderr, _hp.stderr.strip()[:100])

# apt-install is the one variadic verb: a package LIST, each element validated, with a floor and a
# ceiling on how many. An unbounded list would be a way to make one command arbitrarily large.
check("privileged: apt-install accepts a list of packages",
      _priv.tool_argv("apt-install", ["a", "b-c", "d:i386"])[-3:] == ["a", "b-c", "d:i386"])
check("privileged: apt-install refuses an empty package list",
      _ufw_raises_verb(lambda: _priv.check_args("apt-install", [])))
check("privileged: apt-install refuses an absurdly long package list",
      _ufw_raises_verb(lambda: _priv.check_args("apt-install", ["pkg"] * 65)))
check("privileged: one bad name rejects the whole apt-install list",
      _ufw_raises_verb(lambda: _priv.check_args("apt-install", ["good", "also-good", "bad;name"])))

# The write verb: content goes on stdin and the destination is a name, so neither ever becomes
# part of a command line. The two copies of the table must agree on every path AND every mode — a
# world-writable /etc/fail2ban/jail.local would be a quiet disaster.
check("privileged: the two copies agree on every write target, path and mode",
      _priv.WRITE_TARGETS == _helper.WRITE_TARGETS)
check("privileged: every write target is an absolute path under /etc",
      all(p.startswith("/etc/") and ".." not in p for p, _m in _priv.WRITE_TARGETS.values()),
      str(sorted(p for p, _m in _priv.WRITE_TARGETS.values()))[:120])
check("privileged: no write target is group- or world-writable",
      all(m & 0o022 == 0 for _p, m in _priv.WRITE_TARGETS.values()),
      str({p: oct(m) for p, m in _priv.WRITE_TARGETS.values()})[:120])
# This gate used to assert the sshd drop-in was ABSENT, so that adding it could not happen by
# accident in a batch. It is present now, deliberately, together with the backup / validate /
# restore verbs that make changing it survivable. What is checked has moved accordingly: the
# drop-in may be written only if every step of the rollback sequence exists as a verb.
_SSHD_SEQUENCE = ["sshd-backup-dropin", "sshd-validate", "sshd-restore-dropin",
                  "sshd-discard-backup"]
check("privileged: the sshd drop-in is writable only alongside its whole rollback sequence",
      ("sshd-port-dropin" in _priv.WRITE_TARGETS)
      <= all(v in _priv.verbs() for v in _SSHD_SEQUENCE),
      "missing: %s" % [v for v in _SSHD_SEQUENCE if v not in _priv.verbs()])
check("privileged: the sshd snapshot cannot be read back by sshd (it must not end in .conf)",
      not _priv.SSHD_DROPIN_BAK.endswith(".conf") and _priv.SSHD_DROPIN.endswith(".conf"),
      _priv.SSHD_DROPIN_BAK)
check("privileged: both copies agree on the sshd paths",
      (_priv.SSHD_DROPIN, _priv.SSHD_DROPIN_BAK)
      == (_helper.SSHD_DROPIN, _helper.SSHD_DROPIN_BAK))
check("privileged: both copies agree on fail2ban's jail.local path",
      _priv.F2B_JAIL_LOCAL == _helper.F2B_JAIL_LOCAL)
# The tailscale login log is read by a poll loop running as root. Both copies must name the same
# file, and it must live in /run: in /tmp any local user could pre-create or replace it, and the
# poll would then be reading a file it does not own.
check("privileged: both copies agree on the tailscale login log",
      _priv.TS_UP_LOG == _helper.TS_UP_LOG, "%s / %s" % (_priv.TS_UP_LOG, _helper.TS_UP_LOG))
check("privileged: the tailscale login log is in /run, not /tmp",
      _priv.TS_UP_LOG.startswith("/run/"), _priv.TS_UP_LOG)
# Every time a verb takes over an operation, the module-level constant that used to hold its path
# or its command is left behind with no users — and CodeQL's py/unused-global-variable turns main
# RED for it through the open-alerts gate from #101. That has now happened four times.
#
# The gate that used to be here named two constants explicitly, which is why it caught neither of
# the next two. This finds them by structure instead: every module-level `NAME = …`, checked
# against every Name/Attribute reference across the panel, its tools and its tests.
#
# Assignments whose value is a CALL are skipped, and that carve-out is load-bearing:
# `group_permissions = db.Table("group_permissions", …)` is referenced nowhere by name, but the
# call registers the table in SQLAlchemy's metadata, so create_all() builds it. Deleting it as
# "unused" would drop a table from the schema.
import ast as _ast_scan
# DERIVED, not hardcoded. This list used to name all fifteen modules by hand, which meant a new
# panel module was silently exempt from the gate until someone remembered to add it — and the
# whole point of a structural check is that it covers what actually exists. Splitting app.py up
# creates modules steadily, so the list reads the tree instead.
#
# It reads the root AND panel/: every module is in the package now, app.py, manage.py and
# db_maintenance.py included (in panel/install/, where the systemd unit, recover.sh and the
# installer address them by path). The root holds no module today; the listdir keeps one added
# there from being exempt. The assert below names a module in each of two places in panel/ and is
# deliberately load-bearing.
_SCAN_MODULES = sorted(
    [f for f in os.listdir(_root)
     if f.endswith(".py") and not f.startswith((".", "_")) and f != "setup.py"]
    # `not f.startswith("__")`, not `"_"`: panel/routes/_shared.py is ordinary private code and
    # holds the helpers the split made cross-module. Skipping it exempted every constant only it
    # uses, which is how _cmd_fetch_attempts and _pubip_resolve_attempts read as orphans.
    + [os.path.relpath(os.path.join(_dp, f), _root)
       for _dp, _dn, _fs in os.walk(os.path.join(_root, "panel"))
       if "__pycache__" not in _dp
       for f in _fs if f.endswith(".py") and not f.startswith("__")]
)
assert os.path.join("panel", "install", "app.py") in _SCAN_MODULES and os.path.join("panel", "ops", "ssh_manager", "_core.py") in _SCAN_MODULES, \
    "module discovery is looking at the wrong directory: %s" % _SCAN_MODULES[:5]
# The two lists are kept APART on purpose, and which one the orphan check consults is the whole
# point. _OS_UPDATE_LOG survived this gate all the way onto main and turned the branch red via
# CodeQL alert #352: it was dead production code, but a test asserted it equalled the helper's
# copy, and a test reference used to count as "referenced". A constant that only its own test
# mentions is exactly the thing this gate exists to find, so the orphan check below reads
# production references only. Tests are still parsed — other checks walk _parsed — they just
# no longer vouch for a name's aliveness.
_SCAN_PROD_USERS = _SCAN_MODULES + ["tools/panel-helper", "tools/perf_bench.py",
                                    "tools/lhci_serve.py"]
_SCAN_TEST_USERS = _UNIT_SUITE_FILES + _SMOKE_SUITE_FILES + ["tests/rbac_test.py", "tests/manage_test.py",
                                                             "tests/template_actions_test.py"]
_SCAN_USERS = _SCAN_PROD_USERS + _SCAN_TEST_USERS
_referenced = set()
_referenced_prod = set()
_parsed = {}
for _f in _SCAN_USERS:
    _fp = os.path.join(_root, _f)
    if not os.path.exists(_fp):
        continue
    _parsed[_f] = _ast_scan.parse(open(_fp, encoding="utf-8").read())
    _here = set()
    for _n in _ast_scan.walk(_parsed[_f]):
        if isinstance(_n, _ast_scan.Name) and isinstance(_n.ctx, _ast_scan.Load):
            _here.add(_n.id)
        elif isinstance(_n, _ast_scan.Attribute):
            _here.add(_n.attr)                     # sm._FOO / _priv.BAR
        elif isinstance(_n, _ast_scan.ImportFrom):
            for _a in _n.names:
                _here.add(_a.name)
    _referenced |= _here
    if _f in _SCAN_PROD_USERS:
        _referenced_prod |= _here
_orphans = []
for _f in _SCAN_MODULES:
    if _f not in _parsed:
        continue
    for _node in _parsed[_f].body:
        if not isinstance(_node, _ast_scan.Assign) or isinstance(_node.value, _ast_scan.Call):
            continue
        for _t in _node.targets:
            if isinstance(_t, _ast_scan.Name) and not _t.id.startswith("__") \
                    and _t.id not in _referenced_prod:
                _orphans.append("%s:%d %s%s" % (
                    _f, _node.lineno, _t.id,
                    " (only its tests mention it)" if _t.id in _referenced else ""))
# ── Census: argv of the form ["sudo", <shell>, ...] ────────────────────────────────────────────
# This is the measure of how far the sudoers grant is from being narrowable. A sudoers rule that
# permits /bin/bash or /bin/sh is EXACTLY equivalent to NOPASSWD:ALL — the caller just runs
# `sudo bash -c '<anything>'` — so every one of these sites has to become a verb before the grant
# can shrink to the helper alone. install.sh's header says the same thing.
#
# A ratchet, like the sudo=True one: it may fall, never rise. Lower the ceiling when you convert
# one; do not raise it to make a new call site pass.
_SHELLS = {"bash", "sh", "/bin/bash", "/bin/sh"}
_sudo_shell = []
for _f in _SCAN_MODULES:
    _fp = os.path.join(_root, _f)
    if not os.path.exists(_fp):
        continue
    for _n in _ast_scan.walk(_ast_scan.parse(open(_fp, encoding="utf-8").read())):
        if isinstance(_n, (_ast_scan.List, _ast_scan.Tuple)) and _n.elts:
            _first = _n.elts[0]
            if isinstance(_first, _ast_scan.Constant) and _first.value == "sudo":
                _rest = [_e.value for _e in _n.elts[1:3] if isinstance(_e, _ast_scan.Constant)]
                if any(_r in _SHELLS for _r in _rest):
                    _sudo_shell.append("%s:%d" % (_f, _n.lineno))
_SUDO_SHELL_CEILING = 1   # tailscale_integration.install_tailscale_local — the curl|sh installer
check("escalation census: ['sudo', <shell>] sites <= %d (currently %d) — ratchet, never raise"
      % (_SUDO_SHELL_CEILING, len(_sudo_shell)),
      len(_sudo_shell) <= _SUDO_SHELL_CEILING, "; ".join(sorted(_sudo_shell)))

# ── Census: EVERY direct ["sudo", ...] argv that is not the helper ─────────────────────────────
# This is the number that decides whether /etc/sudoers.d/linuxgsm-panel can shrink to a single
# line permitting only panel-helper. While any of these exist the grant has to stay NOPASSWD:ALL,
# because each one runs something the sudoers file would have to permit separately — and the two
# worst (a shell, and systemd-run, which runs whatever you hand it) cannot be scoped at all.
#
# Ratchet: convert a site to a verb and lower the ceiling. Never raise it.
_direct_sudo = []
for _f in _SCAN_MODULES:
    _fp = os.path.join(_root, _f)
    if not os.path.exists(_fp):
        continue
    for _n in _ast_scan.walk(_ast_scan.parse(open(_fp, encoding="utf-8").read())):
        if isinstance(_n, (_ast_scan.List, _ast_scan.Tuple)) and _n.elts:
            _e0 = _n.elts[0]
            if not (isinstance(_e0, _ast_scan.Constant) and _e0.value == "sudo"):
                continue
            # privileged.helper_argv builds ["sudo", "-n", HELPER_PATH, verb, ...] — that IS the
            # boundary, not a bypass of it.
            _second = _n.elts[1] if len(_n.elts) > 1 else None
            if isinstance(_second, _ast_scan.Constant) and _second.value == "-n":
                continue
            _direct_sudo.append("%s:%d" % (_f, _n.lineno))
_DIRECT_SUDO_CEILING = 5   # backup restore, sudo -u cat, self-update, db repair, ts curl|sh installer
check("escalation census: direct ['sudo', ...] sites (not the helper) <= %d (currently %d)"
      % (_DIRECT_SUDO_CEILING, len(_direct_sudo)),
      len(_direct_sudo) <= _DIRECT_SUDO_CEILING, "; ".join(sorted(_direct_sudo)))

# ── panel_state's one rule: mutate in place, never rebind ──────────────────────────────────────
# monitoring.py and app.py both do `from panel_state import _player_counts`, which binds the OBJECT.
# Mutating it (`.clear()`, `[k] = v`) is seen by every importer; REBINDING it (`_player_counts = {}`)
# gives the rebinding module a private copy and strands everyone else on the old one — silently, with
# no error, and the symptom shows up as a monitor that reads stale state. That exact break happened
# while splitting monitoring out: a test reset `_monitor_state` by assignment and the monitor kept
# reading the pre-reset dict. A docstring did not prevent it; this does.
_ps_src = _modsrc("panel_state")
# Dunders are module machinery, not shared state: panel_state declares __all__, and so does
# monitoring — without this exclusion the gate reads monitoring's own __all__ as a rebind of
# panel_state's. (It did, the first time.)
_PS_NAMES = {_t.id for _n in _ast_scan.parse(_ps_src).body if isinstance(_n, _ast_scan.Assign)
             for _t in _n.targets
             if isinstance(_t, _ast_scan.Name) and not _t.id.startswith("__")}
_rebinds = []
# Every module that names panel_state, not app.py and monitoring.py alone: 21 modules import it
# (the routes, host_reboot, the debug report, ssh_manager), and a rebind in any of them strands
# the rest. The floor fails a walk that found too few importers to mean anything.
_PS_IMPORTERS = [f for f in _SCAN_MODULES if not f.endswith("panel_state.py")
                 and "panel_state" in open(os.path.join(_root, f), encoding="utf-8").read()]
check("panel_state rebind gate: it reads every module that names panel_state",
      len(_PS_IMPORTERS) >= 10 and os.path.join("panel", "install", "app.py") in _PS_IMPORTERS
      and os.path.join("panel", "services", "monitoring.py") in _PS_IMPORTERS,
      repr(_PS_IMPORTERS))
for _f in _PS_IMPORTERS + [f for f in _SCAN_TEST_USERS]:
    # A plain join for both: _SCAN_MODULES and the tests/ paths are root-relative. No exists()
    # skip: a name that resolves to nothing must raise, not pass.
    _fps = [os.path.join(_root, _f)]
    for _node in _ast_scan.walk(_ast_scan.parse(
            "\n".join(open(_p, encoding="utf-8").read() for _p in _fps))):
        # `x = ...` and `x, y = ...` rebind; `x.attr = ...` and `x[k] = ...` do not.
        if isinstance(_node, _ast_scan.Assign):
            for _t in _node.targets:
                _flat = _t.elts if isinstance(_t, (_ast_scan.Tuple, _ast_scan.List)) else [_t]
                for _e in _flat:
                    if isinstance(_e, _ast_scan.Name) and _e.id in _PS_NAMES:
                        _rebinds.append("%s:%d %s" % (_f, _e.lineno, _e.id))
                    elif isinstance(_e, _ast_scan.Attribute) and _e.attr in _PS_NAMES:
                        _rebinds.append("%s:%d <mod>.%s" % (_f, _e.lineno, _e.attr))
check("panel_state names are mutated in place, never rebound by an importer",
      not _rebinds, "; ".join(sorted(set(_rebinds))[:5]))

# ── Row-keyed state is pruned when its row is deleted ─────────────────────────────────────────
# A table without AUTOINCREMENT (one panel/db/id_sequence.py could not rebuild) hands a deleted row's
# id straight to the next INSERT, so a map keyed by row id must forget
# a deleted id or the NEXT server to take that id inherits it. _forget_deleted_rows used to name
# every map by hand, which made each new one an edit somebody had to remember somewhere else — and
# two were missed for as long as they existed (_game_backup_status and the GMod content-apply
# state, both read to RENDER a server's page). They register at their declaration now, so this
# asserts the REGISTRY is what gets pruned rather than re-listing the same names the code lists.
from panel.core import panel_state as _ps_reg
from panel.services.monitoring import _forget_deleted_rows as _fdr
import panel.routes.server_files as _sf_reg   # noqa: F401 - imported so its map registers
_reg_maps = _ps_reg.server_keyed_state() + _ps_reg.remote_keyed_state()
check("panel_state: every row-keyed map is registered for pruning (>= 15)", len(_reg_maps) >= 15,
      "only %d registered" % len(_reg_maps))
# Each dict VALUE copied too: forget_rows marks a dropped action-output entry `forgotten` IN
# PLACE, so a shallow snapshot put the same, now-flagged entries back after the sweep below.
_saved = [{_k: (dict(_v) if isinstance(_v, dict) else _v) for _k, _v in _m.items()}
          for _m in _reg_maps]
for _m in _reg_maps:
    _m[1] = "live"
    _m[99] = "left behind by a deleted row"
_fdr(remote_ids={1}, server_ids={1})
check("state pruning: no registered map keeps a deleted row's id",
      not [1 for _m in _reg_maps if 99 in _m],
      "%d map(s) still hold id 99" % len([1 for _m in _reg_maps if 99 in _m]))
check("state pruning: a LIVE id is untouched (it does not just clear everything)",
      all(1 in _m for _m in _reg_maps))
check("state pruning: the two maps that were missed are registered",
      any(_m is _ps_reg._game_backup_status for _m in _ps_reg.server_keyed_state())
      and any(_m is _sf_reg._gmod_content_apply_state for _m in _ps_reg.server_keyed_state()))
# ...and the two JOB registries, which were the next ones missed. Both are keyed by a row id and
# both outlive the row: delete_remote bulk-deletes a host's game servers with no check for an
# install in flight, so a finished install job answers /install-status for whatever server SQLite
# next hands that id, and a "running" leftover makes uninstall_server refuse the new server as
# "still installing". _bootstrap_jobs is worse-behaved still — _begin_bootstrap reads it to decide
# whether to refuse, so a stranded entry blocks the NEW host's bootstrap outright.
import panel.routes._shared as _sh_reg   # noqa: F401 - imported so its map registers
check("state pruning: the install-job registry is pruned with the rest",
      any(_m is _ps_reg._install_jobs for _m in _ps_reg.server_keyed_state()))
check("state pruning: the VPS-bootstrap job registry is pruned with the rest",
      any(_m is _sh_reg._bootstrap_jobs for _m in _ps_reg.remote_keyed_state()))
# A map registered WITH a lock must be pruned holding it — the sweep runs on the monitor thread
# while request handlers write these under the same lock. Assert the registry carries the lock,
# since the pruning loop above cannot show which arm it took.
_locked = {id(_m): _lk for _e in _ps_reg.keyed_state_with_locks() for _m, _lk in _e}
check("state pruning: the job registries are registered WITH their locks",
      _locked.get(id(_ps_reg._install_jobs)) is _ps_reg._install_lock
      and _locked.get(id(_sh_reg._bootstrap_jobs)) is _sh_reg._bootstrap_lock,
      "install=%r bootstrap=%r" % (_locked.get(id(_ps_reg._install_jobs)),
                                   _locked.get(id(_sh_reg._bootstrap_jobs))))
check("state pruning: reboot-when-empty went through the registry too, lock and all",
      _locked.get(id(_ps_reg._reboot_when_empty)) is _ps_reg._rwe_lock)
# ── The per-remote caches inside ssh_manager ──────────────────────────────────────────────────
# Same problem, a different mechanism: this package memoises per HOST, keyed by RemoteServer.id,
# and closes it with an after_delete listener rather than the monitor's sweep (game.py's version
# cache has done that for a while, and says why). Three were left out of it — one of them with no
# expiry at all, so a recycled id reported the deleted machine's hardware until the next restart.
from panel.ops.ssh_manager import _core as _rc_core
from panel.ops.ssh_manager import firewall as _rc_fw
from panel.ops.ssh_manager import hosts as _rc_hosts
check("ssh_manager: the host-specs cache is registered for per-remote invalidation",
      any(_m is _rc_fw._specs_cache for _m in _rc_core._remote_caches))
check("ssh_manager: the Ubuntu Pro status cache is registered",
      any(_m is _rc_hosts._pro_status_cache for _m in _rc_core._remote_caches))
check("ssh_manager: the gamedig-host cache is registered",
      any(_m is _rc_core._gamedig_host_cache for _m in _rc_core._remote_caches))
# ...and forgetting really empties them. _specs_cache is the one that matters most: it has no TTL,
# so nothing else would ever evict a deleted host's entry.
for _m in (_rc_fw._specs_cache, _rc_hosts._pro_status_cache, _rc_core._gamedig_host_cache):
    _m[4242] = "left behind by a deleted host"
_rc_core.forget_remote_caches(4242)
check("ssh_manager: forgetting a deleted host clears every registered per-remote cache",
      not [1 for _m in _rc_core._remote_caches if 4242 in _m],
      "%d cache(s) still hold it" % len([1 for _m in _rc_core._remote_caches if 4242 in _m]))
for _m, _orig in zip(_reg_maps, _saved):          # leave the process state as we found it
    _m.clear()
    _m.update(_orig)

check("no module-level constant is defined and then never referenced by production code",
      not _orphans, "; ".join(_orphans[:4]))
# The remote transport still base64s the content through a shell, so the content must survive
# every byte a config file can legitimately contain.
_tricky = "a'b\"c$d`e\\f\n[DEFAULT]\nignoreip = 10.0.0.1/8\n"
import base64 as _b64t
_rc = _priv.remote_write_command("fail2ban-panel-whitelist", _tricky)
check("privileged: remote write round-trips content containing shell metacharacters",
      _b64t.b64decode(_rc.split("echo ", 1)[1].split()[0]).decode() == _tricky)
check("privileged: remote write targets the table's path, not a caller's",
      "/etc/fail2ban/jail.d/zz-panel-whitelist.local" in _rc)

# The content box shares nothing until access is granted. The shell form created serverfiles with
# `install -m 750`, so the group bits existed from the moment the directory did, whether or not any
# GMod user had been granted anything. Creation is private now and the grant is what opens it.
import getpass as _gp2
import grp as _grp2
import pwd as _pwd2
import stat as _st2
# Only the lookups of this machine's account and group may skip: an OSError or KeyError from the
# verbs under test was a SKIP too, and a skip does not fail the run (review 1016e).
try:
    _me2 = _gp2.getuser()
    _mygrp2 = _grp2.getgrgid(_pwd2.getpwnam(_me2).pw_gid).gr_name
except (KeyError, OSError) as _e:
    _me2 = None
    skip("content box: grant semantics", _e)
if _me2 is not None:
    _cbox = _tempfile.mkdtemp(prefix="panel-content-")
    try:
        # A fresh copy of the helper module, so redirecting its home root cannot leak into any other
        # test — _sandboxed_helper() is defined further down, after the sshd block.
        _spec_c = _ilu.spec_from_loader("ph_content",
                                        _machinery.SourceFileLoader("ph_content", _helper_path))
        _hc = _ilu.module_from_spec(_spec_c)
        _spec_c.loader.exec_module(_hc)
        _hc.HOME_ROOT = _cbox
        _hc.home_of = lambda u, _r=_cbox: _r + "/" + _hc.v_username(u)
        os.makedirs(_cbox + "/" + _me2, exist_ok=True)
        _hc.do_content_dir_create([_me2], None)
        _sf = _cbox + "/" + _me2 + "/serverfiles"
        check("content box: serverfiles is created PRIVATE, not group-readable",
              _st2.S_IMODE(os.stat(_sf).st_mode) == 0o700,
              oct(_st2.S_IMODE(os.stat(_sf).st_mode)))
        os.makedirs(_sf + "/cstrike/sub", exist_ok=True)
        open(_sf + "/cstrike/plain", "w").write("x")
        os.chmod(_sf + "/cstrike/plain", 0o600)
        _r29d_grant_read(_hc, [_me2, _mygrp2, _me2, "cstrike"], None)
        check("content box: the grant makes serverfiles traversable by the group",
              _st2.S_IMODE(os.stat(_sf).st_mode) & _st2.S_IXGRP,
              oct(_st2.S_IMODE(os.stat(_sf).st_mode)))
        _pm = _st2.S_IMODE(os.stat(_sf + "/cstrike/plain").st_mode)
        check("content box: g+rX gives a plain file g+r and NOT g+x",
              (_pm & _st2.S_IRGRP) and not (_pm & _st2.S_IXGRP), oct(_pm))
        _dm = _st2.S_IMODE(os.stat(_sf + "/cstrike/sub").st_mode)
        check("content box: g+rX gives a directory both bits, because it was already u+x",
              (_dm & _st2.S_IRGRP) and (_dm & _st2.S_IXGRP), oct(_dm))
    except (KeyError, OSError) as _e:
        check("content box: the creation and the grant ran to the end", False, repr(_e))
    finally:
        _shutil.rmtree(_cbox, ignore_errors=True)

# content_path() is the second line of defence and the vector tests above never reach it: they go
# through check_args, whose per-verb validators reject a bad identifier first. So it is exercised
# DIRECTLY here — mutation showed that removing its validation left the whole suite green.
eq("content_path builds the expected path",
   _priv.content_path("gmodcontent", "serverfiles", "cstrike"),
   "/home/gmodcontent/serverfiles/cstrike")
check("content_path agrees between the panel and the helper",
      _priv.content_path("gmodcontent", "serverfiles", "cstrike")
      == _helper.content_path("gmodcontent", "serverfiles", "cstrike"))
for _bad in (("gmodcontent", "../../etc"), ("gmodcontent", ".."), ("gmodcontent", ""),
             ("gmodcontent", "a;b"), ("gmodcontent", "/etc"), ("..", "serverfiles"),
             ("gmodcontent", "serverfiles", "../.."), ("", "serverfiles")):
    check("content_path refuses %r" % (_bad,),
          _ufw_raises_verb(lambda b=_bad: _priv.content_path(*b)))

# The helper's own group check: content-grant-read adds a user to a GROUP, and the group named by
# the caller must actually be the content user's. Mutation showed this was untested — the suite
# exercises argv building, not the action bodies.
#
# Run against a SANDBOXED copy of the helper. This drove the real module with the real account, so
# the regression it exists to catch — the refusal gone — went on to run `usermod -aG root <me>` and
# chmod g+x the developer's real /home/<me>, on exactly the run (a mutation test) that removes it.
# The copy's home root is a temp dir and its subprocess.run records instead of running.
import getpass as _getpass
import grp as _grp
import pwd as _pwd
import types as _types_gr
try:
    _me = _getpass.getuser()
    _my_group = _grp.getgrgid(_pwd.getpwnam(_me).pw_gid).gr_name
except (KeyError, OSError) as _e:
    _me = None
    skip("content-grant-read group check", _e)
if _me is not None:
    _gr_box = _tempfile.mkdtemp(prefix="panel-grant-")
    try:
        _spec_gr = _ilu.spec_from_loader("ph_grant", _machinery.SourceFileLoader("ph_grant", _helper_path))
        _hgr = _ilu.module_from_spec(_spec_gr)
        _spec_gr.loader.exec_module(_hgr)
        _hgr.HOME_ROOT = _gr_box
        _hgr.home_of = lambda u, _r=_gr_box: _r + "/" + _hgr.v_username(u)
        _gr_runs = []
        _hgr.subprocess = _types_gr.SimpleNamespace(
            run=lambda argv, **kw: (_gr_runs.append(list(argv)),
                                    _sp.CompletedProcess(argv, 0, b"", b""))[1])
        _hgr.resolve = lambda name: "/usr/sbin/" + name
        os.makedirs(_gr_box + "/" + _me, mode=0o700)
        # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- 0o700: owner-only, in this test's temp dir
        os.chmod(_gr_box + "/" + _me, 0o700)
        _gr_rc = _hgr.do_content_grant_read([_me, "root" if _my_group != "root" else "daemon", _me],
                                            None)
        check("content-grant-read refuses a group that is not the content user's",
              _gr_rc == 2 and not _gr_runs
              and _st2.S_IMODE(os.stat(_gr_box + "/" + _me).st_mode) == 0o700,
              "rc=%r ran=%r" % (_gr_rc, _gr_runs))
        # Control: the user's OWN group goes through — usermod recorded, the traversal bit set — and
        # both land in the sandbox, so the refusal above is the check and not a copy that does nothing.
        _gr_rc = _hgr.do_content_grant_read([_me, _my_group, _me], None)
        check("content-grant-read: ...the content user's own group is granted, inside the sandbox",
              _gr_rc == 0 and [a[1:] for a in _gr_runs] == [["-aG", _my_group, _me]]
              and _st2.S_IMODE(os.stat(_gr_box + "/" + _me).st_mode) & _st2.S_IXGRP,
              "rc=%r ran=%r" % (_gr_rc, _gr_runs))
    except (KeyError, OSError) as _e:
        check("content-grant-read: the group check ran to the end", False, repr(_e))
    finally:
        _shutil.rmtree(_gr_box, ignore_errors=True)

# home_of() is the only place a path is built from a name, and it feeds an `rm -rf` running as
# root. Both copies must agree, and neither may ever produce /home itself or escape it.
eq("home_of builds the obvious path", _priv.home_of("codserver"), "/home/codserver")
check("home_of agrees between the panel and the helper",
      _priv.home_of("codserver") == _helper.home_of("codserver"))
for _bad in ("..", ".", "", "/", "../root", "x/../.."):
    check("home_of refuses %r" % _bad, _ufw_raises_verb(lambda b=_bad: _priv.home_of(b)))

# The line count is bounded at both ends: 0 is not a count, and an unbounded one would let a caller
# ask for the entire journal through a root command.
for _n in ("0", "99999", "5; id", "-1", ""):
    check("privileged: journal refuses line count %r" % _n,
          _ufw_raises_verb(lambda n=_n: _priv.check_args("journal", ["ssh", n])))
check("privileged: the panel's OS-update log path is the one the helper reads",
      _priv.OS_UPDATE_LOG == _helper.OS_UPDATE_LOG,
      "%s / %s" % (_priv.OS_UPDATE_LOG, _helper.OS_UPDATE_LOG))
# ssh_manager deliberately has NO copy of this path: the helper both writes the log and reads it
# back through the os-update-log verb, so a third alias could only ever drift. Assert its absence,
# or the next person "restoring symmetry" reintroduces the dead global this test used to check.
check("privileged: ssh_manager keeps no copy of the OS-update log path",
      not hasattr(sm, "_OS_UPDATE_LOG"))
check("privileged: the two copies agree on every log path and journal unit",
      _priv.LOG_FILES == _helper.LOG_FILES and _priv.JOURNAL_UNITS == _helper.JOURNAL_UNITS)

# `| tail -n` became Python.
eq("_last_lines keeps the tail", _sm_core._last_lines("a\nb\nc\nd", 2), "c\nd")
eq("_last_lines is fine with fewer lines than asked", _sm_core._last_lines("a", 5), "a")
eq("_last_lines handles empty output", _sm_core._last_lines("", 3), "")
eq("_last_lines handles None", _sm_core._last_lines(None, 3), "")

# ufw status parsing that used to be a `grep` running under root.
check("ufw: _ufw_is_active reads the Status line", _sm_firewall._ufw_is_active("Status: active") is True)
check("ufw: _ufw_is_active is false for inactive", _sm_firewall._ufw_is_active("Status: inactive") is False)

# ── Host CPU% comes from /proc/stat, not from a `top` process ─────────────────────────────────
# `top -bn1` was 208ms of /server-management's 272ms cold render — top sleeps to take its own
# delta. get_server_status already runs behind a 15s cache, so the PREVIOUS call is the sample
# window and the steady-state cost is zero processes: the page's recurring refresh went 272ms ->
# 19ms. The remote path (ssh_manager/_core.host_live_metrics) has always read /proc/stat this way;
# only the local one was still paying for top.
from panel.ops import system_ops as _so_cpu

# The arithmetic, against a fixed pair of samples so it cannot depend on the machine's real load.
_saved_read, _saved_sample = _so_cpu._read_cpu_jiffies, dict(_so_cpu._CPU_SAMPLE)
try:
    # 200 jiffies passed, 50 of them idle -> 75% busy.
    _so_cpu._CPU_SAMPLE["idle"], _so_cpu._CPU_SAMPLE["total"] = 1000, 2000
    _so_cpu._read_cpu_jiffies = lambda: (1050, 2200)
    eq("cpu%: a 50/200 idle share reads as 75% busy", _so_cpu._local_cpu_percent(), "75.0")

    # A fully idle window is 0%, not a negative number.
    _so_cpu._CPU_SAMPLE["idle"], _so_cpu._CPU_SAMPLE["total"] = 1000, 2000
    _so_cpu._read_cpu_jiffies = lambda: (1200, 2200)
    eq("cpu%: an entirely idle window reads as 0", _so_cpu._local_cpu_percent(), "0.0")

    # A counter that did not move yields "", which every caller already renders as "?".
    _so_cpu._CPU_SAMPLE["idle"], _so_cpu._CPU_SAMPLE["total"] = 1000, 2000
    _so_cpu._read_cpu_jiffies = lambda: (0, 0)
    eq("cpu%: an unreadable /proc/stat yields empty, not a crash", _so_cpu._local_cpu_percent(), "")
finally:
    _so_cpu._read_cpu_jiffies = _saved_read
    _so_cpu._CPU_SAMPLE.clear()
    _so_cpu._CPU_SAMPLE.update(_saved_sample)

# The regression itself: shelling out to `top` for this number is what made the page slow.
_sysops_src = open(os.path.join(_root, "panel", "ops", "system_ops.py"), encoding="utf-8").read()
# CODE lines only: the comment above _local_cpu_percent names the command it replaced, and a
# whole-file substring match flagged that explanation as the defect.
_sysops_code = [ln.split("#", 1)[0] for ln in _sysops_src.splitlines()]
check("cpu%: system_ops does not shell out to `top` for host CPU",
      not any("top -bn1" in ln for ln in _sysops_code),
      "a `top -bn1` is back — it costs ~208ms per status refresh; read /proc/stat instead")

# ── eventlet.monkey_patch() must run BEFORE the first panel/flask import ──────────────────────
# eventlet replaces the stdlib's threading primitives. Anything imported FIRST keeps the originals,
# and eventlet's attempt to upgrade the objects that already exist walks into Flask's LocalProxy
# ("Working outside of application context") and gives up partway through.
#
# tools/perf_bench.py did exactly that: it imported ssh_manager at the top and only reached
# monkey_patch later, by way of `import app`. Every run printed five patcher tracebacks and then
# carried on with threading primitives that were NOT cooperative — in the one tool whose numbers
# get used to justify a perf change. app.py has always had the order right, and the smoke suite
# boots it with zero patcher errors; nothing checked that it STAYS right, or that the next entry
# point gets it right.
import ast as _ast_mp
_HEAVY = ("panel", "flask", "flask_login", "flask_sqlalchemy", "app")
def _r20d_mp_order(_mp_src):
    """(line of the first monkey_patch() call, line of the first panel/flask import) in a source."""
    _mp_tree = _ast_mp.parse(_mp_src)
    _patch_at = min((_n.lineno for _n in _ast_mp.walk(_mp_tree)
                     if isinstance(_n, _ast_mp.Call)
                     and getattr(_n.func, "attr", None) == "monkey_patch"), default=None)
    _first_heavy = min((_n.lineno for _n in _ast_mp.walk(_mp_tree)
                        if any(_m and _m.split(".")[0] in _HEAVY for _m in _r20d_imported(_n))),
                       default=None)
    return _patch_at, _first_heavy


def _r20d_imported(node):
    """Every module an import statement names.

    Only the alphabetically first name of a multi-name import was read (review 1013a), so
    `import eventlet, panel` read as eventlet alone.
    """
    if isinstance(node, _ast_mp.Import):
        return [_a.name for _a in node.names]
    return [node.module] if isinstance(node, _ast_mp.ImportFrom) else []


for _f in (os.path.join("panel", "install", "app.py"), os.path.join("tools", "perf_bench.py")):
    _mp_src = open(os.path.join(_root, _f), encoding="utf-8").read()
    if "monkey_patch" not in _mp_src:
        continue
    _patch_at, _first_heavy = _r20d_mp_order(_mp_src)
    check("%s: eventlet.monkey_patch() runs before the first panel/flask import" % _f,
          _patch_at is not None and (_first_heavy is None or _patch_at < _first_heavy),
          "monkey_patch at line %s, first panel/flask import at line %s" % (_patch_at, _first_heavy))
check("...a multi-name import is read by every name it imports (control)",
      _r20d_mp_order("import eventlet, panel\neventlet.monkey_patch()\n") == (2, 1),
      repr(_r20d_mp_order("import eventlet, panel\neventlet.monkey_patch()\n")))

# ── ...and the patch leaves no lock behind on Python 3.13+ ─────────────────────────────────────
# threading binds one of its locks into `_DeleteDummyThreadOnDel.__del__`'s DEFAULTS, where
# monkey_patch never looks. That __del__ kept guarding threading._active with the original lock,
# and eventlet printed "1 RLock(s) were not greened ... make sure you run eventlet.monkey_patch()
# before importing any other modules" on every start under 3.14 (Ubuntu 26.04), a fix nothing can
# apply. Run app.py's own start-up, up to and including the patch, in a fresh interpreter.
import subprocess as _ev_sp
_ev_src = open(os.path.join(_root, "panel", "install", "app.py"), encoding="utf-8").read()
_ev_end = "del _w, _dd_del, _dd_rebind\n"
# With app.py's own __file__: its first lines put the checkout on sys.path from it.
_ev_pro = ("__file__ = %r\n" % os.path.join(_root, "panel", "install", "app.py")
           + _ev_src[:_ev_src.index(_ev_end) + len(_ev_end)]) if _ev_end in _ev_src else ""
_ev_tail = ("\n_dd = getattr(threading, '_DeleteDummyThreadOnDel', None)\n"
            "print('HAS_DD=%s' % (_dd is not None))\n"
            "print('SAME=%s' % (_dd is None or (_dd.__del__.__defaults__[0]"
            " is threading._active_limbo_lock and _dd.__del__.__defaults__[1] is threading._active)))\n")
_ev_env = {_k: _v for _k, _v in os.environ.items() if _k != "PYTEST_CURRENT_TEST"}


def _ev_run(code):
    return _ev_sp.run([sys.executable, "-c", code], capture_output=True, text=True,
                      env=_ev_env, cwd=_root, timeout=120)


_ev_r = _ev_run(_ev_pro + _ev_tail)
check("app.py: eventlet's patch leaves no RLock un-greened, and threading's __del__ uses its lock",
      bool(_ev_pro) and _ev_r.returncode == 0 and "were not greened" not in _ev_r.stderr
      and "SAME=True" in _ev_r.stdout, repr((_ev_r.stdout[-200:], _ev_r.stderr[-300:])))
if "HAS_DD=True" in _ev_r.stdout:
    # Where the class exists the check above is only evidence if the warning CAN appear: without
    # the rebind it must come back.
    _ev_c = _ev_run(_ev_pro.replace("if _dd_rebind:", "if False:") + _ev_tail)
    check("app.py: ...and without the rebind the warning is back (control, Python 3.13+)",
          "were not greened" in _ev_c.stderr and "SAME=False" in _ev_c.stdout,
          repr((_ev_c.stdout[-200:], _ev_c.stderr[-300:])))
else:
    check("app.py: ...and on this Python (no _DeleteDummyThreadOnDel) the rebind is a no-op",
          "_dd_rebind = (" in _ev_pro and "SAME=True" in _ev_r.stdout, _ev_r.stdout[-200:])

# ── every audited action names WHAT it acted on ───────────────────────────────────────────────
# The audit log's Target column was blank for panel-host actions (panel_self_update, server_reboot,
# the tailscale/ufw ones, ...) while the IDENTICAL action taken through remote management filled it
# in from remote.name. On the /logs page that read as "some rows just don't have a target", and it
# made those rows unsearchable — the q filter searches target, detail and username.
#
# A handful genuinely have nothing to name, and they are listed here WITH the reason rather than
# left to look like oversights. Anything else must pass target=; a new action that forgets fails
# this instead of quietly shipping another blank column.
_NO_TARGET_OK = {
    # The USER column already names the account and the detail carries the IP — a target here
    # would just repeat the user column.
    "login", "logout", "login_failed", "login_blocked",
    # A token attempt the throttle refused names no account (an unmatched token has no owner), and
    # the address it came from is the row's IP column.
    "api_token_blocked",
    # Refreshes the LinuxGSM game LIST (a cache), not a host or an object. Detail is "<n> games".
    "lgsm_data_refresh",
}
import ast as _ast_log
_missing_target, _r15d_log_calls, _r21d_no_target_used = [], 0, set()
for _dirpath, _dirnames, _filenames in os.walk(_root):
    # Skipped by the path INSIDE the checkout: matched on the absolute path, a checkout under a
    # directory named `venv` or `tests…` read nothing and passed (review 1011e). .claude holds
    # other branches' worktrees, whose calls an in-place run counted as this tree's (review 1012a).
    _dirnames[:] = [_d for _d in _dirnames
                    if _d not in (".venv", "venv", "tests", "node_modules", ".git", ".claude")]
    for _fn in _filenames:
        if not _fn.endswith(".py"):
            continue
        _fp = os.path.join(_dirpath, _fn)
        _tree = _ast_log.parse(open(_fp, encoding="utf-8").read())   # unreadable: fail, not skip
        for _n in _ast_log.walk(_tree):
            if not isinstance(_n, _ast_log.Call):
                continue
            if getattr(_n.func, "id", getattr(_n.func, "attr", None)) != "log_action":
                continue
            _r15d_log_calls += 1
            # log_action(user, action, target=..., ...) — target is the 3rd positional or a kwarg
            if "target" in {_k.arg for _k in _n.keywords if _k.arg} or len(_n.args) >= 3:
                continue
            _act = (_n.args[1].value
                    if len(_n.args) >= 2 and isinstance(_n.args[1], _ast_log.Constant) else None)
            if _act in _NO_TARGET_OK:
                _r21d_no_target_used.add(_act)
                continue
            _missing_target.append("%s:%d %s" % (os.path.relpath(_fp, _root), _n.lineno, _act))
check("audit: every logged action names a target (or is listed as having none)",
      _r15d_log_calls >= 100 and not _missing_target,
      "%d log_action calls read; " % _r15d_log_calls +
      "; ".join(sorted(_missing_target)[:5]) +
      " — pass target= (LOCAL_HOST_LABEL for panel-host actions), or add it to _NO_TARGET_OK "
      "with a reason")
# ...and no entry outlives the call it was for: a stale one pre-approves a future target-less row
# of that name (review 1015a, the class rbac's _MUT_NO_PERM_OK was in).
check("audit: every _NO_TARGET_OK entry is still a target-less log_action call",
      not (_NO_TARGET_OK - _r21d_no_target_used), sorted(_NO_TARGET_OK - _r21d_no_target_used))


# Every walk of the whole checkout in the suites leaves .claude out: in a dev checkout it holds other
# branches' worktrees, and three walks read them as this tree's code (review 1012a).
import functools as _functools05  # noqa: E402


def _r17d_root_names(nodes, depth):
    """Names bound in a tree (its `nodes`, as ast.walk lists them) to the checkout root, whatever they are called.

    A predicate on a node.

    `depth`: how many dirname()s of the file's own path reach the root (3 for tests/unit/partNN).
    A root is one of the suites' conventional root names (each one a root wherever it is bound:
    part01's `_root`, smoke's `_repo_root`, `unit.REPO_ROOT`, the per-part `_ROOTnn`), REPO_ROOT
    imported under another name, a dirname chain of __file__ that long, or a name assigned from
    another root (through abspath/realpath/normpath), followed to a fixed point.
    """
    roots = set()
    for _n in nodes:
        roots |= _r17d_repo_root_imports(_n)
    is_root = _functools05.partial(_r17d_is_root, roots=roots, depth=depth)
    # An annotated copy (`top: str = REPO_ROOT`) is a copy too (review 1012c).
    _assigns = [_n for _n in nodes
                if isinstance(_n, (_smg_ast.Assign, _smg_ast.AnnAssign)) and _n.value is not None]
    _new = True
    while _new:
        _new = {_t for _n in _assigns if is_root(_n.value) for _t in _r17d_target_names(_n)} - roots
        roots |= _new
    return is_root


def _r17d_repo_root_imports(node):
    """The names a root imported from the unit package binds, if `node` is such an import.

    `from unit import REPO_ROOT [as X]`, and a part's own root by any conventional name
    (`from unit.part01 import _root as R1`, review 1012c: only the first was followed).
    """
    if not (isinstance(node, _smg_ast.ImportFrom) and node.module
            and (node.module == "unit" or node.module.startswith("unit."))):
        return set()
    return {_a.asname or _a.name for _a in node.names
            if _a.name == "REPO_ROOT" or _re.fullmatch(_R18D_ROOT_NAMES, _a.name)}


# The suites' conventional root names. `ROOT` is template_actions_test's (review 1012c).
_R18D_ROOT_NAMES = r"ROOT|_root|_repo_root|REPO_ROOT|_UNIT_ROOT|_ROOT\w*"


def _r17d_target_names(assign):
    _targets = assign.targets if isinstance(assign, _smg_ast.Assign) else [assign.target]
    return {_t.id for _t in _targets if isinstance(_t, _smg_ast.Name)}


def _r17d_call_name(call):
    return getattr(call.func, "attr", getattr(call.func, "id", None))


# Calls that hand back the path they are given: os.path's normalisers and the str/Path wrappers
# (review 1012c: `os.walk(str(REPO_ROOT))` was not a root).
_R18D_SAME_PATH = ("abspath", "realpath", "normpath", "str", "fspath", "Path", "PurePath")


def _r17d_file_depth(e):
    """How many parents of __file__ `e` is, or None.

    Through dirname() and the normalisers, and pathlib's `.parent` / `.parents[n]` after
    `.resolve()` / `.absolute()` (review 1012c: template_actions_test's root is a .parent chain).
    """
    if isinstance(e, _smg_ast.Name):
        return 0 if e.id == "__file__" else None
    _up = _r18d_parents_step(e)
    if _up is not None:
        _in = _r17d_file_depth(_up[0])
        return None if _in is None else _in + _up[1]
    return _r18d_call_depth(e) if isinstance(e, _smg_ast.Call) else None


def _r18d_parents_step(e):
    """(the inner expression, how many parents up) for `.parent` and `.parents[n]`, else None."""
    if isinstance(e, _smg_ast.Attribute) and e.attr == "parent":
        return e.value, 1
    if (isinstance(e, _smg_ast.Subscript) and getattr(e.value, "attr", None) == "parents"
            and isinstance(getattr(e.slice, "value", None), int)):
        return e.value.value, e.slice.value + 1
    return None


def _r18d_call_depth(e):
    """_r17d_file_depth of a call: `.resolve()` / `.absolute()`, dirname(), or a normaliser."""
    if not e.args and getattr(e.func, "attr", None) in ("resolve", "absolute"):
        return _r17d_file_depth(e.func.value)
    if len(e.args) != 1 or _r17d_call_name(e) not in _R18D_SAME_PATH + ("dirname",):
        return None
    _in = _r17d_file_depth(e.args[0])
    return None if _in is None else _in + (_r17d_call_name(e) == "dirname")


def _r17d_is_root(e, roots, depth):
    """Is expression `e` the checkout root, given the names `roots` bound to it?"""
    if isinstance(e, _smg_ast.Name):
        return e.id in roots or bool(_re.fullmatch(_R18D_ROOT_NAMES, e.id))
    _inner = _r20d_same_path_of(e) if isinstance(e, _smg_ast.Call) else None
    if _inner is not None:
        return _r17d_is_root(_inner, roots, depth)
    return _r17d_file_depth(e) == depth


def _r20d_same_path_of(e):
    """The expression call `e` names the same directory as, else None.

    A normaliser's argument, x of join(x, '.') (review 1013a), or x of x.resolve() / x.absolute().
    """
    if len(e.args) == 1 and _r17d_call_name(e) in _R18D_SAME_PATH:
        return e.args[0]
    if _r20d_dot_join(e):
        return e.args[0]
    if not e.args and getattr(e.func, "attr", None) in ("resolve", "absolute"):
        return e.func.value
    return None


def _r20d_dot_join(e):
    """Is call `e` join(x, '.', ...) — x itself?"""
    return (_r17d_call_name(e) == "join" and len(e.args) >= 2
            and all(getattr(_a, "value", None) in (".", "", "./") for _a in e.args[1:]))


# A file that binds os only as `os`, and walk/fwalk to no bare name.
_R19D_OS_ONLY = (frozenset(("os",)), frozenset())


def _r17d_walk_of_root(node, is_root, os_names=_R19D_OS_ONLY):
    """Is `node` a recursive read of the whole checkout?

    `os.walk(<root>)` / `os.fwalk`, its root given by position or as top= (review 1012c), and the
    other readers that descend into dot-directories: `<root>.walk()` (pathlib, 3.12+),
    `<root>.rglob(...)`, `<root>.glob('**…')`, and a `glob(...)` with include_hidden=True over a
    pattern built from the root. `os_names`: what the file binds to os, and to walk/fwalk.
    """
    if not isinstance(node, _smg_ast.Call):
        return _r25d_hidden_pattern_of_root(node, is_root)
    _kw = {_k.arg: _k.value for _k in node.keywords if _k.arg}
    _top = _r18d_walked(node, _kw, os_names)
    if _top is not None and is_root(_top):
        return True
    return (_r20d_hidden_glob_of_root(node, _kw, is_root) or _r25d_hidden_pattern_of_root(node, is_root)
            or _r26d_rooted_hidden_glob(node, _kw, is_root))


def _r26d_enters_hidden(text):
    """Does path pattern `text` have a dot-leading wildcard component with more after it?"""
    _parts = [_c for _c in text.split("/") if _c]
    return any(_re.match(r"\.[^/]*[*?[]", _c) for _c in _parts[:-1])


def _r26d_rooted_hidden_glob(node, kw, is_root):
    """Is call `node` a glob(pattern, root_dir=<root>) whose pattern enters hidden directories?

    root_dir= makes the pattern relative to the root (review 1016c: `glob('.*/**/*.sh',
    root_dir=REPO_ROOT)` read every hidden directory unseen).
    """
    _pat = node.args[0] if node.args else kw.get("pathname")
    return (_r17d_call_name(node) in ("glob", "iglob") and _pat is not None
            and kw.get("root_dir") is not None and is_root(kw["root_dir"])
            and _r26d_enters_hidden("/" + "".join(_r26d_pieces(_pat))))


def _r26d_pieces(node):
    """The text pieces of a path expression: constants as written, os.sep as "/", anything else "/X/"."""
    if isinstance(node, _smg_ast.BinOp) and isinstance(node.op, (_smg_ast.Add, _smg_ast.Div)):
        return _r26d_pieces(node.left) + (["/"] if isinstance(node.op, _smg_ast.Div) else []) + _r26d_pieces(node.right)
    _parts = _r26d_joined_parts(node)
    return [_r25d_txt(node)] if _parts is None else [_p for _a in _parts for _p in _r26d_pieces(_a)]


def _r26d_joined_parts(node):
    """The expressions an f-string or a join(…) puts together ("/" between a join's), else None."""
    if isinstance(node, _smg_ast.JoinedStr):
        return list(node.values)
    if isinstance(node, _smg_ast.Call) and _r17d_call_name(node) == "join" and node.args:
        return [_x for _a in node.args for _x in (_smg_ast.Constant("/"), _a)]
    return None


def _r25d_hidden_pattern_of_root(node, is_root):
    """Is `node` a path built from the root — join(<root>, …), <root> + "…" or f"{<root>}…" — that enters its hidden directories?

    A dot-leading wildcard component with more after it reads every hidden directory's contents
    whatever glob's include_hidden says, and the pattern may reach glob through a name the gate
    cannot follow (review 1015d: part05's npm scan read .claude/worktrees/* with the gate green).
    Read across the whole built path, not one join argument (review 1016b: only a middle argument of
    a 3+-argument join counted, so join(<root>, ".*/**/*.sh"), <root> + "/.*/**/*.sh" and the
    f-string read the same directories unseen).
    """
    _rest = _r25d_built_from_root(node, is_root)
    return _rest is not None and _r26d_enters_hidden("".join(_rest))


def _r25d_txt(node):
    """A string constant's text, os.sep / os.path.sep as "/", else "/X/" (a piece the gate cannot read).

    That piece is a component of its own (review 1016c: read as a bare "X" with no separator,
    `<root> + os.sep + '.*' + os.sep + '**'` came out as one component and entered nothing).
    """
    if isinstance(node, _smg_ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, _smg_ast.FormattedValue):
        return _r25d_txt(node.value)
    return "/" if getattr(node, "attr", None) == "sep" else "/X/"


def _r25d_built_from_root(node, is_root):
    """The text after the root of a path `node` builds from it (a non-constant piece reads "X"), or None."""
    for _reader in (_r25d_joined_from_root, _r25d_added_to_root, _r25d_fstring_from_root,
                    _r25d_formatted_from_root, _r26d_divided_from_root):
        _rest = _reader(node, is_root)
        if _rest is not None:
            return _rest
    return None


def _r25d_joined_from_root(node, is_root):
    """join(<root>, …): the pieces after the root, each a path component."""
    if isinstance(node, _smg_ast.Call) and _r17d_call_name(node) == "join" and node.args and is_root(node.args[0]):
        return ["/" + "".join(_r26d_pieces(_a)) for _a in node.args[1:]]
    return None


def _r25d_added_to_root(node, is_root):
    """<root> + "…" + …: the pieces after the root."""
    _chain = []
    while isinstance(node, _smg_ast.BinOp) and isinstance(node.op, _smg_ast.Add):
        _chain.insert(0, node.right)
        node = node.left
    return [_r25d_txt(_a) for _a in _chain] if _chain and is_root(node) else None


def _r26d_divided_from_root(node, is_root):
    """Path(<root>) / "…" / …: the pieces after the root, each a component (review 1016c: not read)."""
    _chain = []
    while isinstance(node, _smg_ast.BinOp) and isinstance(node.op, _smg_ast.Div):
        _chain.insert(0, node.right)
        node = node.left
    return ["/" + "".join(_r26d_pieces(_a)) for _a in _chain] if _chain and is_root(node) else None


def _r25d_fstring_from_root(node, is_root):
    """f"{<root>}…": the pieces after the root."""
    _head = node.values[0] if isinstance(node, _smg_ast.JoinedStr) and node.values else None
    if isinstance(_head, _smg_ast.FormattedValue) and is_root(_head.value):
        return [_r25d_txt(_a) for _a in node.values[1:]]
    return None


def _r25d_formatted_from_root(node, is_root):
    """The text after the root of `"%s/…" % <root>` or `"{}/…".format(<root>)`, or None."""
    _fmt, _arg, _lead = _r25d_format_parts(node)
    if isinstance(_fmt, _smg_ast.Constant) and isinstance(_fmt.value, str) and _fmt.value.startswith(_lead) \
            and is_root(_arg):
        return [_fmt.value[len(_lead):]]
    return None


def _r25d_format_parts(node):
    """(format string node, its first argument, the placeholder it must start with) of a % or .format call."""
    if isinstance(node, _smg_ast.BinOp) and isinstance(node.op, _smg_ast.Mod):
        _right = node.right
        return node.left, (_right.elts[0] if isinstance(_right, _smg_ast.Tuple) and _right.elts else _right), "%s"
    if (isinstance(node, _smg_ast.Call) and isinstance(node.func, _smg_ast.Attribute)
            and node.func.attr == "format" and node.args):
        return node.func.value, node.args[0], "{}"
    return None, None, ""


def _r20d_hidden_glob_of_root(node, kw, is_root):
    """Is call `node` a glob(...) with include_hidden=True over a pattern built from the root?"""
    if (_r17d_call_name(node) in ("glob", "iglob") and node.args
            and getattr(kw.get("include_hidden"), "value", False) is True):
        return any(is_root(_x) for _x in _smg_ast.walk(node.args[0]) if isinstance(_x, _smg_ast.expr))
    return False


def _r18d_walked(node, kw, os_names=_R19D_OS_ONLY):
    """The directory a recursive reader of a directory reads, or None.

    `os.walk(...)` / `os.fwalk(...)` by position or top=, through any name the file binds to os or
    to the function itself; and a Path's `.walk()`, `.rglob(...)` or `.glob('**…')`. Only os.walk
    and rglob were read (review 1012d): `import os as _os64` is in the suites, and Path.walk,
    os.fwalk and glob('**') all enter .claude.
    """
    if _r19d_os_walk(node, os_names):
        return node.args[0] if node.args else kw.get("top")
    return _r20d_path_walked(node, kw)


def _r20d_path_walked(node, kw):
    """The Path a `.walk()`, `.rglob(...)` or `.glob('**…')` call reads, or None."""
    _attr = getattr(node.func, "attr", None)
    # Path.walk's only positional is top_down, a bool (review 1013a: `.walk(True)` was not read);
    # ast.walk(x) is not one.
    if _attr == "walk" and (not node.args or isinstance(getattr(node.args[0], "value", None), bool)):
        return node.func.value
    _pat = node.args[0] if node.args else kw.get("pattern")
    # A pattern that is not a literal may be '**' (review 1013a: `.glob(pat)` was not read), and
    # one with a dot-leading wildcard before more reads hidden directories without it (review
    # 1016c: `.glob('.*/*/*/*.sh')`).
    if _attr == "rglob" or (_attr == "glob" and (not isinstance(getattr(_pat, "value", None), str)
                                                 or "**" in _pat.value or _r26d_enters_hidden(_pat.value))):
        return node.func.value
    return None


def _r19d_os_walk(node, os_names):
    """Is call `node` os.walk / os.fwalk, through any name the file binds to os or to the function?"""
    _mods, _fns = os_names
    if getattr(node.func, "attr", None) in ("walk", "fwalk"):
        # ...or os reached through another module (`shutil.os.walk`, review 1013a).
        return getattr(node.func.value, "id", None) in _mods or getattr(node.func.value, "attr", None) == "os"
    return getattr(node.func, "id", None) in _fns


def _r19d_os_names(nodes):
    """(names bound to the os module, names bound to os.walk / os.fwalk) in a tree's `nodes`."""
    _mods, _fns = {"os"}, set()
    for _n in nodes:
        if isinstance(_n, _smg_ast.Import):
            _mods |= _r19d_bound_as(_n, ("os",), asname_only=True)
        elif isinstance(_n, _smg_ast.ImportFrom) and _n.module == "os":
            _fns |= _r19d_bound_as(_n, ("walk", "fwalk"))
    return _mods, _fns


def _r19d_bound_as(imp, names, asname_only=False):
    """The names an import statement binds for each of `names` it imports."""
    return {_a.asname or _a.name for _a in imp.names if _a.name in names and (_a.asname or not asname_only)}


import tokenize as _r20d_tok                                                       # noqa: E402


def _r20d_code_only(text):
    """`text` with every comment blanked out, lines and columns kept.

    A comment naming .claude beside a walk counted as pruning it (review 1013a): only code can
    leave a directory out.
    """
    lines = text.splitlines(keepends=True)
    for _t in _r20d_tok.generate_tokens(_io.StringIO(text).readline):
        if _t.type == _r20d_tok.COMMENT:
            (_r, _c), _c2 = _t.start, _t.end[1]          # a comment never spans lines
            lines[_r - 1] = lines[_r - 1][:_c] + " " * (_c2 - _c) + lines[_r - 1][_c2:]
    return "".join(lines)


# .claude named as a path a filter compares: a string literal that IS it (".claude", "/.claude/",
# ".claude/worktrees"), not one that mentions it (review 1016c: `print("skipping .claude")` beside a
# walk read as its prune).
_R26D_CLAUDE_LIT = _re.compile(r""""/?\.claude(?:/[\w./-]*)?"|'/?\.claude(?:/[\w./-]*)?'""")


_R26D_PATH_NODES = (_smg_ast.Call, _smg_ast.BinOp, _smg_ast.JoinedStr)


def _r16d_unpruned_walks(text, depth=3):
    """Line numbers of an `os.walk(<checkout root>)` whose next six lines never name .claude.

    Named directly, or through a skip set the file defines with .claude in it (part27's
    _LOCK_SKIP27, part50's _skip_at50). Found by AST, by what the walked name is bound to: a fixed
    list of root names, matched only as `for … in os.walk(<name>):`, missed part19's
    `os.walk(_rn_root)`, a walk given keyword arguments, and one inside a comprehension (review
    1012b).
    """
    text = _r20d_code_only(text)
    lines = text.splitlines()
    sets = {_m.group(1) for _m in _re.finditer(r"(?m)^(\w+)\s*=.*(?:%s)" % _R26D_CLAUDE_LIT.pattern, text)}
    # The tree is walked once, and only a call, an operator or an f-string can be a read of the
    # checkout (every reader _r17d_walk_of_root follows starts at one of those).
    nodes = list(_smg_ast.walk(_smg_ast.parse(text)))
    is_root = _r17d_root_names(nodes, depth)
    _os_names = _r19d_os_names(nodes)
    _wins = {_c.lineno: "\n".join(lines[_c.lineno - 1:_c.lineno + 6])
             for _c in nodes if isinstance(_c, _R26D_PATH_NODES) and _r17d_walk_of_root(_c, is_root, _os_names)}
    return sorted(_ln for _ln, _win in _wins.items()
                  if not _R26D_CLAUDE_LIT.search(_win) and not any(_re.search(r"\b%s\b" % _n, _win) for _n in sets))


_r16d_walks = []
_r17d_walks_read = 0
for _r16d_f in sorted(_smg_glob.glob(os.path.join(_root, "tests", "**", "*.py"), recursive=True)):
    with open(_r16d_f, encoding="utf-8") as _r16d_fh:
        _r17d_src = _r16d_fh.read()
    _r17d_depth = os.path.relpath(_r16d_f, _root).count(os.sep) + 1   # dirname()s from the file to the root
    _r17d_walks_read += len(_r16d_unpruned_walks(_r17d_src.replace(".claude", "._none_"), _r17d_depth))
    _r16d_walks += ["%s:%d" % (os.path.relpath(_r16d_f, _root), _n)
                    for _n in _r16d_unpruned_walks(_r17d_src, _r17d_depth)]
_r17d_walk_ctl = {
    "_root": "_root = 1\nfor d, s, f in os.walk(_root):\n    pass\n",
    "_rn_root (part19's)": ("_rn_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath("
                            "__file__))))\nfor d, s, f in os.walk(_rn_root):\n    pass\n"),
    "keyword arguments": "from unit import REPO_ROOT as _R\nfor d, s, f in os.walk(_R, topdown=True):\n    pass\n",
    "a comprehension": "from unit import REPO_ROOT\nx = [f for d, s, f in os.walk(REPO_ROOT)]\n",
    "a copy of a root": "from unit import REPO_ROOT\ntop = REPO_ROOT\nfor d, s, f in os.walk(top):\n    pass\n",
    # review 1012c: each of these walked the whole checkout with the gate green.
    "template_actions' ROOT (a .parent chain)": (
        "ROOT = pathlib.Path(__file__).resolve().parent.parent.parent\nfor d, s, f in os.walk(ROOT):\n    pass\n"),
    "str() of a root": "from unit import REPO_ROOT\nfor d, s, f in os.walk(str(REPO_ROOT)):\n    pass\n",
    "top= by keyword": "from unit import REPO_ROOT\nfor d, s, f in os.walk(top=REPO_ROOT):\n    pass\n",
    "a part's root imported under another name": (
        "from unit.part01 import _root as R1\nfor d, s, f in os.walk(R1):\n    pass\n"),
    "an annotated copy": "from unit import REPO_ROOT\ntop: str = REPO_ROOT\nfor d, s, f in os.walk(top):\n    pass\n",
    "parents[2] of the file": "t = pathlib.Path(__file__).parents[2]\nx = list(t.rglob('*.py'))\n",
    # review 1012d: the .parent chain was only ever bound to ROOT, which is a root by its name alone,
    # and these readers (and os under another name) walked the checkout with the gate green.
    "a .parent chain under any name": (
        "here = pathlib.Path(__file__).resolve().parent.parent.parent\nfor d, s, f in os.walk(here):\n    pass\n"),
    "a Path's walk()": "from unit import REPO_ROOT\nfor d, s, f in pathlib.Path(REPO_ROOT).walk():\n    pass\n",
    "os.fwalk": "from unit import REPO_ROOT\nfor d, s, f, fd in os.fwalk(REPO_ROOT):\n    pass\n",
    "a glob('**') of Path(root)": "from unit import REPO_ROOT\nx = list(pathlib.Path(REPO_ROOT).glob('**/*.py'))\n",
    "os imported under another name": "import os as _o\nfrom unit import REPO_ROOT\nx = list(_o.walk(REPO_ROOT))\n",
    "walk imported from os": "from os import walk as w\nfrom unit import REPO_ROOT\nx = list(w(REPO_ROOT))\n",
    "an rglob of Path(root)": "from unit import REPO_ROOT\nx = list(pathlib.Path(REPO_ROOT).rglob('*'))\n",
    "a glob that includes hidden dirs": (
        "from unit import REPO_ROOT\nx = glob.glob(os.path.join(REPO_ROOT, '**'), recursive=True, "
        "include_hidden=True)\n"),
    # review 1013a: a comment naming .claude prunes nothing, on the call's line or below it, and a
    # skip set named only in a comment is not one.
    # review 1013a: os through another module, Path.walk(True), a glob pattern held in a name, and
    # the root joined with '.'.
    "os reached through shutil": "from unit import REPO_ROOT\nx = list(shutil.os.walk(REPO_ROOT))\n",
    "Path.walk(True)": "from unit import REPO_ROOT\nx = list(pathlib.Path(REPO_ROOT).walk(True))\n",
    "a glob pattern in a name": "from unit import REPO_ROOT\nx = list(pathlib.Path(REPO_ROOT).glob(pat))\n",
    "join(root, '.')": "from unit import REPO_ROOT\nx = list(os.walk(os.path.join(REPO_ROOT, '.')))\n",
    "a comment naming .claude": "from unit import REPO_ROOT\nfor d, s, f in os.walk(REPO_ROOT):  # .claude: TODO\n    pass\n",
    # review 1015d: a dot-leading wildcard joined to the root, held in a name before glob reads it.
    "a '.*' pattern joined to the root": (
        "from unit import REPO_ROOT\nps = (os.path.join(REPO_ROOT, '.*', '**', '*.sh'),)\n"
        "x = [f for p in ps for f in glob.glob(p, recursive=True)]\n"),
    # review 1016b: the same pattern as one string, built with +, or in an f-string.
    "a '.*/…' pattern as one join argument": (
        "from unit import REPO_ROOT\np = os.path.join(REPO_ROOT, '.*/**/*.sh')\nx = glob.glob(p, recursive=True)\n"),
    "a '/.*/…' pattern added to the root": (
        "from unit import REPO_ROOT\np = REPO_ROOT + '/.*/**/*.sh'\nx = glob.glob(p, recursive=True)\n"),
    "a '/.*/…' pattern in an f-string": (
        "from unit import REPO_ROOT\np = f'{REPO_ROOT}/.*/**/*.sh'\nx = glob.glob(p, recursive=True)\n"),
    "a '/.*/…' pattern formatted with the root": (
        "from unit import REPO_ROOT\np = '%s/.*/**/*.sh' % REPO_ROOT\nq = '{}/.*/x'.format(REPO_ROOT)\n"),
    # review 1016c: os.sep between the pieces, a join with os.sep inside one argument, root_dir=,
    # a Path's `/`, and a hidden pattern with no '**'.
    "a '.*' pattern added with os.sep": (
        "from unit import REPO_ROOT\np = REPO_ROOT + os.sep + '.*' + os.sep + '**' + os.sep + '*.sh'\n"
        "x = glob.glob(p, recursive=True)\n"),
    "a '.*' pattern joined with os.sep inside": (
        "from unit import REPO_ROOT\np = os.path.join(REPO_ROOT, '.*' + os.sep + '**', '*.sh')\n"),
    "a hidden pattern under root_dir=": (
        "from unit import REPO_ROOT\nx = glob.glob('.*/**/*.sh', root_dir=REPO_ROOT, recursive=True)\n"),
    "a Path's / into '.*'": (
        "from unit import REPO_ROOT\nx = glob.glob(str(pathlib.Path(REPO_ROOT) / '.*' / '**' / '*.sh'), recursive=True)\n"),
    "a Path glob into '.*' with no '**'": (
        "from unit import REPO_ROOT\nx = list(pathlib.Path(REPO_ROOT).glob('.*/*/*/*.sh'))\n"),
    "a .claude only in a message": (
        "from unit import REPO_ROOT\nfor d, s, f in os.walk(REPO_ROOT):\n    print('skipping .claude')\n"),
    "a skip set only in a comment": (
        "SKIP = {'x'}  # not .claude\nfrom unit import REPO_ROOT\nfor d, s, f in os.walk(REPO_ROOT):\n"
        "    s[:] = [x for x in s if x not in SKIP]\n"),
}
_r17d_walk_ctl = {_k: _r16d_unpruned_walks(_v) != [] for _k, _v in _r17d_walk_ctl.items()}
_r17d_walk_ctl["a subtree (not the root)"] = _r16d_unpruned_walks(
    "from unit import REPO_ROOT\nfor d, s, f in os.walk(os.path.join(REPO_ROOT, 'panel')):\n    pass\n") == []
_r17d_walk_ctl["two dirnames from tests/unit (tests/, not the root)"] = _r16d_unpruned_walks(
    "t = os.path.dirname(os.path.dirname(__file__))\nfor d, s, f in os.walk(t):\n    pass\n") == []
_r17d_walk_ctl["an rglob of a subtree, and a glob without hidden dirs (not one)"] = _r16d_unpruned_walks(
    "from unit import REPO_ROOT\nx = list((pathlib.Path(REPO_ROOT) / 'panel').rglob('*'))\n"
    "y = list(pathlib.Path(REPO_ROOT, 'panel').rglob('*'))\n"
    "z = glob.glob(os.path.join(REPO_ROOT, '**'), recursive=True)\n"
    "w = list(pathlib.Path(REPO_ROOT).glob('*.py'))\nv = list(ast.walk(REPO_ROOT))\n"
    "u = os.path.join(REPO_ROOT, '.*')\nt = os.path.join(REPO_ROOT, '.github', '*.yml')\n"
    "r = REPO_ROOT + '/.github/*.yml'\nq = f'{REPO_ROOT}/.*'\np = '%s/panel/*.py' % REPO_ROOT\n"
    "o = REPO_ROOT + os.sep + 'panel' + os.sep + '*.py'\nn = pathlib.Path(REPO_ROOT) / '.github' / '*.yml'\n"
    "m = glob.glob('**/*.py', root_dir=REPO_ROOT, recursive=True)\nk = list(pathlib.Path(REPO_ROOT).glob('.github/*.yml'))\n"
    "j = REPO_ROOT + os.sep + name + '.py'\n") == []
check("suites: every walk of the whole checkout leaves .claude (other worktrees) out",
      not _r16d_walks and _r17d_walks_read >= 8, "%d walks read; %r" % (_r17d_walks_read, _r16d_walks))
_r17d_walk_ctl["a .claude prune in code, with a comment beside it (not one)"] = _r16d_unpruned_walks(
    "from unit import REPO_ROOT\nfor d, s, f in os.walk(REPO_ROOT):  # worktrees\n"
    "    s[:] = [x for x in s if x != '.claude']\n") == []
check("suites: ...a walk is found by what its root name is bound to, with keywords, in a "
      "comprehension, and through a copy; a subtree is not one (controls)",
      all(_r17d_walk_ctl.values()), repr(_r17d_walk_ctl))

# ── passwords are not capped at bcrypt's 72 bytes ─────────────────────────────────────────────
# bcrypt takes at most 72 BYTES. That produced two failures, neither of them visible to the person
# hitting it: setting a longer password raised ValueError out of hash_password (uncaught -> 500,
# because password_problem has a minimum and no maximum), and anyone who set one while bcrypt 4.x
# was installed — 4.x truncated SILENTLY where 5.0 raises — is refused at login now, with their
# correct password reading as "wrong password".
#
# hash_password is Argon2id now, which reads its whole input (no 72-byte limit and no pre-hash);
# the `sha256$<bcrypt>` format that fixed this before still verifies.
from panel.security import auth as _auth_pw
import bcrypt as _bcrypt_pw

_LONG_PW = "Aa1!" + "x" * 300
# Caught, not left to propagate: without the pre-hash this raises at IMPORT time and takes the
# whole suite down before it prints a tally — every other check's result goes with it, and a
# crashed run is the one shape that can be mistaken for "nothing failed". Report it instead.
try:
    _h_new = _auth_pw.hash_password(_LONG_PW)
    _h_err = None
except Exception as _e:
    _h_new, _h_err = "", "%s: %s" % (type(_e).__name__, _e)
check("password: a 300+ character password hashes without raising",
      _h_err is None and isinstance(_h_new, str) and len(_h_new) > 0, _h_err or "")
check("password: ...and verifies", _auth_pw.check_password(_LONG_PW, _h_new))
check("password: ...and a wrong one of the same length does not",
      not _auth_pw.check_password("Bb2@" + "z" * 300, _h_new))
# Two passwords sharing the first 72 bytes must NOT be interchangeable — the whole point.
check("password: two passwords with the same first 72 bytes are distinguished",
      not _auth_pw.check_password(_LONG_PW + "-different-tail", _h_new))
check("password: the stored hash still fits the String(256) column", len(_h_new) <= 256)

# Legacy rows (bare bcrypt over the raw password) must keep working, and be flagged for upgrade.
_legacy = _bcrypt_pw.hashpw(b"OldP@ssw0rd1", _bcrypt_pw.gensalt(4)).decode()
check("password: a legacy bcrypt hash still verifies",
      _auth_pw.check_password("OldP@ssw0rd1", _legacy))
check("password: a legacy hash is flagged for rehash", _auth_pw.needs_rehash(_legacy))
check("password: a new hash is not", not _auth_pw.needs_rehash(_h_new))
check("password: a wrong password against a legacy hash is still refused",
      not _auth_pw.check_password("nope", _legacy))

# The lockout: bcrypt 4.x stored the first 72 bytes, so that is what the hash is OF.
_trunc = _bcrypt_pw.hashpw(_LONG_PW.encode()[:72], _bcrypt_pw.gensalt(4)).decode()
check("password: an account stranded by the 4.x -> 5.0 upgrade can sign in again",
      _auth_pw.check_password(_LONG_PW, _trunc))
check("password: ...and that path still refuses a different long password",
      not _auth_pw.check_password("Bb2@" + "y" * 300, _trunc))
check("password: an empty or malformed stored hash returns False, never raises",
      not _auth_pw.check_password("x", "") and not _auth_pw.check_password("x", "not-a-hash"))

# ── one-time invite links ─────────────────────────────────────────────────────────────────────
# An invite is a credential-free way to onboard someone: they open it once, pick their own
# username and password, and the link dies. The properties that matter are all here, because the
# redemption route is the only one in the panel that is deliberately NOT login_required.
from panel.db.models import Invite as _Inv
from panel.core.clock import utcnow as _now_inv
from datetime import timedelta as _td_inv

_inv, _tok = _Inv.mint(None, hours=48, superadmin=False, group_ids=[3, 1, 3], note="x" * 200)
check("invite: the token is long enough to be unguessable", len(_tok) >= 40, "len=%d" % len(_tok))
check("invite: only the HASH is stored — the plaintext is not in the row",
      _tok not in (_inv.token_hash or "") and len(_inv.token_hash) == 64)
check("invite: a fresh one is usable", _inv.is_usable)
check("invite: duplicate group ids are collapsed and sorted", _inv.groups_wanted == [1, 3],
      str(_inv.groups_wanted))
check("invite: the note is bounded to the column", len(_inv.note) <= 120)

# Used and expired must BOTH close it — one without the other leaves a reusable or immortal link.
_used, _ = _Inv.mint(None)
_used.used_at = _now_inv()
check("invite: a used one is not usable", not _used.is_usable)
_old, _ = _Inv.mint(None)
_old.expires_at = _now_inv() - _td_inv(hours=1)
check("invite: an expired one is not usable", not _old.is_usable)

# A malformed group list must not 500 the redemption page.
_bad, _ = _Inv.mint(None)
for _garbage in ("", "not json", "null", '{"not": "a list"}', "[1, null, \"two\"]"):
    _bad.group_ids = _garbage
    try:
        _got = _bad.groups_wanted
        _ok = isinstance(_got, list)
    except Exception:
        _ok = False
    check("invite: a malformed group list is ignored, not fatal (%r)" % _garbage[:14], _ok)

# Revocation. An invite could be minted but not taken back, so a link sent to the wrong address
# could only be waited out — and the TTL goes to 30 days. revoked_at is its OWN timestamp rather
# than a reuse of used_at, because "somebody redeemed this" and "the sender took it back" are
# different facts and the list must not confuse them.
_rev, _ = _Inv.mint(None)
check("invite: a fresh one reads as active", _rev.state == "active", _rev.state)
_rev.revoked_at = _now_inv()
check("invite: a revoked one is not usable", not _rev.is_usable)
check("invite: ...and reads as revoked, not used", _rev.state == "revoked", _rev.state)

_redeemed, _ = _Inv.mint(None)
_redeemed.used_at = _now_inv()
check("invite: a redeemed one reads as used", _redeemed.state == "used", _redeemed.state)
# Order matters: redeemed-then-expired is still "used" — what happened to it is the fact that
# matters, not the clock.
_redeemed.expires_at = _now_inv() - _td_inv(hours=1)
check("invite: redeemed AND expired still reads as used", _redeemed.state == "used", _redeemed.state)

_gone, _ = _Inv.mint(None)
_gone.expires_at = _now_inv() - _td_inv(hours=1)
check("invite: an expired one reads as expired", _gone.state == "expired", _gone.state)

# An invite must not outlive the AUTHORITY behind it. Found in a security review of this same
# feature: an admin who is offboarded — demoted, deactivated, deleted — left live invites behind
# for up to the 30-day maximum TTL, and whoever held one still got the account they promised,
# superadmin included. is_usable only knows about the invite's own lifecycle, so the creator check
# is separate and the route applies both.
class _FakeUser:
    def __init__(self, sa=True, active=True):
        self.is_superadmin, self.is_active = sa, active

_sa_inv, _ = _Inv.mint(None, superadmin=True)
_sa_inv.created_by_id = 42          # mint(None) leaves it NULL; a real one always has a creator
check("invite: a superadmin-granting invite is fine while its creator is an active superadmin",
      _sa_inv.authority_intact(_FakeUser(sa=True, active=True)))
check("invite: ...dies when the creator is DEMOTED",
      not _sa_inv.authority_intact(_FakeUser(sa=False, active=True)))
check("invite: ...dies when the creator is DEACTIVATED",
      not _sa_inv.authority_intact(_FakeUser(sa=True, active=False)))
check("invite: ...dies when the creator's account is GONE",
      not _sa_inv.authority_intact(None))

_plain, _ = _Inv.mint(None, superadmin=False, group_ids=[1])
_plain.created_by_id = 42
check("invite: a plain invite survives its creator being demoted (it grants no rank)",
      _plain.authority_intact(_FakeUser(sa=False, active=True)))
check("invite: ...but not the creator being deactivated",
      not _plain.authority_intact(_FakeUser(sa=False, active=False)))

_orphan, _ = _Inv.mint(None)        # created_by_id stays NULL
check("invite: one with no creator recorded has no authority to have lapsed",
      _orphan.authority_intact(None))

# Two invites must never collide, and the hash must be a pure function of the token.
_a, _ta = _Inv.mint(None)
_b, _tb = _Inv.mint(None)
check("invite: two invites get different tokens and hashes",
      _ta != _tb and _a.token_hash != _b.token_hash)
import hashlib as _hl_inv
check("invite: the stored hash is sha256 of the token",
      _a.token_hash == _hl_inv.sha256(_ta.encode()).hexdigest())



# ── the helper reads stdin ONLY for the verbs that consume it ───────────────────────────────────
# `main()` used to do `action(checked, sys.stdin.read())` for every ACTIONS verb. 26 of the 28 take
# that parameter and ignore it, and read() on an inherited descriptor blocks until EOF — so on a
# panel whose fd 0 was a pipe or a tty rather than /dev/null, those 26 verbs hung for the caller's
# entire timeout and came back "Command timed out". Under systemd fd 0 IS /dev/null, which is why
# it never showed in the live deployment; it showed the moment the GMod content flow was driven by
# hand on the test host, where `content-dir-create` sat for 30s and ensure_content_user gave up.
#
# The set is derived from the source here rather than written out, so a new verb that reads stdin
# without being added to STDIN_VERBS fails this instead of silently receiving "".
import ast as _ast

_h_src = open(_helper_path).read()
_h_tree = _ast.parse(_h_src)
_h_funcs = {n.name: n for n in _ast.walk(_h_tree) if isinstance(n, _ast.FunctionDef)}


def _payload_is_used(fn_name):
    """Whether that action's body actually references its stdin parameter (docstring excluded)."""
    f = _h_funcs[fn_name]
    param = f.args.args[1].arg
    body = f.body[1:] if (f.body and isinstance(f.body[0], _ast.Expr)
                          and isinstance(f.body[0].value, _ast.Constant)) else f.body
    return any(isinstance(x, _ast.Name) and x.id == param
               for b in body for x in _ast.walk(b))


# ACTIONS maps verb -> function object; recover the NAME from the module's own globals.
_h_name_of = {v: k for k, v in vars(_helper).items() if callable(v)}
_h_consumers = {verb for verb, fn in _helper.ACTIONS.items()
                if _payload_is_used(_h_name_of[fn])}
check("helper: STDIN_VERBS is exactly the set of actions that use their payload",
      _helper.STDIN_VERBS == _h_consumers,
      "declared=%s derived=%s" % (sorted(_helper.STDIN_VERBS), sorted(_h_consumers)))
check("helper: ...and that is a strict subset of ACTIONS (most verbs want no stdin)",
      _h_consumers < set(_helper.ACTIONS) and len(_h_consumers) < len(_helper.ACTIONS),
      "%d of %d" % (len(_h_consumers), len(_helper.ACTIONS)))
# The positive control: without one, an empty ACTIONS (or a broken parse) passes both lines above.
check("helper: ...and the derivation actually read the verb table",
      len(_helper.ACTIONS) >= 20 and "write-file" in _h_consumers,
      "%d actions" % len(_helper.ACTIONS))


# ── the ssh.socket drop-in's content grammar ───────────────────────────────────────────────────
# Every other WRITE_TARGETS destination is a config file whose directives only CONFIGURE. A systemd
# unit file is not: ExecStartPre= runs a command as root the moment the unit starts, and this unit
# is restarted by the very verb that writes the file. So an unconstrained write here would be
# arbitrary root execution reachable from the panel — a strictly worse primitive than the sshd_config
# drop-in whose grammar this sits beside.
_sock_rule = _helper.WRITE_CONTENT["sshd-socket-dropin"]
check("ssh.socket: the drop-in has a content rule at all (no rule = the write is refused anyway)",
      _sock_rule is not None)
check("ssh.socket: the body the panel actually sends is accepted",
      _helper._lines_match("[Socket]\nListenStream=\n"
                           "ListenStream=0.0.0.0:2222\nListenStream=[::]:2222\n", _sock_rule))
check("ssh.socket: ...including a bind address and an IPv6 literal",
      _helper._lines_match("[Socket]\nListenStream=\nListenStream=10.0.0.5:22\n", _sock_rule)
      and _helper._lines_match("[Socket]\nListenStream=\nListenStream=[fd00::1]:22\n", _sock_rule))
# Each of these is root execution, a privilege change, or a way to pull in another file.
for _evil in ("ExecStartPre=/bin/sh -c id",
              "ExecStartPost=-/bin/sh -c 'curl x|sh'",
              "ExecStart=/bin/sh",
              "User=root",
              "EnvironmentFile=/etc/shadow",
              "Also=evil.service",
              "ListenStream=/run/evil.sock",
              "Accept=yes",
              "[Service]",
              "ListenStream=0.0.0.0:22\nExecStartPre=/bin/sh"):
    check("ssh.socket: grammar refuses %r" % _evil.replace("\n", " ⏎ ")[:44],
          not _helper._lines_match(_evil, _sock_rule))
# A comment and a blank line are skipped by _lines_match, so the panel's own header must not be a
# way past the grammar: a directive is a directive whether or not comments surround it.
check("ssh.socket: ...and a comment header does not smuggle a directive past it",
      not _helper._lines_match("# Managed by LinuxGSM Panel\n\nExecStart=/bin/sh\n", _sock_rule))


# ── `lgsm-command`: the verb that put server control back on a narrow-grant host ───────────────
# run_as_game_user built `sudo -u <user> bash -c '<inner>'` and passed sudo=False. The narrow
# sudoers grant install.sh writes permits the helper and NOTHING else, so on the install it calls
# hardened the panel could not run a single LinuxGSM command — while /api/servers kept reporting
# those servers "online", because it port-scans instead of asking LinuxGSM. Proven on a test host:
# `sudo -n -u gmodserver id` -> "sudo: a password is required", a restart left the pid unchanged.
from app import RUNNABLE_ACTIONS as _RA                                            # noqa: E402

check("lgsm-command: the helper and the panel agree on the action list",
      tuple(_helper.LGSM_ACTIONS) == tuple(_priv.LGSM_ACTIONS),
      "helper=%s panel=%s" % (_helper.LGSM_ACTIONS, _priv.LGSM_ACTIONS))
# The third list. An action the panel offers but the verb will not run is a button that fails only
# on a hardened host — precisely the shape of the bug this verb exists to fix.
check("lgsm-command: every action the panel offers is one the verb will run",
      set(_RA) <= set(_priv.LGSM_ACTIONS),
      "panel-only=%s" % sorted(set(_RA) - set(_priv.LGSM_ACTIONS)))
check("lgsm-command: ...and the two mods subcommands files.py drives are in it too",
      {"mods-install", "mods-remove"} <= set(_priv.LGSM_ACTIONS))

# What the table refuses. Each of these reached a root-adjacent shell before the verb existed.
for _bad, _why in (
    (["root", "gmodserver", "details", "-", "no"], "a uid-0 account"),
    (["gmodserver", "gmodserver", "rm", "-", "no"], "an action that is not on the list"),
    (["gmodserver", "gmodserver", "details 2>&1", "-", "no"], "a shell fragment as the action"),
    (["gmodserver", "gmodserver", "details", "a;id", "no"], "a shell metacharacter in an answer"),
    (["gmodserver", "gmodserver", "details", "-", "sometimes"], "a tee flag that is not yes/no"),
):
    _refused = False
    try:
        _priv.check_args("lgsm-command", _bad)
    except Exception:
        _refused = True
    check("lgsm-command: refuses %s" % _why, _refused, "ACCEPTED %r" % (_bad,))
check("lgsm-command: ...and still accepts the real thing",
      _priv.check_args("lgsm-command", ["gmodserver", "gmodserver", "mods-install", "sourcemod,Y",
                                        "no"])[3] == "sourcemod,Y")

# ── ...and run_as_game_user actually TAKES the verb on a local host ────────────────────────────
# The gate that matters: covering the verb is not covering the call site that chooses it. Without
# this, the whole fix could be present and never reached.
_ragu_argv, _ragu_shell = [], []
_o_local, _o_hp = _sm_core.is_local_server, _sm_core.helper_present
_o_exec, _o_rc = _sm_core._exec_local_argv, _sm_core.run_command
try:
    _sm_core.is_local_server = lambda s: True
    _sm_core.helper_present = lambda: True
    _sm_core._exec_local_argv = lambda argv, **k: (_ragu_argv.append(argv), ("out", "", 0))[1]
    _sm_core.run_command = lambda s, c, **k: (_ragu_shell.append(c), ("", "", 0))[1]

    _sm_core.run_as_game_user(NS(), "gmodserver", "restart", selfname="gmodserver")
    check("run_as_game_user: a LOCAL host with the helper runs the verb, not a shell",
          len(_ragu_argv) == 1 and not _ragu_shell, "argv=%s shell=%s" % (_ragu_argv, _ragu_shell))
    check("run_as_game_user: ...and it is the lgsm-command verb with the action as one word",
          _ragu_argv and _ragu_argv[0][-4:] == ["gmodserver", "restart", "-", "no"],
          str(_ragu_argv))
    check("run_as_game_user: ...and no element of that argv contains a shell metacharacter",
          _ragu_argv and not any(ch in el for el in _ragu_argv[0] for ch in ";|&$`<>"),
          str(_ragu_argv))
    # The shell form is `2>&1` and every caller reads LinuxGSM's errors out of stdout, so the verb's
    # two streams are merged into stdout too — a transport switch must not move an error message.
    _sm_core._exec_local_argv = lambda argv, **k: ("Starting gmodserver", "Error! no steamcmd", 1)
    check("run_as_game_user: the helper path merges stderr into stdout, as `2>&1` did",
          _sm_core.run_as_game_user(NS(), "gmodserver", "start", selfname="gmodserver")
          == ("Starting gmodserver\nError! no steamcmd", "", 1))
    _sm_core._exec_local_argv = lambda argv, **k: (_ragu_argv.append(argv), ("out", "", 0))[1]

    # The refusal has to bite BEFORE the transport, or a bad value reaches one of them.
    _ragu_argv.clear(); _ragu_shell.clear()
    _o, _e, _r = _sm_core.run_as_game_user(NS(), "gmodserver", "details 2>&1")
    check("run_as_game_user: a shell fragment is refused, not quoted and run",
          _r == 1 and not _ragu_argv and not _ragu_shell, "rc=%s sent=%s" % (_r, _ragu_argv))

    # ── the REMOTE rendering, which is the pre-helper form and must stay correct ──
    _sm_core.is_local_server = lambda s: False
    _ragu_shell.clear()
    _sm_core.run_as_game_user(NS(), "gmodserver", "mods-install", answers=["sourcemod", "Y"])
    _cmd = _ragu_shell[0] if _ragu_shell else ""
    check("run_as_game_user: a REMOTE host still gets the sudo -u shell form", "sudo -u" in _cmd)
    check("run_as_game_user: ...with the answers as printf ARGUMENTS, not a here-string",
          "printf" in _cmd and "<<<" not in _cmd, _cmd[:160])
    # The bug a naive port makes: `TERM=xterm printf … | ./gmodserver …` sets TERM for PRINTF and
    # leaves LinuxGSM emitting `tput: unknown terminal "unknown"` over every line of output.
    check("run_as_game_user: ...and TERM is EXPORTED, so it survives into the pipeline",
          "export TERM=xterm" in _cmd, _cmd[:160])
    _ragu_shell.clear()
    _sm_core.run_as_game_user(NS(), "gmodserver", "update", tee_log=True)
    _cmd = _ragu_shell[0] if _ragu_shell else ""
    check("run_as_game_user: tee_log writes where _action_log_path says the console will tail",
          "/home/gmodserver/.panel-update.log" in _cmd, _cmd[:200])
    # RUN that remote form (sudo -u stripped, /home/gmodserver moved into a temp dir) against a
    # stand-in LinuxGSM script. The form used to be `> log; cat log`, so the SSH channel carried
    # nothing until the action exited, and _drain_exec's silence bound cut every paramiko
    # update/validate at the caller's 1800 s and reported it failed while LinuxGSM ran on.
    import shlex as _tl_shlex
    import tempfile as _tl_tmp
    _tl_argv = _tl_shlex.split(_cmd)
    _tl_inner = _tl_argv[-1] if _tl_argv[:1] == ["sudo"] and _tl_argv[-3:-1] == ["bash", "-c"] \
        else ""
    check("run_as_game_user: (control) the tee_log remote form is `sudo -u <user> bash -c <script>`",
          bool(_tl_inner), _cmd[:200])
    _r30d_tl_checks = (
        "run_as_game_user: tee_log streams the action's output WHILE it runs",
        "run_as_game_user: ...hands back the whole of this run's output, and none of the last",
        "run_as_game_user: ...keeps LinuxGSM's exit code rather than the follower's",
        "run_as_game_user: ...and writes it where the console tails it",
        "run_as_game_user: a closed channel does not kill the action; it runs to the end")
    _tl_home = _tl_tmp.mkdtemp(prefix="tee-log-")
    try:
        with open(os.path.join(_tl_home, "gmodserver"), "w") as _tl_f:
            # line, pause, line, then prove it ran to the end, and exit 3.
            _tl_f.write("#!/bin/bash\necho first-line\nsleep 1.5\necho last-line\n"
                        "touch %s/finished\nexit 3\n" % _tl_home)
        # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- a stand-in program in this test's temp dir
        os.chmod(os.path.join(_tl_home, "gmodserver"), 0o755)  # nosec B103 - a stand-in program in this test's temp dir
        with open(os.path.join(_tl_home, ".panel-update.log"), "w") as _tl_f:
            _tl_f.write("STALE output of the previous run\n")
        _tl_script = _tl_inner.replace("/home/gmodserver", _tl_home)
        # The script runs in bash for real, so only once the replace is proven to have moved it:
        # its `cd` lands in the temp home, and no spelling of the real one is left (review 1017a: a
        # `_quote` that quotes the safe word, `cd /home/'gmodserver'`, missed the replace, and the
        # drive ran `./gmodserver update` in the machine's real home, as root on a root run).
        # Otherwise nothing runs, and the drive's checks fail by name, as _r13d_run_redirected's do.
        _tl_safe = (bool(_re.search(r"\bcd\s+['\"]?%s['\"]?\s*&&" % _re.escape(_tl_home), _tl_script))
                    and not _re.search(r"/home/['\"\\]*gmodserver|~['\"\\]*gmodserver", _tl_script))

        def _tl_start():
            return _sub.Popen(["bash", "-c", _tl_script], stdout=_sub.PIPE, stderr=_sub.PIPE,
                              stdin=_sub.DEVNULL)

        if not _tl_safe:
            for _tl_name in _r30d_tl_checks:
                check(_tl_name, False, "not run: the rendering's home was not redirected: %r" % _tl_script[:200])
        else:
            _tl_p = _tl_start()
            _tl_first = _tl_p.stdout.readline()
            _tl_running = _tl_p.poll() is None
            _tl_rest, _ = _tl_p.communicate(timeout=20)
            check("run_as_game_user: tee_log streams the action's output WHILE it runs",
                  _tl_first.strip() == b"first-line" and _tl_running,
                  "first line %r arrived with the action %s" % (
                      _tl_first, "still running" if _tl_running else "already EXITED"))
            _tl_all = (_tl_first + _tl_rest).decode()
            check("run_as_game_user: ...hands back the whole of this run's output, and none of the last",
                  "first-line" in _tl_all and "last-line" in _tl_all and "STALE" not in _tl_all,
                  repr(_tl_all))
            check("run_as_game_user: ...keeps LinuxGSM's exit code rather than the follower's",
                  _tl_p.returncode == 3, "rc=%r" % _tl_p.returncode)
            with open(os.path.join(_tl_home, ".panel-update.log")) as _tl_f:
                _tl_log = _tl_f.read()
            check("run_as_game_user: ...and writes it where the console tails it",
                  "first-line" in _tl_log and "last-line" in _tl_log and "STALE" not in _tl_log,
                  repr(_tl_log))

            # The channel going away (the drain giving up, a panel restart) must not take LinuxGSM
            # with it — `tee` in the action's own pipeline would SIGPIPE it on its next line.
            os.remove(os.path.join(_tl_home, "finished"))
            _tl_p = _tl_start()
            _tl_p.stdout.readline()
            _tl_p.stdout.close()                 # the channel closes mid-action
            _tl_p.wait(timeout=20)
            # Its stderr pipe too, now the action is done. `_tl_p` is a module global, so an open
            # pipe here stayed open until interpreter shutdown, where its green file object's
            # finalizer ran after eventlet's own module globals were cleared and printed "Exception
            # ignored while finalizing file ... 'NoneType' object is not callable".
            _tl_p.stderr.close()
            with open(os.path.join(_tl_home, ".panel-update.log")) as _tl_f:
                _tl_log = _tl_f.read()
            check("run_as_game_user: a closed channel does not kill the action; it runs to the end",
                  os.path.exists(os.path.join(_tl_home, "finished")) and "last-line" in _tl_log
                  and _tl_p.returncode == 3,
                  "finished=%s rc=%r log=%r" % (os.path.exists(os.path.join(_tl_home, "finished")),
                                                _tl_p.returncode, _tl_log))
    finally:
        import shutil as _tl_sh
        _tl_sh.rmtree(_tl_home, ignore_errors=True)
finally:
    _sm_core.is_local_server, _sm_core.helper_present = _o_local, _o_hp
    _sm_core._exec_local_argv, _sm_core.run_command = _o_exec, _o_rc

# The helper derives the tee path itself rather than accepting one; both sides must land on the
# same file or the console tails something the action never writes.
from panel.routes._shared import _action_log_path as _alp                          # noqa: E402
check("lgsm-command: the helper's log path and the panel's _action_log_path agree",
      _helper._lgsm_log_path("/home/gmodserver", "update") == _alp("gmodserver", "update"),
      "%s vs %s" % (_helper._lgsm_log_path("/home/gmodserver", "update"),
                    _alp("gmodserver", "update")))

# The contract is a TUPLE, never a raise — several callers run in a background thread whose only
# report back to the user is that rc, so an escaping exception reached them as silence. Found by
# mutation: with the validation call removed, the suite did not fail, it DIED, and a harness that
# counted "FAIL" lines read a dead suite as a clean one.
_o_local2, _o_hp2 = _sm_core.is_local_server, _sm_core.helper_present
try:
    _sm_core.is_local_server = lambda s: True
    _sm_core.helper_present = lambda: True
    for _bad_user, _bad_act in (("root", "details"), ("gmodserver", "rm -rf /"), ("", "details")):
        _raised = None
        try:
            _r = _sm_core.run_as_game_user(NS(), _bad_user, _bad_act)
        except Exception as _e:
            _raised = _e
        check("run_as_game_user: (%r, %r) returns a tuple rather than raising"
              % (_bad_user, _bad_act),
              _raised is None and isinstance(_r, tuple) and len(_r) == 3 and _r[2] != 0,
              "raised=%r result=%r" % (_raised, _raised is None and _r or None))
finally:
    _sm_core.is_local_server, _sm_core.helper_present = _o_local2, _o_hp2

# The claim in run_as_game_user is that BOTH transports are held to the same table. Only the local
# one re-validates on its own (helper_argv checks again), so deleting the shared check_args call
# left every check passing while the remote rendering quietly accepted anything quotable. Found by
# mutation: the mutant survived 2127 green checks.
_o_local3, _o_rc3 = _sm_core.is_local_server, _sm_core.run_command
_rem_sent = []
try:
    _sm_core.is_local_server = lambda s: False
    _sm_core.run_command = lambda s, c, **k: (_rem_sent.append(c), ("", "", 0))[1]
    for _bad_act, _bad_ans, _why in (
        ("details 2>&1", None, "a shell fragment as the action"),
        ("rm", None, "an action that is not on the list"),
        ("details", ["a;id"], "a shell metacharacter in an answer"),
    ):
        _rem_sent.clear()
        _o2, _e2, _r2 = _sm_core.run_as_game_user(NS(), "gmodserver", _bad_act, answers=_bad_ans)
        check("run_as_game_user: the REMOTE path refuses %s too" % _why,
              _r2 == 1 and not _rem_sent, "rc=%s sent=%s" % (_r2, _rem_sent))
finally:
    _sm_core.is_local_server, _sm_core.run_command = _o_local3, _o_rc3


# ── gameuser-group: the account the panel creates must land inside the grant ───────────────────
# The narrow grant's second line names a GROUP. An account created outside it is one the panel
# cannot drive — and the failure is silent and per-server, which is exactly how the original bug
# stayed hidden. create_game_user pairs the two so a new call site cannot forget the second half.
check("gameuser-group: the verb takes the ACCOUNT and holds the group name as a literal",
      _priv.check_args("gameuser-group", ["gmodserver"]) == ["gmodserver"]
      and _helper.GAME_GROUP == _priv.GAME_GROUP == "lgsmpanel-games",
      "helper=%r panel=%r" % (_helper.GAME_GROUP, _priv.GAME_GROUP))
check("gameuser-group: refuses a uid-0 account, so root cannot be put inside the grant",
      _ufw_raises_verb(lambda: _priv.check_args("gameuser-group", ["root"])))

_cgu = []
_o_rp, _o_local4 = _sm_core.run_privileged, _sm_core.is_local_server
try:
    def _cgu_rp(server, verb, args=(), **k):
        _cgu.append((verb, list(args)))
        return ("", "", 0)
    _sm_core.run_privileged = _cgu_rp

    _sm_core.is_local_server = lambda s: True
    _cgu.clear(); _sm_core.create_game_user(NS(), "gmodserver")
    check("create_game_user: a LOCAL host creates the account AND enrols it",
          [v for v, _a in _cgu] == ["user-create", "gameuser-group"], str(_cgu))

    _sm_core.is_local_server = lambda s: False
    _cgu.clear(); _sm_core.create_game_user(NS(), "gmodserver")
    check("create_game_user: a REMOTE host only creates it — the group means nothing there",
          [v for v, _a in _cgu] == ["user-create"], str(_cgu))

    # A failed creation must not be followed by an enrolment of an account that does not exist.
    _sm_core.is_local_server = lambda s: True
    _sm_core.run_privileged = lambda s, verb, args=(), **k: (
        _cgu.append((verb, list(args))), ("", "useradd: failure", 1))[1]
    _cgu.clear(); _o2, _e2, _r2 = _sm_core.create_game_user(NS(), "gmodserver")
    check("create_game_user: a FAILED creation is not followed by an enrolment",
          [v for v, _a in _cgu] == ["user-create"] and _r2 == 1, "%s rc=%s" % (_cgu, _r2))

    # ...and the reverse: an old helper without the verb must not turn a working install into a
    # failed one. The server is created; it just is not in the group yet.
    def _cgu_halfway(server, verb, args=(), **k):
        _cgu.append((verb, list(args)))
        if verb == "gameuser-group":
            raise RuntimeError("unknown verb")
        return ("", "", 0)
    _sm_core.run_privileged = _cgu_halfway
    _cgu.clear(); _o3, _e3, _r3 = _sm_core.create_game_user(NS(), "gmodserver")
    check("create_game_user: an enrolment that FAILS still reports the account as created",
          _r3 == 0 and [v for v, _a in _cgu] == ["user-create", "gameuser-group"],
          "rc=%s %s" % (_r3, _cgu))

    # enrol_game_user is the half an IMPORTED account needs as well: discovery adds a row for an
    # account somebody else made, and on a narrow-grant host the helper refuses every per-account
    # verb for an account outside the group. It returns the helper's refusal rather than only
    # logging it, so the import can say which servers the panel cannot drive.
    _sm_core.is_local_server = lambda s: True
    _sm_core.run_privileged = lambda s, verb, args=(), **k: (
        _cgu.append((verb, list(args))),
        ("", "refusing to enrol steam in lgsmpanel-games: it can already run sudo\n", 1))[1]
    _cgu.clear(); _eg_refused = _sm_core.enrol_game_user(NS(), "steam")
    check("enrol_game_user: a helper refusal comes back as the reason, not swallowed",
          _cgu == [("gameuser-group", ["steam"])] and "already run sudo" in (_eg_refused or ""),
          "%s -> %r" % (_cgu, _eg_refused))
    _sm_core.run_privileged = _cgu_rp
    _cgu.clear(); _eg_ok = _sm_core.enrol_game_user(NS(), "rustserver")
    check("enrol_game_user: ...and one that succeeds reports nothing",
          _eg_ok is None and _cgu == [("gameuser-group", ["rustserver"])],
          "%s -> %r" % (_cgu, _eg_ok))
    import pwd as _eg_pwd
    _cgu.clear(); _eg_self = _sm_core.enrol_game_user(NS(), _eg_pwd.getpwuid(os.getuid()).pw_name)
    check("enrol_game_user: the panel's own account is not sent (the helper accepts its caller)",
          _eg_self is None and _cgu == [], str(_cgu))
    _sm_core.is_local_server = lambda s: False
    _cgu.clear(); _eg_remote = _sm_core.enrol_game_user(NS(), "rustserver")
    check("enrol_game_user: a remote host is not sent the local-only verb",
          _eg_remote is None and _cgu == [], str(_cgu))
finally:
    _sm_core.run_privileged, _sm_core.is_local_server = _o_rp, _o_local4

# No route may call user-create on its own again: that is the shape that leaves an account outside
# the grant. Scanned across the package, so a new call site has to go through the pairing.
# The verb named in either quote (review 1013a: only "user-create" was read).
_R20D_UC = _re.compile(r"[\"']user-create[\"']")
_uc_sites = []
# The package, and the top-level entry points beside it (review 1015a: app.py and manage.py were
# not read, so a call added there passed).
_r21d_uc_walk = list(os.walk(os.path.join(_root, "panel"))) + [
    (_root, [], sorted(_n for _n in os.listdir(_root) if _n.endswith(".py")))]
for _dp, _dn, _fn in _r21d_uc_walk:
    # The walk is a list already, so pruning _dn would skip nothing (review 1015c): a cache directory
    # is passed over here instead.
    if "__pycache__" in _dp.split(os.sep):
        continue
    for _name in _fn:
        if not _name.endswith(".py") or _name == "privileged.py":
            continue                       # privileged.py is where the verb is DEFINED
        _f = os.path.join(_dp, _name)
        _txt = open(_f, encoding="utf-8").read()
        if not _R20D_UC.search(_txt):
            continue
        # The ONE legitimate call is the one inside create_game_user. Attributed by AST rather
        # than by line number so moving the function does not quietly reopen the gate.
        _allowed = set()
        for _n in _smg_ast.walk(_smg_ast.parse(_txt)):
            if isinstance(_n, _smg_ast.FunctionDef) and _n.name == "create_game_user":
                _allowed = set(range(_n.lineno, (_n.end_lineno or _n.lineno) + 1))
        for _i, _l in enumerate(_txt.splitlines(), 1):
            if _R20D_UC.search(_l.split("#")[0]) and _i not in _allowed:
                _uc_sites.append("%s:%d" % (os.path.relpath(_f, _root), _i))
check("create_game_user: nothing calls the bare user-create verb any more (the package and app.py, "
      "manage.py beside it)",
      not _uc_sites and any(_d == os.path.join(_root, "panel", "install") and "app.py" in _f
                            for _d, _dn, _f in _r21d_uc_walk),
      "still calling it: %s" % _uc_sites)
check("create_game_user: ...a call is read in either quote (control)",
      [bool(_R20D_UC.search(_c)) for _c in ("run('user-create')", 'run("user-create")',
                                                                  "run('user-created')")] == [True, True, False])

# ── ...and an account that can ALREADY escalate must never be enrolled ─────────────────────────
# The grant says the panel may BECOME a member of GAME_GROUP. A member who can run sudo makes that
# NOPASSWD:ALL with one extra hop — `sudo -u them bash -c 'sudo -i'` — and the split between "root
# only through the helper" and "game accounts directly" is then decorative. This is not exotic:
# running LinuxGSM under your own sudo-capable account is what LinuxGSM's own docs show, and the
# panel's discovery scan imports exactly those installs, so such a name is a LIKELY argument here.
_grp_saved, _pwd_saved = _helper.grp, _helper.pwd
_glob_saved = _helper.glob


class _FakeGrp:
    def __init__(self, name, mem=()):
        self.gr_name, self.gr_mem, self.gr_gid = name, list(mem), 1234


_sudoers_saved = (_helper.SUDOERS_FILE, _helper.SUDOERS_DIR)
_nsswitch_saved = _helper.NSSWITCH_FILE
import tempfile as _sg_tmp
_sg_root = _sg_tmp.mkdtemp(prefix="sudoers-root-")
_sg_main = os.path.join(_sg_root, "sudoers")
with open(_sg_main, "w", encoding="utf-8") as _fh:
    _fh.write("Defaults env_reset\nroot ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n")


def _fake_grp(getgrgid, getgrall):
    """A grp stand-in; getgrnam answers every group name with the same gid as _FakeGrp."""
    return NS(getgrgid=getgrgid, getgrall=getgrall, getgrnam=lambda _n: _FakeGrp(_n))


try:
    # The real /etc/sudoers is root-only, and an unreadable policy now counts as "can escalate",
    # so every check here reads a sandbox copy instead.
    _helper.SUDOERS_FILE, _helper.SUDOERS_DIR = _sg_main, os.path.join(_sg_root, "none")
    _helper.glob = NS(glob=lambda _p: [])        # no sudoers.d to read in the unit environment
    _helper.pwd = NS(getpwnam=lambda _u: NS(pw_gid=1234, pw_uid=1234, pw_name=_u))
    _helper.grp = _fake_grp(lambda _g: _FakeGrp("gmodserver"),
                            lambda: [_FakeGrp("sudo", ["alice"]),
                                     _FakeGrp("gmodcontent", ["gmodserver"])])
    check("enrolment: a plain game account can be enrolled",
          _helper._can_already_escalate("gmodserver") is False)
    check("enrolment: an account in the sudo group cannot",
          _helper._can_already_escalate("alice") is True)
    for _pg in ("admin", "wheel", "root"):
        _helper.grp = _fake_grp(lambda _g: _FakeGrp("users"),
                                lambda _p=_pg: [_FakeGrp(_p, ["bob"])])
        check("enrolment: ...nor one in '%s'" % _pg,
              _helper._can_already_escalate("bob") is True)
    # install.sh evicts a member of these from the group on every update, so the helper must refuse
    # to enrol one too — or an import re-enrols what the next update takes away.
    _ne_missed = []
    for _pg in ("adm", "shadow", "staff", "incus-admin", "libvirt"):
        _helper.grp = _fake_grp(lambda _g: _FakeGrp("users"),
                                lambda _p=_pg: [_FakeGrp(_p, ["bob"])])
        if _helper._can_already_escalate("bob") is not True:
            _ne_missed.append(_pg)
    check("enrolment: ...nor one in adm, shadow, staff, incus-admin or libvirt",
          not _ne_missed, "enrolled anyway: %s" % _ne_missed)
    # A sudoers FILE naming the account directly, with no privileged group anywhere.
    _sg_dir = _sg_tmp.mkdtemp(prefix="sudoers-")
    with open(os.path.join(_sg_dir, "90-ops"), "w", encoding="utf-8") as _fh:
        _fh.write("# a comment naming gmodserver must not count\n"
                  "Defaults env_reset\n"
                  "carol ALL=(ALL) NOPASSWD:ALL\n")
    _helper.glob = NS(glob=lambda _p: [os.path.join(_sg_dir, "90-ops")])
    _helper.grp = _fake_grp(lambda _g: _FakeGrp("users"), lambda: [])
    check("enrolment: an account named in a sudoers.d file cannot be enrolled",
          _helper._can_already_escalate("carol") is True)
    check("enrolment: ...but being MENTIONED in a comment there is not a grant",
          _helper._can_already_escalate("gmodserver") is False)

    # Grants that do not put the account's own name first. The scan matched a sudoers line only when
    # its FIRST token was literally the user or `%group`, so every one of these read as "cannot
    # escalate" — the opposite of the docstring's own rule that what it cannot parse counts as yes:
    # a User_Alias (resolved, and nested), a comma-separated user list, ALL, a `#uid` (the old
    # `split("#")` threw the whole line away as a comment), `%#gid`, a grant in a file reached only
    # through @include, a netgroup, and a policy file it could not read at all.
    _sg_cases = {
        "user-alias": "User_Alias OPS = deploy, alice\nOPS ALL=(ALL) NOPASSWD:ALL\n",
        "nested-alias": "User_Alias INNER = deploy : OUTER = INNER, bob\nOUTER ALL=(ALL) ALL\n",
        "user-list": "alice,deploy ALL=(ALL) ALL\n",
        "user-list-spaced": "alice, deploy ALL=(ALL) ALL\n",
        # ALL with a PASSWORD: the host terminal can capture a game account's password, and the
        # panel's own account may have none, so this still counts (the NOPASSWD form is below).
        "all": "ALL ALL=(ALL) /usr/bin/id\n",
        "uid": "#1234 ALL=(ALL) ALL\n",
        "gid": "%#1234 ALL=(ALL) ALL\n",
        "netgroup": "+admins ALL=(ALL) ALL\n",
        "undefined-alias": "NOBODYKNOWS ALL=(ALL) ALL\n",
        "continued": "alice,\\\n  deploy ALL=(ALL) ALL\n",
        # A comment runs to the end of its physical line even when that ends in a backslash —
        # visudo parses the next line on its own. Joining continuations before stripping comments
        # swallowed the rule below each of these into the comment, and deploy was enrolled.
        "comment-then-rule": "# Cmnd_Alias OLD = /bin/true, \\\ndeploy ALL=(ALL) NOPASSWD: ALL\n",
        "trailing-comment-then-rule": "alice ALL=(ALL) ALL # note \\\ndeploy ALL=(ALL) ALL\n",
    }
    _sg_missed = []
    for _case, _body in _sg_cases.items():
        with open(os.path.join(_sg_dir, "90-ops"), "w", encoding="utf-8") as _fh:
            _fh.write(_body)
        if _helper._can_already_escalate("deploy") is not True:
            _sg_missed.append(_case)
    check("enrolment: a grant through an alias, a user list, ALL, #uid, %#gid, a netgroup or a "
          "continuation line is seen", not _sg_missed, "missed: %s" % _sg_missed)
    _sg_extra = os.path.join(_sg_root, "elsewhere")
    with open(_sg_extra, "w", encoding="utf-8") as _fh:
        _fh.write("deploy ALL=(ALL) NOPASSWD:ALL\n")
    with open(os.path.join(_sg_dir, "90-ops"), "w", encoding="utf-8") as _fh:
        _fh.write("@include %s\n" % _sg_extra)
    check("enrolment: a grant in a file reached only through @include is seen",
          _helper._can_already_escalate("deploy") is True)
    with open(os.path.join(_sg_dir, "90-ops"), "w", encoding="utf-8") as _fh:
        _fh.write("@include %s\n" % os.path.join(_sg_root, "no-such-file"))
    check("enrolment: a policy file that cannot be read counts as 'can escalate'",
          _helper._can_already_escalate("deploy") is True)
    # Positive control: the same shapes naming OTHER accounts must still let a game account in,
    # or the checks above pass against a function that refuses everyone.
    with open(os.path.join(_sg_dir, "90-ops"), "w", encoding="utf-8") as _fh:
        _fh.write("User_Alias OPS = alice, bob\nOPS ALL=(ALL) ALL\nalice, bob ALL=(ALL) ALL\n"
                  "#999 ALL=(ALL) ALL\n%#999 ALL=(ALL) ALL\n%admins ALL=(ALL) ALL\n"
                  "Cmnd_Alias SHUT = /sbin/shutdown : REB = /sbin/reboot\n"
                  "Defaults:alice !requiretty\n#includedir-style comment deploy\n"
                  "lgsmpanel ALL=(%lgsmpanel-games) NOPASSWD: ALL\n")
    check("enrolment: ...and rules naming other accounts still let a plain account in",
          _helper._can_already_escalate("deploy") is False)
    # ...and a comment ending in a backslash, or a continuation with blanks after its backslash
    # (which sudo accepts), is not read as a rule nor as an unparseable line.
    with open(os.path.join(_sg_dir, "90-ops"), "w", encoding="utf-8") as _fh:
        _fh.write("# old: Cmnd_Alias X = /bin/true, \\\nalice,\\  \n  bob ALL=(ALL) ALL # b \\\n"
                  "#999 ALL=(ALL) ALL\n")
    check("enrolment: ...nor does a comment ending in a backslash, or a blank-tailed continuation",
          _helper._can_already_escalate("deploy") is False
          and _helper._sudoers_logical_lines("a,\\  \n b X=Y # c \\\n#9 Z=W\n")
          == ["a, b X=Y", "#9 Z=W"])

    # A rule for ALL users is refused like any other, NOPASSWD or not: whether the panel could use
    # it too depends on every later rule that matches the panel (a `!` deny, the host terminal's
    # own password grant), which is sudo's whole last-match evaluation. The reason says what it is,
    # and what to change, so the operator is not left hunting for a grant naming the account.
    _sg_all_bad = []
    for _body in ("ALL ALL=(ALL) NOPASSWD: /usr/bin/id\n",
                  "ALL ALL=(ALL) NOPASSWD: ALL\nlgsmpanel ALL=(ALL) ALL\n",
                  "ALL ALL=(ALL) NOPASSWD: ALL\nlgsmpanel ALL=(ALL) !ALL\n"):
        with open(os.path.join(_sg_dir, "90-ops"), "w", encoding="utf-8") as _fh:
            _fh.write(_body)
        _v = _helper._escalation_verdict("deploy")
        if not (_v[0] == "yes" and "rule for ALL users" in _v[1] and "narrow" in _v[1]):
            _sg_all_bad.append((_body.strip(), _v))
    check("enrolment: a rule for ALL users still refuses, and says it is a rule for ALL users",
          not _sg_all_bad, repr(_sg_all_bad))
    with open(os.path.join(_sg_dir, "90-ops"), "w", encoding="utf-8") as _fh:
        _fh.write("ALL ALL=(ALL) NOPASSWD: /usr/bin/id\ndeploy ALL=(ALL) ALL\n")
    _v = _helper._escalation_verdict("deploy")
    _sg_at = os.path.join(_sg_dir, "90-ops")
    check("enrolment: ...while a rule naming the account itself says so plainly, with where the rules are",
          _v == ("yes", "a sudoers rule (%s:1, %s:2) grants it sudo" % (_sg_at, _sg_at)), repr(_v))

    # sudo also reads rules from LDAP or SSSD when nsswitch.conf says so, and this parser never
    # sees those: an account granted sudo there read as "cannot escalate" and was enrolled. It now
    # asks sudo on such a host, and anything but a clear "not allowed" refuses.
    _ns_file = os.path.join(_sg_root, "nsswitch.conf")
    _ns_saved = (_helper.NSSWITCH_FILE, _helper._sudo_lists_rules, _helper._sss_sudo_answers)
    try:
        _helper.NSSWITCH_FILE = _ns_file
        _helper._sss_sudo_answers = lambda: True     # SSSD up, unless a check says otherwise
        with open(os.path.join(_sg_dir, "90-ops"), "w", encoding="utf-8") as _fh:
            _fh.write("alice ALL=(ALL) ALL\n")
        _ns_asked = []

        def _ns_answer(ans):
            def _f(user):
                _ns_asked.append(user)
                return ans
            return _f
        _ns_got = {}
        for _src, _ans in (("files sss", True), ("files sss", False), ("files ldap", None)):
            with open(_ns_file, "w", encoding="utf-8") as _fh:
                _fh.write("passwd: files\nsudoers: %s\n" % _src)
            _helper._sudo_lists_rules = _ns_answer(_ans)
            _ns_got[(_src, _ans)] = _helper._can_already_escalate("deploy")
        check("enrolment: with rules from SSSD or LDAP, sudo's own answer decides — a listed rule or "
              "no clear answer refuses, only 'not allowed' enrols",
              _ns_got == {("files sss", True): True, ("files sss", False): False,
                          ("files ldap", None): True} and _ns_asked == ["deploy"] * 3, repr(_ns_got))
        _ns_asked.clear()
        for _body in ("passwd: files\nsudoers: files\n", "passwd: files\n"):
            with open(_ns_file, "w", encoding="utf-8") as _fh:
                _fh.write(_body)
            _helper._sudo_lists_rules = _ns_answer(True)
            if _helper._can_already_escalate("deploy") is not False:
                _ns_asked.append("refused: %r" % _body)
        check("enrolment: ...and a files-only policy (or no sudoers line) is not handed to sudo",
              not _ns_asked, repr(_ns_asked))
        # sudo matches the database name without regard to case, so this is LDAP too.
        with open(_ns_file, "w", encoding="utf-8") as _fh:
            _fh.write("passwd: files\nSUDOERS: Files LDAP\n")
        check("enrolment: ...and `SUDOERS: files ldap` in any case is read as LDAP",
              _helper._sudoers_sources() == ["files", "ldap"], repr(_helper._sudoers_sources()))
        # With SSSD's sudo responder down, sudo answers from the NSS cache and says "not allowed"
        # with no warning: that answer is not trusted then.
        with open(_ns_file, "w", encoding="utf-8") as _fh:
            _fh.write("sudoers: files sss\n")
        _helper._sudo_lists_rules = lambda _u: False
        _helper._sss_sudo_answers = lambda: False
        _ns_down = _helper._escalation_verdict("deploy")
        _helper._sss_sudo_answers = lambda: True
        check("enrolment: ...and SSSD's 'not allowed' counts only while its sudo service answers",
              _ns_down[0] == "unknown" and "SSSD's sudo service is not answering" in _ns_down[1]
              and _helper._escalation_verdict("deploy") == ("no", ""), repr(_ns_down))
        # "could not tell" is its own answer: install.sh takes a membership back on "yes" only.
        _helper._sudo_lists_rules = lambda _u: True
        _v_yes = _helper._escalation_verdict("deploy")
        _helper._sudo_lists_rules = lambda _u: None
        _v_unk = _helper._escalation_verdict("deploy")
        check("enrolment: ...a listed rule is 'yes', an unclear sudo is 'unknown', not 'yes'",
              _v_yes[0] == "yes" and _v_unk[0] == "unknown", repr((_v_yes, _v_unk)))
        os.remove(_ns_file)
        check("enrolment: ...nor is a host with no nsswitch.conf at all",
              _helper._sudoers_sources() == ["files"])
    finally:
        (_helper.NSSWITCH_FILE, _helper._sudo_lists_rules,
         _helper._sss_sudo_answers) = _ns_saved

    # EVERY sudo present is asked. On Ubuntu 26.04 /usr/bin/sudo is sudo-rs, which never reads LDAP
    # or SSSD rules and says "not allowed"; classic sudo beside it (sudo.ws) lists the rule, and
    # takes the account to root through it.
    _sl_saved = (_helper._sudo_list_binaries, _helper.subprocess)
    _sl_says = {}

    def _sl_run(argv, **_k):
        return NS(stdout=_sl_says[argv[0]].encode(), stderr=b"", returncode=0)
    _SL_YES, _SL_NO = "User deploy may run the following commands:", "User deploy is not allowed to run sudo on h."
    try:
        _helper._sudo_list_binaries = lambda: ["/usr/bin/sudo.ws", "/usr/bin/sudo"]
        _helper.subprocess = NS(run=_sl_run)
        _sl_got = []
        for _ws, _rs in ((_SL_YES, _SL_NO), (_SL_NO, _SL_NO), (_SL_NO, "sudo: something odd")):
            _sl_says = {"/usr/bin/sudo.ws": _ws, "/usr/bin/sudo": _rs}
            _sl_got.append(_helper._sudo_lists_rules("deploy"))
        _helper._sudo_list_binaries = lambda: []
        _sl_got.append(_helper._sudo_lists_rules("deploy"))
        check("enrolment: every sudo is asked — one listing rules refuses, all 'not allowed' enrols, "
              "an unclear one or none at all refuses", _sl_got == [True, False, None, None],
              repr(_sl_got))
    finally:
        _helper._sudo_list_binaries, _helper.subprocess = _sl_saved
    import socket as _sss_socket
    _sss_saved = _helper.SSS_SUDO_PIPE
    _sss_path = os.path.join(_sg_root, "sss-sudo")
    _sss_srv = _sss_socket.socket(_sss_socket.AF_UNIX, _sss_socket.SOCK_STREAM)
    try:
        _helper.SSS_SUDO_PIPE = _sss_path
        _sss_none = _helper._sss_sudo_answers()
        _sss_srv.bind(_sss_path)
        _sss_srv.listen(1)
        check("enrolment: the SSSD probe is True for a listening socket and False for none",
              _helper._sss_sudo_answers() is True and _sss_none is False)
    finally:
        _sss_srv.close()
        _helper.SSS_SUDO_PIPE = _sss_saved

    # The verb must consult it, not merely define it.
    _ran = []
    _sub_saved = _helper.subprocess
    try:
        _helper.subprocess = NS(run=lambda *a, **k: (_ran.append(a), NS(returncode=0, stderr=b""))[1])
        _helper.grp = _fake_grp(lambda _g: _FakeGrp("users"),
                                lambda: [_FakeGrp("sudo", ["carol"])])
        _err_saved, _err_buf = _helper.sys.stderr, _sec_io.StringIO()
        try:
            _helper.sys.stderr = _err_buf
            _rc_bad = _helper.do_gameuser_group(["carol"], "")
            _ev_saved = _helper._escalation_verdict
            _helper._escalation_verdict = lambda _u: ("unknown", "SSSD's sudo service is not answering")
            _rc_unk = _helper.do_gameuser_group(["carol"], "")
            _helper._escalation_verdict = _ev_saved
        finally:
            _helper.sys.stderr = _err_saved
        _err = _err_buf.getvalue().splitlines()
        check("enrolment: do_gameuser_group REFUSES a sudo-capable account",
              _rc_bad == 1 and not _ran, "rc=%s ran=%s" % (_rc_bad, _ran))
        check("enrolment: ...saying why, and an unverifiable one is not told it can reach root",
              _rc_unk == 1 and not _ran and len(_err) == 2
              and "it can already reach root (it is in sudo)" in _err[0]
              and "could not confirm it cannot reach root (SSSD's sudo service is not answering)"
              in _err[1] and "already reach root" not in _err[1] and all(len(_l) < 200 for _l in _err),
              repr(_err))
        _ran.clear()
        _helper.grp = _fake_grp(lambda _g: _FakeGrp("gmodserver"), lambda: [])
        # A GAME account now also has to hold a LinuxGSM install in its own home (the enrolment
        # gate, driven against real sandbox homes in part12); this fake account has no home on
        # this machine, so that one test is answered for it here.
        _hli_saved = _helper._has_linuxgsm_install
        _helper._has_linuxgsm_install = lambda _pw: True
        try:
            _rc_ok = _helper.do_gameuser_group(["gmodserver"], "")
        finally:
            _helper._has_linuxgsm_install = _hli_saved
        check("enrolment: ...and still enrols a plain game account",
              _rc_ok == 0 and len(_ran) == 2, "rc=%s ran=%s" % (_rc_ok, _ran))
    finally:
        _helper.subprocess = _sub_saved
    _shutil.rmtree(_sg_dir, ignore_errors=True)
finally:
    _helper.grp, _helper.pwd, _helper.glob = _grp_saved, _pwd_saved, _glob_saved
    _helper.SUDOERS_FILE, _helper.SUDOERS_DIR = _sudoers_saved
    _helper.NSSWITCH_FILE = _nsswitch_saved
    _shutil.rmtree(_sg_root, ignore_errors=True)

# ── ...and the per-account verbs only act on accounts inside that grant ──────────────────────
# The sudoers design bounds "accounts the panel may become" with the %lgsmpanel-games Runas group,
# and the check above keeps sudo-capable accounts out of it. But every per-account verb validated
# its name with v_managed_user, which refuses uid 0 and nothing else — so `game-file-read ubuntu
# .ssh/id_ed25519` dropped to the operator's account and handed its private key to the panel user,
# lgsm-command ran that account's scripts as it, and the destroy verbs would `userdel -r` it. Driven
# through validate(), the dispatcher's own check, with the invoking account set by SUDO_UID.
_GA_CHECKS = (_helper.v_game_account, _helper.v_destroyable_user, _helper.v_db_account)
# The account checks by name, and every validator that wraps one, each with what it may name. Matching
# validators by identity alone missed v_db_account (db-sizes, db-dump): a wrapper is in neither set, so
# a new one fails the classification check below until it is placed here.
_GA_BASE = ("v_username", "v_managed_user", "v_game_account", "v_destroyable_user")
_GA_WRAPPERS = {"v_db_account": "a game account (in _GA_CHECKS), or - for the root-only archive",
                "v_r23a_operator_self": "only the account that invoked the helper, its own rule"}
_GA_SHAPE_ONLY = {("content-grant-read", 1): "a group name, checked later against the account's primary group"}


def _ga_account_names(fn, seen=None):
    """Return the account checks (by name) a validator reaches through the helper's own functions."""
    seen = set() if seen is None else seen
    code = getattr(fn, "__code__", None)
    if code is None or fn in seen:
        return set()
    seen.add(fn)
    out = {n for n in code.co_names if n in _GA_BASE}
    for n in code.co_names:
        sub = getattr(_helper, n, None)
        if n not in _GA_BASE and getattr(sub, "__module__", None) == _helper.__name__ and callable(sub):
            out |= _ga_account_names(sub, seen)
    return out


def _ga_unclassified(verbs):
    """List (verb, slot, validator) for each slot taking an account through an unclassified check."""
    bad = []
    for verb, spec in verbs.items():
        for i, v in enumerate(spec[0]):
            name = getattr(_ga_check_of(v), "__name__", "")
            if name == "v_username" and (verb, i) not in _GA_SHAPE_ONLY:
                bad.append((verb, i, name))
            elif name not in _GA_BASE and name not in _GA_WRAPPERS and _ga_account_names(_ga_check_of(v)):
                bad.append((verb, i, name))
    return bad


def _ga_check_of(validator):
    """The per-argument check a VERBS validator applies (a Rest applies its own to each argument)."""
    return validator.check if isinstance(validator, _helper.Rest) else validator


def _ga_slots(verb):
    """The argument slots of `verb` that must name an account inside the game group."""
    return [i for i, v in enumerate(_helper.VERBS[verb][0]) if _ga_check_of(v) in _GA_CHECKS]


# Every verb the helper has with such a slot, read from its own table: a hand-written list missed six
# (addon-account-prepare/-release, cron-run-now, crontab-remove, db-import, journal-cron-account).
_ga_verbs = sorted(v for v in _helper.VERBS if _ga_slots(v))
# The verbs that take an account with v_managed_user (uid 0 refused, nothing else) instead, each for a
# reason: user-create makes the account, so it is not in the group yet; gameuser-group is what puts it
# there. Any other verb moved to v_managed_user would act on the operator's own account.
_GA_MANAGED_OK = {"gameuser-group": "enrols an account into the game group",
                  "user-create": "creates the account, before it is in the group"}
_ga_managed = sorted(v for v, spec in _helper.VERBS.items() if v not in _ga_verbs
                     and any(_ga_check_of(x) is _helper.v_managed_user for x in spec[0]))
eq("helper: every verb that names an account checks it against the game group, but the reasoned "
   "v_managed_user ones (a verb moved to v_managed_user would reach the operator's account)",
   _ga_managed, sorted(_GA_MANAGED_OK))
check("helper: ...the per-account verbs are read from VERBS itself, the six once missed among them, and the "
      "two whose account goes through the v_db_account wrapper (control)",
      len(_ga_verbs) >= 28 and {"addon-account-prepare", "addon-account-release", "cron-run-now", "crontab-remove",
                                "db-import", "journal-cron-account", "game-file-read", "renice-users",
                                "db-sizes", "db-dump"} <= set(_ga_verbs),
      repr(_ga_verbs))
eq("helper: every validator that wraps an account check (a call to v_game_account, v_managed_user, "
   "v_destroyable_user or v_username, however deep) is classified, and v_username names an account nowhere",
   _ga_unclassified(_helper.VERBS), [])


def _ga_wrap05(s):
    """Stand in for a new wrapper over the operator-reaching check (the control below)."""
    return _helper.v_managed_user(s)


eq("helper: ...(control) a new wrapper, and a v_username slot with no reason, are each reported",
   _ga_unclassified({"x-verb": ([_helper.v_username, _helper.Rest(_ga_wrap05)], None, None),
                     "content-grant-read": _helper.VERBS["content-grant-read"]}),
   [("x-verb", 0, "v_username"), ("x-verb", 1, "_ga_wrap05")])
_ga_users = {"lgsmpanel": 990, "ubuntu": 1000, "cssserver": 1001, "deployer": 1002, "alice": 1003}
_ga_groups = {"sudo": ["ubuntu"], "lgsmpanel-games": ["cssserver"]}


def _ga_pw(name):
    if name not in _ga_users:
        raise KeyError(name)
    # /home/<name>, where the panel puts every account it manages: the destroy verbs refuse an
    # account whose passwd home is anywhere else (review 1015d, v_destroyable_user).
    return NS(pw_name=name, pw_uid=_ga_users[name], pw_gid=_ga_users[name],
              pw_dir="/home/" + name)


def _ga_pwuid(uid):
    for _n, _u in _ga_users.items():
        if _u == uid:
            return _ga_pw(_n)
    raise KeyError(uid)


def _ga_args(verb, who):
    """The verb's sample arguments with every ACCOUNT slot naming `who` (a Rest slot: `who` alone)."""
    _a = list(_VERB_SAMPLES[verb])
    for _i in _ga_slots(verb):
        if isinstance(_helper.VERBS[verb][0][_i], _helper.Rest):
            return _a[:_i] + [who]
        _a[_i] = who
    return _a


def _ga_refused(verb, who):
    try:
        _helper.validate(verb, _ga_args(verb, who))
    except ValueError:
        return True
    return False


_ga_saved = (_helper.pwd, _helper.grp, _helper.glob, _helper.SUDOERS_FILE, _helper.SUDOERS_DIR,
             os.environ.get("SUDO_UID"))
_ga_dir = _tempfile.mkdtemp(prefix="gameacct-")
_ga_sudoers = os.path.join(_ga_dir, "sudoers")
try:
    _helper.pwd = NS(getpwnam=_ga_pw, getpwuid=_ga_pwuid)
    _helper.grp = NS(getgrgid=lambda g: NS(gr_name=_ga_pwuid(g).pw_name, gr_gid=g, gr_mem=[]),
                     getgrall=lambda: [NS(gr_name=k, gr_gid=5000 + i, gr_mem=v)
                                       for i, (k, v) in enumerate(_ga_groups.items())],
                     getgrnam=lambda n: NS(gr_name=n, gr_gid=_ga_users.get(n, 5000), gr_mem=[]))
    _helper.glob = NS(glob=lambda _p: [])
    _helper.SUDOERS_FILE, _helper.SUDOERS_DIR = _ga_sudoers, os.path.join(_ga_dir, "none")
    # The hardened host: the narrow helper grant, the Runas-group grant, and the terminal's
    # PASSWORD-required full grant — which a compromised panel process cannot use.
    with open(_ga_sudoers, "w", encoding="utf-8") as _fh:
        _fh.write("root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n"
                  "lgsmpanel ALL=(root) NOPASSWD: /usr/local/lib/linuxgsm-panel/panel-helper\n"
                  "lgsmpanel ALL=(%lgsmpanel-games) NOPASSWD: ALL\n"
                  "lgsmpanel ALL=(ALL) ALL\n"
                  "deployer ALL=(ALL) NOPASSWD:ALL\n")
    os.environ["SUDO_UID"] = "990"
    _ga_open = [v for v in _ga_verbs if not _ga_refused(v, "ubuntu")]
    check("helper: no per-account verb acts on an account outside the game group (the operator's)",
          not _ga_open, "accepted 'ubuntu' for: %s" % _ga_open)
    _ga_shut = [v for v in _ga_verbs if _ga_refused(v, "cssserver")]
    check("helper: ...while every one still takes a member of the game group (positive control)",
          not _ga_shut, "refused 'cssserver' for: %s" % _ga_shut)
    check("helper: ...and a name with no account yet is left to the verb's own lookup",
          not _ga_refused("game-file-read", "nosuchuser"))
    check("helper: ...and the invoking account itself (the single-box install) is still accepted",
          not _ga_refused("crontab-list", "lgsmpanel") and not _ga_refused("game-file-read", "lgsmpanel"))
    # Where the caller already reaches root without the helper there is no boundary to hold, and
    # refusing would only break that host: a per-user install run by a sudo-group account, or one
    # with a NOPASSWD rule for every command. No SUDO_UID at all is root invoking it directly.
    os.environ["SUDO_UID"] = "1000"
    check("helper: a caller in a privileged group is not held to the game group",
          not _ga_refused("game-file-read", "alice"))
    os.environ["SUDO_UID"] = "1002"
    check("helper: ...nor one with a NOPASSWD rule for every command as root",
          not _ga_refused("game-file-read", "alice"))
    os.environ.pop("SUDO_UID", None)
    check("helper: ...nor root invoking the helper directly", not _ga_refused("game-file-read", "alice"))
    # The two copies of the never-a-content-group set (root never imports panel code) must agree,
    # or a group one side refuses is granted by the other. incus-admin and libvirt joined both.
    check("content group: privileged.py and the helper refuse the SAME root-equivalent groups",
          set(_priv._NEVER_A_CONTENT_GROUP) == set(_helper.NEVER_A_CONTENT_GROUP)
          and {"incus-admin", "libvirt"} <= set(_helper.NEVER_A_CONTENT_GROUP),
          "only privileged.py: %s; only the helper: %s" % (
              sorted(set(_priv._NEVER_A_CONTENT_GROUP) - set(_helper.NEVER_A_CONTENT_GROUP)),
              sorted(set(_helper.NEVER_A_CONTENT_GROUP) - set(_priv._NEVER_A_CONTENT_GROUP))))
    # content-grant-read: the content account's primary group is what the GMod account joins, so
    # a root-equivalent one is refused, as privileged.py's _NEVER_A_CONTENT_GROUP already does.
    _ga_ran = []
    _ga_sub, _ga_home = _helper.subprocess, _helper.HOME_ROOT
    try:
        _helper.subprocess = NS(run=lambda *a, **k: (_ga_ran.append(a[0]), NS(returncode=0))[1])
        _helper.grp = NS(getgrgid=lambda g: NS(gr_name="docker", gr_gid=g, gr_mem=[]))
        # The temp dir, not /home: a regressed refusal goes on into the chmod walk, which as root
        # (CI's root leg) would `g+rX` a real /home/cssserver/serverfiles/cstrike if one existed.
        _helper.HOME_ROOT = _ga_dir
        try:
            _ga_rc = _helper.do_content_grant_read(["cssserver", "docker", "cssserver", "cstrike"], "")
        except Exception as _e:        # got past the refusal and into the chmod walk
            _ga_rc = repr(_e)
    finally:
        _helper.subprocess, _helper.HOME_ROOT = _ga_sub, _ga_home
    check("helper content-grant-read: a root-equivalent primary group is refused before usermod",
          _ga_rc == 2 and not _ga_ran, "rc=%s ran=%s" % (_ga_rc, _ga_ran))
finally:
    (_helper.pwd, _helper.grp, _helper.glob, _helper.SUDOERS_FILE, _helper.SUDOERS_DIR,
     _ga_sudo_uid) = _ga_saved
    if _ga_sudo_uid is None:
        os.environ.pop("SUDO_UID", None)
    else:
        os.environ["SUDO_UID"] = _ga_sudo_uid
    _shutil.rmtree(_ga_dir, ignore_errors=True)
check("helper: docker, lxd and disk count as root-equivalent for enrolment",
      {"docker", "lxd", "disk"} <= set(_helper.PRIVILEGED_GROUPS))

# install.sh must apply the same rule to the accounts it backfills.
_inst_sh_src = open(os.path.join(_root, "install.sh"), encoding="utf-8").read()
# Scoped to the two functions rather than to the whole file, and it names the CALLER's use of the
# answer as well as the check itself: the decision now lives in can_already_sudo(), which
# tests/unit/part06.py drives against each reply sudo can really give. Searching the file as a
# whole would pass on a guard that had been written and then never consulted.
def _inst_fn(name):
    i = _inst_sh_src.index(name + "() {")
    return _inst_sh_src[i:_inst_sh_src.index("\n}\n", i)]

check("install.sh: the backfill asks whether an account can already reach root",
      'grep -qxE "${_cas_groups}"' in _inst_fn("can_already_sudo")
      and '_cas_groups="sudo|admin|wheel|root|' in _inst_fn("can_already_sudo")
      and '"${_cas_sudo}" -l -U "${_cas_user}"' in _inst_fn("can_already_sudo"),
      "the check is missing from can_already_sudo")
check("install.sh: ...and the backfill acts on its answer, enrolling only on a definite no",
      "can_already_sudo" in _inst_fn("sync_game_user_group")
      and "usermod -aG" in _inst_fn("sync_game_user_group"),
      "sync_game_user_group does not consult it")
# The two lists are one contract. install.sh EVICTS an enrolled member of any group it names on
# every update; a group only install.sh knew about was re-enrolled by the helper at the next import
# or install and taken away again by the next update, round and round.
_cas_m = _re.search(r'_cas_groups="([^"]*)"', _inst_fn("can_already_sudo"))
_cas_set = set(_cas_m.group(1).split("|")) if _cas_m else set()
check("install.sh and the helper refuse to enrol members of the SAME groups",
      _cas_set and _cas_set == set(_helper.NEVER_ENROL_GROUPS),
      "only install.sh: %s; only the helper: %s"
      % (sorted(_cas_set - set(_helper.NEVER_ENROL_GROUPS)),
         sorted(set(_helper.NEVER_ENROL_GROUPS) - _cas_set)))

# ...and when the group database does not answer, the check must fail CLOSED. It used to swallow
# the error and return whatever it had, so an unreadable group database produced an EMPTY set, no
# privileged group was found, and the account was enrolled — the exact inversion of the rule this
# function exists to enforce. CodeQL flagged the two `except: pass` clauses; the empty handler was
# the visible half of that, not a style problem.
_grp_saved2, _pwd_saved2, _glob_saved2 = _helper.grp, _helper.pwd, _helper.glob
_sudoers_saved2 = (_helper.SUDOERS_FILE, _helper.SUDOERS_DIR)
_sg2_dir = _tempfile.mkdtemp(prefix="sudoers-2-")
with open(os.path.join(_sg2_dir, "sudoers"), "w", encoding="utf-8") as _fh:
    _fh.write("root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n")


def _boom(*_a, **_k):
    raise OSError("group database unavailable")


try:
    # A readable sandbox policy: the real /etc/sudoers is root-only, and an unreadable policy now
    # counts as "can escalate" by itself, which would answer the last check below for it.
    _helper.SUDOERS_FILE = os.path.join(_sg2_dir, "sudoers")
    _helper.SUDOERS_DIR = os.path.join(_sg2_dir, "none")
    _helper.glob = NS(glob=lambda _p: [])
    _helper.pwd = NS(getpwnam=lambda _u: NS(pw_gid=1234, pw_uid=1234, pw_name=_u))
    _helper.grp = NS(getgrgid=lambda _g: _FakeGrp("gmodserver"), getgrall=_boom)
    check("enrolment: an unreadable group database reads as 'can escalate', not as 'safe'",
          _helper._can_already_escalate("gmodserver") is True)
    _helper.grp = NS(getgrgid=_boom, getgrall=lambda: [])
    check("enrolment: ...and so does a primary group that cannot be resolved",
          _helper._can_already_escalate("gmodserver") is True)
    # An account that simply does not exist yet is NOT a failure to read — user-create names one
    # that does not exist, and gameuser-group runs immediately after it.
    def _no_such_user(_u):
        raise KeyError(_u)
    _helper.pwd = NS(getpwnam=_no_such_user)
    _helper.grp = NS(getgrgid=lambda _g: _FakeGrp("users"), getgrall=lambda: [])
    check("enrolment: a not-yet-existing account is not treated as an escalation risk",
          _helper._can_already_escalate("brandnew") is False)
finally:
    _helper.grp, _helper.pwd, _helper.glob = _grp_saved2, _pwd_saved2, _glob_saved2
    _helper.SUDOERS_FILE, _helper.SUDOERS_DIR = _sudoers_saved2
    _shutil.rmtree(_sg2_dir, ignore_errors=True)

# ── install_game_dependencies: step 3 of Install Server, and it was refused on a hardened host ──
# It ran ONE `run_command(pipeline, sudo=True)`, which locally becomes `sudo bash -c '<pipeline>'`
# — permitted by neither line of the narrow grant. Measured on a test host, as the panel user:
# `sudo -n bash -c 'apt-get install -y --dry-run ca-certificates'` -> "sudo: a password is
# required". Two things then hid it: the call site swallowed the result in a bare `except`, and the
# pipeline ended in `echo deps-done`, so the function returned success however badly it had gone.
from panel.ops.ssh_manager import hosts as _hh                                     # noqa: E402

_dep_calls = []
_o_rp2 = _sm_core.run_privileged
_o_deps = _hh.deps_for_game
_o_slug = _hh.host_os_slug
try:
    _hh.deps_for_game = lambda _g, _s: (["libc6:i386", "curl"], True)
    _hh.host_os_slug = lambda _s: "ubuntu-24.04"

    def _dep_rp(server, verb, args=(), **k):
        _dep_calls.append((verb, list(args)))
        return ("ok", "", 0)
    _sm_core.run_privileged = _dep_rp

    _ok, _msg = _hh.install_game_dependencies(NS(is_local=True), "gmod")
    _verbs = [v for v, _a in _dep_calls]
    check("game deps: it is a sequence of VERBS, with no shell anywhere",
          _verbs and all(_v in _priv.verbs() for _v in _verbs), str(_verbs))
    check("game deps: it enables i386 and BOTH repos the packages live in",
          ("dpkg-add-arch", ["i386"]) in _dep_calls
          and ("apt-add-repo", ["universe"]) in _dep_calls
          and ("apt-add-repo", ["multiverse"]) in _dep_calls, str(_dep_calls))
    check("game deps: ...refreshes the index before installing",
          "apt-update" in _verbs and _verbs.index("apt-update")
          < _verbs.index("apt-install-minimal"), str(_verbs))
    check("game deps: ...installs steamcmd through the verb that pre-accepts its licence",
          "steamcmd-install" in _verbs, str(_verbs))
    check("game deps: ...and the packages go through apt-install-minimal as ARGUMENTS",
          ("apt-install-minimal", ["libc6:i386", "curl"]) in _dep_calls, str(_dep_calls))
    check("game deps: a clean run reports success", _ok is True, "%r %r" % (_ok, _msg))

    # apt-get install is ATOMIC — one unavailable package aborts the batch — so a failed batch has
    # to retry one at a time, which is what the shell `|| for p in …` loop did.
    _dep_calls.clear()
    # One package is unavailable: the batch fails, and so does its own retry.
    _sm_core.run_privileged = lambda server, verb, args=(), **k: (
        _dep_calls.append((verb, list(args))),
        ("", "E: Unable to locate package", 1)
        if verb == "apt-install-minimal" and (len(args) > 1 or args == ["curl"])
        else ("ok", "", 0))[1]
    _ok2, _ = _hh.install_game_dependencies(NS(is_local=True), "gmod")
    _singles = [a for v, a in _dep_calls if v == "apt-install-minimal" and len(a) == 1]
    check("game deps: a failed BATCH falls back to one package at a time",
          _singles == [["libc6:i386"], ["curl"]], str(_singles))
    check("game deps: ...and the failure is REPORTED, not swallowed by a trailing echo",
          _ok2 is False, "returned %r" % (_ok2,))

    # The whole point: nothing may reach a root shell any more.
    check("game deps: no verb it calls is a shell",
          not any(_v in ("bash_installer", "sh_installer") for _v in _verbs), str(_verbs))
finally:
    _sm_core.run_privileged = _o_rp2
    _hh.deps_for_game, _hh.host_os_slug = _o_deps, _o_slug

# ...and the caller must SURFACE it. A bare `except` logging at debug level is how a refused step
# reached the operator as a download failure three minutes later.
_ms_src = open(os.path.join(_root, "panel", "routes", "manage_servers.py"), encoding="utf-8").read()
check("game deps: the install flow reads the result instead of discarding it",
      "deps_ok, deps_msg = install_game_dependencies(" in _ms_src)
check("game deps: ...and says so in the job when it fails",
      "if not deps_ok:" in _ms_src and "Some dependencies did not install" in _ms_src)


# ── The panel's own host escalated EVERY command that did not say otherwise ────────────────────
# run_command's `sudo` default is None, which resolves to server.sudo_enabled — True on the local
# host row (panel/routes/host_local.py, panel/routes/remotes.py). So an unprivileged read went out
# as `sudo bash -c '<cmd>'`. Measured on a test host with the panel's own code:
#     run_command(local, 'echo ok') -> _run_local(sudo=True) -> rc=1 "a password is required"
# and the same for the dashboard's port scan. These cover the reads that genuinely DO need
# privilege, which had to be fixed first: dropping the implicit escalation without them would have
# broken the console on every host with the wide grant, where it works today as root.
_rag_sent = []
_o_rc4 = _sm_core.run_command
try:
    _sm_core.run_command = lambda s, c, **k: (_rag_sent.append((c, k.get("sudo"))), ("x", "", 0))[1]
    _sm_core.read_as_game_user(NS(), "gmodserver", "tail -5 /home/gmodserver/log/x.log")
    _cmd, _sudo = _rag_sent[0]
    check("console read: it runs AS THE GAME USER, not as root",
          _cmd.startswith("sudo -u gmodserver bash -c ") and _sudo is False, "%r %r" % (_cmd, _sudo))
    check("console read: ...and the snippet is quoted as ONE argument",
          "tail -5" in _cmd and _cmd.count("sudo -u") == 1, _cmd[:120])
    _rag_sent.clear()
    try:
        _o, _e, _r = _sm_core.read_as_game_user(NS(), "bad name; id", "tail -1 /x")
    except Exception as _rag_exc:      # a raise is not a refusal: fail THIS check, by name
        _o, _e, _r = None, repr(_rag_exc), None
    check("console read: an unsafe account name is refused before anything is sent",
          _r == 1 and not _rag_sent, "rc=%s sent=%s" % (_r, _rag_sent))
finally:
    _sm_core.run_command = _o_rc4

# ...and the four console sites must actually USE it — covering the helper is not covering them: the
# window, the poller's first look and tick, and the catch-up a page coming back asks for.
_sf_src = open(os.path.join(_root, "panel", "routes", "server_files.py"), encoding="utf-8").read()
check("console read: all four console reads go through it",
      _sf_src.count("read_as_game_user(") == 4, "found %d" % _sf_src.count("read_as_game_user("))
# By its syntax tree, whatever its spelling: the text test matched one historical line-break and
# indentation of one call, so any other spelling of a bare run_command passed.
_sf_runs = [_n.lineno for _n in _smg_ast.walk(_smg_ast.parse(_sf_src)) if isinstance(_n, _smg_ast.Call)
            and getattr(_n.func, "id", getattr(_n.func, "attr", "")) == "run_command"]
check("console read: ...and none of them is a bare run_command on the log any more (server_files.py "
      "calls run_command nowhere)", not _sf_runs, repr(_sf_runs))

# ── restart flags: a read that could not happen is not "nothing pending" ───────────────────────
from panel.services import monitoring as _mon                                      # noqa: E402
_o_rp3 = _mon.run_privileged
try:
    _mon.run_privileged = lambda *a, **k: ("gmodserver\ncsgoserver\n", "", 0)
    check("restart flags: the helper's bare-name output is parsed",
          _mon._host_restart_flags(NS()) == {"gmodserver", "csgoserver"})
    _mon.run_privileged = lambda *a, **k: ("/home/gmodserver/.restart-pending\n", "", 0)
    check("restart flags: ...and so is the remote rendering's full-path output",
          _mon._host_restart_flags(NS()) == {"gmodserver"})
    _mon.run_privileged = lambda *a, **k: ("", "", 0)
    check("restart flags: a successful look with no flags is an empty SET",
          _mon._host_restart_flags(NS()) == set())
    _mon.run_privileged = lambda *a, **k: ("", "sudo: a password is required", 1)
    check("restart flags: a FAILED look is None, not 'nothing pending'",
          _mon._host_restart_flags(NS()) is None)

    def _boom_rf(*a, **k):
        raise OSError("boom")
    _mon.run_privileged = _boom_rf
    check("restart flags: ...and so is a raising probe",
          _mon._host_restart_flags(NS()) is None)
finally:
    _mon.run_privileged = _o_rp3

_mon_src = open(os.path.join(_root, "panel", "services", "monitoring.py"), encoding="utf-8").read()
check("restart flags: the consumer SKIPS an unknown answer instead of writing False",
      "if _rf is not None and " in _mon_src and "_rf = probe.get(\"restart_flagged\")" in _mon_src)

# ── server capacity: a cache pinned for the process lifetime is not "essentially static" ───────
# _server_max_config cached a successful read forever. The panel's OWN settings form edits
# maxplayers/slots and no writer clears this map, so raising slots from 16 to 32 left the panel
# answering 16 until it was restarted — and that number is not merely displayed, it is the
# `count >= mx` the "Server full" alert fires on. The panel pushed "full (16/16)" with 16 slots
# free, latched _server_full_alerted, and was then SILENT when the server genuinely filled at 32.
from panel.core import panel_state as _ps_mx                                       # noqa: E402
_o_lgv_mx = _mon.lgsm_get_values
_gs_mx = NS(id=987654, remote=None, short_name="maxsrv", lgsm_name="csgoserver")
try:
    _ps_mx._max_players_cache.pop(_gs_mx.id, None)
    _mon.lgsm_get_values = lambda *a, **k: {"slots": "16"}
    check("max config: a real read is returned", _mon._server_max_config(_gs_mx) == 16)
    # Positive control for the TTL: within the window it is still served from cache, so the check
    # below cannot pass merely because caching stopped working.
    _mon.lgsm_get_values = lambda *a, **k: {"slots": "32"}
    check("max config: ...and reused inside the TTL rather than re-read every poll",
          _mon._server_max_config(_gs_mx) == 16)
    # Age the CLOCK the function reads, not the cache entry: that says nothing about how the entry
    # is stored, so a panel without the TTL fails this check by name instead of blowing up on the
    # shape and taking the rest of the suite with it.
    _TTL_MX = getattr(_mon, "_MAX_PLAYERS_TTL", 3600)
    _o_time_mx = _mon.time
    try:
        _mon.time = NS(time=lambda: _time.time() + _TTL_MX + 1)
        _mx_after = _mon._server_max_config(_gs_mx)
        check("max config: a capacity raised in the panel's own settings form takes effect",
              _mx_after == 32, "still %r — the 'full' alert would fire at the old cap" % _mx_after)
        # ...and an expired entry whose RE-READ fails keeps the last real answer: a failed read is
        # not a measurement, and blanking it would both empty the UI and disarm the full alert.
        _mon.lgsm_get_values = lambda *a, **k: None
        _mon.time = NS(time=lambda: _time.time() + 2 * _TTL_MX + 2)
        check("max config: a failed re-read keeps the last capacity actually read",
              _mon._server_max_config(_gs_mx) == 32)
    finally:
        _mon.time = _o_time_mx
    _ps_mx._max_players_cache.pop(_gs_mx.id, None)
    check("max config: ...but an unreadable config with nothing cached is None, not a number",
          _mon._server_max_config(_gs_mx) is None)
    check("max config: an unreadable read is never written to the cache",
          _gs_mx.id not in _ps_mx._max_players_cache)
finally:
    _mon.lgsm_get_values = _o_lgv_mx
    _ps_mx._max_players_cache.pop(_gs_mx.id, None)


# The default itself. Nothing may escalate on the panel's own host without asking.
_ls_sent = []
_o_rl = _sm_core._run_local
try:
    _sm_core._run_local = lambda cmd, timeout=30, sudo=False: (
        _ls_sent.append((cmd, sudo)), ("", "", 0))[1]
    _local_row = NS(is_local=True, auth_method="local", sudo_enabled=True)
    _sm_core.run_command(_local_row, "echo ok")
    check("local host: an unprivileged read is NOT escalated (sudo_enabled is not a default)",
          _ls_sent and _ls_sent[-1][1] is False, str(_ls_sent[-1:]))
    _sm_core.run_command(_local_row, "ufw status")
    check("local host: ...and still is not, whatever the command looks like",
          _ls_sent[-1][1] is False, str(_ls_sent[-1:]))
    _sm_core.run_command(_local_row, "ufw status", sudo=True)
    check("local host: an EXPLICIT sudo=True still escalates",
          _ls_sent[-1][1] is True, str(_ls_sent[-1:]))
finally:
    _sm_core._run_local = _o_rl

# ── The install job's leftover-cleanup probe drives userdel -r and an rm of the home ───────────
# It asked "is /home/<n>/linuxgsm.sh executable?" and, on "no", deleted the account and its home.
# Two bugs lived there. The probe ran as ROOT only because it inherited sudo_enabled, and a failed
# probe printed NOTEXISTS ("cannot look" as "nothing there"). And the account it deleted was ANY
# account without a linuxgsm.sh: INSTANCE_NAME_RE is a username grammar, so typing "ubuntu" into
# the install form ran `userdel -r ubuntu` and an rm -rf of its home as root, ignored both return
# codes and the useradd's, and bound the new row to whatever account was left. Step 1 is now
# prepare_install_account, driven here for real with the host stubbed on _core.
import panel.routes.manage_servers as _ms_acct                                    # noqa: E402
_acct_sent = []
_acct_host = {}          # what the stub host answers: id -> "EXISTS"/"NOTEXISTS"/"", script -> ...
_acct_saved = (_sm_core.run_command, _sm_core.read_as_game_user, _sm_core.run_privileged,
               _sm_core.create_game_user)


def _acct_run(server, cmd, timeout=30, sudo=None, **k):
    _acct_sent.append(("run", cmd, sudo))
    a = _acct_host.get("id", "")
    return (a + "\n" if a else ""), "", (0 if a else -1)


def _acct_read(server, user, sh, timeout=30):
    _acct_sent.append(("read_as", user, sh))
    return _acct_host.get("script", "NOTEXISTS") + "\n", "", _acct_host.get("script_rc", 0)


def _acct_priv(server, verb, args, timeout=30, merge_stderr=True):
    _acct_sent.append(("priv", verb, tuple(args)))
    return "", _acct_host.get(verb + "_err", ""), _acct_host.get(verb + "_rc", 0)


def _acct_create(server, user, timeout=30):
    _acct_sent.append(("create", user))
    return "", "", _acct_host.get("create_rc", 0)


def _acct_case(fresh, **host):
    del _acct_sent[:]
    _acct_host.clear()
    _acct_host.update(host)
    return _ms_acct.prepare_install_account(NS(is_local=False, auth_method="key"), 7, "ubuntu",
                                            fresh)


def _acct_destroyed():
    return [x for x in _acct_sent if x[0] == "priv" and x[1] in ("user-delete", "user-remove-home")]


try:
    _sm_core.run_command, _sm_core.read_as_game_user = _acct_run, _acct_read
    _sm_core.run_privileged, _sm_core.create_game_user = _acct_priv, _acct_create
    _ms_acct._accounts_created.discard((7, "ubuntu"))

    # A FIRST install that finds the account already there: an admin login, no linuxgsm.sh.
    _r = _acct_case(True, id="EXISTS", script="NOTEXISTS")
    check("install account: a fresh install into an EXISTING account is refused",
          _r[0] is False and "already exists" in _r[1], repr(_r))
    check("install account: ...and nothing is deleted, created or installed into",
          not _acct_destroyed() and not any(x[0] == "create" for x in _acct_sent), repr(_acct_sent))
    check("install account: ...and a retry cannot walk into it either (not retryable)",
          _r[2] is False, repr(_r))
    # A retry that finds a script-less account this process did NOT create: same refusal.
    _r = _acct_case(False, id="EXISTS", script="NOTEXISTS")
    check("install account: a retry does not delete a script-less account it cannot prove it made",
          _r[0] is False and not _acct_destroyed(), "%r %r" % (_r, _acct_sent))
    # That refusal is what a retry after a panel RESTART meets for its own leftover (the evidence
    # is in memory). It is not a dead end, and the Retry button it keeps is the second half of its
    # instruction: delete the leftover on the host, and the next retry creates the account afresh.
    check("install account: ...the refusal says how to get past it, and Retry stays offered",
          _r[2] is True and "delete the account on the host yourself and retry" in _r[1], repr(_r))
    _r = _acct_case(False, id="NOTEXISTS")
    check("install account: ...and once the leftover is gone, the retry creates the account",
          _r == (True, "", True) and ("create", "ubuntu") in _acct_sent
          and (7, "ubuntu") in _ms_acct._accounts_created, "%r %r" % (_r, _acct_sent))
    _ms_acct._accounts_created.discard((7, "ubuntu"))
    # The host did not answer: "unknown" stops the install; it is not "absent".
    _r = _acct_case(True, id="")
    check("install account: a failed id probe is not 'absent' — nothing is created",
          _r[0] is False and not any(x[0] in ("create", "priv") for x in _acct_sent),
          "%r %r" % (_r, _acct_sent))
    # "NOTEXISTS" CONTAINS "EXISTS", so a naive substring test calls every fresh name taken.
    _acct_case(True, id="NOTEXISTS")
    _st_absent = _ms_acct.host_account_state(NS(), "ubuntu")
    _acct_host["id"] = "EXISTS"
    _st_exists = _ms_acct.host_account_state(NS(), "ubuntu")
    check("install account: the id probe reads NOTEXISTS as absent and EXISTS as exists",
          (_st_absent, _st_exists) == ("absent", "exists"), repr((_st_absent, _st_exists)))
    check("install account: ...and the id probe itself is unprivileged",
          all(x[2] is False for x in _acct_sent if x[0] == "run"), repr(_acct_sent))

    # POSITIVE CONTROLS. An absent account is created, and remembered as ours...
    _r = _acct_case(True, id="NOTEXISTS")
    check("install account: an absent account is created (positive control)",
          _r == (True, "", True) and ("create", "ubuntu") in _acct_sent, "%r %r" % (_r, _acct_sent))
    # ...so a retry that finds it half-finished rebuilds it: this is the cleanup that must survive.
    _r = _acct_case(False, id="EXISTS", script="NOTEXISTS")
    check("install account: a retry REBUILDS a half-finished account this process created",
          _r[0] is True and [x[1] for x in _acct_destroyed()] == ["user-delete", "user-remove-home"]
          and ("create", "ubuntu") in _acct_sent, "%r %r" % (_r, _acct_sent))
    # ...and the script probe is AS the account, and a FAILED probe is no evidence of a leftover.
    check("install account: the script is probed AS the game user",
          any(x[0] == "read_as" and x[1] == "ubuntu" and "linuxgsm.sh" in x[2] for x in _acct_sent),
          repr(_acct_sent))
    _r = _acct_case(False, id="EXISTS", script="", script_rc=1)
    check("install account: a FAILED script probe deletes nothing, and the install stops there "
          "(retryable) rather than going on into an account nobody looked at",
          _r[0] is False and _r[2] is True and not _acct_destroyed()
          and not any(x[0] == "create" for x in _acct_sent), "%r %r" % (_r, _acct_sent))
    _r = _acct_case(False, id="EXISTS", script="EXISTS")
    check("install account: an account WITH linuxgsm.sh is kept, not rebuilt",
          _r[0] is True and not _acct_destroyed() and not any(x[0] == "create" for x in _acct_sent),
          "%r %r" % (_r, _acct_sent))
    # Return codes decide: a failed userdel or useradd stops the install.
    _ms_acct._accounts_created.add((7, "ubuntu"))
    _r = _acct_case(False, id="EXISTS", script="NOTEXISTS",
                    **{"user-delete_rc": 8, "user-delete_err": "user is logged in"})
    check("install account: a failed userdel stops the install, and does not rm the home",
          _r[0] is False and "logged in" in _r[1]
          and not any(x[1] == "user-remove-home" for x in _acct_destroyed()),
          "%r %r" % (_r, _acct_sent))
    _ms_acct._accounts_created.discard((7, "ubuntu"))
    _r = _acct_case(True, id="NOTEXISTS", create_rc=9)
    check("install account: a failed useradd stops the install",
          _r[0] is False and (7, "ubuntu") not in _ms_acct._accounts_created, repr(_r))
finally:
    (_sm_core.run_command, _sm_core.read_as_game_user, _sm_core.run_privileged,
     _sm_core.create_game_user) = _acct_saved
    _ms_acct._accounts_created.discard((7, "ubuntu"))

# The job's step 1 must CALL it, not keep an inline copy beside it: read the AST of the route
# module, not its text (the comments name the function too).
import ast as _ast_acct                                                            # noqa: E402
_ms_tree = _ast_acct.parse(open(os.path.join(_root, "panel", "routes", "manage_servers.py"),
                                encoding="utf-8").read())
_ms_calls, _ms_consts = {}, {}
for _fn in _ast_acct.walk(_ms_tree):
    if isinstance(_fn, _ast_acct.FunctionDef):
        _ms_calls[_fn.name] = {getattr(c.func, "id", getattr(c.func, "attr", None))
                               for c in _ast_acct.walk(_fn) if isinstance(c, _ast_acct.Call)}
        _ms_consts[_fn.name] = {c.value for c in _ast_acct.walk(_fn)
                                if isinstance(c, _ast_acct.Constant) and isinstance(c.value, str)}
check("install account: the install job's _run calls prepare_install_account",
      "prepare_install_account" in _ms_calls.get("_run", set()),
      "the job no longer goes through the function the checks above drive")
check("install account: ...and runs no user-delete of its own beside it",
      "_run" in _ms_consts and not ({"user-delete", "user-remove-home"} & _ms_consts["_run"]),
      "an inline userdel is back in the job")
check("install account: the install ROUTE asks the host whether the account exists",
      "host_account_state" in _ms_calls.get("install_game_server", set()),
      "/servers/add no longer checks the host before creating the row")
_fresh_kw = {}
for _fn in _ast_acct.walk(_ms_tree):
    if isinstance(_fn, _ast_acct.FunctionDef) and _fn.name in ("install_game_server", "retry_install"):
        for _c in _ast_acct.walk(_fn):
            if isinstance(_c, _ast_acct.Call) and getattr(_c.func, "id", None) == "_run_install_job":
                _fresh_kw[_fn.name] = [getattr(k.value, "value", None) for k in _c.keywords
                                       if k.arg == "fresh"]
check("install account: a new install runs the job as FRESH, a retry does not",
      _fresh_kw.get("install_game_server") == [True] and _fresh_kw.get("retry_install") == [],
      repr(_fresh_kw))
# ── "could not decrypt it" must never read as "nothing is set" ─────────────────────────────────
# decrypt_secret answers "" for BOTH, and two callers acted on the difference: an undecryptable
# SSH host-key pin read as "never pinned" and was re-pinned to whatever key was presented, and an
# undecryptable backup passphrase read as "backups are unencrypted" and wrote the archive — which
# carries panel.db, config.json, secret_key AND cred_key — in the clear, daily, unattended.
from cryptography.fernet import Fernet as _Fer                                     # noqa: E402
from panel.core import config as _cfg                                              # noqa: E402
from panel.db.models import EncryptedString as _ES, UnreadableSecret as _US        # noqa: E402
from panel.db.models import RemoteServer as _RS                                    # noqa: E402
from panel.ops import backup as _bk                                                # noqa: E402

_foreign = _cfg._kr.V1_PREFIX + _Fer(_Fer.generate_key()).encrypt(b"hunter2").decode()
check("secrets: a token this host cannot decrypt IS structurally encrypted",
      _cfg.is_encrypted(_foreign) and _cfg.decrypt_secret(_foreign) == "")
_rv = _ES().process_result_value(_foreign, None)
check("secrets: ...and the column hands back the UNREADABLE sentinel, not a bare ''",
      isinstance(_rv, _US), repr(_rv))
check("secrets: the sentinel is still empty, so no existing caller changes behaviour",
      _rv == "" and not _rv and isinstance(_rv, str) and len(_rv) == 0)
check("secrets: an EMPTY column is still plain '' (nothing stored is not an error)",
      not isinstance(_ES().process_result_value("", None), _US))
check("secrets: a legacy PLAINTEXT value still passes through untouched",
      _ES().process_result_value("plain-value", None) == "plain-value"
      and not isinstance(_ES().process_result_value("plain-value", None), _US))

# backup: refuse, do not write a plaintext archive of every secret the panel holds
_o_lc = _bk.load_config
try:
    _bk.load_config = lambda: {"backup_passphrase": _foreign}
    _raised = None
    try:
        _bk.get_passphrase()
    except _bk.PassphraseUnreadable as _e:
        _raised = _e
    check("backup: a configured-but-unreadable passphrase RAISES", _raised is not None)
    _bok, _bmsg = _bk.create_backup(kind="unittest")
    check("backup: ...and create_backup refuses instead of writing it in the clear",
          _bok is False and "refused" in (_bmsg or "").lower(), "%r %r" % (_bok, _bmsg))
    _bk.load_config = lambda: {}
    check("backup: an UNCONFIGURED passphrase is still plainly '' (unencrypted on purpose)",
          _bk.get_passphrase() == "")
finally:
    _bk.load_config = _o_lc

# ── an UNREADABLE config.json is not "nothing configured" ──────────────────────────────────────
# load_config() never raises: a config.json it cannot parse comes back as defaults. get_passphrase's
# except could never fire, so it read "no passphrase" and the daily backup went out in the CLEAR
# (panel.db, secret_key, cred_key); the health page said "config.json loads cleanly"; and the boot
# jail sync rewrote fail2ban's ignoreip from defaults, i.e. with the whitelist removed. Driven with
# CONFIG_FILE on a temp path — the real one is never read or written here.
import ast as _cu_ast                                                               # noqa: E402
import tempfile as _cu_tmp                                                          # noqa: E402
import flask as _cu_flask                                                           # noqa: E402
_cu_app = sys.modules["app"]   # loaded by the from-imports above; never `import app as` beside them
from panel.core import config as _cu_cfg                                            # noqa: E402
from panel.ops import system_ops as _cu_so                                          # noqa: E402
_cu_saved = (_cu_cfg.CONFIG_FILE, _cu_so.ensure_panel_fail2ban, _cu_app.RemoteServer,
             _cu_app.remote_set_fail2ban_ignoreip, _cu_so.ensure_panel_host_whitelist)
_cu_file = _tp.Path(_cu_tmp.mkdtemp()) / "config.json"
_cu_jail, _cu_remote, _cu_hostwl = [], [], []


class _CuQuery:
    def filter_by(self, **_k):
        return self

    def all(self):
        return [NS(id=1, name="r1")]


def _cu_diag_level():
    _cu_cfg._cfg_cache["key"] = None
    # unit= given: the Service check would otherwise run a real `systemctl --user show` on a
    # machine that has the unit file. _run too: the automatic-updates check runs `dpkg-query` and
    # `apt-config` through it, which reached this machine once part03 stopped leaving a stub there.
    _cu_run_saved = _cu_so._run
    _cu_so._run = lambda cmd, **k: ("", "", 1)
    try:
        return next((c["level"] for c in _cu_so.panel_diagnostics(
            unit={"scope": None, "props": {}, "error": "unreadable", "why": "no-unit-file"})["checks"]
                     if c["name"] == "Configuration"), "missing")
    finally:
        _cu_so._run = _cu_run_saved


try:
    _cu_cfg.CONFIG_FILE = _cu_file
    _cu_so.ensure_panel_fail2ban = lambda log, port, wl: (_cu_jail.append((port, list(wl))) or
                                                         (True, "ok"))
    # Stubbed, not left real: on a host with fail2ban (the test VPS) the real one writes
    # /etc/fail2ban/jail.d/zz-panel-whitelist.local and reloads fail2ban.
    _cu_so.ensure_panel_host_whitelist = lambda wl: (_cu_hostwl.append(list(wl)) or (True, "ok"))
    _cu_app.RemoteServer = NS(query=_CuQuery())
    _cu_app.remote_set_fail2ban_ignoreip = (     # the real one's (ok, message), as hosts.py returns
        lambda r, wl, unban_ip=None: (_cu_remote.append(list(wl)), (True, "ok"))[1])
    _cu_file.write_text('{"backup_passphrase": "gAAAA-x", "security_whitelist": ["198.51.100.7"],'
                        ' "port": 8443,}', encoding="utf-8")
    _cu_cfg._cfg_cache["key"] = None
    _cu_raised = None
    try:
        _bk.get_passphrase()
    except _bk.PassphraseUnreadable as _e:
        _cu_raised = _e
    check("config unreadable: get_passphrase RAISES instead of answering 'not configured'",
          _cu_raised is not None)
    check("config unreadable: the health check reports it as a failure",
          _cu_diag_level() == "fail", _cu_diag_level())
    _cu_cfg._cfg_cache["key"] = None
    check("config unreadable: the fail2ban jail is NOT rewritten from defaults",
          _cu_app._apply_whitelist_to_fail2ban()[0] is False and _cu_jail == [], repr(_cu_jail))
    check("config unreadable: ...nor the host's whitelist drop-in emptied", _cu_hostwl == [],
          repr(_cu_hostwl))
    _cu_cfg._cfg_cache["key"] = None
    _cu_app._apply_whitelist_to_remotes(_cu_flask.Flask("cu"))
    check("config unreadable: ...nor is any remote's whitelist emptied", _cu_remote == [],
          repr(_cu_remote))
    # Positive controls: the same calls on a readable file do their work.
    _cu_file.write_text('{"security_whitelist": ["198.51.100.7"], "port": 8443}', encoding="utf-8")
    _cu_cfg._cfg_cache["key"] = None
    check("config readable: an unset passphrase is still '' (the guard is not 'always refuse')",
          _bk.get_passphrase() == "")
    check("config readable: the health check says ok", _cu_diag_level() == "ok", _cu_diag_level())
    _cu_cfg._cfg_cache["key"] = None
    _cu_app._apply_whitelist_to_fail2ban()
    check("config readable: the jail gets the configured port AND whitelist",
          _cu_jail == [(8443, ["198.51.100.7"])], repr(_cu_jail))
    # The panel host's OTHER jails (sshd) too — remotes had the whitelist on every jail, the panel
    # host only on the panel login, so a whitelisted admin could be banned from its SSH.
    check("config readable: ...and so do the host's other jails (sshd), through the drop-in",
          _cu_hostwl == [["198.51.100.7"]], repr(_cu_hostwl))
    _cu_hostwl.clear()
    _cu_jail.clear()
    _cu_so.ensure_panel_host_whitelist = lambda wl: 1 / 0
    _cu_cfg._cfg_cache["key"] = None
    _cu_app._apply_whitelist_to_fail2ban()
    check("config readable: a drop-in that raises does not stop the panel-login jail",
          _cu_jail == [(8443, ["198.51.100.7"])], repr(_cu_jail))
    _cu_cfg._cfg_cache["key"] = None
    _cu_app._apply_whitelist_to_remotes(_cu_flask.Flask("cu"))
    check("config readable: ...and every remote gets the whitelist",
          _cu_remote == [["198.51.100.7"]], repr(_cu_remote))
finally:
    (_cu_cfg.CONFIG_FILE, _cu_so.ensure_panel_fail2ban, _cu_app.RemoteServer,
     _cu_app.remote_set_fail2ban_ignoreip, _cu_so.ensure_panel_host_whitelist) = _cu_saved
    _cu_cfg._cfg_cache["key"] = None

# The boot-time jail sync (app._r34a_f2b_autostart, started from __main__) is pinned by what it CALLS:
# the guarded helper, and never ensure_panel_fail2ban directly (which rewrote the jail from defaults).
_cu_src = open(os.path.join(_UNIT_ROOT, "panel", "install", "app.py"), encoding="utf-8").read()
_cu_fn = next((n for n in _cu_ast.walk(_cu_ast.parse(_cu_src))
               if isinstance(n, _cu_ast.FunctionDef) and n.name == "_r34a_f2b_autostart"), None)
_cu_calls = set()
for _n in _cu_ast.walk(_cu_fn) if _cu_fn else ():
    if isinstance(_n, _cu_ast.Call):
        _f = _n.func
        _cu_calls.add(_f.attr if isinstance(_f, _cu_ast.Attribute) else getattr(_f, "id", ""))
check("config unreadable: the boot jail sync goes through _apply_whitelist_to_fail2ban",
      _cu_fn is not None and "_apply_whitelist_to_fail2ban" in _cu_calls
      and "ensure_panel_fail2ban" not in _cu_calls, sorted(_cu_calls))

# host-key pin: an unreadable pin is not first contact
_pin_row = _RS(name="box", auth_method="key")
_pin_row.__dict__["host_key"] = _US()
check("host key: the fingerprint says UNREADABLE rather than 'none pinned'",
      "unreadable" in _pin_row.host_key_fingerprint, repr(_pin_row.host_key_fingerprint))
_pin_row.__dict__["host_key"] = ""
check("host key: ...and a genuinely unpinned host still reads as ''",
      _pin_row.host_key_fingerprint == "")
# The escape hatch must still work, or refusing would be an unrecoverable lockout.
check("host key: clearing the pin is still possible (the re-trust route writes \"\")",
      'remote.host_key = ""' in open(os.path.join(_root, "panel", "routes", "remote_vps.py"),
                                     encoding="utf-8").read())
_core_src2 = open(os.path.join(_root, "panel", "ops", "ssh_manager", "_core.py"),
                  encoding="utf-8").read()
check("host key: get_connection refuses an unreadable pin before building the policy",
      -1 < _core_src2.find("isinstance(server.host_key, UnreadableSecret)")
      < _core_src2.find("policy = _PinPolicy("))
check("host key: ...and only where the pin is actually enforced (not tailscale/local)",
      "if enforce_pin and isinstance(server.host_key, UnreadableSecret):" in _core_src2)

# ── two more "could not check" reading as "it's fine" ──────────────────────────────────────────
# Same family as the CodeQL _groups_of bug and the two in #271: a guard whose READ fails, and a
# caller that takes the permissive branch. Both of these were deliberate, and both comments said
# so — which is what made them easy to miss.
from panel.ops.ssh_manager import hosts as _fw_h, firewall as _fw_f                # noqa: E402

_fw_deleted = []
_o_rp5, _o_status = _sm_core.run_privileged, _fw_f.remote_ufw_status
try:
    _sm_core.run_privileged = lambda *a, **k: (_fw_deleted.append(a), ("", "", 0))[1]

    def _boom_status(_s):
        raise OSError("the host did not answer")

    for _label, _st in (("an unreachable host", {"installed": False, "groups": [],
                                                 "unreachable": True}),
                        ("a host with no UFW", {"installed": False, "groups": []}),
                        ("a probe that raises", _boom_status)):
        _fw_f.remote_ufw_status = _st if callable(_st) else (lambda _s, _r=_st: _r)
        _fw_deleted.clear()
        _ok, _msg = _fw_h.remote_ufw_delete_rule(NS(), 3)
        # The guard exists to stop you deleting the rule that keeps SSH or the tailnet open. An
        # empty group list marked NOTHING protected, so every rule became deletable.
        check("ufw delete: %s refuses, rather than deleting unverified" % _label,
              _ok is False and not _fw_deleted, "ok=%s deleted=%s" % (_ok, bool(_fw_deleted)))
    # ...and the two failure modes must not tell the same story.
    _fw_f.remote_ufw_status = lambda _s: {"installed": False, "groups": []}
    _, _m_noufw = _fw_h.remote_ufw_delete_rule(NS(), 3)
    _fw_f.remote_ufw_status = lambda _s: {"installed": False, "groups": [], "unreachable": True}
    _, _m_unreach = _fw_h.remote_ufw_delete_rule(NS(), 3)
    check("ufw delete: 'no UFW here' and 'cannot reach it' say different things",
          _m_noufw != _m_unreach and "isn't installed" in _m_noufw, "%r / %r" % (_m_noufw, _m_unreach))

    # A readable firewall still behaves exactly as before, both ways.
    _fw_f.remote_ufw_status = lambda _s: {"installed": True, "groups": [
        {"nums": [3], "protected": True, "protect_reason": "keeps SSH open"}]}
    _fw_deleted.clear()
    _ok_p, _msg_p = _fw_h.remote_ufw_delete_rule(NS(), 3)
    check("ufw delete: a protected rule is still refused by name",
          _ok_p is False and not _fw_deleted and "SSH" in _msg_p, _msg_p[:60])
    _fw_f.remote_ufw_status = lambda _s: {"installed": True, "groups": [
        {"nums": [9], "protected": False}]}
    _fw_deleted.clear()
    _ok_o, _ = _fw_h.remote_ufw_delete_rule(NS(), 3)
    check("ufw delete: an ordinary rule on a readable firewall still deletes",
          _ok_o is True and len(_fw_deleted) == 1, "ok=%s sent=%s" % (_ok_o, _fw_deleted))
    # force=True is the deliberate override and must still bypass the guard.
    _fw_f.remote_ufw_status = _boom_status
    _fw_deleted.clear()
    _ok_f, _ = _fw_h.remote_ufw_delete_rule(NS(), 3, force=True)
    check("ufw delete: force=True still overrides, so nothing is unrecoverable",
          _ok_f is True and len(_fw_deleted) == 1, "ok=%s sent=%s" % (_ok_f, _fw_deleted))
    # A rule NUMBER is a position; with the rule's key the delete happens only if rule N is still
    # that rule — even under force, which overrides the lockout guard, not the identity check.
    _fw_f.remote_ufw_status = lambda _s: {"installed": True, "groups": [
        {"nums": [3], "protected": False, "key": "k-deny-attacker"}]}
    for _kforce in (False, True):
        _fw_deleted.clear()
        _ok_k, _msg_k = _fw_h.remote_ufw_delete_rule(NS(), 3, force=_kforce, expect_key="k-game-a")
        check("ufw delete: a number that now holds a DIFFERENT rule is refused (force=%s)" % _kforce,
              _ok_k is False and not _fw_deleted and "no longer the rule" in _msg_k,
              "ok=%s sent=%s msg=%r" % (_ok_k, _fw_deleted, _msg_k))
    _fw_deleted.clear()
    _ok_k, _ = _fw_h.remote_ufw_delete_rule(NS(), 3, expect_key="k-deny-attacker")
    check("ufw delete: ...while the rule it still names is deleted (positive control)",
          _ok_k is True and len(_fw_deleted) == 1, "ok=%s sent=%s" % (_ok_k, _fw_deleted))
finally:
    _sm_core.run_privileged, _fw_f.remote_ufw_status = _o_rp5, _o_status

# ── uninstall's tagged-rule cleanup under a concurrent insert ─────────────────────────────────
# remote_ufw_close_by_name read the numbers ONCE and deleted highest-first. The auto-block
# reconcile inserts its denies at position 1 from another thread, and one insert mid-loop moved
# every remaining number onto the rule above it: here, the deny holding an attacker out.
_cbn_saved = (_sm_core.run_privileged, _fw_f.remote_ufw_status)
try:
    _cbn = {"rules": [], "inserted": False}

    def _cbn_priv(s, verb, args=(), **k):
        if verb == "ufw-status":
            return ("Status: active\n\n" + "".join(
                "[%2d] %s\n" % (i + 1, r) for i, r in enumerate(_cbn["rules"])), "", 0)
        if verb == "ufw-delete-num":
            _cbn["rules"].pop(int(list(args)[0]) - 1)
            if not _cbn["inserted"]:          # the reconcile lands between two deletes
                _cbn["inserted"] = True
                _cbn["rules"].insert(0, "Anywhere                   DENY IN     203.0.113.9  # panel-autoblock")
            return ("Rule deleted", "", 0)
        return ("", "", 0)

    def _cbn_status(_s):
        # The real grouping, so each group carries the fields the cleanup selects on (an ALLOW,
        # from anywhere, on one port); only the lockout annotation is left out.
        _g = _fw_f._group_ufw_rules([{"num": str(i + 1), "detail": r}
                                     for i, r in enumerate(_cbn["rules"])])
        return {"installed": True, "enabled": True,
                "groups": [dict(g, protected=False) for g in _g]}
    _sm_core.run_privileged, _fw_f.remote_ufw_status = _cbn_priv, _cbn_status
    _cbn["rules"] = ["27015                      ALLOW IN    Anywhere     # gamea",
                     "27016                      ALLOW IN    Anywhere     # gameb",
                     "27017                      ALLOW IN    Anywhere     # gamea",
                     "22/tcp                     LIMIT IN    Anywhere"]
    _cbn_n = _fw_h.remote_ufw_close_by_name(NS(), "gamea")[0]
    _cbn_left = [r.split("#")[-1].strip() if "#" in r else r.split()[0] for r in _cbn["rules"]]
    check("ufw close-by-name: an insert mid-cleanup does not move a delete onto another rule",
          sorted(_cbn_left) == ["22/tcp", "gameb", "panel-autoblock"] and _cbn_n == 2,
          "left %r, reported %d removed — a rule that was not this server's went" % (_cbn_left, _cbn_n))
finally:
    _sm_core.run_privileged, _fw_f.remote_ufw_status = _cbn_saved

# ── uninstall's legacy port cleanup does not reach the NEXT port ───────────────────────────────
# `for p in (port, port + 1)` deleted port+1/tcp and /udp with no idea whose they were — usually
# the neighbouring server's game port.
#
# It then deleted by SPEC on the port itself, which took every ALLOW there whoever's it was (Aikido
# 745379215); it deletes by number now, only this server's rules. Driven through the real status
# parser, over a scripted rule table.
_cgp_saved = _sm_core.run_privileged
try:
    _cgp_sent = []
    _cgp_rules = ["27015                      ALLOW IN    Anywhere                   # gamea",
                  "27016/tcp                  ALLOW IN    Anywhere",
                  "27016/udp                  ALLOW IN    Anywhere                   # gameb",
                  "27015/tcp                  ALLOW IN    Anywhere"]

    def _cgp_priv(s, verb, args=(), **k):
        _cgp_sent.append((verb, list(args)))
        if verb == "ufw-status":
            return ("Status: active\n\n" + "".join(
                "[%2d] %s\n" % (i + 1, r) for i, r in enumerate(_cgp_rules)), "", 0)
        if verb == "ufw-delete-num":
            _cgp_rules.pop(int(list(args)[0]) - 1)
            return ("Rule deleted", "", 0)
        if verb == "ufw-delete-num-if":        # the host re-checks the rule's text, then deletes
            _n = int(list(args)[0])
            if " ".join(_cgp_rules[_n - 1].split()) != list(args)[1]:
                return ("", "moved", 3)
            _cgp_rules.pop(_n - 1)
            return ("Rule deleted", "", 0)
        return ("", "", 0)
    _sm_core.run_privileged = _cgp_priv
    try:
        _cgp_n = _fw_h.remote_ufw_close_game_port(NS(), 27015, "gamea", legacy=True)
    except TypeError as _e:
        _cgp_n = ("no such signature", str(_e))
    check("ufw close-game-port: nothing is deleted on port+1 (another server's port)",
          not any("27016" in a for _v, a in _cgp_sent)
          and sum(r.startswith("27016") for r in _cgp_rules) == 2, repr((_cgp_sent, _cgp_rules)))
    check("ufw close-game-port: ...while the port's own tagged and untagged-legacy rules still go, "
          "by number (positive control)",
          _cgp_n == (2, "Port 27015: 2 rule(s) removed", [])
          and not any(r.startswith("27015") for r in _cgp_rules)
          and [v for v, _a in _cgp_sent if v.startswith("ufw-delete")]
          == ["ufw-delete-num-if"] * 2,
          repr((_cgp_n, _cgp_sent, _cgp_rules)))
finally:
    _sm_core.run_privileged = _cgp_saved

# load_user: a database error skipped the revoked-device AND cookie-expiry checks and returned the
# user, so a revoked cookie authenticated for as long as the database stayed unhappy.
_auth_src = open(os.path.join(_root, "panel", "security", "auth.py"), encoding="utf-8").read()
_lu_at = _auth_src.find("def load_user")
_lu_end = _auth_src.find("@login_manager.unauthorized_handler", _lu_at)
_lu = _auth_src[_lu_at:_lu_end] if _lu_at != -1 and _lu_end > _lu_at else ""
check("load_user: the gate found the function", bool(_lu), "load_user not located")
check("load_user: a DB error DENIES the request instead of returning the user",
      "db.session.rollback()" in _lu and _lu.rindex("return None") > _lu.rindex("db.session.rollback()"),
      "the handler still falls through to `return user`")

# ── four more guards that answered from a read they never made ────────────────────────────────
# 1. _is_panel_account: the two structural tests are skipped when panel.conf cannot answer, and
#    the verb behind them is `userdel -r` plus an rm of that home. SUDO_UID alone is inert whenever
#    the helper is invoked directly as root rather than through the panel's own sudo.
# home_of and the temp tree are put back in the finally too (review 1022a lead): a raise inside
# _is_panel_account left the stub in place for every later part.
import tempfile as _pa_tmp  # noqa: E402
_o_pc, _o_env, _o_home = _helper.panel_conf, os.environ.get("SUDO_UID"), _helper.home_of
_root_dir = _pa_tmp.mkdtemp(prefix="panelacct-")
try:
    _helper.panel_conf = lambda: {}          # the case that used to leave this wide open
    os.environ.pop("SUDO_UID", None)
    _homes = {"lgsmpanel": "/panelhome", "gmodserver": "/gamehome", "gone": "/notthere"}
    _helper.home_of = lambda n: _homes.get(n, "/notthere")
    # a panel home: app.py beside panel/ and data/, one level down
    _p_home = os.path.join(_root_dir, "panelhome", "linuxgsm-panel")
    os.makedirs(os.path.join(_p_home, "panel")); os.makedirs(os.path.join(_p_home, "data"))
    open(os.path.join(_p_home, "app.py"), "w").close()
    # a game home: what LinuxGSM actually leaves
    _g_home = os.path.join(_root_dir, "gamehome")
    os.makedirs(os.path.join(_g_home, "lgsm")); os.makedirs(os.path.join(_g_home, "serverfiles"))
    _homes = {"lgsmpanel": os.path.join(_root_dir, "panelhome"), "gmodserver": _g_home,
              "gone": os.path.join(_root_dir, "missing")}
    _helper.home_of = lambda n: _homes.get(n, os.path.join(_root_dir, "missing"))
    check("panel account: an install-bearing home is protected even with no panel.conf",
          _helper._is_panel_account("lgsmpanel") is True)
    check("panel account: ...and an ordinary game home is still removable",
          _helper._is_panel_account("gmodserver") is False)
    # All three markers, not any one of them, and the decoys must sit at the depth the check
    # actually looks at (<home>/<entry>/...). A game tree can plausibly hold a folder called
    # `panel` or a stray app.py, and a false positive here refuses a legitimate removal.
    os.makedirs(os.path.join(_g_home, "serverfiles", "panel"), exist_ok=True)
    check("panel account: a game tree containing a `panel` folder is NOT a panel install",
          _helper._is_panel_account("gmodserver") is False)
    open(os.path.join(_g_home, "serverfiles", "app.py"), "w").close()
    check("panel account: ...nor one with app.py and panel/ but no data/ beside them",
          _helper._is_panel_account("gmodserver") is False)
    os.makedirs(os.path.join(_g_home, "serverfiles", "data"), exist_ok=True)
    check("panel account: ...and WITH all three it is treated as an install, as it must be",
          _helper._is_panel_account("gmodserver") is True)
    check("panel account: ...and a home that does not exist is not a panel",
          _helper._is_panel_account("gone") is False)
finally:
    _shutil.rmtree(_root_dir, ignore_errors=True)
    _helper.home_of = _o_home
    _helper.panel_conf = _o_pc
    if _o_env is not None:
        os.environ["SUDO_UID"] = _o_env

# 2. the tailnet rule: load_config degrades a CORRUPT config.json to defaults and says nothing, so
#    tailscale_setup_done read False and un-protected the rule keeping the panel reachable.
from panel.ops.ssh_manager import firewall as _fw2                                 # noqa: E402
from panel.core import config as _cfg2                                             # noqa: E402
import pathlib as _pl2                                                             # noqa: E402
_o_cf = _cfg2.CONFIG_FILE
_cfg_dir = _pa_tmp.mkdtemp(prefix="cfgprobe-")
try:
    _cfg2.CONFIG_FILE = _pl2.Path(_cfg_dir, "absent.json")
    check("config probe: a host with NO config.json is answerable, not 'unreadable'",
          _fw2._config_unreadable() is False)
    for _name, _body, _want in (("truncated", "{ oops", True), ("not-an-object", "[1,2,3]", True),
                                ("valid", '{"port": 5000}', False)):
        _f = _pl2.Path(_cfg_dir, _name + ".json"); _f.write_text(_body)
        _cfg2.CONFIG_FILE = _f
        check("config probe: %s -> unreadable=%s" % (_name, _want),
              _fw2._config_unreadable() is _want)
    # ...and it is the SHARED predicate answering, not a private copy of it. firewall.py kept its
    # own, already drifted (it read the file as UTF-8, load_config reads it in the locale's
    # encoding). With config.json valid, only a delegating guard can report the stub's True.
    _o_cu = _cfg2.config_unreadable
    try:
        _cfg2.config_unreadable = lambda: True
        check("config probe: firewall asks panel.core.config.config_unreadable, not a copy",
              _fw2._config_unreadable() is True,
              "answered from its own read of a valid config.json")
    finally:
        _cfg2.config_unreadable = _o_cu
    check("config probe: ...and with the real predicate back, the valid file reads as readable",
          _fw2._config_unreadable() is False)
    # ...and the CALLER has to consult it. Covering _config_unreadable is not covering the guard:
    # a mutation that deleted the `if _config_unreadable(): return True` line survived a green run.
    _o_local6 = _sm_core.is_local_server
    try:
        _sm_core.is_local_server = lambda s: True
        _bad = _pl2.Path(_cfg_dir, "broken.json"); _bad.write_text("{ nope")
        _cfg2.CONFIG_FILE = _bad
        check("tailnet rule: a CORRUPT config protects the rule keeping the panel reachable",
              _fw2._panel_served_over_tailscale(NS()) is True)
        _good = _pl2.Path(_cfg_dir, "good.json"); _good.write_text('{"tailscale_setup_done": false}')
        _cfg2.CONFIG_FILE = _good
        check("tailnet rule: ...and a READABLE config still answers from what it says",
              _fw2._panel_served_over_tailscale(NS()) is False)
    finally:
        _sm_core.is_local_server = _o_local6
finally:
    _cfg2.CONFIG_FILE = _o_cf
    _shutil.rmtree(_cfg_dir, ignore_errors=True)

# 3. the group that feeds `usermod -aG` must be read, never guessed.
_o_rc6 = _sm_core.run_command
try:
    _sm_core.run_command = lambda s, c, **k: ("", "", 1)      # the lookup fails
    check("content grant: a failed group lookup returns '' rather than guessing the username",
          _sm_gmod._user_primary_group(NS(), "gmodcontent") == "")
    _granted = []
    _o_rp7 = _sm_core.run_privileged
    try:
        _sm_core.run_privileged = lambda *a, **k: (_granted.append(a), ("", "", 0))[1]
        _g_ok, _g_msg = _sm_gmod.gmod_mount_setup(NS(), "gmodserver", "gmodcontent", ["cstrike"])
        check("content grant: ...and no group membership is handed out on that guess",
              _g_ok is False and not any("content-grant-read" in str(a) for a in _granted),
              "ok=%s granted=%s" % (_g_ok, _granted))
    finally:
        _sm_core.run_privileged = _o_rp7
finally:
    _sm_core.run_command = _o_rc6

# 4. server_access_required reads kwargs["server_id"]; on a route spelled otherwise the check is
#    skipped entirely and every request passes. Make the misuse impossible, at import.
from panel.security.auth import server_access_required as _sar                     # noqa: E402
check("access gate: a route WITH server_id still decorates",
      callable(_sar(lambda server_id: None)))
check("access gate: a route WITHOUT server_id is refused at import, not at request time",
      _ufw_raises(lambda: _sar(lambda gs_id: None)))

# ── `sudo -u` mentioned anywhere used to mean "already escalated" ──────────────────────────────
# The test was `cmd.strip().startswith("sudo") or "sudo -u" in cmd` — a SUBSTRING match over the
# whole command. Any command merely MENTIONING `sudo -u` (a quoted argument, a grep pattern, a
# config line being written) skipped the root wrap and ran unprivileged: for a caller that asked
# for root, a silent failure rather than an error.
#
# Driven through the extracted decision, not through _run_local: tools/nosudo_runner replaces
# _run_local wholesale and blocks sudo=True before the real body runs, so the branch is invisible
# from the suite. A first attempt at this test captured nothing for exactly that reason and read
# like a broken fix.
for _c, _want, _why in (
        ("grep -F 'sudo -u' /etc/sudoers.d/linuxgsm-panel", False, "merely MENTIONS it"),
        ('echo "sudo -u someone" > /tmp/x', False, "writes that text into a file"),
        ("awk '/sudo -u/ {print}' /var/log/auth.log", False, "matches it as a pattern"),
        ("sudo -u gmodserver bash -c 'id'", True, "genuinely starts with sudo"),
        ("sudo ufw status", True, "...and so does a plain sudo command"),
        ("  sudo ufw status", True, "...even indented"),
        ("sudoedit /etc/hosts", False, "sudoedit is a different program, not an escalation"),
        ("echo hi", False, "an ordinary command")):
    check("already_escalated(%s): %s" % (_why, _want),
          _sm_core._already_escalated(_c) is _want, repr(_c)[:56])
# ...and _run_local must actually CONSULT it. Nothing can observe that at runtime — nosudo_runner
# replaces _run_local wholesale — so this reads the AST: a real Call node inside that function, not
# a substring that a comment mentioning the name would satisfy.
_alr_src = open(os.path.join(_root, "panel", "ops", "ssh_manager", "_core.py"),
                encoding="utf-8").read()
_alr_fn = next((n for n in _smg_ast.walk(_smg_ast.parse(_alr_src))
                if isinstance(n, _smg_ast.FunctionDef) and n.name == "_run_local"), None)
check("already_escalated: _run_local was located for the gate", _alr_fn is not None)
check("already_escalated: ...and it calls the decision rather than inlining one",
      _alr_fn is not None and any(
          isinstance(c, _smg_ast.Call)
          and getattr(c.func, "id", getattr(c.func, "attr", "")) == "_already_escalated"
          for c in _smg_ast.walk(_alr_fn)),
      "no _already_escalated() call inside _run_local")

# ── LinuxGSM refuses a few games above a distro release, and the picker said nothing ───────────
# Up to v26.5.0 LinuxGSM's check_deps.sh refused two games above Ubuntu 20.04 (bf1942/bfv above 22.04
# up to v26.3.0); v26.6.0 dropped both and refuses none. The picker offered them on every host, so on
# a 24.04 box they could only ever fail — with LinuxGSM's "not supported on Ubuntu 24.04.5" arriving
# minutes into the install, after the account had been created. Measured on the test VPS for bf1942,
# bfv and one of the two. The serverlist's os column is NOT the cap (it follows LinuxGSM's Docker image
# base: v26.4.0 left cod on 24.04). The cap table is empty now, so an invented game (capd) stands in.
from app import game_os_unsupported as _gosu, load_game_list as _lgl               # noqa: E402

for _g, _h, _want, _why in (
        ("ubuntu-22.04", "ubuntu-24.04", True,  "an older game OS than the host"),
        ("ubuntu-20.04", "ubuntu-24.04", True,  "...two releases older"),
        ("ubuntu-24.04", "ubuntu-24.04", False, "the same release"),
        ("ubuntu-22.04", "ubuntu-22.04", False, "older game on its own release is fine"),
        ("ubuntu-24.04", "ubuntu-22.04", False, "a NEWER game OS is LinuxGSM ahead, not a refusal"),
        ("", "ubuntu-24.04", False, "an unknown game OS is not evidence of a problem"),
        ("ubuntu-24.04", "", False, "...nor an unknown host OS"),
        ("debian-12", "ubuntu-24.04", False, "a different distro is not comparable"),
        ("ubuntu", "ubuntu-24.04", False, "an unparseable slug"),
        ("ubuntu-nope", "ubuntu-24.04", False, "a non-numeric release")):
    check("game os: %s -> %s" % (_why, _want), _gosu(_g, _h) is _want,
          "%r vs %r gave %s" % (_g, _h, _gosu(_g, _h)))

# ...and the list itself must carry the flag, or the picker has nothing to show. Driven from a
# FIXED serverlist rather than the machine's cached copy: reading the live one made this depend on
# whatever an earlier suite had already cached.
_app_mod = sys.modules["app"]   # loaded by the from-imports above; never `import app as` beside them
from panel.services import lgsm_data as _ld                                        # noqa: E402
_o_sl, _o_cache, _o_caps = _ld.serverlist, dict(_app_mod._GAME_LIST_CACHE), dict(_ld._LGC_DISTRO_CAPS)
try:
    _ld._LGC_DISTRO_CAPS.clear()
    _ld._LGC_DISTRO_CAPS["capd"] = {"ubuntu": "20.04", "debian": "11"}
    _ld.serverlist = lambda *a, **k: [
        {"shortname": "cs", "gameservername": "csserver", "gamename": "Counter-Strike 1.6",
         "os": "ubuntu-26.04"},
        {"shortname": "cod", "gameservername": "codserver", "gamename": "Call of Duty",
         "os": "ubuntu-24.04"},
        {"shortname": "bf1942", "gameservername": "bf1942server", "gamename": "Battlefield 1942",
         "os": "ubuntu-26.04"},
        {"shortname": "capd", "gameservername": "capdserver", "gamename": "Capped Game",
         "os": "ubuntu-20.04"},
        {"shortname": "noos", "gameservername": "noosserver", "gamename": "No OS Declared",
         "os": ""},
    ]
    _app_mod._GAME_LIST_CACHE["games"] = None
    _games = _lgl()
    _flagged = {g["shortname"]: g.get("legacy_os") for g in _games if g.get("legacy_os")}
    check("game os: exactly the games LinuxGSM's check_deps refuses on newer releases are flagged "
          "(cod, left on ubuntu-24.04 in the os column, is not)",
          set(_flagged) == {"capd"}, str(sorted(_flagged)))
    check("game os: ...and it carries the release it actually tops out at",
          _flagged.get("capd") == "ubuntu-20.04", str(_flagged))
    check("game os: a game on the newest release is NOT flagged",
          not next((g for g in _games if g["shortname"] == "cs"), {}).get("legacy_os"))
    check("game os: ...nor one that declares no OS at all",
          not next((g for g in _games if g["shortname"] == "noos"), {}).get("legacy_os"))
    check("game os: the os column survives into the row",
          all("os" in g for g in _games), "a row lost its os field")
finally:
    _ld.serverlist = _o_sl
    _ld._LGC_DISTRO_CAPS.clear()
    _ld._LGC_DISTRO_CAPS.update(_o_caps)
    _app_mod._GAME_LIST_CACHE.clear()
    _app_mod._GAME_LIST_CACHE.update(_o_cache)

_tpl_is = open(os.path.join(_root, "panel", "templates", "install_server.html"), encoding="utf-8").read()
check("game os: the picker LABELS a capped game, not just tags it",
      "({{ g.legacy_os }})" in _tpl_is, "the option no longer shows the release")
check("game os: ...and still tags it for anything that wants to react",
      "data-legacy-os=" in _tpl_is)
# <option> holds a single text node, so a static half-sentence beside {{ }} is unreachable to the
# i18n walker — the gate that caught "(… only)" here.
check("game os: ...without gluing static text to the interpolation",
      "only)" not in _tpl_is)

# ── recover.sh must still find the install once the symlink stopped pointing at it ─────────────
# The last resort of recover.sh's detection resolves /usr/local/bin/linuxgsm-panel-recover through
# its symlink and tries the directory that comes back, on the premise that the link points into
# the checkout. install_recovery_command stopped doing that: it stages a ROOT-OWNED copy of the
# script in /usr/local/lib/linuxgsm-panel and points the link there, so readlink lands in the
# helper directory — which has no manage.py — and the arm never matched on an installed host.
#
# What that cost: an install outside the two hardcoded locations (a per-user one whose systemd
# unit had been lost, or whose home is outside ${HOMES}) is locked out, the operator runs the
# documented `sudo linuxgsm-panel-recover`, and is told "Couldn't find a LinuxGSM Panel install on
# this host" — while install_root_tools had already recorded the directory in panel.conf and
# nothing read it.
#
# Driven by RUNNING the script the way the installed command runs it — a copy in a helper
# directory, not the checkout — because the property under test is which install it ends up
# driving, and running it from the checkout hands it the answer through ${selfdir}.
_rc_root = _tempfile.mkdtemp(prefix="recover-conf-")
try:
    _rc_panel = os.path.join(_rc_root, "srv", "linuxgsm-panel")
    os.makedirs(_rc_panel)
    open(os.path.join(_rc_panel, "manage.py"), "w").close()   # empty: `list-users` is a no-op
    os.makedirs(os.path.join(_rc_root, "emptyhomes"))
    _rc_helper = os.path.join(_rc_root, "usr-local-lib")      # stands in for HELPER_DIR
    os.makedirs(_rc_helper)
    _shutil.copy(os.path.join(_root, "panel", "install", "recover.sh"), os.path.join(_rc_helper, "recover.sh"))
    _rc_conf = os.path.join(_rc_root, "panel.conf")
    with open(_rc_conf, "w", encoding="utf-8") as _fh:        # exactly what install.sh writes
        _fh.write("db_path=%s/data/panel.db\ndata_dir=%s/data\npanel_dir=%s\n"
                  % (_rc_panel, _rc_panel, _rc_panel))
    _rc_stale = os.path.join(_rc_root, "stale.conf")
    with open(_rc_stale, "w", encoding="utf-8") as _fh:
        _fh.write("panel_dir=%s\n" % os.path.join(_rc_root, "gone"))

    def _rc_run(conf, home=None, trace=False, panel_dir=None):
        """The staged copy, with every other route to an install closed: no system unit, no user
        unit, an empty /home to scan, a HOME holding no linuxgsm-panel, and no inherited PANEL_DIR
        — which outranks all detection and would skip it entirely.

        `home` opens the ${HOME}/linuxgsm-panel arm back up, to measure it against the conf.
        `trace` runs under `bash -x` so a caller can read an assignment the script makes but never
        prints; `conf` of None then leaves PANEL_RECOVER_PANEL_CONF unset, i.e. the production
        default applies, and `panel_dir` names the install outright so that a run made with the
        real default cannot wander onto whatever this host has at /home/lgsmpanel."""
        _env = {k: v for k, v in os.environ.items()
                if k not in ("PANEL_DIR", "PANEL_RECOVER_PANEL_CONF")}
        _env.update({"PANEL_RECOVER_HOMES": os.path.join(_rc_root, "emptyhomes"),
                     "PANEL_RECOVER_SYSTEM_UNIT": os.path.join(_rc_root, "_no_system_unit"),
                     "PANEL_RECOVER_USER_UNIT": os.path.join(_rc_root, "_no_user_unit"),
                     "HOME": home or os.path.join(_rc_root, "_nohome")})
        if conf is not None:
            _env["PANEL_RECOVER_PANEL_CONF"] = conf
        if panel_dir is not None:
            _env["PANEL_DIR"] = panel_dir
        _cmd = ["bash"] + (["-x"] if trace else []) + [os.path.join(_rc_helper, "recover.sh"),
                                                       "list-users"]
        return _sub.run(_cmd, capture_output=True, text=True, timeout=60, env=_env)

    _rc_found = _rc_run(_rc_conf)
    check("recover.sh: the install recorded in panel.conf is found when nothing else names it",
          ("Using %s (service user " % _rc_panel) in _rc_found.stderr,
          "rc=%d err=%r" % (_rc_found.returncode, _rc_found.stderr[-300:]))
    check("recover.sh: ...so the recovery command is not told there is no install on this host",
          "Couldn't find" not in _rc_found.stderr, _rc_found.stderr[-300:])


    # Controls, so the two above cannot pass against a script that adopts whatever path it is
    # handed, nor against a harness whose sandbox failed to close the other routes — in which case
    # the run above found that install some other way entirely and the conf proved nothing. (That
    # second one is not hypothetical: the first version of this harness ran recover.sh out of the
    # checkout, ${selfdir} therefore WAS a panel directory, and both controls failed.)
    #
    # The /home/lgsmpanel arm is hardcoded, so on a host that really has an install there the run
    # legitimately finds it and there is nothing to assert — skipped, not quietly passed.
    _rc_conventional = os.path.isfile("/home/lgsmpanel/linuxgsm-panel/manage.py")
    for _conf, _why in ((os.path.join(_rc_root, "_no_conf"), "no panel.conf"),
                        (_rc_stale, "a panel.conf naming a directory with no manage.py")):
        _n = "recover.sh: %s locates NOTHING, and says so (control)" % _why
        if _rc_conventional:
            skip(_n, "this host has /home/lgsmpanel/linuxgsm-panel, and that arm is not overridable")
            continue
        _rc_neg = _rc_run(_conf)
        check(_n,
              _rc_neg.returncode == 1 and "Couldn't find" in _rc_neg.stderr
              and "Using " not in _rc_neg.stderr,
              "rc=%d err=%r" % (_rc_neg.returncode, _rc_neg.stderr[-300:]))
    # (Each of those two binds to something. Verified by mutation: dropping read_unit's
    # `[ -f "$1" ] || return 0` — whose first UNGUARDED caller is the panel.conf read, every other
    # one having tested the file first — fails 'no panel.conf locates NOTHING' alone, on awk's
    # "cannot open file" under set -e; adopting the recorded path outright and dropping the final
    # guard's manage.py clause fails 'a panel.conf naming a directory with no manage.py' alone.
    # Not both at once, in either direction: with no conf the recorded path is empty, so a script
    # that adopts it outright still ends up with nothing and still says so.)

    # ── the conf outranks the guesses, and does not mask them when it is stale ─────────────────
    # Ordering, not merely presence. The other arms are shaped like guesses, and one of them is
    # aimed by the environment: this runs under sudo, so ${HOME} is ROOT's, and a leftover
    # /root/linuxgsm-panel checkout (a half-finished install, a clone made while debugging) used
    # to outrank the install install_root_tools had actually recorded — so the lockout remedy
    # drove the wrong tree, and was handed the new superadmin password on the way. Which arm wins
    # is not stated anywhere in the source, so it is measured by RUNNING the script with both
    # present.
    _rc_home = os.path.join(_rc_root, "roothome")
    _rc_decoy = os.path.join(_rc_home, "linuxgsm-panel")
    os.makedirs(_rc_decoy)
    open(os.path.join(_rc_decoy, "manage.py"), "w").close()

    _rc_ord = _rc_run(_rc_conf, home=_rc_home)
    check("recover.sh: the install panel.conf RECORDS outranks a leftover checkout in $HOME",
          ("Using %s (service user " % _rc_panel) in _rc_ord.stderr
          and _rc_decoy not in _rc_ord.stderr,
          "rc=%d err=%r" % (_rc_ord.returncode, _rc_ord.stderr[-300:]))

    # ── a panel.conf that EXISTS but cannot be read must not kill the tool ──────────────────────
    # read_unit guarded only on `[ -f ]`, so awk answered "cannot open file ... Permission denied"
    # and exited 2. recover.sh runs under `set -euo pipefail`, so that status came straight back
    # out of the `conf_dir="$(read_unit ...)"` assignment and ended the run — a raw awk error, none
    # of this script's own output, and no install found. In the one tool an operator reaches for
    # when they are ALREADY locked out. Measured before the fix by running read_unit verbatim
    # against a chmod 000 file: exit 2, before the next line.
    #
    # Skipped for root, who can read a 0000 file, so the premise would not hold.
    _rc_unread = os.path.join(_rc_root, "unreadable.conf")
    with open(_rc_unread, "w", encoding="utf-8") as _fh:
        _fh.write("panel_dir=%s\n" % _rc_panel)
    os.chmod(_rc_unread, 0o000)
    _n_unread = "recover.sh: an unreadable panel.conf does not kill the recovery tool outright"
    if os.geteuid() == 0 or os.access(_rc_unread, os.R_OK):
        skip(_n_unread, "this user can read a 0000 file, so the premise does not hold")
    else:
        _rc_ur = _rc_run(_rc_unread, home=_rc_home)
        check(_n_unread,
              "cannot open file" not in _rc_ur.stderr and _rc_ur.returncode != 2,
              "rc=%d err=%r" % (_rc_ur.returncode, _rc_ur.stderr[-300:]))
        # ...and having survived, it goes on to the arms that CAN answer. Same hardcoded-arm
        # caveat as the controls around it.
        _n_fall = "recover.sh: ...and falls through to the arm that can still name an install"
        if _rc_conventional:
            skip(_n_fall, "this host has /home/lgsmpanel/linuxgsm-panel, and that arm is not overridable")
        else:
            check(_n_fall,
                  ("Using %s (service user " % _rc_decoy) in _rc_ur.stderr,
                  "rc=%d err=%r" % (_rc_ur.returncode, _rc_ur.stderr[-300:]))
    # Positive control, run for everyone: the SAME path, readable, still outranks the checkout —
    # so the two checks above cannot be passing because panel.conf stopped being consulted.
    os.chmod(_rc_unread, 0o644)
    _rc_rd = _rc_run(_rc_unread, home=_rc_home)
    check("recover.sh: ...while a readable panel.conf is still what decides",
          ("Using %s (service user " % _rc_panel) in _rc_rd.stderr,
          "rc=%d err=%r" % (_rc_rd.returncode, _rc_rd.stderr[-300:]))
    # ...and the loser is genuinely reachable, so the check above is measuring the ORDER and not an
    # arm that never fires at all. (Same hardcoded-arm caveat as the controls above.)
    _n_ord = "recover.sh: ...and that checkout IS what wins when no conf records an install (control)"
    if _rc_conventional:
        skip(_n_ord, "this host has /home/lgsmpanel/linuxgsm-panel, and that arm is not overridable")
    else:
        _rc_noconf = _rc_run(os.path.join(_rc_root, "_no_conf"), home=_rc_home)
        check(_n_ord, ("Using %s (service user " % _rc_decoy) in _rc_noconf.stderr,
              "rc=%d err=%r" % (_rc_noconf.returncode, _rc_noconf.stderr[-300:]))

    # A stale conf must not MASK an install another arm can still reach. The stale control above
    # proves only that a stale conf finds nothing when there is nothing else to find, and it passes
    # just as well against a script that adopts the recorded path WITHOUT testing for a manage.py:
    # the final guard turns that bad adoption into the very same "Couldn't find". Put a real
    # install behind the stale conf and the two answers separate.
    _rc_mask = _rc_run(_rc_stale, home=_rc_home)
    check("recover.sh: ...and a stale conf does not MASK an install another arm can reach",
          "Couldn't find" not in _rc_mask.stderr
          and os.path.join(_rc_root, "gone") not in _rc_mask.stderr,
          "rc=%d err=%r" % (_rc_mask.returncode, _rc_mask.stderr[-300:]))

    # ── the DEFAULT panel.conf path has to be the one install.sh writes ────────────────────────
    # Everything above hands the path in through PANEL_RECOVER_PANEL_CONF, so it exercises the
    # mechanism and never the address — and on a real host the address is the entire fix. The
    # literal lives in two files with nothing joining them: recover.sh's default, and HELPER_DIR +
    # PANEL_CONF in install.sh. Move HELPER_DIR, or mistype either, and the lockout remedy quietly
    # goes back to "Couldn't find a LinuxGSM Panel install on this host" with every check above
    # still green — measured: changing ONLY recover.sh's default to /nonexistent/wrong/panel.conf
    # left the whole suite passing.
    #
    # Both sides are EVALUATED, not string-matched. install.sh's value is composed by the shell out
    # of HELPER_DIR, and recover.sh's is read back out of a real run's `bash -x` trace, so this
    # pins the path the script actually consults rather than how either file spells it.
    # Read defensively: this runs at module scope, so an unreadable or non-UTF-8 install.sh would
    # take the whole unit suite down at import rather than fail this one check. Empty text makes
    # the findall below yield nothing, which the check already reports as a mismatch.
    try:
        _dp_inst = open(os.path.join(_root, "install.sh"), encoding="utf-8").read()
    except OSError:
        _dp_inst = ""
    _dp_lines = []
    for _dp_name in ("HELPER_DIR", "PANEL_CONF"):
        _dp_m = _re.findall(r'^[ \t]*(%s="[^"\n]*")[ \t]*$' % _dp_name, _dp_inst, _re.M)
        _dp_lines.append(_dp_m[0] if len(_dp_m) == 1 else "")
    _dp_want = ""
    if all(_dp_lines):
        _dp_want = _sub.run(["bash", "-c", "set -eu\n%s\nprintf '%%s' \"${PANEL_CONF}\""
                                           % "\n".join(_dp_lines)],
                            capture_output=True, text=True, timeout=60).stdout.strip()
    # PANEL_DIR names the install outright: this is the one run made with the REAL default, and
    # without it a host that happens to have /home/lgsmpanel/linuxgsm-panel would be driven.
    _dp_trace = _rc_run(None, trace=True, panel_dir=_rc_panel)
    _dp_got = _re.findall(r"^\++ PANEL_CONF=(\S*)$", _dp_trace.stderr, _re.M)
    check("recover.sh: the default panel.conf path is the one install.sh writes",
          bool(_dp_want) and _dp_got == [_dp_want],
          "install.sh composes %r from %r; the run assigned %r" % (_dp_want, _dp_lines, _dp_got))
    # ...and so is uninstall.sh's. That is a THIRD copy of the same literal, and it was unpinned:
    # a mutation changing SHARED_CONF alone to /usr/local/lib/WRONG-panel/panel.conf left the
    # entire suite green. It decides whether the uninstaller believes another install owns the
    # host-shared pieces, so pointing it at a file that never exists makes every uninstall think
    # it is the only one and take them.
    try:
        _dp_uninst = open(os.path.join(_root, "panel", "install", "uninstall.sh"), encoding="utf-8").read()
    except OSError:
        _dp_uninst = ""
    _dp_um = _re.findall(r'^[ \t]*(SHARED_CONF="[^"\n]*")[ \t]*$', _dp_uninst, _re.M)
    _dp_ugot = ""
    if len(_dp_um) == 1:
        # Evaluated, not string-matched, so the ${SHARED_CONF:-...} override form is resolved the
        # way the shell resolves it — with the variable unset, as a real uninstall runs it.
        _dp_ugot = _sub.run(["bash", "-c", "set -eu\nunset SHARED_CONF\n%s\nprintf '%%s' \"${SHARED_CONF}\""
                                           % _dp_um[0]],
                            capture_output=True, text=True, timeout=60).stdout.strip()
    check("uninstall.sh: ...and its shared-ownership file is that same one, not a third spelling",
          bool(_dp_want) and _dp_ugot == _dp_want,
          "install.sh composes %r; uninstall.sh defaults SHARED_CONF to %r (from %r)"
          % (_dp_want, _dp_ugot, _dp_um))
finally:
    _shutil.rmtree(_rc_root, ignore_errors=True)


# ── helper: three holes in the privilege boundary (review 2026-10-08) ─────────────────────────────
# 1. A name with no passwd entry passed v_game_account outright, so `user-remove-home backups`
#    ran `rm -rf -- /home/backups` as root on an admin's directory (or an LDAP user's home while
#    NSS was down), and content-game-remove walked into it the same way. Now a name with no
#    account is taken only when its home is absent, or a real directory owned by a uid that has no
#    account either (what userdel leaves).
# 2. panel.conf's db_path/data_dir pass through directories the PANEL USER owns, and each check
#    covered one component, so a link at ~/linuxgsm-panel aimed the root-run repair, restore and
#    self-update log at a tree of its choosing. A non-root link anywhere on the path is refused.
# 3. _caller_reaches_root answered True ("already root") for any sudoers it could not parse, which
#    switched v_game_account off for every account on that host. It answers False now.
_rv5_ctx, _rv5_io, _rv5_real_pwd = _gdi_ctx, _sec_io, _dbr_pwd   # contextlib, io, pwd

_rv5_dir = os.path.realpath(_tempfile.mkdtemp(prefix="rv5-helper-"))
_rv5_saved = (_helper.HOME_ROOT, _helper.pwd, _helper.PANEL_CONF, _helper.DBM_PATH,
              _helper.INSTALLER_PATH, _helper.SUDOERS_FILE, _helper.SUDOERS_DIR, _helper._groups_of,
              os.environ.get("SUDO_UID"))
_RV5_ORPHAN_UID = 3999111          # a uid no account on any test machine holds


def _rv5_refused(verb, args):
    try:
        _helper.validate(verb, args)
    except ValueError:
        return True
    return False


try:
    # ── 1. a name with no account, and whose home that is ──────────────────────────────────────
    _rv5_homes = os.path.join(_rv5_dir, "home")
    os.makedirs(_rv5_homes)
    _helper.HOME_ROOT = _rv5_homes
    _rv5_live = _rv5_real_pwd

    def _rv5_getpwnam(name):
        if name.startswith("rv5"):
            raise KeyError(name)           # none of this block's names is an account
        return _rv5_live.getpwnam(name)

    def _rv5_getpwuid(uid):
        if uid == _RV5_ORPHAN_UID:
            raise KeyError(uid)
        return _rv5_live.getpwuid(uid)

    _helper.pwd = NS(getpwnam=_rv5_getpwnam, getpwuid=_rv5_getpwuid, getpwall=_rv5_live.getpwall)
    os.makedirs(os.path.join(_rv5_homes, "rv5other"))       # owned by THIS (existing) account
    os.makedirs(os.path.join(_rv5_homes, "rv5orphan"))
    os.makedirs(os.path.join(_rv5_homes, "rv5target"))
    os.symlink(os.path.join(_rv5_homes, "rv5target"), os.path.join(_rv5_homes, "rv5link"))
    if os.geteuid() == 0:
        # Run as root (CI does), a directory this creates is root's, which the check refuses for
        # being root's — so give the "orphan" the orphan uid for real.
        os.chown(os.path.join(_rv5_homes, "rv5orphan"), _RV5_ORPHAN_UID, _RV5_ORPHAN_UID)
    else:
        _rv5_me = os.getuid()
        _helper.pwd = NS(getpwnam=_rv5_getpwnam, getpwall=_rv5_live.getpwall,
                         getpwuid=lambda u: (_ for _ in ()).throw(KeyError(u))
                         if u == _rv5_me and _rv5_orphan_view[0] else _rv5_getpwuid(u))
    _rv5_orphan_view = [False]
    check("helper user-remove-home: a name with no account whose /home dir belongs to an account "
          "is refused (no rm -rf of someone else's home)",
          _rv5_refused("user-remove-home", ["rv5other"]))
    check("helper content-game-remove: ...and the same home is not walked for removal either",
          _rv5_refused("content-game-remove", ["rv5other", "cstrike", "cssserver"]))
    check("helper user-remove-home: ...nor a /home entry that is a symlink",
          _rv5_refused("user-remove-home", ["rv5link"]))
    check("helper user-remove-home: ...while a name whose home is not there at all is still taken",
          not _rv5_refused("user-remove-home", ["rv5gone"]))
    _rv5_orphan_view[0] = True
    check("helper user-remove-home: ...and so is what userdel leaves: a home owned by a uid with no "
          "account (positive control)",
          not _rv5_refused("user-remove-home", ["rv5orphan"]))
    _rv5_orphan_view[0] = False

    # ── 2. panel.conf paths through a link the panel user made ─────────────────────────────────
    _rv5_real = os.path.join(_rv5_dir, "real-panel")
    os.makedirs(os.path.join(_rv5_real, "data", ".restore-stage"))
    with open(os.path.join(_rv5_real, "data", "panel.db"), "w") as _fh:
        _fh.write("x")
    _rv5_lnk = os.path.join(_rv5_dir, "linuxgsm-panel")     # the panel user's swapped-in link
    os.symlink(_rv5_real, _rv5_lnk)
    if os.geteuid() == 0:
        os.lchown(_rv5_lnk, 65534, 65534)                    # a link root did NOT make
    _rv5_dbm = os.path.join(_rv5_dir, "db_maintenance.py")
    open(_rv5_dbm, "w").close()
    _helper.DBM_PATH = _rv5_dbm
    _helper.INSTALLER_PATH = _rv5_dbm                       # any file: only its existence is read
    _rv5_conf = os.path.join(_rv5_dir, "panel.conf")
    _helper.PANEL_CONF = _rv5_conf

    def _rv5_targets(base):
        with open(_rv5_conf, "w", encoding="utf-8") as _fh:
            _fh.write("db_path=%s/data/panel.db\ndata_dir=%s/data\npanel_dir=%s\n" % (base, base, base))
        with _rv5_ctx.redirect_stderr(_rv5_io.StringIO()):
            return (_helper._db_repair_target(), _helper._restore_target(),
                    _helper._self_update_target(),
                    _helper._db_repair_account(base + "/data/panel.db"))

    _rv5_via_link = _rv5_targets(_rv5_lnk)
    _rv5_direct = _rv5_targets(_rv5_real)
    check("helper panel-db-repair: a database path through a non-root symlink is refused",
          _rv5_via_link[0] is None, repr(_rv5_via_link[0]))
    check("helper panel-restore: ...and so is a data_dir through one",
          _rv5_via_link[1] is None, repr(_rv5_via_link[1]))
    check("helper panel-self-update: ...where root creates its log, too",
          _rv5_via_link[2] is None, repr(_rv5_via_link[2]))
    check("helper panel-db-repair: ...and the account the repair runs as is not read through it",
          _rv5_via_link[3] is None, repr(_rv5_via_link[3]))
    check("helper: ...while the same tree reached without the link is still repaired, restored and "
          "updated (positive control)",
          _rv5_direct[0] == _rv5_real + "/data/panel.db" and _rv5_direct[1] == _rv5_real + "/data"
          and _rv5_direct[2] == (_rv5_real, _rv5_real + "/data") and _rv5_direct[3] is not None,
          repr(_rv5_direct))

    # ── 3. a sudo policy the parser cannot read ────────────────────────────────────────────────
    _rv5_sudoers = os.path.join(_rv5_dir, "sudoers")
    with open(_rv5_sudoers, "w", encoding="utf-8") as _fh:
        _fh.write("@include /etc/sudoers.d/%h\n")            # documented sudoers(5); refused here
    _helper.SUDOERS_FILE, _helper.SUDOERS_DIR = _rv5_sudoers, os.path.join(_rv5_dir, "none")
    _helper._groups_of = lambda _name: set()
    _helper.pwd = _rv5_live
    _rv5_caller = _rv5_live.getpwuid(os.getuid()).pw_name
    _rv5_err = _rv5_io.StringIO()
    with _rv5_ctx.redirect_stderr(_rv5_err):
        try:
            _rv5_reach = _helper._caller_reaches_root(_rv5_caller)
        except Exception as _e:
            _rv5_reach = repr(_e)
    check("helper: a sudo policy it cannot parse does not make the caller root-capable",
          _rv5_reach is False, repr(_rv5_reach))
    check("helper: ...and it says so on stderr", "sudo policy" in _rv5_err.getvalue(),
          repr(_rv5_err.getvalue()))
finally:
    (_helper.HOME_ROOT, _helper.pwd, _helper.PANEL_CONF, _helper.DBM_PATH, _helper.INSTALLER_PATH,
     _helper.SUDOERS_FILE, _helper.SUDOERS_DIR, _helper._groups_of, _rv5_uid) = _rv5_saved
    if _rv5_uid is None:
        os.environ.pop("SUDO_UID", None)
    else:
        os.environ["SUDO_UID"] = _rv5_uid
    _shutil.rmtree(_rv5_dir, ignore_errors=True)


# ── content-grant-read: a failed step fails the verb (review 2026-10-08, B-extra) ──────────────────
# The remote form chained its steps with `;`, so its exit status was the last chmod's: a usermod
# that failed answered 0. The helper threw usermod's status away, and gmod's caller ignored the
# verb's rc on both transports, so the mount said "Mounted" for a server that could read nothing.
# The rendered string is RUN under bash with usermod/runuser as shell functions answering per case.
_bx_core, _bx_gmod = _nsr_core, _sm_gmod     # panel.ops.ssh_manager's _core and gmod


def _bx_remote_rc(usermod_rc, chmod_rc):
    cmd = _priv.remote_command("content-grant-read", ["cu", "cu", "gm", "cstrike"])
    prelude = "usermod() { return %d; }; runuser() { return %d; }; " % (usermod_rc, chmod_rc)
    return _sub.run(["bash", "-c", prelude + cmd], capture_output=True, timeout=30).returncode


_bx_rcs = {k: _bx_remote_rc(*k) for k in ((1, 0), (0, 1), (0, 0))}
check("privileged: the remote content grant fails when its usermod fails (not the last chmod's 0)",
      _bx_rcs[(1, 0)] != 0, repr(_bx_rcs))
# A chmod that fails does NOT fail it (review 2026-10-11): the helper's form answers usermod's
# status only, and counting the chmods made one missing game tree (a TF2 download that ran out of
# disk) fail the whole remote grant, so the CS:S beside it was not mounted either.
check("privileged: ...but a chmod that fails (a missing game tree) does not, as in the helper; all "
      "succeeding is still 0 (positive control)",
      _bx_rcs[(0, 1)] == 0 and _bx_rcs[(0, 0)] == 0, repr(_bx_rcs))

_bx_saved = (_helper.pwd, _helper.grp, _helper.subprocess, _helper.HOME_ROOT)
_bx_dir = _tempfile.mkdtemp(prefix="bx-grant-")
try:
    _helper.HOME_ROOT = _bx_dir               # no home there: the grant stops after usermod
    _helper.pwd = NS(getpwnam=lambda n: NS(pw_gid=4321, pw_uid=4321, pw_name=n))
    _helper.grp = NS(getgrgid=lambda g: NS(gr_name="cu", gr_gid=g, gr_mem=[]))
    _bx_hrc = {}
    for _bx_um in (1, 0):
        _helper.subprocess = NS(run=lambda *a, _r=_bx_um, **k: NS(returncode=_r))
        try:
            _bx_hrc[_bx_um] = _helper.do_content_grant_read(["cu", "cu", "gm", "cstrike"], "")
        except Exception as _e:
            _bx_hrc[_bx_um] = repr(_e)
finally:
    (_helper.pwd, _helper.grp, _helper.subprocess, _helper.HOME_ROOT) = _bx_saved
    _shutil.rmtree(_bx_dir, ignore_errors=True)
check("helper content-grant-read: a usermod that failed is the verb's answer (non-zero)",
      _bx_hrc.get(1) not in (0, None) and not isinstance(_bx_hrc.get(1), str), repr(_bx_hrc))
check("helper content-grant-read: ...and one that worked still answers 0 (positive control)",
      _bx_hrc.get(0) == 0, repr(_bx_hrc))

_bx_saved_c = (_bx_core.run_privileged, _bx_gmod._user_primary_group)
try:
    _bx_gmod._user_primary_group = lambda server, user: "cu"
    _bx_core.run_privileged = lambda s, v, a=(), **k: ("", "usermod: group 'cu' does not exist", 1)
    _bx_fail = _bx_gmod._grant_content_read(object(), "gm", "cu", ["cstrike"])
    _bx_core.run_privileged = lambda s, v, a=(), **k: ("", "", 0)
    _bx_ok = _bx_gmod._grant_content_read(object(), "gm", "cu", ["cstrike"])
finally:
    (_bx_core.run_privileged, _bx_gmod._user_primary_group) = _bx_saved_c
check("gmod mount: a content grant the host refused is reported, not passed over as mounted",
      isinstance(_bx_fail, str) and "does not exist" in _bx_fail, repr(_bx_fail))
check("gmod mount: ...and a grant that worked still returns None (positive control)",
      _bx_ok is None, repr(_bx_ok))


# ── no test stubs an attribute ON a stdlib module ──────────────────────────────────────────────
# `_nw22.os.geteuid = …`, `X.urllib.request.urlopen = …`, `_patch(subprocess, "run", …)` replace the
# function for every module and thread in the process while the block runs (review 1015a: the 1013a
# sweep converted one spelling by hand, and a grep missed tuple targets, _patch(ed) calls and
# urllib). The module under test's own handle is swapped instead (part01's _R20dOver). Read from
# every test file's AST; a stub whose module imports the stdlib name inside a function has no
# handle to swap, and is listed with that reason.
# Review 1015c: the gate read nine fixed module names, so pwd/grp/getpass/sqlite3/sys stubs passed
# unread, and found a patcher only by its name, so `_set34(t, "sleep", f)` passed. Every stdlib module
# now counts, under any spelling (`from os import path as p`, `__import__("pwd")`,
# `importlib.import_module(…)`, `sys.modules["…"]`), and any call handing a stdlib module a name as a
# string and a value is read as a patcher, whatever it is called. A patcher's stub is listed by its
# module AND attribute, so one exception does not exempt every later stub on that module. sys and
# builtins are left out: their attributes (argv, stdout, stdin, executable, input) are the process's
# own state with no per-module copy to swap, and contextlib.redirect_stdout sets them the same way.
_R21D_STDLIB = set(sys.stdlib_module_names) - {"sys", "builtins"}
_R21D_STDLIB_OK = {
    # system_ops.live_metrics imports shutil inside the function: the module is the only seam.
    "tests/unit/part10.py:_p7_sh.disk_usage",
    # models._ensure_db_healthy imports os inside the function: the module is the only seam.
    "tests/unit/part16.py:os.replace",
    # The runner drives shutil.rmtree's two modes on purpose: they are process-wide by nature.
    "tests/unit_test.py:shutil._use_fd_functions", "tests/unit_test.py:shutil._rmtree_impl",
    "tests/unit_test.py:shutil.*",
    # The runner tracks every temp path the suite makes: process-wide by nature.
    "tests/unit_test.py:tempfile.mkdtemp", "tests/unit_test.py:tempfile.mkstemp",
    "tests/unit_test.py:tempfile._mkstemp_inner",
    # part01 records every uncaught exception of a thread for part15 to fail the run on: process-wide by nature.
    "tests/unit/part01.py:_thr.excepthook",
    "tests/unit/part01.py:_ev_patcher.original('threading').excepthook",
    # green_dns resolves through eventlet's original socket module in a native thread: that module
    # is the only seam, and part193 puts every name back in its finally.
    "tests/unit/part193.py:_real193.getaddrinfo", "tests/unit/part193.py:_real193.*",
    # terminal_session imports pwd inside panel_account/sudo_hint/_login_shell, and _core inside
    # enrol_game_user: the module is the only seam.
    "tests/unit/part06.py:_pwd6.getpwuid", "tests/unit/part06.py:_pwd7.getpwuid",
    "tests/unit/part13.py:_pwd10.getpwuid", "tests/unit/part63.py:_pwd63.getpwuid",
    # debug_report.header imports importlib.metadata inside the function: the module is the only seam.
    "tests/unit/part10.py:_p7_md.distributions",
    # tailscale_integration imports getpass inside the function: the module is the only seam.
    "tests/unit/part11.py:_ts_getpass.getuser",
    # models imports sqlite3 inside each backup/health function: the module is the only seam.
    "tests/unit/part16.py:_sq16h.connect",
    # A tripwire, process-wide on purpose: NO module may make these NSS calls.
    "tests/unit/part25.py:pwd.getpwall", "tests/unit/part25.py:pwd.getpwnam", "tests/unit/part25.py:grp.getgrnam",
    # monitoring imports pwd/grp inside _admin_account, debug_report.logs pwd inside its own-name
    # lookup: the module is the only seam.
    "tests/unit/part34.py:_pwd34.getpwnam", "tests/unit/part34.py:_grp34.getgrgid",
    "tests/unit/part34.py:_pwd34.getpwuid",
}

def _r22d_submodule(mod, name):
    """Is `from mod import name` a module (`from os import path`), not a function or a value?"""
    import importlib as _r22d_il
    try:
        _r22d_il.import_module("%s.%s" % (mod, name))
        return True
    except ImportError:
        try:
            return isinstance(getattr(_r22d_il.import_module(mod), name, None), type(sys))
        except ImportError:
            return False


def _r22d_import_binds(node):
    """The names one import statement binds to a stdlib module (`import os as _o`, `from os import path`)."""
    if isinstance(node, _smg_ast.Import):
        return {_a.asname or _a.name.split(".")[0] for _a in node.names if _a.name.split(".")[0] in _R21D_STDLIB}
    if isinstance(node, _smg_ast.ImportFrom) and _r22d_from_stdlib(node):
        return {_a.asname or _a.name for _a in node.names if _r22d_submodule(node.module, _a.name)}
    return set()


def _r22d_from_stdlib(node):
    """Is ImportFrom `node` an absolute import from a stdlib module?"""
    return not node.level and (node.module or "").split(".")[0] in _R21D_STDLIB


def _r21d_std_aliases(tree):
    """The names a module's imports, or an assignment of one, bind to a stdlib module."""
    _out = set()
    for _n in _smg_ast.walk(tree):
        _out |= _r22d_import_binds(_n)
    # `_pwd63 = __import__("pwd")` binds one too; a second pass follows a name bound to such a name.
    for _ in range(2):
        _out |= {_t.id for _n in _smg_ast.walk(tree) if isinstance(_n, _smg_ast.Assign)
                 and _r21d_is_stdlib_module(_n.value, _out) for _t in _n.targets if isinstance(_t, _smg_ast.Name)}
    return _out


def _r22d_str_arg(call, i=0):
    """The string constant a call is handed at position `i`, or None."""
    _a = call.args[i] if len(call.args) > i else None
    return _a.value if isinstance(_a, _smg_ast.Constant) and isinstance(_a.value, str) else None


def _r21d_is_stdlib_module(expr, aliases):
    """Is `expr` a stdlib module itself, not a value in one.

    `os`, `_sp44`, `x.os`, `x.urllib.request`, `__import__("pwd")`, `sys.modules["os"]`.
    """
    if isinstance(expr, _smg_ast.Name):
        return expr.id in aliases
    if isinstance(expr, _smg_ast.Attribute):
        return expr.attr in _R21D_STDLIB or (expr.attr == "request" and getattr(expr.value, "attr", "") == "urllib")
    return _r22d_imported_module(expr)


def _r22d_imported_module(expr):
    """Is `expr` a stdlib module fetched by name: `__import__("pwd")`, `import_module(…)`, `sys.modules[…]`?

    Eventlet's `patcher.original("os")` and its `sys.modules["__original_module_os"]` key are the
    unpatched module itself, which every user of the original shares (tpool, `_core._real_subprocess`).
    `sys.modules.get("os")` is the same read as the subscript, under either key (review 1123).
    """
    if isinstance(expr, _smg_ast.Call):
        _fn = getattr(expr.func, "id", getattr(expr.func, "attr", ""))
        return ((_fn in ("__import__", "import_module", "original") or _r35t_modules_get(expr))
                and _r34t_unoriginal(_r22d_str_arg(expr) or "").split(".")[0] in _R21D_STDLIB)
    return (isinstance(expr, _smg_ast.Subscript) and getattr(expr.value, "attr", "") == "modules"
            and isinstance(expr.slice, _smg_ast.Constant)
            and _r34t_unoriginal(expr.slice.value).split(".")[0] in _R21D_STDLIB)


def _r35t_modules_get(call):
    """Is `call` a `<x>.modules.get(…)` read, as `sys.modules.get("os")` is."""
    _f = call.func
    return (isinstance(_f, _smg_ast.Attribute) and _f.attr == "get"
            and getattr(_f.value, "attr", getattr(_f.value, "id", "")) == "modules")


def _r34t_unoriginal(key):
    """A sys.modules key without eventlet's `__original_module_` prefix."""
    key = str(key)
    return key[len("__original_module_"):] if key.startswith("__original_module_") else key


def _r21d_names_stdlib(expr, aliases):
    """Is `expr` a stdlib module: one itself, or an attribute chain through one?"""
    while isinstance(expr, _smg_ast.Attribute):
        if _r21d_is_stdlib_module(expr, aliases):
            return True
        expr = expr.value
    return _r21d_is_stdlib_module(expr, aliases)


def _r21d_stdlib_stubs(tree):
    """`expr` text of each attribute set on a stdlib module: assigned, or by a patcher call."""
    _al, _out = _r21d_std_aliases(tree), []
    for _n in _smg_ast.walk(tree):
        _out += [_smg_ast.unparse(_t) for _t in _r21d_targets(_n)
                 if isinstance(_t, _smg_ast.Attribute) and _r21d_names_stdlib(_t.value, _al)]
        if _r21d_patches_stdlib(_n, _al):
            _out.append(_r22d_str_arg(_n) or ("%s.%s" % (_smg_ast.unparse(_n.args[0]), _r22d_str_arg(_n, 1) or "*")
                                              if len(_n.args) > 1 else _smg_ast.unparse(_n.args[0])))
    return _out


def _r21d_targets(node):
    """Every target an assignment statement stores to, tuple and list targets unpacked."""
    _ts = (node.targets if isinstance(node, _smg_ast.Assign)
           else [node.target] if isinstance(node, (_smg_ast.AugAssign, _smg_ast.AnnAssign)) else [])
    return [_e for _x in _ts for _e in (_x.elts if isinstance(_x, (_smg_ast.Tuple, _smg_ast.List)) else [_x])]


def _r21d_patches_stdlib(node, aliases):
    """Is `node` a patcher handed a stdlib module.

    One named like _patch/_p9_patch/_p21/setattr/_swap…, or any call shaped (module, "name", value),
    as _set34/_set38 and mock's patch.object are. getattr only reads.
    """
    if not (isinstance(node, _smg_ast.Call) and node.args):
        return False
    _fname = getattr(node.func, "id", getattr(node.func, "attr", "")) or ""
    # mock's patch("os.replace", f) names its target as text (review 1015d), also through a
    # module that holds the stdlib one (review 1016b: "panel.ops.system_ops.os.replace").
    if _fname == "patch" and _r25d_dotted_stdlib(_r22d_str_arg(node) or ""):
        return True
    return (_r23d_shaped_patcher(node, _fname) or bool(_R21D_PATCHER.search(_fname))) and (
        _r21d_is_stdlib_module(node.args[0], aliases) or _r23d_std_submodule(node.args[0], aliases))


def _r25d_dotted_stdlib(target):
    """Does mock.patch's dotted `target` set an attribute ON a stdlib module, reached by any path?

    A component that is a stdlib module's name, with an attribute after it, counts unless the path
    up to it is a module of its own (panel.core.http is the panel's, not the stdlib's http).
    """
    _parts = target.split(".")
    for _k, _p in enumerate(_parts[:-1]):
        if _p not in _R21D_STDLIB:
            continue
        if _k == 0:
            return True
        try:
            _own = _ilu.find_spec(".".join(_parts[:_k + 1])) is not None
        except (ImportError, ValueError, AttributeError):
            _own = False        # its parent is a module, not a package: an attribute of that module
        if not _own:
            return True
    return False


def _r23d_std_module_name(expr):
    """The dotted name of a stdlib module expression `os`, `x.os`, `x.urllib.request`, `__import__("pwd")`, or None."""
    if isinstance(expr, _smg_ast.Name):
        return expr.id if expr.id in _R21D_STDLIB else None
    if isinstance(expr, _smg_ast.Attribute):
        return "urllib.request" if expr.attr == "request" else expr.attr
    if isinstance(expr, _smg_ast.Call):
        return (_r34t_unoriginal(_r22d_str_arg(expr) or "") or None) if _r35t_modules_get(expr) else _r22d_str_arg(expr)
    return _r34t_unoriginal(getattr(expr.slice, "value", "")) or None


def _r23d_std_submodule(expr, aliases):
    """Is `expr` a stdlib SUBMODULE reached by attribute: `os.path`, `_so.os.path`, `importlib.metadata`?

    A patcher handed one replaces the function process-wide, as an assignment to it does (review
    1015d: `setattr(os.path, "isfile", f)` passed while `os.path.isfile = f` was caught). Not every
    attribute chain: `atexit.register(shutil.rmtree, d, True)` hands a function, not a module. A
    module behind an alias whose name says nothing is looked for among the loaded stdlib modules,
    never imported.
    """
    if not (isinstance(expr, _smg_ast.Attribute) and _r21d_is_stdlib_module(expr.value, aliases)):
        return False
    _mod = _r23d_std_module_name(expr.value)
    if _mod is not None:
        return _r22d_submodule(_mod, expr.attr)
    return any(isinstance(getattr(sys.modules[_m], expr.attr, None), type(sys))
               for _m in sorted(_R21D_STDLIB) if _m in sys.modules)


_r21d_std_seen, _r21d_std_hits = set(), []
for _f in sorted(_smg_glob.glob(os.path.join(_root, "tests", "**", "*.py"), recursive=True)):
    _rel = os.path.relpath(_f, _root).replace(os.sep, "/")
    for _e in _r21d_stdlib_stubs(_smg_ast.parse(open(_f, encoding="utf-8").read())):
        _r21d_std_seen.add("%s:%s" % (_rel, _e))
        if "%s:%s" % (_rel, _e) not in _R21D_STDLIB_OK:
            _r21d_std_hits.append("%s:%s" % (_rel, _e))
_r21d_std_ctl = [_r21d_stdlib_stubs(_smg_ast.parse(_c)) for _c in (
    "x.os.geteuid = f", "import subprocess as sp\n_patch(sp, 'run', f)", "a, x.urllib.request.urlopen = b",
    "_patched(x.os, geteuid=f)", "import os\nos.replace = f", "import urllib.request as u\n_p21(u, 'urlopen', f)",
    "import pwd as _pw\n_pw.getpwnam = f", "import grp\n_set34(grp, 'getgrnam', f)",
    "import time as t\n_set34(t, 'sleep', f)", "_pw = __import__('pwd')\n_pw.getpwuid = f",
    "from os import path as p\np.isfile = f", "from importlib import metadata\nmetadata.distributions = f",
    "__import__('pwd').getpwuid = f", "importlib.import_module('getpass').getuser = f",
    "sys.modules['subprocess'].run = f",
    "x.os = _R20dOver(x.os, geteuid=f)", "_r21d_urlopen_of(x).urlopen = f", "x.subprocess = p",
    "import os\ngetattr(os, 'replace', None)", "from os import replace as r\nr.x = f", "import sys\nsys.argv = f",
    "import os\n_set34(os, name, f)",
    # A stdlib submodule reached by attribute, handed to a patcher (review 1015d).
    "import os\nsetattr(os.path, 'isfile', f)", "_patch(_so.os.path, 'exists', f)",
    "import importlib\n_patch(importlib.metadata, 'distributions', f)",
    "import os as _o\n_p9_patch(_o.path, 'isdir', f)",
    "from unittest import mock\nimport os\nmock.patch.object(os, 'replace', new=f)",
    "from unittest import mock\nmock.patch('os.replace', f)",
    # ...through the module that holds it, and not a panel module that shares a stdlib name (review 1016b).
    "from unittest import mock\nmock.patch('panel.ops.system_ops.os.replace', f)",
    "from unittest import mock\nmock.patch('panel.core.http._wants_json', f)",
    "import atexit, shutil\natexit.register(shutil.rmtree, d, True)",
    # Eventlet's original (unpatched) module, by its patcher and by its sys.modules key.
    "from eventlet import patcher\npatcher.original('os').geteuid = f",
    "sys.modules['__original_module_subprocess'].run = f",
    # ...and by sys.modules.get, under either key (review 1123).
    "import sys\nsys.modules.get('pwd').getpwnam = f", "sys.modules.get('__original_module_os').geteuid = f",
    "import sys\n_patch(sys.modules.get('os').path, 'isfile', f)")]
check("tests: no test sets an attribute on a stdlib module other than sys/builtins (it would stand in for "
      "every module and thread); each listed exception still exists, and the reader finds each spelling "
      "and each (module, name, value) patcher whatever its name (control)",
      not _r21d_std_hits and _R21D_STDLIB_OK <= _r21d_std_seen
      and [bool(_c) for _c in _r21d_std_ctl] == [True] * 15 + [False] * 6 + [True] * 8 + [False] * 2 + [True] * 5,
      repr((_r21d_std_hits, sorted(_R21D_STDLIB_OK - _r21d_std_seen), _r21d_std_ctl)))
