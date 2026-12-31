"""Part 4 of the unit suite. Imported for its side effects."""
from unit.part01 import (N, NS, SO, _Path, _R20dOver, _r21d_urlopen_of, _command_arg, _parse_tg_command, _sm_core, _sm_cron, _sm_files, _sm_game, _sm_gmod, _sm_hosts, _valid_ip_or_cidr, _whitelisted, check, config, eq, os)  # noqa: F401,E402
from unit.part02 import (_pre)  # noqa: F401,E402
from unit.part03 import (_GS, _app, _orig_disc_rc, _so)  # noqa: F401,E402
from unit import REPO_ROOT as _UNIT_ROOT  # noqa: E402
from eventlet.timeout import Timeout as _EvTimeout04  # noqa: E402 - a timed-out green join raises it
try:
    _sm_core.run_command = lambda *a, **k: (
        "FOUND|gmodserver|gmodserver|27015|3|2|4|1\n"
        "FOUND|myrust|rustserver|28015|0|0|0|0\n"
        "some unrelated line\n"
        "FOUND|shortline|gmodserver|0\n"          # missing the count fields -> skipped
        "FOUND|zeroport|csgoserver|0|0|0|0|0\n", "", 0)
    _disc = _sm_core.discover_linuxgsm_servers(None)
    eq("discover: keeps only well-formed (8-field) FOUND lines", len(_disc), 3)
    check("discover: parses user / lgsm_name / port + backup/mod/cron counts + autostart",
          _disc[0] == {"user": "gmodserver", "lgsm_name": "gmodserver", "port": 27015,
                       "backups": 3, "mods": 2, "cron": 4, "autostart": True})
    check("discover: a 0/blank port becomes None and autostart is False",
          _disc[2]["user"] == "zeroport" and _disc[2]["port"] is None
          and _disc[2]["autostart"] is False)
    _sm_core.run_command = lambda *a, **k: ("", "err", 1)
    check("discover: returns [] when the scan command fails", _sm_core.discover_linuxgsm_servers(None) == [])
finally:
    _sm_core.run_command = _orig_disc_rc

# ── content_box_users: telling a GMod content box from real servers ──────────────────────────
# A content box installs each mountable game through LinuxGSM, so every one of them carries the
# exact signature discovery looks for. Seven of them under one account filled the import table with
# seven "servers" that were nothing of the kind — and could not have been imported anyway, since a
# host's servers are keyed on the Linux user. Classified by SHAPE, never by username: the content
# user is whatever the host already had.
_cb = _sm_gmod.content_box_users


def _f(user, name):
    return {"user": user, "lgsm_name": name}


_box = [_f("srcds", n) for n in ("cssserver", "dodsserver", "hl2dmserver", "hldmsserver",
                                 "l4dserver", "l4d2server", "tf2server")]
check("content box: an account holding several mountable games is content, not servers",
      _cb(_box) == {"srcds"}, repr(_cb(_box)))
check("content box: ...whatever it is called — the name is never the test",
      _cb([_f("steam", "cssserver"), _f("steam", "tf2server")]) == {"steam"})
check("content box: a lone real server under its own user is NOT a content box",
      _cb([_f("cssbox", "cssserver")]) == set())
check("content box: ...so a one-game host still offers its server for import",
      _cb([_f("mygmod", "gmodserver")]) == set())
check("content box: the panel's own content account counts even with one game",
      _cb([_f("gmodcontent", "cssserver")]) == {"gmodcontent"})
check("content box: an account mixing content with a real server is left alone",
      _cb([_f("mixed", "cssserver"), _f("mixed", "rustserver")]) == set())
check("content box: a GMod server is not content, however many sit beside it",
      _cb([_f("g", "gmodserver"), _f("g", "cssserver")]) == set())
check("content box: several accounts are judged independently",
      _cb(_box + [_f("realtf2", "tf2server")]) == {"srcds"})
check("content box: empty / malformed scan output yields nothing",
      _cb([]) == set() and _cb([{"user": "", "lgsm_name": ""}]) == set() and _cb(None) == set())
check("content box: every installable content game is recognised",
      _sm_gmod.CONTENT_LGSM_NAMES >= {"cssserver", "tf2server", "l4d2server"}
      and "gmodserver" not in _sm_gmod.CONTENT_LGSM_NAMES)

# ── LinuxGSM's data files: fetched and cached, not vendored ───────────────────────────────────
# serverlist.csv and ubuntu-24.04.csv are LinuxGSM's. They used to be committed here, which froze
# the panel's game list at whatever upstream shipped that day — it was two games behind by the time
# this replaced it. Everything below points the cache at a TEMP DIRECTORY and seeds it, so this
# suite never touches the network and the assertions are about the panel's parsing rather than
# about whatever upstream happens to contain today.
from panel.services import lgsm_data as _lgd
import tempfile as _lgd_tempfile
_lgd_dir = _lgd_tempfile.mkdtemp()
_lgd._CACHE_DIR = _Path(_lgd_dir)   # pathlib via this file, not reached through the module
_lgd._mem.clear()
(_lgd._CACHE_DIR).mkdir(parents=True, exist_ok=True)
_SERVERLIST_FIXTURE = ("shortname,gameservername,gamename,os\n"
                       "gmod,gmodserver,Garry's Mod,ubuntu-24.04\n"
                       "rust,rustserver,Rust,ubuntu-24.04\n"
                       "cod,codserver,Call of Duty,ubuntu-24.04\n")
_DEPS_FIXTURE = "all,bc,binutils,curl\nsteamcmd,lib32gcc-s1,steamcmd\ngmod,lib32tinfo6\n"
(_lgd._CACHE_DIR / _lgd.SERVERLIST).write_text(_SERVERLIST_FIXTURE, encoding="utf-8")
(_lgd._CACHE_DIR / _lgd.DEPS).write_text(_DEPS_FIXTURE, encoding="utf-8")
# Reading must NOT reach the network when a fresh cache is on disk.
_lgd_fetches = []
_lgd_real_fetch = _lgd._fetch          # the tests below put this back to exercise it for real
_lgd._fetch = lambda name: (_lgd_fetches.append(name), None)[1]
_lgd._mem.clear()
eq("lgsm data: a fresh cache is read without fetching", len(_lgd.serverlist()), 3)
eq("lgsm data: ...and no network call was made", _lgd_fetches, [])
eq("lgsm data: the deps csv parses into {key: [packages]}", _lgd.deps().get("steamcmd"),
   ["lib32gcc-s1", "steamcmd"])

# A fetch that "succeeds" but returns something else — a captive portal, an error page, a truncated
# body — must never be cached. Replacing the game list with an HTML login page would leave the
# panel with no games and no clue why.
_html = "<!doctype html><html><head><title>Sign in</title></head><body>" + ("x" * 400) + "</body></html>"
check("lgsm data: an HTML page is not accepted as the serverlist",
      _lgd._looks_like(_lgd.SERVERLIST, _html) is False)
check("lgsm data: a truncated body is not accepted", _lgd._looks_like(_lgd.SERVERLIST, "shortname,") is False)
check("lgsm data: the real shape IS accepted",
      _lgd._looks_like(_lgd.SERVERLIST, "shortname,gameservername,gamename,os\n" + ("a,b,c,d\n" * 30)) is True)
# 200 bytes minimum, so the fixture has to be a realistic size — a few short lines would be
# rejected by the length check before the shape check ever ran.
check("lgsm data: the deps file has its own shape check",
      _lgd._looks_like(_lgd.DEPS, "all,bc,binutils,curl,file,tar\n" + ("gameserver,libfoo,libbar\n" * 30)) is True
      and _lgd._looks_like(_lgd.DEPS, _html) is False)

# The shape check has to be WIRED IN, not merely correct. Testing _looks_like on its own passed
# happily with the call removed from _fetch, which would have cached a captive portal's login page
# as the game list.
_lgd._mem.clear()
_lgd._fetch = _lgd_real_fetch          # the stub above would make both checks below meaningless
_orig_urlopen_lgd = _r21d_urlopen_of(_lgd).urlopen


class _FakeResp:
    def __init__(self, body):
        self._b = body.encode()
        self.status = 200
    def read(self, n=-1):
        out, self._b = (self._b, b"") if n is None or n < 0 else (self._b[:n], self._b[n:])
        return out
    def __enter__(self):
        return self
    def __exit__(self, *a):
        return False


_r21d_urlopen_of(_lgd).urlopen = lambda req, timeout=None: _FakeResp(_html)
check("lgsm data: _fetch REJECTS a body that is not the file it asked for",
      _lgd._fetch(_lgd.SERVERLIST) is None)
_good_csv = "shortname,gameservername,gamename,os\n" + ("a%d,a%dserver,Game %d,ubuntu-24.04\n" % (1, 1, 1)) * 40
_r21d_urlopen_of(_lgd).urlopen = lambda req, timeout=None: _FakeResp(_good_csv)
check("lgsm data: ...and accepts a real one", _lgd._fetch(_lgd.SERVERLIST) is not None)
_r21d_urlopen_of(_lgd).urlopen = _orig_urlopen_lgd
# NOT restored at the end of this block, deliberately: every lgsm check below depends on "the
# network is down", and putting the real _fetch back makes them hit the network. It is a
# suite-wide fixture rather than a leak — but it IS still installed when part05 and part06 run,
# so nothing later may capture it as "the original". (Measured: restoring it here fails two
# checks; leaving it flips none.)
_lgd._fetch = lambda name: (_lgd_fetches.append(name), None)[1]   # back to "the network is down"

# A failed fetch must stay retryable. Memoising [] would make one bad moment permanent for the
# life of the process, so the Retry button and the background warm could never recover.
_app._GAME_LIST_CACHE["games"] = None
_app._LGSM_NAME_MAP["data"] = None
_lgd._mem.clear()
_lgd_saved = _lgd.serverlist
_lgd.serverlist = lambda *a, **k: []
eq("lgsm data: a failed fetch yields an empty game list", _app.load_game_list(), [])
check("lgsm data: ...and is NOT memoised, so a retry can still succeed",
      _app._GAME_LIST_CACHE["games"] is None)
_lgd.serverlist = _lgd_saved
_lgd._mem.clear()
_app._GAME_LIST_CACHE["games"] = None
check("lgsm data: ...and the retry does succeed once the data is back",
      len(_app.load_game_list()) == 3, len(_app.load_game_list()))

# ── the package list is PER DISTRO ────────────────────────────────────────────────────────────
# LinuxGSM publishes ubuntu-22.04.csv, ubuntu-26.04.csv, debian-12.csv and twenty more. The panel
# used to hard-code ubuntu-24.04 for every host, so a 22.04 box was handed 24.04's packages — and
# one package that does not exist on that release takes the whole apt transaction down with it.
# This panel officially supports 22.04, 24.04 and 26.04, so that was not hypothetical.
eq("deps: a host's own distro picks its own file", _lgd.deps_name("ubuntu-22.04"), "ubuntu-22.04.csv")
eq("deps: another distro entirely", _lgd.deps_name("debian-12"), "debian-12.csv")
eq("deps: no slug falls back to the default", _lgd.deps_name(None), "ubuntu-24.04.csv")
# The slug comes from the REMOTE host's /etc/os-release and is interpolated into a URL, so a
# compromised host must not be able to steer that request anywhere.
for _bad in ("../../etc/passwd", "ubuntu-24.04/../x", "http://evil.example/x", "UBUNTU-24.04",
             "a" * 40 + "-1", "ubuntu-24.04;id", "", "/absolute-1"):
    eq("deps: %r cannot steer the fetch" % _bad[:18], _lgd.deps_name(_bad), "ubuntu-24.04.csv")
# Per-distro results must not collide in the cache.
_lgd._mem.clear()
(_lgd._CACHE_DIR / "ubuntu-22.04.csv").write_text(
    "all,bc,jammy-only-pkg\n" + ("g%d,p%d\n" % (1, 1)) * 30, encoding="utf-8")
eq("deps: the 22.04 list is its own, not the default one",
   _lgd.deps("ubuntu-22.04").get("all"), ["bc", "jammy-only-pkg"])
eq("deps: ...and the default is still the default",
   _lgd.deps(None).get("all"), ["bc", "binutils", "curl"])

# A stale cache with no network beats no list at all.
import os as _os_lgd
_os_lgd.utime(_lgd._CACHE_DIR / _lgd.SERVERLIST, (0, 0))   # ancient
_lgd._mem.clear(); _lgd_fetches.clear()
eq("lgsm data: a stale cache is still served when the refetch fails", len(_lgd.serverlist()), 3)
check("lgsm data: ...and it did try to refresh first", _lgd_fetches == [_lgd.SERVERLIST], _lgd_fetches)

# ── the weekly refetch has to happen in a RUNNING panel ───────────────────────────────────────
# serverlist() and deps() returned their in-memory copy for the life of the process, and
# app.load_game_list / lgsm_name_to_game_type / hosts._load_deps_csv each kept a second copy the
# same way, so "refetch once a week" applied only to the first read after a start: a game LinuxGSM
# added while the panel was up never reached the install menu. Driven on a clock moved a week on.
import types as _lgd_types
_lgd_real_time = _lgd.time
_lgd_sl_path, _lgd_dp_path = _lgd._CACHE_DIR / _lgd.SERVERLIST, _lgd._CACHE_DIR / _lgd.DEPS
_lgd_saved_files = (_lgd_sl_path.read_text(encoding="utf-8"), _lgd_dp_path.read_text(encoding="utf-8"))
_lgd_saved_fetch = _lgd._fetch
_LGD_NEW_SL = _SERVERLIST_FIXTURE + "newg,newgserver,A Game Added Upstream,ubuntu-24.04\n"
_LGD_NEW_DP = _DEPS_FIXTURE.replace("all,bc,binutils,curl", "all,bc,binutils,curl,renamedpkg")
try:
    _lgd_sl_path.write_text(_SERVERLIST_FIXTURE, encoding="utf-8")
    _lgd_dp_path.write_text(_DEPS_FIXTURE, encoding="utf-8")
    _lgd._mem.clear()
    _app._GAME_LIST_CACHE["games"] = None
    _app._LGSM_NAME_MAP["data"] = None
    _lgd_before = (len(_app.load_game_list()), _app.lgsm_name_to_game_type("newgserver"),
                   _sm_hosts._load_deps_csv(None).get("all"))
    # Upstream moves on: the next fetch returns the new files.
    _lgd._fetch = {_lgd.SERVERLIST: _LGD_NEW_SL, _lgd.DEPS: _LGD_NEW_DP}.get
    # Positive control: inside the week nothing is re-read, so the cache is still a cache.
    check("lgsm data: inside the week the parsed copy is served, not re-read (control)",
          _lgd_before == (3, None, ["bc", "binutils", "curl"])
          and len(_app.load_game_list()) == 3
          and _sm_hosts._load_deps_csv(None).get("all") == ["bc", "binutils", "curl"],
          repr(_lgd_before))
    _lgd.time = _lgd_types.SimpleNamespace(
        time=lambda: _lgd_real_time.time() + _lgd.MAX_AGE_SECONDS + 60)
    check("lgsm data: a week on, a game LinuxGSM added reaches the install menu",
          len(_app.load_game_list()) == 4
          and _app.lgsm_name_to_game_type("newgserver") == "newg",
          "%d games" % len(_app.load_game_list()))
    check("lgsm data: ...and a package-list fix reaches the installer",
          _sm_hosts._load_deps_csv(None).get("all") == ["bc", "binutils", "curl", "renamedpkg"],
          repr(_sm_hosts._load_deps_csv(None).get("all")))
    # A re-read that gets NOTHING (file gone, network down) keeps the list it had: a stale list
    # beats emptying the install menu of a panel that was working.
    _lgd._fetch = lambda name: None
    _lgd_sl_path.unlink()
    _lgd.time = _lgd_types.SimpleNamespace(
        time=lambda: _lgd_real_time.time() + 2 * _lgd.MAX_AGE_SECONDS + 120)
    check("lgsm data: ...and a re-read that gets nothing keeps the list it had",
          len(_app.load_game_list()) == 4, "%d games" % len(_app.load_game_list()))
finally:
    _lgd.time = _lgd_real_time
    _lgd._fetch = _lgd_saved_fetch
    _lgd_sl_path.write_text(_lgd_saved_files[0], encoding="utf-8")
    _lgd_dp_path.write_text(_lgd_saved_files[1], encoding="utf-8")
    _os_lgd.utime(_lgd_sl_path, (0, 0))   # as the stale-cache check above left it
    _lgd._mem.clear()
    _app._GAME_LIST_CACHE["games"] = None
    _app._LGSM_NAME_MAP["data"] = None

# ── lgsm_name_to_game_type: gameservername -> panel game_type, from LinuxGSM's serverlist ──
_app._LGSM_NAME_MAP["data"] = None
_app._GAME_LIST_CACHE["games"] = None
check("lgsm-name map: gmodserver -> gmod", _app.lgsm_name_to_game_type("gmodserver") == "gmod")
check("lgsm-name map: rustserver -> rust", _app.lgsm_name_to_game_type("rustserver") == "rust")
check("lgsm-name map: an unknown script -> None", _app.lgsm_name_to_game_type("notagameserver") is None)

# ── GameServer.supports_update: drives the (bulk) Update button + backend skip per game ──
check("supports_update: fetched list exposing 'update' -> True",
      _GS(commands='[{"cmd":"update"},{"cmd":"start"}]').supports_update is True)
check("supports_update: fetched list with no 'update' -> False",
      _GS(commands='[{"cmd":"start"},{"cmd":"stop"}]').supports_update is False)
check("supports_update: empty list + known no-update game (cod) -> False",
      _GS(commands='[]', game_type='cod').supports_update is False)
check("supports_update: empty list + SteamCMD game -> True (fail open)",
      _GS(commands='[]', game_type='csgo').supports_update is True)

# ── list_server_commands: parse LinuxGSM's command menu. This is what populates the
#    "Supported Commands" panel; import now auto-caches it in the background, so lock in
#    that a realistic menu (with ANSI colour + non-menu noise lines) parses correctly. ──
_LGSM_MENU = (
    "\x1b[0m./gmodserver [option]\n"
    "start         st   | Start the server.\n"
    "stop          sp   | Stop the server.\n"
    "update        u    | Check and apply any updates.\n"
    "some banner line without a pipe here\n"
    "details       dt   | Display server information.\n"
)
_saved_run = _sm_core.run_command
try:
    _sm_core.run_command = lambda *a, **k: (_LGSM_MENU, "", 0)
    _parsed = _sm_game.list_server_commands(NS(), "gmodserver")
finally:
    _sm_core.run_command = _saved_run
_pc = {c["cmd"]: c for c in _parsed}
check("list_server_commands: parses start (with short code)",
      _pc.get("start", {}).get("short") == "st")
check("list_server_commands: parses update", "update" in _pc)
eq("list_server_commands: captures description", _pc.get("details", {}).get("desc"),
   "Display server information.")
check("list_server_commands: ignores the ./script header + no-pipe banner lines",
      "some" not in _pc and "gmodserver" not in _pc and len(_pc) == 4)

# ── player moderation: engine-aware caps, status/list parsers + injection-safe commands ──
check("moderation: gmod (valve) supports kick + ban + say",
      _sm_game.moderation_caps("gmod") == {"kick": True, "ban": True, "say": True})
check("moderation: minecraft supports kick + ban + say",
      _sm_game.moderation_caps("mc") == {"kick": True, "ban": True, "say": True})
check("moderation: cod (idTech3) supports kick + ban + say",
      _sm_game.moderation_caps("cod") == {"kick": True, "ban": True, "say": True})
check("moderation: a non-console game (rust) supports nothing",
      _sm_game.moderation_caps("rust") == {"kick": False, "ban": False, "say": False})
# Bedrock is in _ENG_MINECRAFT alongside the Java families, so it inherited ban=True — but BDS has
# NO ban command (banning there is the allowlist; /ban is Java-only). `tmux send-keys` exits 0 for
# keystrokes the game answers with "Unknown command", so the panel flashed "Done.", wrote a
# success audit row, counted the Bedrock servers in "Also banned on N other servers", and the
# griefer reconnected. Kick and say are real on Bedrock and must stay.
check("moderation: a Bedrock server offers kick + say but NOT ban (BDS has no ban command)",
      _sm_game.moderation_caps("mcb") == {"kick": True, "ban": False, "say": True},
      str(_sm_game.moderation_caps("mcb")))
# ...and the API refuses it too, not just the button — the route is reachable directly.
_mcb_ban = _sm_game.moderate(None, "u", "mcb", "ban", "Steve", selfname="mcbserver")
_mc_ban_ok = _sm_game.moderation_caps("pmc")["ban"]
check("moderation: ...and moderate() refuses a Bedrock ban rather than reporting 'Done.'",
      _mcb_ban[0] is False and "allowlist" in _mcb_ban[1],
      str(_mcb_ban))
check("moderation: ...while Java Minecraft keeps its ban (positive control)", _mc_ban_ok is True)
check("engine: gmod->valve, cod->idtech3, mc->minecraft, rust->''",
      (_sm_game.game_engine("gmod"), _sm_game.game_engine("cod"), _sm_game.game_engine("mc"), _sm_game.game_engine("rust"))
      == ("valve", "idtech3", "minecraft", ""))
check("moderation: cod is now queryable (via console); a game with neither engine nor gamedig is not",
      _sm_game.is_player_queryable("cod") is True and _sm_game.is_player_queryable("nosuchgame") is False)
check("moderation: console metacharacters are stripped from a name (no injection)",
      _sm_game._mod_sanitize('a;b"c`d\ne') == "abcde")

# per-engine status/list parsers (sample output — I can't live-fire each engine)
_SRC = ('# userid name uniqueid connected ping loss state adr\n'
        '#  2 "Alice" STEAM_0:1:12345 15:30 45 0 active 5.6.7.8:27005\n'
        '#  5 "Bob ^S" [U:1:99] 02:11 67 0 active 9.9.9.9:27005\n'
        '#  7 "aBot" BOT 00:00 0 0 active\n')
check("parser(valve): names + steamids (legacy / modern / bot-empty)",
      [(p["name"], p["steamid"]) for p in _sm_game._parse_valve_status(_SRC)]
      == [("Alice", "STEAM_0:1:12345"), ("Bob ^S", "[U:1:99]"), ("aBot", "")])
_COD = ('num score ping guid                             name            lastmsg address       qport rate\n'
        '--- ----- ---- -------------------------------- --------------- ------- ------------- ----- ----\n'
        '  0     5   45 1100001aaaaaaaaaaaaaaaaaaaaaaaaa ^1Alice^7             0 5.6.7.8:28960 12345 25000\n'
        '  1     0   67 1100001bbbbbbbbbbbbbbbbbbbbbbbbb Bob Smith            50 9.9.9.9:28961 54321 25000\n')
check("parser(idtech3): slot numbers + names (colours stripped, spaces kept)",
      [(p["num"], p["name"]) for p in _sm_game._parse_idtech3_status(_COD)] == [(0, "Alice"), (1, "Bob Smith")])
# ── A player's NAME is on the line both parsers read, so both were steerable by a player ─────
# 1. The SteamID was searched for across the whole row, and the name column comes BEFORE the
#    uniqueid column — so a persona name shaped like a SteamID won, and the row carried an id of
#    the player's choosing. The admin clicks Ban, the browser posts that id back, moderate()
#    re-validates its SHAPE and bans it: fleet-wide under scope "all", and into GlobalBan for a
#    superadmin, which re-applies to servers added later. An arbitrary third party, permanently,
#    while the attacker stays connected.
_SPOOF = ('# userid name uniqueid connected ping loss state adr\n'
          '#  2 "STEAM_0:1:11111111" STEAM_0:0:99999999 05:23 45 0 active 10.0.0.9:27005\n'
          '#  3 "Victim" STEAM_0:1:44444444 01:02 30 0 active 10.0.0.8:27005\n')
check("parser(valve): a persona name shaped like a SteamID does not become the row's SteamID",
      [(p["name"], p["steamid"]) for p in _sm_game._parse_valve_status(_SPOOF)]
      == [("STEAM_0:1:11111111", "STEAM_0:0:99999999"), ("Victim", "STEAM_0:1:44444444")],
      str(_sm_game._parse_valve_status(_SPOOF)))
# 2. The header was "any line containing uniqueid", and a player can be called that. Last in the
#    table it emptied the list; mid-table it hid the attacker AND everyone above them. Either way
#    _resolve_from_console — the only source of SteamIDs for a gamedig-sourced list — then answers
#    None for the whole server, so nobody can be kicked or banned at all.
_HDR = ('# userid name uniqueid connected ping loss state adr\n'
        '#  2 "Alice" STEAM_0:1:44444444 01:02 30 0 active 10.0.0.8:27005\n'
        '#  3 "my uniqueid" STEAM_0:0:99999999 05:23 45 0 active 10.0.0.9:27005\n')
check("parser(valve): a player named 'uniqueid' does not blank the list",
      [p["name"] for p in _sm_game._parse_valve_status(_HDR)] == ["Alice", "my uniqueid"],
      str(_sm_game._parse_valve_status(_HDR)))
# The same shape in the idTech3 header scan — "numscoreping" is twelve characters, well inside a
# CoD name limit.
_COD_HDR = ('num score ping guid   name            lastmsg address               qport rate\n'
            '  0    12   45 aabbccdd Alice              50 10.0.0.8:28960        1234 25000\n'
            '  2     3   60 11223344 Bob                50 10.0.0.7:28960        1235 25000\n'
            '  4     0   99 99887766 numscoreping       50 10.0.0.9:28960        1236 25000\n')
check("parser(idtech3): a player named 'numscoreping' does not blank the list",
      [(p["num"], p["name"]) for p in _sm_game._parse_idtech3_status(_COD_HDR)]
      == [(0, "Alice"), (2, "Bob"), (4, "numscoreping")],
      str(_sm_game._parse_idtech3_status(_COD_HDR)))
# ...and the property the header scan exists for — only the MOST RECENT table — still holds.
check("parser(valve): a second status reply still supersedes the first",
      [p["name"] for p in _sm_game._parse_valve_status(_HDR + _SPOOF)]
      == ["STEAM_0:1:11111111", "Victim"],
      str([p["name"] for p in _sm_game._parse_valve_status(_HDR + _SPOOF)]))
# The idTech3 twin, which had none: the older table's players (and their slot numbers, which is
# what kick/ban send) must not survive into the newer reply's list.
check("parser(idtech3): a second status reply still supersedes the first",
      [(p["num"], p["name"]) for p in _sm_game._parse_idtech3_status(_COD_HDR + _COD)]
      == [(0, "Alice"), (1, "Bob Smith")],
      str(_sm_game._parse_idtech3_status(_COD_HDR + _COD)))

_MC ="[12:34:56] [Server thread/INFO]: There are 2 of a max of 20 players online: Alice, Bob_1"


def _mc_names(text):
    """Names from a `list` reply, or the result itself when it is not a list.

    These checks read `[p["name"] for p in _parse_minecraft_list(...)]` directly, and the parser
    returns None for "could not read" — so a regression that made it stop matching raised
    TypeError out of the check expression and killed the whole suite on a traceback, instead of
    failing the one check by name. Proven by mutation: two separate breaks to the prefix stripper
    both ended the run at this line with no check reported.
    """
    got = _sm_game._parse_minecraft_list(text)
    return [p["name"] for p in got] if isinstance(got, list) else got


check("parser(minecraft): names from a prefixed log line",
      _mc_names(_MC) == ["Alice", "Bob_1"])
check("parser(minecraft): empty server -> no players",
      _sm_game._parse_minecraft_list("There are 0 of a max of 20 players online: ") == [])
# ...and a line a PLAYER wrote is not the reply. This kept the LAST line containing the bare
# substring "online:", and a Minecraft server logs chat to the same stdout the pane captures — so
# typing "online: Notch" in chat put an attacker-chosen line after the real reply, the panel showed
# one connected player under the name they picked (hiding everyone actually on, including them),
# and Kick on that row sent the admin's kick to that name. The two sibling parsers were hardened
# against this exact class; this one was left on a substring.
_MC_CHAT = _MC + "\n[12:34:57] [Server thread/INFO]: <Steve> online: Notch"
check("parser(minecraft): a chat line saying 'online:' does not become the player list",
      _mc_names(_MC_CHAT) == ["Alice", "Bob_1"],
      str(_sm_game._parse_minecraft_list(_MC_CHAT)))
# ...including one that quotes the whole count prefix back: the reply is a line the SERVER wrote,
# so only its own bracketed log prefix may precede it — a chat line always carries "<name>" first.
_MC_FORGE = ("[12:34:56] [Server thread/INFO]: <Steve> There are 1 of a max of 20 "
             "players online: Notch")
check("parser(minecraft): ...and neither does a chat line that forges the whole count prefix",
      _sm_game._parse_minecraft_list(_MC_FORGE) is None,
      str(_sm_game._parse_minecraft_list(_MC_FORGE)))
# NONE, not [] — a capture with no reply in it is "could not read", and [] is "confirmed empty".
# With no reply in the window the newest OLDER "online:" line used to win, so the panel reported
# players who left minutes ago; with no older line at all it reported a confirmed-empty server.
check("parser(minecraft): a capture with no `list` reply in it is unknown, not empty",
      _sm_game._parse_minecraft_list("[12:34:56] [Server thread/INFO]: Saving the game\n") is None)
# Positive control for both: the ordinary reply still parses, and an empty one still reads as [].
check("parser(minecraft): ...while a real reply is still a list, and a real empty one still []",
      _mc_names(_MC) == ["Alice", "Bob_1"]
      and _sm_game._parse_minecraft_list("There are 0 of a max of 20 players online:") == [])

# ── the console capture must JOIN tmux's wrapped lines ────────────────────────────────────────
# capture-pane returns the pane's VISUAL lines by default: every logical line hard-wrapped at the
# pane width, mid-word. Measured against a live Minecraft server on a test host — 49 wrapped lines
# where there were 33 real ones, every one cut at exactly 80 columns.
#
# The display is the visible half. The PARSERS are the damaging half, and this is why the check
# lives beside them: a vanilla `list` reply puts every online player on ONE line, so twelve
# players is 160 characters, the panel received two 80-column fragments, and the parser read ONE
# player — named "Ali", cut mid-name. That count feeds the Players panel, the empty-server
# notification, reboot-when-empty and the ids moderation acts on. Five ordinary names cross 80.
_MC_LONG = ("[14:30:00] [Server thread/INFO]: There are 12 of a max of 20 players online: "
            + ", ".join(["Alice", "Bob", "Charlie", "Dave", "Eve", "Mallory", "Trent",
                         "Peggy", "Victor", "Walter", "Yvonne", "Zach"]))
_MC_WRAPPED = "\n".join(_MC_LONG[_i:_i + 80] for _i in range(0, len(_MC_LONG), 80))
check("parser(minecraft): a 12-player reply parses when it arrives whole",
      _mc_names(_MC_LONG) is not None and len(_mc_names(_MC_LONG)) == 12,
      str(_mc_names(_MC_LONG)))
check("parser(minecraft): ...and is mangled if it arrives 80-column wrapped, which is why -J",
      len(_sm_game._parse_minecraft_list(_MC_WRAPPED) or []) < 12,
      "wrapping is harmless here, so the -J check below is the only thing holding this up")
# Specifically: a wrapped reply says "12 players" and carries one truncated name, which is a
# half-written reply — unknown. It must not read as a one-player server (nor, via the count, as
# eleven who quietly left), so the count is cross-checked against the names before answering.
check("parser(minecraft): a reply whose count and names disagree is unknown, not a short list",
      _sm_game._parse_minecraft_list(_MC_WRAPPED) is None,
      str(_sm_game._parse_minecraft_list(_MC_WRAPPED)))
# The fix itself: the capture command has to carry -J.
_cap_cmds = []
_o_cap_run = _sm_game._core.run_command
try:
    _sm_game._core.run_command = lambda s, c, **k: (_cap_cmds.append(c), ("", "", 0))[1]
    _sm_game.capture_console(NS(), "mcserver", selfname="mcserver")
finally:
    _sm_game._core.run_command = _o_cap_run
check("console: capture-pane joins wrapped lines (-J), so a long line is not cut at the pane width",
      bool(_cap_cmds) and "capture-pane -p -J " in _cap_cmds[0],
      _cap_cmds[0][:140] if _cap_cmds else "no command built")

# _gamedig_host: Source servers reply to A2S from the host's real IP, so a 127.0.0.1 query is
# silently dropped — the panel must query the host's primary IP. (run_command runs the awk pipeline
# remotely, so the stub returns what awk WOULD emit: just the IP, or nothing.)
class _FakeRemote:
    def __init__(self, rid):
        self.id = rid


_orig_rc = _sm_core.run_command
try:
    _sm_core._gamedig_host_cache.clear()
    _sm_core.run_command = lambda *a, **k: ("203.0.113.45\n", "", 0)
    check("gamedig-host: uses the host's primary IP, not 127.0.0.1",
          _sm_core._gamedig_host(_FakeRemote(9001)) == "203.0.113.45")
    _sm_core._gamedig_host_cache.clear()
    _sm_core.run_command = lambda *a, **k: ("", "", 0)          # no default route / no output
    check("gamedig-host: falls back to 127.0.0.1 when the IP can't be resolved",
          _sm_core._gamedig_host(_FakeRemote(9002)) == "127.0.0.1")
    _sm_core._gamedig_host_cache.clear()
    _calls = {"n": 0}
    def _counting_rc(*a, **k):
        _calls["n"] += 1
        return ("10.0.0.5\n", "", 0)
    _sm_core.run_command = _counting_rc
    _r = _FakeRemote(9003)
    _sm_core._gamedig_host(_r); _sm_core._gamedig_host(_r)
    check("gamedig-host: caches per remote (one lookup, not one per query)", _calls["n"] == 1)
finally:
    _sm_core.run_command = _orig_rc
    _sm_core._gamedig_host_cache.clear()

# _tmux_live_socket_sh: LinuxGSM leaves a stale <selfname>-<random> socket behind on every restart,
# so the console targeting must pick the socket with a LIVE session (via has-session) rather than the
# first match — otherwise send-keys/capture-pane hit a dead socket and kick/ban/say/status all no-op.
_snip = _sm_core._tmux_live_socket_sh("gmodserver")
check("tmux-socket: verifies a live session instead of grabbing the first socket",
      "has-session -t gmodserver" in _snip and "grep -m1" not in _snip)
check("tmux-socket: still signals NO_SESSION when nothing is live",
      "NO_SESSION" in _snip and "exit 3" in _snip)

# ensure_persistent_bans: a banid ban only survives a restart if the server config execs
# banned_user.cfg — this appends that (idempotently) to the resolved servercfg (${selfname}.cfg).
_orig_lgv2, _orig_rc3 = _sm_files.lgsm_get_values, _sm_core.run_command
try:
    _sm_files.lgsm_get_values = lambda *a, **k: {"servercfg": "${selfname}.cfg"}
    _pb = {}
    _sm_core.run_command = lambda server, cmd, timeout=15, sudo=False: (_pb.__setitem__("cmd", cmd), ("", "", 0))[1]
    _ok_pb = _sm_game.ensure_persistent_bans(object(), "gmodserver2", "gmodserver")
    check("persistent-bans: targets the resolved servercfg, adds the exec, guards duplicates",
          _ok_pb is True and "*/cfg/gmodserver.cfg" in _pb["cmd"]
          and "exec banned_user.cfg" in _pb["cmd"] and "grep -qiE" in _pb["cmd"])
finally:
    _sm_files.lgsm_get_values, _sm_core.run_command = _orig_lgv2, _orig_rc3

# game_map: a separate cached gamedig read for the current map, kept out of the player-count path.
# Its jq prints "=" and the map when gamedig answered (cron._MAP_JQ), nothing when it did not.
_orig_rc5 = _sm_core.run_command
try:
    _sm_cron._game_map_cache.clear(); _sm_core.run_command = lambda *a, **k: ("=de_dust2\n", "", 0)
    check("game-map: parses the map name from gamedig", _sm_cron.game_map(object(), "u", "css", 27015) == "de_dust2")
    _sm_cron._game_map_cache.clear(); _sm_core.run_command = lambda *a, **k: ("=null\n", "", 0)
    check("game-map: 'null'/empty gamedig output -> ''", _sm_cron.game_map(object(), "u", "css", 27015) == "")
    _sm_cron._game_map_cache.clear(); _sm_core.run_command = lambda *a, **k: ("=<b>gm_x\n", "", 0)
    check("game-map: strips angle brackets from game-supplied text",
          "<" not in _sm_cron.game_map(object(), "u", "css", 27015) and ">" not in _sm_cron.game_map(object(), "u", "css", 27015))
    check("game-map: no gamedig type/port -> '' (no query)", _sm_cron.game_map(object(), "u", "css", None) == "")
    _sm_cron._game_map_cache.clear(); _sm_core.run_command = lambda *a, **k: ("a banner line\n=de_nuke\n", "", 0)
    check("game-map: the map is the LAST line of output, where jq prints it",
          _sm_cron.game_map(object(), "u", "css", 27015) == "de_nuke")
    # The gamedig player reader had only stubbed callers. The jq reply ({p: rows, c: head count})
    # is found on whatever line it lands on, unnamed entries are dropped, and a reply with no list
    # in it is "could not query" (None) — never the confirmed-empty server an empty list is.
    _sm_core.run_command = lambda *a, **k: ('a banner line\n{"p":[{"name":" Alice ","score":3,'
                                            '"time":61.5},{"name":""},"x"],"c":2}\n', "", 0)
    check("gamedig players: the list is read off its own line, unnamed entries dropped",
          _sm_game._gamedig_player_list(object(), "u", "css", 27015)
          == [{"name": "Alice", "steamid": "", "num": None, "score": 3, "time": 61.5}],
          str(_sm_game._gamedig_player_list(object(), "u", "css", 27015)))
    _sm_core.run_command = lambda *a, **k: ('{"p":[],"c":0}\n', "", 0)
    check("gamedig players: an empty list is a confirmed-empty server ([]), not unknown",
          _sm_game._gamedig_player_list(object(), "u", "css", 27015) == [])
    _sm_core.run_command = lambda *a, **k: ("", "", 0)
    check("gamedig players: no reply at all is unknown (None), not an empty server",
          _sm_game._gamedig_player_list(object(), "u", "css", 27015) is None)
finally:
    _sm_core.run_command = _orig_rc5; _sm_cron._game_map_cache.clear()

# detect_game_ports reads LinuxGSM `details`' port table; its callers are all stubbed. The GAME
# port is the "Game" row even when another row comes first, only Game + Query are opened, and the
# table ends at the first line that is not a row (a later "Other 5000 tcp" is not a port of it).
_DGP_DETAILS = ("DESCRIPTION  PORT   PROTOCOL  LISTEN\n"
                "Query        27016  udp       1\n"
                "Game         27017  udp       1\n"
                "SourceTV     27020  udp       1\n"
                "RCON         27015  tcp       1\n"
                "\n"
                "Other        5000   tcp\n")
_orig_rag_dgp = _sm_core.run_as_game_user
try:
    _sm_core.run_as_game_user = lambda *a, **k: (_DGP_DETAILS, "", 0)
    _dgp = _sm_game.detect_game_ports(object(), "u", "csgoserver", game_type="csgo")
    check("detect_game_ports: the game port is the Game row, not the first row of the table",
          _dgp["game_port"] == 27017 and _dgp["open_ports"] == [27016, 27017], str(_dgp))
    check("detect_game_ports: ...and the table ends at its first non-row line",
          [p["port"] for p in _dgp["ports"]] == [27016, 27017, 27020, 27015], str(_dgp["ports"]))
finally:
    _sm_core.run_as_game_user = _orig_rag_dgp

# player_list: gamedig is PRIMARY (no console spam). The console is a backup used ONLY when the
# caller explicitly passes allow_console=True (a user action) — the automatic path (default) never
# touches the console: it returns None ('unknown') so the UI shows a GSLT hint instead of querying.
_orig_cpl, _orig_gpl = _sm_game.console_player_list, _sm_game._gamedig_player_list
try:
    _sm_game.console_player_list = lambda *a, **k: [{"name": "Ace"}]
    _sm_game._gamedig_player_list = lambda *a, **k: [{"name": "Zed", "steamid": "", "num": None,
                                                "score": None, "time": None}]
    check("player_list: gamedig is primary — the console isn't touched when gamedig answers",
          [p["name"] for p in _sm_game.player_list(None, "u", "cod", 28960, None, "codserver")] == ["Zed"])
    _sm_game._gamedig_player_list = lambda *a, **k: []   # gamedig says the server is empty
    check("player_list: a gamedig-confirmed empty server does NOT fall back to the console",
          _sm_game.player_list(None, "u", "cod", 28960, None, "codserver") == [])
    _sm_game._gamedig_player_list = lambda *a, **k: None  # gamedig couldn't query at all
    check("player_list: the automatic path is gamedig-only — no console, returns None when unread",
          _sm_game.player_list(None, "u", "cod", 28960, None, "codserver") is None)
    check("player_list: the console backup runs ONLY when allow_console=True (an explicit action)",
          [p["name"] for p in _sm_game.player_list(None, "u", "cod", 28960, None, "codserver",
                                             allow_console=True)] == ["Ace"])
finally:
    _sm_game.console_player_list, _sm_game._gamedig_player_list = _orig_cpl, _orig_gpl

# injection-safe command building, dispatched by engine
_msent = {}
_orig_scc = _sm_core.send_console_command
_orig_cpl_m = _sm_game.console_player_list
try:
    _sm_core.send_console_command = lambda *a, **k: (_msent.__setitem__("cmd", a[2]), ("", "", 0))[1]
    _bad_kick = _sm_game.moderate(None, "u", "gmod", "kick", target='Bad;Guy"x')
    # Refused, not stripped (review 1012d): 'kick "BadGuyx"' kicked whoever else bore that name.
    check("moderation: a valve kick by a name holding console metacharacters is refused, and nothing "
          "is typed (injection neutralised)",
          _bad_kick == (False, _sm_game.R19B_NAME_UNTYPABLE) and "cmd" not in _msent)
    _sm_game.moderate(None, "u", "gmod", "ban", steamid="STEAM_0:1:5; rcon x")
    check("moderation: valve ban bans + kicks the re-validated SteamID only (injection stripped)",
          _msent.get("cmd") == "banid 0 STEAM_0:1:5 kick; writeid")
    check("moderation: valve ban with no SteamID and no name is refused",
          _sm_game.moderate(None, "u", "gmod", "ban", steamid="")[0] is False)
    _sm_game.moderate(None, "u", "cod", "kick", num="3")
    check("moderation: idTech3 kick is clientkick <slot>", _msent.get("cmd") == "clientkick 3")
    _sm_game.moderate(None, "u", "cod", "ban", num="3")
    check("moderation: idTech3 ban is banclient <slot>", _msent.get("cmd") == "banclient 3")
    check("moderation: idTech3 with a junk slot and no name is refused",
          _sm_game.moderate(None, "u", "cod", "ban", num="3; quit")[0] is False)
    _sm_game.moderate(None, "u", "mc", "ban", target="Steve")
    check("moderation: minecraft ban is a bare name command", _msent.get("cmd") == "ban Steve")
    # `kick <player> [reason]` separates on a SPACE, which _MOD_BAD_CHARS does not strip — right
    # for Source and idTech3, whose consoles separate on ';' and newline only, and wrong here.
    # Bedrock gamertags may contain spaces and a gamedig-sourced list carries the raw name, so
    # "<someone else> griefing" sent the admin's kick to that someone else. No quoting is correct
    # across Java, Bedrock and PocketMine, so it refuses instead of guessing.
    _msent.clear()
    _mc_ok, _mc_why = _sm_game.moderate(None, "u", "mc", "kick", target="Victim griefing")
    check("moderation: a minecraft name with a space is refused, not sent as name + reason",
          _mc_ok is False and "cmd" not in _msent and "space" in _mc_why, "%s %r" % (_mc_why, _msent))
    check("moderation: a non-console game (rust) refuses moderation",
          _sm_game.moderate(None, "u", "rust", "ban", target="x")[0] is False)
    # steamid/num reach moderate() as keywords (**ident), so a misspelled one would be silently
    # dropped — a ban with no identifier — unless it still raises the TypeError a parameter typo did.
    _msent.clear()
    try:
        _sm_game.moderate(None, "u", "gmod", "ban", steam_id="STEAM_0:1:5")
        _mod_typo = "accepted"
    except Exception as _e:      # any type is caught: the TYPE is what is being checked
        _mod_typo = "%s: %s" % (type(_e).__name__, _e)
    check("moderation: a misspelled identifier keyword is a TypeError, not a ban without one",
          _mod_typo.startswith("TypeError") and "steam_id" in _mod_typo and "cmd" not in _msent,
          "%s %r" % (_mod_typo, _msent))
    # on-demand id resolution: a gamedig-sourced list carries no ids, so kick/ban looks the player
    # up on the console by name and uses the slot / SteamID it finds there.
    _sm_game.console_player_list = lambda *a, **k: [{"name": "Ace", "num": 4, "steamid": "STEAM_0:1:9"}]
    _msent.clear()
    _sm_game.moderate(None, "u", "cod", "kick", target="Ace")   # no num supplied
    check("moderation: idTech3 kick resolves the slot from the console when given only a name",
          _msent.get("cmd") == "clientkick 4")
    _msent.clear()
    _sm_game.moderate(None, "u", "gmod", "ban", target="Ace")   # no steamid supplied
    check("moderation: valve ban resolves the SteamID from the console when given only a name",
          _msent.get("cmd") == "banid 0 STEAM_0:1:9 kick; writeid")
finally:
    _sm_core.send_console_command = _orig_scc
    _sm_game.console_player_list = _orig_cpl_m

# ── gamedig query type: per-server override wins over the built-in map, sanitized ──
check("query-type: an explicit override wins over the built-in map",
      _sm_cron._gamedig_type("gmod", "customtype") == "customtype")
check("query-type: unmapped game with no override -> '' (no gamedig type)",
      _sm_cron._gamedig_type("noquerygame", None) == "")
check("query-type: a mapped game with no override uses the map",
      _sm_cron._gamedig_type("gmod", None) == "garrysmod")
check("query-type: the override is sanitized to a gamedig-safe charset",
      _sm_cron._gamedig_type("cod", "co d;rm -rf") == "codrm-rf")
# gamedig 5 calls Call of Duty 4 "cod4mw"; "cod4" is only its old_id, which it resolves with
# --checkOldIDs alone (part36 holds every map value to the pinned gamedig's ids).
check("query-type: the Call of Duty family is mapped, so its player count (restart/backup) works",
      _sm_cron._gamedig_type("cod", None) == "cod" and _sm_cron._gamedig_type("cod4", None) == "cod4mw")
check("query-type: a game with neither engine nor map becomes queryable once an override is set",
      _sm_game.is_player_queryable("nosuchgame", None) is False
      and _sm_game.is_player_queryable("nosuchgame", "quake3") is True)

# ── change_ssh_port: input validation rejects bad ports BEFORE touching the host ──
check("ssh-port: non-numeric rejected", _sm_hosts.change_ssh_port(None, "abc")[0] is False)
check("ssh-port: port 0 rejected", _sm_hosts.change_ssh_port(None, 0)[0] is False)
check("ssh-port: port 70000 (out of range) rejected", _sm_hosts.change_ssh_port(None, 70000)[0] is False)
check("ssh-port: negative port rejected", _sm_hosts.change_ssh_port(None, -5)[0] is False)
check("ssh-port: invalid bind IP rejected", _sm_hosts.change_ssh_port(None, 2222, "not-an-ip")[0] is False)
check("valid-ip: accepts IPv4", _sm_hosts._valid_ip("192.168.1.5") is True)
check("valid-ip: accepts IPv6", _sm_hosts._valid_ip("::1") is True)
check("valid-ip: rejects junk", _sm_hosts._valid_ip("nope") is False)
check("valid-ip: rejects host:port form", _sm_hosts._valid_ip("1.2.3.4:22") is False)

# ── db_maintenance: offline SQLite check / repair / optimize (updater + health card) ──
import db_maintenance as _dbm
import sqlite3 as _sq3
_tf = _lgd_tempfile                      # the tempfile module, imported once above
import shutil as _sh

_dbm_dir = _tf.mkdtemp(prefix="dbm-")


def _mk_db(p, rows=40):
    c = _sq3.connect(p)
    try:
        c.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)")
        c.executemany("INSERT INTO t (v) VALUES (?)", [("x" * 80,) for _ in range(rows)])
        c.commit()
    finally:
        c.close()


def _garbage(p, n=9000):
    with open(p, "wb") as f:
        f.write(os.urandom(n))


try:
    _good = os.path.join(_dbm_dir, "good.db")
    _mk_db(_good)
    check("db-maint: a healthy DB passes integrity_check", _dbm.integrity_check(_good)[0] is True)
    check("db-maint: a missing DB counts as healthy (fresh install)",
          _dbm.integrity_check(os.path.join(_dbm_dir, "nope.db"))[0] is True)
    _garbage(os.path.join(_dbm_dir, "bad.db"))
    check("db-maint: a non-database file is flagged as unhealthy",
          _dbm.integrity_check(os.path.join(_dbm_dir, "bad.db"))[0] is False)
    check("db-maint: optimize a healthy DB succeeds", _dbm.optimize(_good)[0] is True)

    # repair a healthy DB → rebuilds it, and it stays healthy
    _rep_ok, _ = _dbm.repair(_good, None)
    check("db-maint: repair rebuilds a DB that verifies healthy",
          _rep_ok is True and _dbm.integrity_check(_good)[0] is True)

    # corrupt DB + healthy backup → restores the backup, keeps the corrupt copy aside
    _main = os.path.join(_dbm_dir, "main.db")
    _garbage(_main)
    _bkp = _main + ".backup"
    _mk_db(_bkp, rows=8)
    _r2_ok, _ = _dbm.repair(_main, _bkp)
    _aside = any(f.startswith("main.db.corrupt-") for f in os.listdir(_dbm_dir))
    check("db-maint: repair restores a healthy backup when a rebuild can't salvage",
          _r2_ok is True and _dbm.integrity_check(_main)[0] is True and _aside)

    # unsalvageable + no backup → fails safely, original never deleted
    _m2 = os.path.join(_dbm_dir, "m2.db")
    _garbage(_m2)
    _r3_ok, _ = _dbm.repair(_m2, os.path.join(_dbm_dir, "absent.backup"))
    check("db-maint: repair fails safely (keeps the original) when nothing is salvageable",
          _r3_ok is False and os.path.exists(_m2))

    # ── PARTIAL salvage: the case the ordering was wrong for ─────────────────────────────────
    # The checks above only exercise a source nothing can salvage, so the rebuild branch always
    # failed and the backup branch was reached by default. The real hazard is a rebuild that
    # SUCCEEDS structurally and holds almost nothing: _rebuild_via_dump returns on
    # `getsize(dst) > 0` and integrity_check asks PRAGMA integrity_check, so a salvage of the
    # schema plus a handful of rows passes both — and the backup, which was complete, was never
    # consulted. Measured before the fix: 17 of 4000 rows swapped in over a 4000-row backup, and
    # repair() reported "rebuilt from recoverable data". The loss then became permanent, because
    # the panel restarts after a repair and _ensure_db_healthy refreshes the rolling backup from
    # whatever panel.db now is.
    _sq_p = _sq3                         # the sqlite3 module, imported once above

    def _rows_in(_p, _table="t"):
        try:
            _c = _sq_p.connect(_p)
            try:
                return _c.execute("select count(*) from %s" % _table).fetchone()[0]  # nosec B608 - _table is this test's own table name, never input
            finally:
                _c.close()
        except _sq_p.DatabaseError:
            return None

    def _bite(_p, _at=4096 * 3):
        """Overwrite one data page, leaving the header and later pages intact.

        That is the shape that makes a partial salvage possible at all. A wholly-garbage file
        cannot produce one.
        """
        with open(_p, "r+b") as _fh:
            _fh.seek(_at)
            _fh.write(b"\xde\xad\xbe\xef" * 256)

    _part = os.path.join(_dbm_dir, "partial.db")
    _part_bk = _part + ".backup"
    _mk_db(_part, rows=4000)
    _sh.copy2(_part, _part_bk)          # a COMPLETE backup
    _bite(_part)
    _pok, _pmsg = _dbm.repair(_part, _part_bk)
    _after = _rows_in(_part)
    check("db-maint: repair does not swap in a gutted rebuild over a fuller backup",
          _pok is True and _after == 4000,
          "ok=%s rows=%s msg=%s" % (_pok, _after, _pmsg))
    check("db-maint: ...and says which it chose, with the counts it compared",
          "row(s)" in _pmsg and "salvaged" in _pmsg, _pmsg)

    # ...and the comparison runs BOTH ways: a stale, emptier backup must NOT beat a good rebuild,
    # or the fix would just be "always prefer the backup", which loses data in the other direction.
    _part2 = os.path.join(_dbm_dir, "partial2.db")
    _part2_bk = _part2 + ".backup"
    _mk_db(_part2, rows=4000)
    _mk_db(_part2_bk, rows=5)           # a STALE backup
    _bite(_part2, 4096 * 200)           # damage late: most rows still salvageable
    _p2ok, _p2msg = _dbm.repair(_part2, _part2_bk)
    _after2 = _rows_in(_part2)
    check("db-maint: a stale backup does not overrule a rebuild that salvaged more",
          _p2ok is True and _after2 is not None and _after2 > 5,
          "ok=%s rows=%s msg=%s" % (_p2ok, _after2, _p2msg))

    # ── the two rebuild attempts must not share a tmp file ───────────────────────────────────
    # `_rebuild_via_recover(...) or _rebuild_via_dump(...)` let the second attempt open whatever
    # the first left behind when it failed AFTER creating the file. The dump then replays CREATE
    # TABLE (fails — already exists, skipped) and its INSERTs (fail — primary keys already taken,
    # skipped), so the rebuild keeps the first attempt's partial content and reports success.
    #
    # Only reachable when .recover runs and fails, so the real _rebuild_via_recover is stubbed —
    # on a box with the sqlite3 CLI present it always succeeds and the dump path never executes,
    # which is exactly why this went unnoticed.
    _orig_recover = _dbm._rebuild_via_recover
    try:
        def _recover_leaves_a_stub(src_path, dst_path):
            _c = _sq_p.connect(dst_path)
            try:
                _c.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)")
                _c.executemany("INSERT INTO t (id, v) VALUES (?,?)", [(i, "x") for i in range(1, 4)])
                _c.commit()
            finally:
                _c.close()
            return False          # ...and then reports failure, leaving that file behind

        _dbm._rebuild_via_recover = _recover_leaves_a_stub
        _share = os.path.join(_dbm_dir, "share.db")
        _mk_db(_share, rows=400)
        _sok, _smsg = _dbm.repair(_share, os.path.join(_dbm_dir, "no-such.backup"))
        # By VALUE, not by count. The count does not discriminate: the dump's INSERTs for ids
        # 4..400 succeed against the inherited file, so it still reaches 400 rows and a
        # count-based check passes on the broken code — confirmed by mutation before this was
        # rewritten. What survives is the CONTENT of the rows the stub had already written:
        # _mk_db stores 80 characters, the stub stores one.
        _c = _sq_p.connect(_share)
        try:
            _v1 = _c.execute("select v from t where id = 1").fetchone()
        finally:
            _c.close()
        check("db-maint: a failed .recover does not leave its partial file for the dump to inherit",
              _sok is True and _v1 is not None and len(_v1[0]) == 80,
              "ok=%s row1=%r msg=%s" % (_sok, (_v1 or [None])[0], _smsg))
    finally:
        _dbm._rebuild_via_recover = _orig_recover

    # _row_census itself: None for "could not count", never 0 — a caller comparing candidates has
    # to be able to tell an empty database from one it failed to read.
    check("db-maint: _row_census answers None for a file it cannot read, not 0",
          _dbm._row_census(os.path.join(_dbm_dir, "bad.db")) is None)
    _empty_db = os.path.join(_dbm_dir, "empty.db")
    _mk_db(_empty_db, rows=0)
    check("db-maint: ...and 0 for a database that really is empty",
          _dbm._row_census(_empty_db) == 0)
    # A table name that is not a plain identifier is REFUSED, not skipped. SQLite has no parameter
    # binding for identifiers, so the count statement is built as text, and this function is
    # pointed at damaged or restored files whose sqlite_master is not a trusted source. Skipping
    # would undercount — and an undercount is the very defect the census exists to prevent, since
    # repair() would then compare a too-small number against the backup.
    _odd = os.path.join(_dbm_dir, "odd.db")
    _co = _sq_p.connect(_odd)
    try:
        _co.execute('CREATE TABLE "we ird" (id INTEGER PRIMARY KEY)')
        _co.execute("INSERT INTO \"we ird\" (id) VALUES (1)")
        _co.commit()
    finally:
        _co.close()
    check("db-maint: a table name that is not a plain identifier is refused, not undercounted",
          _dbm._row_census(_odd) is None, repr(_dbm._row_census(_odd)))
finally:
    _sh.rmtree(_dbm_dir, ignore_errors=True)

# ── granular moderation permissions + custom-command scope/argument safety ──
import re as _re
from types import SimpleNamespace as _NS
from panel.security.auth import can_moderate_action, _custom_command_scope_matches
from panel.db.models import CUSTOM_ARG_DEFAULT_PATTERN


class _FakeGroup:
    def __init__(self, perms):
        self._p = set(perms)

    def get_permissions(self):
        return self._p


def _u(perms=(), superadmin=False):
    return _NS(is_superadmin=superadmin, groups=[_FakeGroup(perms)])


# A mod granted ONLY kick can kick, but not ban or announce.
_kicker = _u(["kick_player"])
check("mod perm: kick_player -> can kick", can_moderate_action(_kicker, "kick"))
check("mod perm: kick_player -> can NOT ban", not can_moderate_action(_kicker, "ban"))
check("mod perm: kick_player -> can NOT say", not can_moderate_action(_kicker, "say"))
# The umbrella moderate_server (legacy groups) still grants all three.
_umb = _u(["moderate_server"])
check("mod perm: umbrella grants kick+ban+say",
      can_moderate_action(_umb, "kick") and can_moderate_action(_umb, "ban")
      and can_moderate_action(_umb, "say"))
# Full console access implies moderation; no perms implies none; superadmin gets all.
check("mod perm: send_command implies ban", can_moderate_action(_u(["send_command"]), "ban"))
check("mod perm: no perms -> cannot kick", not can_moderate_action(_u([]), "kick"))
check("mod perm: superadmin can do everything",
      can_moderate_action(_u(superadmin=True), "ban"))

# Custom-command scope matching (all / by engine / by game).
_cod2 = _NS(game_type="cod2")
_gmod = _NS(game_type="gmod")
check("cmd scope all -> matches any game",
      _custom_command_scope_matches(_NS(scope_type="all", scope_value=""), _cod2))
check("cmd scope game=cod2 -> matches cod2",
      _custom_command_scope_matches(_NS(scope_type="game", scope_value="cod2"), _cod2))
check("cmd scope game=cod2 -> does NOT match gmod",
      not _custom_command_scope_matches(_NS(scope_type="game", scope_value="cod2"), _gmod))
check("cmd scope engine=idtech3 -> matches cod2 (idTech3)",
      _custom_command_scope_matches(_NS(scope_type="engine", scope_value="idtech3"), _cod2))
check("cmd scope engine=idtech3 -> does NOT match gmod (valve)",
      not _custom_command_scope_matches(_NS(scope_type="engine", scope_value="idtech3"), _gmod))

# Argument charset: real map/entity names pass; anything that could break out of the console
# line (metacharacters, spaces, command substitution, empty) is rejected.
_arg_ok = lambda v: _re.fullmatch(CUSTOM_ARG_DEFAULT_PATTERN, v) is not None
check("custom arg: map name accepted", _arg_ok("mp_toujane"))
check("custom arg: dotted/dashed accepted", _arg_ok("de_dust2-v2.1"))
check("custom arg: rejects ; injection", not _arg_ok("a;rm -rf /"))
check("custom arg: rejects command substitution", not _arg_ok("$(reboot)"))
check("custom arg: rejects backtick", not _arg_ok("`id`"))
check("custom arg: rejects spaces", not _arg_ok("mp toujane"))
check("custom arg: rejects newline", not _arg_ok("a\nb"))
check("custom arg: rejects empty", not _arg_ok(""))

# ── can_administer_user: EVERY axis of reach, each on its own ──────────────────────────────────
# A delegated admin may administer a peer only if the peer holds nothing beyond the admin: its
# permissions, the hosts it reaches, its custom commands and its game servers. rbac_test drives
# the route with a peer granted another host, but that host HAS game servers, so the servers axis
# refuses the peer as well and the hosts axis was never the deciding test: disabling it (moved to
# _reach_within_actors when can_administer_user was split) left every suite green. A peer reaching
# a host with no game servers on it is refused by that axis alone. Driven here with the four axis
# readers stubbed, one axis wider at a time, so each one is the only thing that can refuse.
from panel.security import auth as _cau_auth  # noqa: E402

_cau_names = ("get_user_permissions", "accessible_remote_ids", "custom_command_ids",
              "get_user_servers")
_cau_saved = {n: getattr(_cau_auth, n) for n in _cau_names}
_cau_reach = {}


def _cau_axis(axis):
    return lambda user: _cau_reach[user.id][axis]


_cau_actor, _cau_peer = _NS(id=801, is_superadmin=False), _NS(id=802, is_superadmin=False)
_cau_base = {"get_user_permissions": {"manage_users"}, "accessible_remote_ids": {1},
             "custom_command_ids": {5}, "get_user_servers": [_NS(id=11)]}
_cau_wider = {"get_user_permissions": {"manage_users", "manage_remotes"},
              "accessible_remote_ids": {1, 2}, "custom_command_ids": {5, 6},
              "get_user_servers": [_NS(id=11), _NS(id=12)]}
_cau_seen = {}
try:
    for _n in _cau_names:
        setattr(_cau_auth, _n, _cau_axis(_n))
    for _axis in (None,) + _cau_names:
        _cau_reach[801] = dict(_cau_base)
        _cau_reach[802] = dict(_cau_base, **({_axis: _cau_wider[_axis]} if _axis else {}))
        _cau_seen[_axis] = _cau_auth.can_administer_user(_cau_actor, _cau_peer)
finally:
    for _n, _f in _cau_saved.items():
        setattr(_cau_auth, _n, _f)
check("administer user: a peer holding exactly what the admin holds may be administered",
      _cau_seen.get(None) is True, repr(_cau_seen))
for _axis in _cau_names:
    check("administer user: a peer wider on %s alone is refused" % _axis,
          _cau_seen.get(_axis) is False, repr(_cau_seen))

# ── panel branch-switch: git-ref name validation (fed to git + the root installer) ──
# _so is the `import system_ops as _so` from the integrity-tests section above.
check("branch: main valid", _so._valid_branch("main"))
check("branch: feature/x valid", _so._valid_branch("feature/moderation-permissions"))
check("branch: release/v1.2.3 valid", _so._valid_branch("release/v1.2.3"))
check("branch: rejects leading dash (option injection)", not _so._valid_branch("-oProxyCommand=x"))
check("branch: rejects traversal", not _so._valid_branch("a..b"))
check("branch: rejects space", not _so._valid_branch("a b"))
check("branch: rejects ; metachar", not _so._valid_branch("a;reboot"))
check("branch: rejects command substitution", not _so._valid_branch("$(id)"))
check("branch: rejects empty", not _so._valid_branch(""))
# The panel's check and the root verb's must agree. _valid_branch took a leading "_" or "." that
# panel-self-update's _branch_name refuses: switching to `_wip` saved it as the tracked branch, then
# the launch raised VerbError out of _run_verb — a 500 with no audit row — and so did every update
# after, until someone switched back by hand.
from panel.security import privileged as _br_priv  # noqa: E402


def _br_verb_ok(n):
    try:
        _br_priv._branch_name(n)
        return True
    except _br_priv.VerbError:
        return False


_br_names = ["main", "feature/x", "_wip", ".hidden", "a", "A_b-c.d/e", "9lives", "-x", "a..b", "x" * 100]
_br_disagree = [n for n in _br_names if _so._valid_branch(n) != _br_verb_ok(n)]
check("branch: the panel accepts exactly the branch names the root verb accepts",
      not _br_disagree, repr(_br_disagree))
check("branch: ...so a leading '_' is refused up front, not by the verb mid-switch",
      not _so._valid_branch("_wip") and _so._valid_branch("wip_2"))
# And _run_verb keeps its "never raises" contract when a verb refuses an argument: callers are
# written on it and have no handler for VerbError.
from io import BytesIO as _RvBytesIO  # noqa: E402
_rv_saved = (_so._helper_present, _so.subprocess)
_rv_ran = []


class _RvProc:
    """A finished verb: printed "ok", exited 0. _run_verb reads it through the capped reader."""

    pid = -1

    def __init__(self, argv, **kw):
        _rv_ran.append((argv,))
        self.stdout, self.stderr, self.stdin = _RvBytesIO(b"ok"), _RvBytesIO(b""), None

    def wait(self, timeout=None):
        return 0


try:
    _so._helper_present = lambda: True
    _so.subprocess = _R20dOver(_rv_saved[1], Popen=_RvProc)     # its own handle (review 1015a)
    try:
        _rv_r = _so._run_verb("panel-self-update", ["-", "-oops"])
    except Exception as _rv_e:  # noqa: BLE001 - the regression IS the raise
        _rv_r = "raised %s" % type(_rv_e).__name__
    check("run_verb: an argument the verb refuses is a failed result, not an exception",
          _rv_r == ("", "invalid argument", -1) and not _rv_ran, repr((_rv_r, _rv_ran)))
    check("run_verb: ...while a valid one still runs (control)",
          _so._run_verb("panel-self-update", ["-", "main"])[2] == 0 and len(_rv_ran) == 1,
          repr(_rv_ran))
finally:
    _so._helper_present, _so.subprocess = _rv_saved

# ── cleanup: remove key/config files this run created ─────────
for p in (config.CRED_KEY_FILE, config.SECRET_FILE, config.CONFIG_FILE):
    if p not in _pre and os.path.exists(p):
        try:
            p.unlink()
        except OSError as e:
            # Said, not swallowed: the file stays in the data dir, and nothing else says so.
            print("cleanup: could not remove %s (%s)" % (p, e))

# ── Notifications: SSRF guards, provider validation, and event-key wiring ──
import pathlib as _pl   # noqa: E402

# Discord webhook is rebuilt onto a CONSTANT host from a validated id/token (no user-controlled host).
check("notify: valid discord webhook is accepted + kept on discord.com",
      N._discord_api_url("https://discord.com/api/webhooks/123456789012/AbC-dEf_ghIJKLmnop")
      == "https://discord.com/api/webhooks/123456789012/AbC-dEf_ghIJKLmnop")
check("notify: discordapp.com webhook is canonicalised to discord.com",
      N._discord_api_url("https://discordapp.com/api/webhooks/123456789012/tok_ABCdef")
      == "https://discord.com/api/webhooks/123456789012/tok_ABCdef")
check("notify: SSRF - an internal host is rejected",
      N._discord_api_url("https://169.254.169.254/api/webhooks/123456789012/x") is None)
check("notify: SSRF - a non-webhook discord path is rejected",
      N._discord_api_url("https://discord.com/evil") is None)
check("notify: SSRF - _post refuses a non-allow-listed host",
      N._post("https://evil.example.com/x", b"", {}) == (False, "blocked"))
check("notify: SSRF - _post refuses a non-https URL",
      N._post("http://api.telegram.org/botX/sendMessage", b"", {})[0] is False)
# Telegram token/chat validation short-circuits before any network call.
check("notify: telegram rejects a malformed bot token",
      N.send_telegram("not-a-real-token", "123456", "hi")[0] is False)
check("notify: telegram rejects an empty chat id",
      N.send_telegram("123456:AAABBBCCCDDDEEEFFF_gg-hh", "", "hi")[0] is False)
# EVENTS registry shape, and every notify() call in app.py uses a registered key (a typo'd key would
# silently never fire — like a data-action with no handler).
check("notify: EVENTS entries are (label:str, default:bool)",
      all(isinstance(v, tuple) and len(v) == 2 and isinstance(v[0], str) and isinstance(v[1], bool)
          for v in N.EVENTS.values()))
# app.py AND every panel module: app.py now holds 2 of the ~38 notify() calls, the rest moved to
# monitoring, host_reboot, certs and the routes, and an unregistered key there never fires
# (event_enabled defaults to False for a key EVENTS does not have).
_used_keys = set()
for _nk_py in sorted((_pl.Path(_UNIT_ROOT) / "panel").rglob("*.py")):   # panel/install/app.py too
    _used_keys |= set(_re.findall(r'notifications\.notify\(\s*"(\w+)"',
                                  _nk_py.read_text(encoding="utf-8")))
check("notify: every notify() key in app.py and panel/ is registered in EVENTS",
      len(_used_keys) >= 10 and _used_keys <= set(N.EVENTS),
      "unregistered: %s (%d keys read)" % (sorted(_used_keys - set(N.EVENTS)), len(_used_keys)))

# The global 'enabled' master switch was removed (a channel's own toggle is the on/off). The one-time
# migration must PRESERVE a previously-muted state: master off -> disable both channels, then drop the
# key — otherwise removing the gate would silently start sending to still-enabled channels.
_m_off = {"enabled": False, "telegram": {"enabled": True}, "discord": {"enabled": True}}
check("master-switch drop: was off -> both channels disabled + key removed",
      N._drop_master_switch(_m_off) is True and "enabled" not in _m_off
      and _m_off["telegram"]["enabled"] is False and _m_off["discord"]["enabled"] is False)
_m_on = {"enabled": True, "telegram": {"enabled": True}, "discord": {"enabled": False}}
check("master-switch drop: was on -> channels untouched, key removed",
      N._drop_master_switch(_m_on) is True and "enabled" not in _m_on
      and _m_on["telegram"]["enabled"] is True and _m_on["discord"]["enabled"] is False)
_m_none = {"telegram": {"enabled": True}}
check("master-switch drop: already migrated (no key) -> no change",
      N._drop_master_switch(_m_none) is False and _m_none == {"telegram": {"enabled": True}})

# Alert thresholds: disk %/mem % are real percents (<=99); CPU 'load' is a per-core loadavg % that can
# exceed 100; load_mins is the sustained window. Each is clamped to its own range with defaults.
_orig_thr_cfg = N._cfg
try:
    N._cfg = lambda: {}
    check("thresholds: sensible defaults when unset",
          N.get_thresholds() == {"disk_pct": 90, "load_pct": 200, "mem_pct": 90, "load_mins": 5})
    N._cfg = lambda: {"thresholds": {"disk_pct": 250, "mem_pct": 250, "load_pct": 250, "load_mins": 999}}
    _thi = N.get_thresholds()
    check("thresholds: disk % and mem % are capped at 99 (real percentages)",
          _thi["disk_pct"] == 99 and _thi["mem_pct"] == 99)
    check("thresholds: CPU load may exceed 100% (loadavg-based, ceiling 800)", _thi["load_pct"] == 250)
    check("thresholds: the sustained-minutes window is capped at 120", _thi["load_mins"] == 120)
    N._cfg = lambda: {"thresholds": {"load_pct": 5, "load_mins": 0}}
    _thlo = N.get_thresholds()
    check("thresholds: values below the floor clamp up (load>=50, mins>=1)",
          _thlo["load_pct"] == 50 and _thlo["load_mins"] == 1)
finally:
    N._cfg = _orig_thr_cfg
# The monitor's sustained window maps minutes -> consecutive passes at the 60s monitor cadence.
import app as _app_thr  # noqa: E402
check("thresholds: 60s monitor cadence means load_mins == required consecutive passes",
      _app_thr._MONITOR_SECONDS == 60 and max(1, round(10 * 60 / _app_thr._MONITOR_SECONDS)) == 10)

# ── Login-security whitelist + auto-block threshold ──
import ipaddress as _ipaddr  # noqa: E402

check("whitelist: a bare IP is accepted + canonicalised", _valid_ip_or_cidr("  1.2.3.4 ") == "1.2.3.4")
check("whitelist: a CIDR is accepted + canonicalised to its network", _valid_ip_or_cidr("10.0.0.5/24") == "10.0.0.0/24")
check("whitelist: junk / empty is rejected", _valid_ip_or_cidr("not-an-ip") is None and _valid_ip_or_cidr("") is None)
check("whitelist: an out-of-range octet is rejected", _valid_ip_or_cidr("999.1.1.1") is None)
_wl_nets = [_ipaddr.ip_network("10.0.0.0/8"), _ipaddr.ip_network("203.0.113.7")]
check("whitelist: a CIDR entry covers an address inside it", _whitelisted("10.1.2.3", _wl_nets) is True)
check("whitelist: an exact-IP entry matches that IP", _whitelisted("203.0.113.7", _wl_nets) is True)
check("whitelist: an address outside every entry does not match", _whitelisted("8.8.8.8", _wl_nets) is False)
check("whitelist: a non-IP string never matches", _whitelisted("garbage", _wl_nets) is False)

# The fail2ban ignoreip line is built ONLY from entries that re-parse as an IP/CIDR — defence-in-depth
# so no attacker-influenced token can ever be written into the root-owned jail file.
_ign = SO._f2b_ignoreip_line(["1.2.3.4", "10.0.0.0/8", "evil; rm -rf /", "$(whoami)", "not-an-ip"])
check("f2b: ignoreip always includes localhost", "127.0.0.1/8" in _ign and "::1" in _ign)
check("f2b: ignoreip keeps the valid IP + CIDR entries", "1.2.3.4" in _ign and "10.0.0.0/8" in _ign)
check("f2b: ignoreip drops every non-IP token (no shell metachars reach the jail file)",
      not any(bad in _ign for bad in (";", "$", "rm", "whoami", "not-an-ip")))
_jail = SO._panel_f2b_jail_body("/data/auth.log", 5000, ["1.2.3.4", "junk"])
check("f2b: the jail body carries an ignoreip line with the valid entry only",
      "\nignoreip = " in _jail and "1.2.3.4" in _jail and "junk" not in _jail)
# An IPv6 zone id PARSES — ipaddress keeps it verbatim, newlines included — so "re-parsed through
# ipaddress" was not the guarantee the comment above claims. `::1%\n...` became extra lines in the
# root-owned jail file: a neutered bantime, a disabled [sshd]. Refused where the whitelist is
# stored, and dropped again where the jail line is built, in case an older value is on disk.
_zone = "::1%\nbantime = 999999\nmaxretry = 0\n[sshd]\nenabled = false"
check("f2b: the zone-id payload really does parse (so the checks below test something)",
      str(_ipaddr.ip_address(_zone)) == _zone)
check("f2b: ...and _valid_ip_or_cidr itself refuses it now, for every caller (the remove path too)",
      _valid_ip_or_cidr(_zone) is None)
_ign_z = SO._f2b_ignoreip_line(["1.2.3.4", _zone, "fe80::1%eth0"])
check("f2b: ignoreip drops an entry carrying an IPv6 zone id, newline or not",
      "\n" not in _ign_z and "%" not in _ign_z and "bantime" not in _ign_z, repr(_ign_z))
check("f2b: ...and keeps the good entry beside it", "1.2.3.4" in _ign_z.split(), repr(_ign_z))
_wl_app = _app_thr                       # the app module, imported once above
_wl_saved = []
_wl_o_update = _wl_app.update_config
try:
    _wl_app.update_config = _wl_saved.append
    _wl_z = [_wl_app._security_whitelist_add(v) for v in (_zone, "fe80::1%eth0")]
    _wl_ok = _wl_app._security_whitelist_add("2001:db8::1")
finally:
    _wl_app.update_config = _wl_o_update
check("whitelist: a value with an IPv6 zone id is refused and never stored",
      _wl_z == [None, None] and len(_wl_saved) == 1, "got %r, stored %d" % (_wl_z, len(_wl_saved)))
check("whitelist: ...while a plain IPv6 address is still accepted (positive control)",
      _wl_ok == "2001:db8::1", repr(_wl_ok))

# ── the ban-watcher's tick decision ───────────────────────────────────────────────────────────
# It DIFFS consecutive readings of the jail, so an unreadable jail answered as set() does not lose
# information — it invents events: an unban row for every live ban immediately, then a ban row and
# an "IP banned on the panel login" notification for each of them on the next good tick, plus a
# "Login attack in progress" alert once three land together. A blip reading the jail manufactured
# the exact event the alert exists to report. panel_fail2ban_banned_ips now answers None, matching
# fail2ban_jail_detail two functions below it — same verb, same `rc != 0 or not out`.
_f2b_app = _app_thr                      # the app module, imported once above
_A, _B, _C = "203.0.113.1", "203.0.113.2", "203.0.113.3"
_seen0, _nb0, _ub0 = _f2b_app._f2b_ban_events(None, {_A, _B})
check("f2b watch: the first successful reading seeds silently",
      _seen0 == {_A, _B} and not _nb0 and not _ub0, "%r %r %r" % (_seen0, _nb0, _ub0))
_seen1, _nb1, _ub1 = _f2b_app._f2b_ban_events({_A, _B}, None)
check("f2b watch: an UNREADABLE jail invents nothing and keeps what it knew",
      _seen1 == {_A, _B} and not _nb1 and not _ub1, "%r %r %r" % (_seen1, _nb1, _ub1))
# ...and it must not seed from a failed read either — the watcher starts alongside _f2b_autostart,
# which reloads fail2ban, and fail2ban-client exits non-zero during a reload.
check("f2b watch: an unreadable first reading leaves it unseeded",
      _f2b_app._f2b_ban_events(None, None)[0] is None)
_seen2, _nb2, _ub2 = _f2b_app._f2b_ban_events({_A, _B}, {_B, _C})
check("f2b watch: a real change reports exactly the delta, both ways",
      _seen2 == {_B, _C} and _nb2 == (_C,) and _ub2 == (_A,), "%r %r %r" % (_seen2, _nb2, _ub2))
check("f2b watch: an unchanged reading reports nothing",
      _f2b_app._f2b_ban_events({_A}, {_A}) == ({_A}, (), ()))
# A jail that really did release everything is still a real reading, and must be reported.
_seen3, _nb3, _ub3 = _f2b_app._f2b_ban_events({_A, _B}, set())
check("f2b watch: a jail that genuinely released every ban IS reported",
      _ub3 == (_A, _B) and not _nb3 and _seen3 == set(), "%r %r %r" % (_seen3, _nb3, _ub3))

# ...and the READER's half of that contract, driven through _run_verb. Without this the decision
# above is pinned while the thing that feeds it is free to go back to answering set() — which is
# exactly what a mutation showed: reverting the reader alone failed nothing.
_orig_f2b_verb = SO._run_verb
try:
    SO._run_verb = lambda v, a=(), timeout=30, merge_stderr=True: ("", "Command timed out", -1)
    check("f2b: an unreadable panel jail answers None, not an empty set",
          SO.panel_fail2ban_banned_ips() is None)
    SO._run_verb = lambda v, a=(), timeout=30, merge_stderr=True: ("", "", 1)
    check("f2b: ...and a non-zero rc with no output is None too",
          SO.panel_fail2ban_banned_ips() is None)
    # A jail that is up with nobody banned is a real reading: an empty SET, not None.
    SO._run_verb = lambda v, a=(), timeout=30, merge_stderr=True: (
        "Status for the jail: linuxgsm-panel\n|- Filter\n`- Actions\n"
        "   |- Currently banned: 0\n   `- Banned IP list:\n", "", 0)
    check("f2b: a jail with nobody banned is an empty set, which is a reading",
          SO.panel_fail2ban_banned_ips() == set())
    SO._run_verb = lambda v, a=(), timeout=30, merge_stderr=True: (
        "   |- Currently banned: 2\n   `- Banned IP list:\t203.0.113.1 203.0.113.2\n", "", 0)
    check("f2b: ...and a populated jail parses to the banned IPs (positive control)",
          SO.panel_fail2ban_banned_ips() == {"203.0.113.1", "203.0.113.2"},
          repr(SO.panel_fail2ban_banned_ips()))
finally:
    SO._run_verb = _orig_f2b_verb

# top-offenders parsing: the counting pipeline emits "<attempts>\t<bans>\t<ip>\t<jail,jail>"; each row
# must surface which fail2ban jail(s) caught the IP. Old 3-field lines (no jail) parse with jails=[].
_top = SO._parse_top_ips("9\t3\t1.2.3.4\tsshd,recidive\n5\t0\t5.6.7.8\tpanel-login\n2\t0\t9.9.9.9",
                         banned_now={"1.2.3.4"}, blocked={"5.6.7.8": "panel-block"})
check("f2b top: attempts/bans/ip parse in order",
      [(r["ip"], r["attempts"], r["bans"]) for r in _top]
      == [("1.2.3.4", 9, 3), ("5.6.7.8", 5, 0), ("9.9.9.9", 2, 0)])
check("f2b top: the jail column surfaces every jail that caught the IP",
      _top[0]["jails"] == ["sshd", "recidive"] and _top[1]["jails"] == ["panel-login"])
check("f2b top: a legacy 3-field line (no jail) parses with an empty jail list",
      _top[2]["jails"] == [])
check("f2b top: banned_now / blocked flags still track the passed-in sets",
      _top[0]["banned_now"] is True and _top[1]["blocked"] is True and _top[2]["blocked"] is False)

# Telegram command parsing: normalise '/Cmd@Bot arg' to a bare lowercase verb; non-commands -> ''.
check("telegram: /update parses to 'update'", _parse_tg_command("/update") == "update")
check("telegram: a bot-mention + args is stripped", _parse_tg_command("/Update@MyBot now") == "update")
check("telegram: /STATUS is lowercased", _parse_tg_command("/STATUS") == "status")
check("telegram: a non-command is empty", _parse_tg_command("hello there") == "" and _parse_tg_command("") == "")
check("telegram: /restart <name> extracts the argument", _command_arg("/restart my server") == "my server")
check("telegram: a bare command has no argument", _command_arg("/status") == "")

# ── The one-line summary a completion message carries ─────────────────────────────────────────
# A backgrounded action now reports back when it lands, and what it reports is one line of
# LinuxGSM's output. LinuxGSM prints its logo first and its verdict last, so the head is always
# the banner and the tail is always the answer.
from panel.routes.server_detail import _summarise_action_output as _sao  # noqa: E402
check("bots: an action summary keeps LinuxGSM's verdict, which is its LAST line",
      _sao("[ LinuxGSM ] csgoserver\nStarting csgoserver\nFailed to start\n") == "Failed to start",
      _sao("[ LinuxGSM ] csgoserver\nStarting csgoserver\nFailed to start\n"))
check("bots: trailing blank lines don't become the summary",
      _sao("Server started\n\n   \n") == "Server started", repr(_sao("Server started\n\n   \n")))
check("bots: no output summarises to nothing, not to a placeholder",
      _sao("") == "" and _sao(None) == "")
# A chat message is capped; an action that spews one enormous line must not blow past it.
check("bots: a runaway line is truncated for the chat message",
      len(_sao("x" * 5000)) == 200, len(_sao("x" * 5000)))

# Both bots share ONE ack-wording table, so the two can't drift into saying different things for
# the same command.
from panel.services.bots.commands import (_ACTION_ACK as _AACK, _WORKING_ACK as _WACK,  # noqa: E402
                                          action_ack as _aack, working_ack as _wack)
check("bots: every action ack has a slot for the server name",
      all(v.count("%s") == 1 for v in _AACK.values()), _AACK)
check("bots: the slow read commands are acked and the database-only ones are not",
      set(_WACK) == {"players", "console", "say"}, sorted(_WACK))
# Both routers ask these two rather than indexing the tables, so which commands announce
# themselves is decided once, for both bots, instead of per transport.
check("bots: working_ack names a slow command", _wack("console") == _WACK["console"])
check("bots: working_ack stays silent for a command that answers from the database",
      _wack("status") is None and _wack("servers") is None and _wack("connect") is None)
check("bots: working_ack shrugs off a command it has never heard of", _wack("nonsense") is None)
check("bots: action_ack fills in the server name",
      _aack("restart", "codserver") == "🔄 codserver — restarting…", _aack("restart", "codserver"))
# The fallback is the point: an unknown action still has to say SOMETHING, because the ack is all
# that stands between the user and a silent minute.
check("bots: an action with no wording still acks rather than going quiet",
      "codserver" in _aack("validate", "codserver"), _aack("validate", "codserver"))

# ── The worker that keeps commands off the poll/socket thread ─────────────────────────────────
# Both bots read on ONE thread and used to run on it too, so a command that reached a host held
# up everything sent behind it. Order is the reason this is a single worker and not a pool:
# "/stop x" then "/start x" must not race into "stopped".
from panel.services.bots.commands import (CommandWorker as _CW,  # noqa: E402
                                          _CMD_QUEUE_MAX as _CWMAX, BUSY_REPLY as _CWBUSY)
import threading as _cwt  # noqa: E402
_cw = _CW("unit-test-worker")
_cw_order, _cw_done = [], _cwt.Event()


def _cw_boom():
    raise RuntimeError("a command blew up")


_cw.submit(lambda: _cw_order.append(1))
_cw.submit(lambda: _cw_order.append(2))
_cw.submit(_cw_boom)          # must not take the worker down with it
_cw.submit(lambda: _cw_order.append(3))
_cw.submit(_cw_done.set)
check("bot worker: queued commands actually run", _cw_done.wait(10), "order=%s" % (_cw_order,))
check("bot worker: ...in the order they arrived", _cw_order == [1, 2, 3], _cw_order)
# The middle one raised. If an exception escaped the loop the worker would be dead and 3 would
# never have run — which is why the order check above is also the crash check.
check("bot worker: one command raising does not stop the next one",
      _cw_order[-1:] == [3], _cw_order)

# A bounded queue, and full says so. Unbounded would turn a wedged host into unbounded memory and
# a chat answering questions from ten minutes ago.
_cw2 = _CW("unit-test-worker-full")
_cw_running, _cw_block = _cwt.Event(), _cwt.Event()
_cw2.submit(lambda: (_cw_running.set(), _cw_block.wait(20)))
check("bot worker: the worker picks work up on its own thread", _cw_running.wait(10))
_cw_accepted = sum(1 for _ in range(_CWMAX + 5) if _cw2.submit(lambda: None))
check("bot worker: a full queue refuses instead of growing without bound",
      _cw_accepted == _CWMAX, "accepted=%d max=%d" % (_cw_accepted, _CWMAX))
_cw_block.set()
check("bots: the busy reply says the command was dropped, not merely delayed",
      "again" in _CWBUSY and "shortly" not in _CWBUSY, _CWBUSY)

# Both workers are ended here: a CommandWorker loops on its queue for the life of the process, so
# the two above outlived the run (part15's thread gate names them). A SystemExit is the one thing
# its `except Exception` lets out of the loop; the thread ends on it, as a thread does.
def _cw_stop():
    raise SystemExit


_cw_left = []
for _cw_w in (_cw, _cw2):
    for _ in range(200):          # _cw2's queue may still be full, draining after the block above
        if _cw_w.submit(_cw_stop):
            break
        _cwt.Event().wait(0.05)
    try:
        _cw_w._thread.join(10)
    except _EvTimeout04:   # eventlet's join RAISES its Timeout (not an Exception); reported below
        pass
    if _cw_w._thread.is_alive():
        _cw_left.append(_cw_w.name)
check("bot worker: (cleanup) the test's workers are ended, not left looping on their queues",
      not _cw_left, repr(_cw_left))

# telegram_set_commands registers the '/' autocomplete menu via setMyCommands (through _post).
import json as _json_tg  # noqa: E402
_tg_posts = []
_orig_post = N._post
try:
    N._post = lambda url, data, headers, **k: (_tg_posts.append((url, data)), (True, "sent"))[1]
    check("telegram: set_commands posts to setMyCommands with the registered command set",
          N.telegram_set_commands("123456:AAABBBCCCDDDEEEFFF_gg-hh")
          and _tg_posts[-1][0].endswith("/setMyCommands")
          and {c["command"] for c in _json_tg.loads(_tg_posts[-1][1].decode())["commands"]}
          == {c for c, _ in N.TG_COMMANDS})
    N.telegram_set_commands("123456:AAABBBCCCDDDEEEFFF_gg-hh", clear=True)
    check("telegram: set_commands(clear=True) sends an empty command list",
          _json_tg.loads(_tg_posts[-1][1].decode())["commands"] == [])
    check("telegram: set_commands rejects a malformed token", N.telegram_set_commands("nope") is False)
finally:
    N._post = _orig_post

# ── the post-restart update report must not state a git answer git never gave ─────────────────
# _report_tg_pending_update compared the commit now against the one stored before the update, and
# everything that was not "they differ" fell into one sentence: "Update finished — no new commit
# landed (already current, or it rolled back)." Three conditions reach that branch and only one of
# them supports it. An empty `now` means panel_commit() could not READ the commit — it shells out
# to `git rev-parse --short HEAD` with a 10 s timeout, and this report fires 8 s after the new
# process starts, while install.sh's health-check phase is still running and the box is at its
# busiest. So a clean update was announced to the chat as one that had not landed, naming two
# causes ("already current, or it rolled back") nothing had established, and the admin's
# reasonable next move is to send /update again and restart the panel a second time for nothing.
#
# load_config/update_config are stubbed, not exercised: the real ones write the live data dir.
import panel.services.bots.telegram as _tgm  # noqa: E402
_tg_said = []
_tg_saved = (_tgm.load_config, _tgm.update_config, _tgm._tg_reply, _tgm.decrypt_secret,
             _tgm.so.panel_commit)
try:
    _tgm.update_config = lambda fn: None
    _tgm.decrypt_secret = lambda s: s
    _tgm._tg_reply = lambda tok, chat, text: _tg_said.append(text)

    # The bot as it was when /update was sent: on, taking commands, in the chat the marker names.
    _TG_ON = {"token": "tok", "enabled": True, "accept_commands": True, "chat_id": "42"}  # nosec B105 - a placeholder in a stubbed config; the reply is stubbed too

    def _tg_pend(from_commit, tg=None):
        return {"notifications": {"telegram": dict(_TG_ON) if tg is None else tg},
                "telegram_pending_update": {"chat_id": "42", "from_commit": from_commit}}

    def _tg_report(from_commit, now_commit, tg=None):
        _tgm.load_config = lambda: _tg_pend(from_commit, tg)
        _tgm.so.panel_commit = lambda: now_commit
        _tg_said.clear()
        _tgm._report_tg_pending_update()
        return _tg_said[0] if len(_tg_said) == 1 else repr(_tg_said)

    _tg_msg = _tg_report("abc1234", "")
    check("telegram: a commit git could not read is not reported as 'no new commit landed'",
          "couldn't read" in _tg_msg and "no new commit landed" not in _tg_msg, _tg_msg)
    _tg_msg = _tg_report("", "def5678")
    check("telegram: ...nor when it is the BEFORE commit that was never recorded",
          "couldn't read" in _tg_msg and "no new commit landed" not in _tg_msg, _tg_msg)
    # POSITIVE CONTROLS: both answers git DID give still read exactly as they did.
    _tg_msg = _tg_report("abc1234", "def5678")
    check("telegram: a commit that really moved is still reported as complete",
          "Update complete" in _tg_msg and "abc1234" in _tg_msg, _tg_msg)
    _tg_msg = _tg_report("abc1234", "abc1234")
    check("telegram: ...and one that really did not still says no new commit landed",
          "no new commit landed" in _tg_msg, _tg_msg)
    # Aikido 745379202. The marker is written when the AUTHORISED chat sends /update, and read
    # after the restart — by which time the admin may have switched the bot off, turned its
    # commands off, or moved it to another chat. The poller re-checks that gate on every update;
    # the report went to the marker's chat whatever the settings now said. It is dropped, and the
    # marker cleared, exactly as it is when the report is sent.
    _tg_cleared = []
    _tgm.update_config = lambda fn: _tg_cleared.append(
        "telegram_pending_update" not in (lambda c: (fn(c), c)[1])(_tg_pend("abc1234")))
    for _tg_what, _tg_now in (("the bot switched off", dict(_TG_ON, enabled=False)),
                              ("its commands switched off", dict(_TG_ON, accept_commands=False)),
                              ("the bot moved to another chat", dict(_TG_ON, chat_id="999"))):
        _tg_cleared.clear()
        _tg_report("abc1234", "def5678", tg=_tg_now)
        check("telegram: the post-restart report is not sent after %s (745379202)" % _tg_what,
              _tg_said == [] and _tg_cleared == [True], repr((_tg_said, _tg_cleared)))
    _tg_cleared.clear()
    _tg_report("abc1234", "def5678", tg=dict(_TG_ON, chat_id=" 42 "))
    check("telegram: ...while the chat that is still authorised gets it once (control)",
          len(_tg_said) == 1 and "Update complete" in _tg_said[0] and _tg_cleared == [True],
          repr((_tg_said, _tg_cleared)))
finally:
    (_tgm.load_config, _tgm.update_config, _tgm._tg_reply, _tgm.decrypt_secret,
     _tgm.so.panel_commit) = _tg_saved

# ...and its Discord twin, which kept the old branch: the module docstrings say the two bots behave
# the same, and this one still told the channel "no new commit landed" whenever git could not be read.
import panel.services.bots.discord as _dcm  # noqa: E402
_dc_said = []
_dc_saved = (_dcm.load_config, _dcm.update_config, _dcm._dc_reply, _dcm.decrypt_secret,
             _dcm.so.panel_commit)
try:
    _dcm.update_config = lambda fn: None
    _dcm.decrypt_secret = lambda s: s
    _dcm._dc_reply = lambda tok, chan, text: _dc_said.append(text)

    _DC_ON = {"bot_token": "tok", "enabled": True, "accept_commands": True, "channel_id": "42"}  # nosec B105 - a placeholder; the reply is stubbed

    def _dc_pend(from_commit, dc=None):
        return {"notifications": {"discord": dict(_DC_ON) if dc is None else dc},
                "discord_pending_update": {"channel_id": "42", "from_commit": from_commit}}

    def _dc_report(from_commit, now_commit, dc=None):
        _dcm.load_config = lambda: _dc_pend(from_commit, dc)
        _dcm.so.panel_commit = lambda: now_commit
        _dc_said.clear()
        _dcm._report_dc_pending_update()
        return _dc_said[0] if len(_dc_said) == 1 else repr(_dc_said)

    _dc_msg = _dc_report("abc1234", "")
    check("discord: a commit git could not read is not reported as 'no new commit landed'",
          "couldn't read" in _dc_msg and "no new commit landed" not in _dc_msg, _dc_msg)
    _dc_msg = _dc_report("", "def5678")
    check("discord: ...nor when it is the BEFORE commit that was never recorded",
          "couldn't read" in _dc_msg and "no new commit landed" not in _dc_msg, _dc_msg)
    _dc_msg = _dc_report("abc1234", "def5678")
    check("discord: a commit that really moved is still reported as complete (control)",
          "Update complete" in _dc_msg and "abc1234" in _dc_msg, _dc_msg)
    _dc_msg = _dc_report("abc1234", "abc1234")
    check("discord: ...and one that really did not still says no new commit landed (control)",
          "no new commit landed" in _dc_msg, _dc_msg)
    # Aikido 745379202, the Discord twin: revoked or moved between !update and the restart.
    _dc_cleared = []
    _dcm.update_config = lambda fn: _dc_cleared.append(
        "discord_pending_update" not in (lambda c: (fn(c), c)[1])(_dc_pend("abc1234")))
    for _dc_what, _dc_now in (("the bot switched off", dict(_DC_ON, enabled=False)),
                              ("its commands switched off", dict(_DC_ON, accept_commands=False)),
                              ("the bot moved to another channel", dict(_DC_ON, channel_id="222"))):
        _dc_cleared.clear()
        _dc_report("abc1234", "def5678", dc=_dc_now)
        check("discord: the post-restart report is not sent after %s (745379202)" % _dc_what,
              _dc_said == [] and _dc_cleared == [True], repr((_dc_said, _dc_cleared)))
    _dc_cleared.clear()
    _dc_report("abc1234", "def5678", dc=dict(_DC_ON, channel_id="42 "))
    check("discord: ...while the channel that is still authorised gets it once (control)",
          len(_dc_said) == 1 and "Update complete" in _dc_said[0] and _dc_cleared == [True],
          repr((_dc_said, _dc_cleared)))
finally:
    (_dcm.load_config, _dcm.update_config, _dcm._dc_reply, _dcm.decrypt_secret,
     _dcm.so.panel_commit) = _dc_saved

# ── Aikido 745379272: a chat's !update cannot spend GitHub's quota for the whole panel ─────────
# Every !update ran panel_update_status(force=True): a fresh check, and each check asks GitHub's
# ANONYMOUS check-runs API once per commit walked (60 requests an hour per IP). A 403/429 from it
# reads as "pending" by design, and "pending" makes panel_self_update refuse — the superadmin's
# web-UI update as well as the bot's. So a channel member sending about one !update a minute held
# every self-update, security fixes included, at "still being verified". Counted here as
# _compute_update_status runs (each one is at least one API request while the panel is behind),
# through the real dispatchers and the real panel_update_status cache.
import panel.services.bots.commands as _ubc  # noqa: E402
_ub_state = {"computes": 0, "self_updates": 0, "status": None}


def _ub_compute():
    _ub_state["computes"] += 1
    return dict(_ub_state["status"])


def _ub_self_update():
    # The real one re-checks with force=True before anything else (its own CI gate), and here it
    # then refuses without restarting: the worst case, since a restart would end the spam itself.
    _ub_state["self_updates"] += 1
    _dcm.so.panel_update_status(force=True)
    return False, "Could not start the updater — check the panel logs."


class _UbInline(object):
    """Runs each submitted command at once, in order — the real worker's contract, synchronously."""

    def submit(self, fn):
        fn()
        return True


class _UbHold(object):
    """Queues each submitted command and runs none until told to."""

    def __init__(self):
        self.held = []

    def submit(self, fn):
        self.held.append(fn)
        return True


_ub_said = []
_ub_saved = (_dcm.so._compute_update_status, _dcm.so.panel_self_update, dict(_dcm.so._update_cache),
             _dcm._dc_reply, _dcm._dc_ack, _dcm._DC_WORKER, _tgm._tg_reply, _tgm._tg_ack,
             _tgm._TG_WORKER, _dcm._set_dc_pending_update, _tgm._set_tg_pending_update)
_ub_gate_saved = getattr(_ubc, "_UPDATE_GATE", None)
try:
    _dcm.so._compute_update_status = _ub_compute
    _dcm.so.panel_self_update = _ub_self_update
    _dcm._dc_reply = _dcm._dc_ack = lambda tok, chan, text: _ub_said.append(("dc", text))
    _tgm._tg_reply = _tgm._tg_ack = lambda tok, chat, text: _ub_said.append(("tg", text))
    _dcm._set_dc_pending_update = _tgm._set_tg_pending_update = lambda *a: None
    _dcm._DC_WORKER = _tgm._TG_WORKER = _UbInline()

    def _ub_reset(status):
        _ub_state.update(computes=0, self_updates=0, status=status)
        _dcm.so._update_cache.update(ts=0.0, data=None)
        _ub_said.clear()
        if _ub_gate_saved is not None:
            _ubc._UPDATE_GATE = _ubc._UpdateGate()      # a fresh allowance, nothing in flight

    # Up to date: ten !update in a row. The first may check; the other nine have a status seconds
    # old and ask nothing. Before the fix: ten checks.
    _ub_reset({"git": True, "update_available": False, "behind": 0, "ci_state": "passing"})
    for _ in range(10):
        _dcm._dc_dispatch(_app, "tok", "42", "!update")
    check("bots: ten !update in a row, panel up to date, cost ONE update check (745379272)",
          _ub_state["computes"] == 1, "checks=%d" % _ub_state["computes"])
    check("bots: ...and every one of them was still answered 'Already up to date' (control)",
          len(_ub_said) == 10 and all("Already up to date" in t for _, t in _ub_said),
          repr(_ub_said[:3]))

    # Behind, with the installer refusing each time (nothing restarts to end the loop): each
    # !update reaches panel_self_update, whose own forced gate is kept. What bounds that is the
    # hourly allowance for chat-triggered updates, shared by both bots. Before: 2 checks each.
    _ub_reset({"git": True, "update_available": True, "behind": 2, "ci_state": "passing",
               "target_sha": "b" * 40})
    for _ in range(20):
        _dcm._dc_dispatch(_app, "tok", "42", "!update")
    _ub_allow = getattr(_ubc, "_BOT_FORCED_CHECKS_PER_HOUR", 0)
    check("bots: twenty !update while behind spend no more checks than the hourly allowance "
          "(745379272)",
          0 < _ub_allow < 20 and _ub_state["computes"] <= _ub_allow,
          "allowance=%r self_updates=%d checks=%d" % (_ub_allow, _ub_state["self_updates"],
                                                      _ub_state["computes"]))
    _ub_refused = [t for _, t in _ub_said if "try again in" in t.lower()]
    check("bots: ...and the ones past it are told when to try again, and that the web page works",
          _ub_refused and len(_ub_refused) == 20 - _ub_state["self_updates"]
          and all("web page" in t for t in _ub_refused), repr(_ub_said[-2:]))
    # The allowance is the PANEL's, not one bot's: GitHub's limit is per IP.
    _ub_said.clear()
    _before = _ub_state["computes"]
    _tgm._tg_dispatch(_app, "tok", "42", "/update")
    check("bots: ...and it is shared — Telegram gets no fresh allowance after Discord spent it",
          _ub_state["computes"] == _before
          and any("try again in" in t.lower() for _, t in _ub_said),
          repr(_ub_said))
    # An hour later the allowance is back.
    if _ub_gate_saved is not None:
        _ubc._UPDATE_GATE._now = lambda _base=_ubc._UPDATE_GATE._now: _base() + 3601
    _ub_said.clear()
    _tgm._tg_dispatch(_app, "tok", "42", "/update")
    check("bots: ...and an hour later a chat may ask again (control)",
          not any("try again in" in t.lower() for _, t in _ub_said), repr(_ub_said))

    # Coalescing: a second !update while the first is still queued or running gets the
    # in-progress reply, not a second slot on the 32-deep queue and a second check.
    _ub_reset({"git": True, "update_available": False, "behind": 0, "ci_state": "passing"})
    _ub_hold = _UbHold()
    _dcm._DC_WORKER = _ub_hold
    _dcm._dc_dispatch(_app, "tok", "42", "!update")
    _dcm._dc_dispatch(_app, "tok", "42", "!update")
    _dcm._dc_dispatch(_app, "tok", "42", "!upgrade")
    check("bots: a duplicate !update while one is queued is not queued again (745379272)",
          len(_ub_hold.held) == 1, "queued=%d" % len(_ub_hold.held))
    check("bots: ...it is told one is already running",
          sum("already running" in t for _, t in _ub_said) == 2, repr(_ub_said))
    _dcm._dc_dispatch(_app, "tok", "42", "!update smoke-cs")
    check("bots: ...while '!update <server>' — a game server's update — is not coalesced with it",
          len(_ub_hold.held) == 2, "queued=%d" % len(_ub_hold.held))
    _ub_hold.held[0]()
    _ub_said.clear()
    _dcm._dc_dispatch(_app, "tok", "42", "!update")
    check("bots: ...and once the first has run, the next !update is accepted (control)",
          len(_ub_hold.held) == 3 and not any("already running" in t for _, t in _ub_said),
          "queued=%d said=%r" % (len(_ub_hold.held), _ub_said))
    # ...and Telegram's twin coalesces the same way, on its own worker.
    _ub_tg_hold = _UbHold()
    _tgm._TG_WORKER = _ub_tg_hold
    _ub_said.clear()
    _tgm._tg_dispatch(_app, "tok", "42", "/update")
    _tgm._tg_dispatch(_app, "tok", "42", "/update@SomeBot")
    check("telegram: a duplicate /update while one is queued is not queued again (745379272)",
          len(_ub_tg_hold.held) == 1 and sum("already running" in t for _, t in _ub_said) == 1,
          "queued=%d said=%r" % (len(_ub_tg_hold.held), _ub_said))
    _tgm._TG_WORKER = _UbInline()
    # A check that raises must not leave the claim behind, or every later !update would be told
    # one is running, for the life of the process.
    _dcm.so._compute_update_status = lambda: (_ for _ in ()).throw(RuntimeError("git broke"))
    _dcm.so._update_cache.update(ts=0.0, data=None)
    try:
        # The real worker catches what a command raises; so does this. Absent only when the check
        # above already failed (the claim was never released), and then the one below fails too.
        if len(_ub_hold.held) > 2:
            _ub_hold.held[2]()
    except RuntimeError:
        pass  # the worker catches what a command raises; so does this
    _ub_said.clear()
    _dcm._dc_dispatch(_app, "tok", "42", "!update")
    check("bots: ...and a check that raised releases it too",
          len(_ub_hold.held) == 4 and not any("already running" in t for _, t in _ub_said),
          "queued=%d said=%r" % (len(_ub_hold.held), _ub_said))
    # Past the allowance, NO check at all. The fallback was panel_update_status(force=False), which
    # computes afresh once the badge's five-minute cache is stale: about ten more checks an hour.
    # Run inline again, and count checks again: the checks above leave the workers holding
    # commands and the status check raising, and a raising check reads as "try again" too, which
    # would pass these against the old code.
    _dcm._DC_WORKER = _tgm._TG_WORKER = _UbInline()
    _dcm.so._compute_update_status = _ub_compute
    def _ub_spent(age, status):
        _ub_reset(status)
        for _ in range(_ub_allow):
            _ubc._UPDATE_GATE.spend()
        _dcm.so._update_cache.update(ts=_lgd_real_time.time() - age,
                                     data={"git": True, "update_available": False})

    _ub_spent(_dcm.so._UPDATE_TTL + 1,
              {"git": True, "update_available": False, "behind": 2, "ci_state": "pending"})
    _dcm._dc_dispatch(_app, "tok", "42", "!update")
    check("bots: past the hour's allowance, a stale status makes !update ask GitHub NOTHING — it "
          "says when to try again (Aikido PR #369)",
          _ub_state["computes"] == 0 and any("try again in" in t.lower() for _, t in _ub_said),
          "checks=%d said=%r" % (_ub_state["computes"], _ub_said[-1:]))
    _ub_spent(_dcm.so._UPDATE_TTL + 1,
              {"git": True, "update_available": False, "behind": 2, "ci_state": "pending"})
    _tgm._tg_dispatch(_app, "tok", "42", "/update")
    check("telegram: ...and /update the same (Aikido PR #369)",
          _ub_state["computes"] == 0 and any("try again in" in t.lower() for _, t in _ub_said),
          "checks=%d said=%r" % (_ub_state["computes"], _ub_said[-1:]))
    _ub_spent(120, {"git": True, "update_available": False, "behind": 0, "ci_state": "passing"})
    _dcm._dc_dispatch(_app, "tok", "42", "!update")
    check("bots: ...while a status within the badge's five minutes still answers, with no check "
          "(control)",
          _ub_state["computes"] == 0 and any("Already up to date" in t for _, t in _ub_said),
          "checks=%d said=%r" % (_ub_state["computes"], _ub_said[-1:]))

finally:
    (_dcm.so._compute_update_status, _dcm.so.panel_self_update, _ub_cache,
     _dcm._dc_reply, _dcm._dc_ack, _dcm._DC_WORKER, _tgm._tg_reply, _tgm._tg_ack,
     _tgm._TG_WORKER, _dcm._set_dc_pending_update, _tgm._set_tg_pending_update) = _ub_saved
    _dcm.so._update_cache.clear()
    _dcm.so._update_cache.update(_ub_cache)
    if _ub_gate_saved is not None:
        _ubc._UPDATE_GATE = _ub_gate_saved

# ── "typing…" while a bot command works (owner, 2026-11-05: /update sat silent 10-30 s; then "as
# soon as it receives a message it should show typing, then after it responds it goes away") ──
_ty_time = _lgd_real_time   # the time module, already imported above (no reimport)
_ty_saved = (_ubc._TYPING_EVERY, _ubc._TYPING_CAP)
try:
    _ubc._TYPING_EVERY, _ubc._TYPING_CAP = 0.1, 5.0
    _ty_pulses = []

    def _ty_send():
        _ty_pulses.append(_ty_time.monotonic())

    _ty_t0 = _ty_time.monotonic()
    _ty_out = _ubc.while_typing(_ty_send, lambda: (_ty_time.sleep(0.05), "answer")[1])
    check("bots typing: 'typing…' starts at once, even for a quick answer (no delay first)",
          _ty_out == "answer" and _ty_pulses and _ty_pulses[0] - _ty_t0 < 0.04,
          repr([round(t - _ty_t0, 3) for t in _ty_pulses]))
    _ty_pulses.clear()
    # 0.42, not a multiple of the 0.1 s pulse: ending ON a pulse is the race checked just below.
    _ty_out = _ubc.while_typing(_ty_send, lambda: (_ty_time.sleep(0.42), "slow")[1])
    _ty_n = len(_ty_pulses)
    _ty_time.sleep(0.3)
    check("bots typing: a slow one pulses 'typing…' while it runs, and returns its answer",
          _ty_out == "slow" and _ty_n >= 4, "pulses=%d" % _ty_n)
    check("bots typing: ...and stops the moment it has answered",
          len(_ty_pulses) == _ty_n, "%d then %d" % (_ty_n, len(_ty_pulses)))
    # ...and a command that ends exactly as a pulse comes due (the wait times out in the same
    # instant as the answer): ten of them, and not one pulse once while_typing has returned.
    _ty_late = 0
    for _ in range(10):
        _ty_pulses.clear()
        _ubc.while_typing(_ty_send, lambda: _ty_time.sleep(0.15))
        _ty_end = _ty_time.monotonic()
        _ty_time.sleep(0.12)
        _ty_late += sum(1 for t in _ty_pulses if t > _ty_end)
    check("bots typing: ...even when it answers in the same instant a pulse comes due",
          _ty_late == 0, "%d pulses after an answer" % _ty_late)
    _ty_pulses.clear()
    _ubc._TYPING_CAP = 0.25
    _ubc.while_typing(_ty_send, lambda: _ty_time.sleep(0.7))
    check("bots typing: a command that hangs stops typing at the cap, not for ever",
          _ty_pulses and _ty_pulses[-1] - _ty_pulses[0] < 0.4, repr(len(_ty_pulses)))
    _ubc._TYPING_CAP = 5.0
    _ty_pulses.clear()

    def _ty_boom():
        _ty_time.sleep(0.2)
        raise RuntimeError("boom")
    try:
        _ubc.while_typing(_ty_send, _ty_boom)
        _ty_raised = False
    except RuntimeError:
        _ty_raised = True
    _ty_n = len(_ty_pulses)
    _ty_time.sleep(0.25)
    check("bots typing: a command that raises still stops typing, and the error reaches the worker",
          _ty_raised and _ty_n >= 1 and len(_ty_pulses) == _ty_n, "pulses=%d" % _ty_n)
    _ty_pulses.clear()
    _ubc.while_typing(lambda: (_ty_send(), 1 / 0), lambda: _ty_time.sleep(0.3))
    check("bots typing: a failing typing call never breaks the command (it keeps pulsing)",
          len(_ty_pulses) >= 2, repr(len(_ty_pulses)))

    # The reply stops it, and waits for a "typing…" request still in flight: one that landed after
    # the answer showed the bot typing for 5-10 s under its own reply.
    _ty_order = []

    def _ty_slow_send():
        _ty_order.append("typing-start")
        _ty_time.sleep(0.15)
        _ty_order.append("typing-done")

    _ty_p = _ubc.start_typing(("p04", "c1"), _ty_slow_send)
    _ty_time.sleep(0.05)                       # its first request is in flight now
    _ubc.stop_typing(("p04", "c1"))
    _ty_order.append("reply")
    _ty_time.sleep(0.3)
    check("bots typing: the reply stops it only once a request in flight has finished, and no "
          "'typing…' is sent after the reply", _ty_order == ["typing-start", "typing-done", "reply"]
          and _ty_p.stopped.is_set(), repr(_ty_order))
    _ty_pulses.clear()
    _ubc._TYPING_EVERY = 5.0
    _ubc.start_typing(("p04", "c2"), _ty_send)
    _ty_time.sleep(0.05)
    _ubc.poke_typing(("p04", "c2"))
    _ty_time.sleep(0.05)
    _ty_poked = len(_ty_pulses)
    _ubc.stop_typing(("p04", "c2"))
    _ubc._TYPING_EVERY = 0.1
    check("bots typing: a note posted mid-command (which clears the chat's indicator) pulses it "
          "again at once, not a whole interval later", _ty_poked == 2, repr(_ty_poked))
    _ty_pulses.clear()
    _ty_old = _ubc.start_typing(("p04", "c3"), _ty_send)
    _ubc.stop_typing(("p04", "c3"))            # another command in that chat answered first
    _ty_time.sleep(0.05)
    _ty_n = len(_ty_pulses)
    _ubc.while_typing(_ty_send, lambda: _ty_time.sleep(0.25), key=("p04", "c3"), started=_ty_old)
    check("bots typing: a queued command whose 'typing…' another reply stopped gets it back while "
          "it runs", len(_ty_pulses) - _ty_n >= 2, "%d then %d" % (_ty_n, len(_ty_pulses)))
    check("bots typing: nothing is left registered once the commands are done",
          not [k for k in _ubc._typing if k[0] == "p04"], repr(list(_ubc._typing)))

    # The routers: "typing…" from the moment a command ARRIVES, in the chat that sent it — before the
    # worker runs it — and the reply clears it.
    _ty_seen = []
    _ty_rt = (_tgm.notifications.telegram_typing, _dcm.notifications.discord_bot_typing,
              _tgm._handle_telegram_command, _dcm._handle_discord_command,
              _tgm._TG_WORKER, _dcm._DC_WORKER, _tgm.notifications.send_telegram,
              _dcm.notifications.discord_bot_send)

    class _TyHeld:
        """A worker that holds the job until told to run it: the command waiting in the queue."""

        def __init__(self):
            self.jobs = []

        def submit(self, fn):
            self.jobs.append(fn)
            return True

    try:
        _tgm.notifications.telegram_typing = lambda tok, chat: _ty_seen.append(("tg", tok, chat))
        _dcm.notifications.discord_bot_typing = lambda tok, ch: _ty_seen.append(("dc", tok, ch))
        _tgm.notifications.send_telegram = lambda tok, chat, text: _ty_seen.append(("tg-msg", chat))
        _dcm.notifications.discord_bot_send = lambda tok, ch, text: _ty_seen.append(("dc-msg", ch))
        # Each answers, then goes on a moment (an audit write, a second line): the reply itself has
        # to clear "typing…", not the end of the command.
        _tgm._handle_telegram_command = lambda app, tok, chat, *a, **k: (
            _ty_time.sleep(0.15), _tgm._tg_reply(tok, chat, "done"), _ty_time.sleep(0.25))
        _dcm._handle_discord_command = lambda app, tok, ch, *a, **k: (
            _ty_time.sleep(0.15), _dcm._dc_reply(tok, ch, "done"), _ty_time.sleep(0.25))
        _tgm._TG_WORKER = _dcm._DC_WORKER = _ty_held = _TyHeld()
        _tgm._tg_dispatch(_app, "tok", "42", "/status")
        _dcm._dc_dispatch(_app, "dtok", "77", "!status")
        _ty_time.sleep(0.05)
        _ty_queued = list(_ty_seen)
        for _job in _ty_held.jobs:
            _job()
        _ty_time.sleep(0.25)
        check("telegram typing: shown the moment a command arrives, before the worker reaches it",
              ("tg", "tok", "42") in _ty_queued, repr(_ty_queued))
        check("discord typing: ...and on Discord, in its channel", ("dc", "dtok", "77") in _ty_queued,
              repr(_ty_queued))
        _ty_after = [e for e in _ty_seen[_ty_seen.index(("tg-msg", "42")) + 1:] if e[0] == "tg"]
        _ty_dafter = [e for e in _ty_seen[_ty_seen.index(("dc-msg", "77")) + 1:] if e[0] == "dc"]
        check("bots typing: no 'typing…' is sent in a chat once its answer has gone out",
              _ty_after == [] and _ty_dafter == [], repr(_ty_seen))
    finally:
        (_tgm.notifications.telegram_typing, _dcm.notifications.discord_bot_typing,
         _tgm._handle_telegram_command, _dcm._handle_discord_command,
         _tgm._TG_WORKER, _dcm._DC_WORKER, _tgm.notifications.send_telegram,
         _dcm.notifications.discord_bot_send) = _ty_rt
finally:
    _ubc._TYPING_EVERY, _ubc._TYPING_CAP = _ty_saved
_ty_time.sleep(0.15)   # let the last pulse thread see its stop, so no thread outlives this part

# An ack is a post, and a post clears the chat's indicator: each bot's ack must re-show it, for
# that chat. The helper's own poke is held above; this holds the two callers that must use it.
_ty_pokes = []
_ty_ack_saved = (_tgm.poke_typing, _dcm.poke_typing, _tgm.notifications.send_telegram,
                 _dcm.notifications.discord_bot_send)
try:
    _tgm.poke_typing = _dcm.poke_typing = _ty_pokes.append
    _tgm.notifications.send_telegram = lambda *a, **k: _ty_pokes.append("tg-sent")
    _dcm.notifications.discord_bot_send = lambda *a, **k: _ty_pokes.append("dc-sent")
    _tgm._tg_ack("tok", 42, "working")
    _dcm._dc_ack("dtok", 77, "working")
finally:
    (_tgm.poke_typing, _dcm.poke_typing, _tgm.notifications.send_telegram,
     _dcm.notifications.discord_bot_send) = _ty_ack_saved
check("bots typing: an ack re-shows 'typing…' in its own chat, after the ack is posted",
      _ty_pokes == ["tg-sent", ("telegram", "42"), "dc-sent", ("discord", "77")], repr(_ty_pokes))

# The requests themselves: fixed hosts, the right method, and nothing sent for a bad token or id.
import panel.services.notifications as _tyn  # noqa: E402
_ty_posts = []
_ty_post_saved = _tyn._post
try:
    _tyn._post = lambda url, data, headers, **k: (_ty_posts.append((url, data, headers)), (True, "sent"))[1]
    _ty_tok = "123456789:" + "A" * 35
    check("telegram typing: sendChatAction on api.telegram.org, action=typing, for that chat",
          _tyn.telegram_typing(_ty_tok, "42") is True and _ty_posts
          and _ty_posts[-1][0] == "https://api.telegram.org/bot%s/sendChatAction" % _ty_tok
          and b"action=typing" in _ty_posts[-1][1] and b"chat_id=42" in _ty_posts[-1][1],
          repr(_ty_posts[-1:]))
    _ty_posts.clear()
    check("telegram typing: a malformed token or no chat sends nothing",
          _tyn.telegram_typing("nope", "42") is False and _tyn.telegram_typing(_ty_tok, "") is False
          and _ty_posts == [], repr(_ty_posts))
    _ty_dtok = "M" * 24 + "." + "G" * 6 + "." + "x" * 27
    _ty_dok = _tyn._valid_discord_bot_token(_ty_dtok)
    _tyn.discord_bot_typing(_ty_dtok, "112233445566778899")
    check("discord typing: POST /channels/<id>/typing on discord.com, the bot token in the header",
          _ty_dok and _ty_posts
          and _ty_posts[-1][0] == "https://discord.com/api/v10/channels/112233445566778899/typing"
          and _ty_posts[-1][2].get("Authorization") == "Bot %s" % _ty_dtok, repr(_ty_posts[-1:]))
    _ty_posts.clear()
    check("discord typing: a channel id that is not a snowflake sends nothing",
          _tyn.discord_bot_typing(_ty_dtok, "../evil") is False and _ty_posts == [], repr(_ty_posts))
finally:
    _tyn._post = _ty_post_saved

# ── Discord command bot (Gateway): parsing, SSRF-safe reply path, and the message pump ──
from panel.services.bots.discord import _parse_dc_command  # noqa: E402

# Command parsing accepts either '!' (types cleanly — Discord reserves '/') or '/'; mention + args stripped.
check("discord: !status parses to 'status'", _parse_dc_command("!status") == "status")
check("discord: a '/' prefix also parses", _parse_dc_command("/restart foo") == "restart")
check("discord: a bot-mention + args is stripped + lowercased", _parse_dc_command("!Restart@bot Now") == "restart")
check("discord: a non-command / bare prefix is empty",
      _parse_dc_command("hello") == "" and _parse_dc_command("! ") == "" and _parse_dc_command("") == "")

# The bot reply URL is rebuilt onto the CONSTANT discord.com host with a digits-only channel id, and the
# same _ALLOWED_PREFIXES barrier that guards the webhook sender now also covers the /channels/ API.
check("discord: bot message URL is built on the constant host from a snowflake channel id",
      N._discord_bot_message_url("112233445566778899")
      == "https://discord.com/api/v10/channels/112233445566778899/messages")
check("discord: SSRF - a non-numeric / traversal channel id is rejected",
      N._discord_bot_message_url("../evil") is None and N._discord_bot_message_url("") is None)
check("discord: SSRF - the bot channels URL sits on an allow-listed prefix",
      "https://discord.com/api/v10/channels/1/messages".startswith(N._ALLOWED_PREFIXES))
check("discord: SSRF - a discord.com look-alike host is not allow-listed",
      not "https://discord.com.evil.example/api/x".startswith(N._ALLOWED_PREFIXES))

# The bot token only ever rides in an Authorization header — the charset forbids whitespace/newlines so
# it can't inject one, and it's loose on the internal '.'-separated shape so future formats still pass.
# A dotted, real-shaped fixture that is deliberately NOT a valid Discord token layout (lowercase, wrong
# segment lengths) so GitHub push-protection doesn't flag it — it only needs to exercise the charset.
check("discord: a plausible bot token validates",
      N._valid_discord_bot_token("panel.fixture.not_a_real_token_" + "a" * 30))
check("discord: a bot token with a space is rejected", not N._valid_discord_bot_token("has a space " + "x" * 40))
check("discord: a bot token with a newline (header injection) is rejected",
      not N._valid_discord_bot_token("tok\nX-Evil: 1 " + "x" * 40))

# discord_bot_send validates BEFORE any network call, and posts to the constant host with a Bot header.
_dc_posts = []
_orig_post2 = N._post
try:
    N._post = lambda url, data, headers, **k: (_dc_posts.append((url, headers)), (True, "sent"))[1]
    _ok_send, _ = N.discord_bot_send("A" * 50, "112233445566778899", "hi")
    check("discord: a bot reply posts to the constant discord.com channels API",
          _ok_send and _dc_posts[-1][0] == "https://discord.com/api/v10/channels/112233445566778899/messages")
    check("discord: a bot reply carries an 'Authorization: Bot' header",
          _dc_posts[-1][1].get("Authorization", "").startswith("Bot "))
    check("discord: bot send rejects a malformed channel id without a network call",
          N.discord_bot_send("A" * 50, "../evil", "hi")[0] is False)
    check("discord: bot send rejects a malformed token without a network call",
          N.discord_bot_send("bad token", "112233445566778899", "hi")[0] is False)
finally:
    N._post = _orig_post2


# The Gateway pump: HELLO -> IDENTIFY (with the message-content intent) -> deliver MESSAGE_CREATE to the
# handler -> return on EOF. A fake socket stands in for the WebSocket so no network is touched.
class _FakeWS:
    def __init__(self, frames):
        self._frames = list(frames)
        self.sent = []
        self.timeout = 40.0        # what create_connection(timeout=40) leaves on the real socket
    def recv(self):
        return self._frames.pop(0) if self._frames else ""   # "" == EOF -> the loop breaks
    def send(self, s):
        self.sent.append(s)
    def settimeout(self, t):
        self.timeout = t
    def close(self):
        pass


# Each session below starts a heartbeat thread that sleeps out the 600 s interval before it sees
# that its session ended, so all three outlived the run (part15's thread gate names them). Their
# sleep is made wakeable, unchanged while a session runs, and woken once the three have ended.
import time as _dc_time  # noqa: E402
_dc_wake = _cwt.Event()


class _DcTime(object):
    """notifications' `time`, with a sleep the end of this block can cut short."""

    def __getattr__(self, name):
        return getattr(_dc_time, name)

    @staticmethod
    def sleep(secs):
        _dc_wake.wait(secs)


_dc_time_saved = N.time
N.time = _DcTime()
_dc_seen = []
_fake_ws = _FakeWS([
    '{"op":10,"d":{"heartbeat_interval":600000}}',
    '{"op":0,"s":1,"t":"MESSAGE_CREATE","d":{"channel_id":"999","author":{"bot":false},"content":"!status"}}',
])
N.discord_gateway_run("A" * 50, lambda ch, is_bot, content, author=None: _dc_seen.append((ch, is_bot, content)),
                      _connect=lambda: _fake_ws)
check("discord: the gateway IDENTIFYs with the message-content intent",
      any('"op": 2' in s and str(N._DISCORD_INTENTS) in s for s in _fake_ws.sent))
check("discord: a MESSAGE_CREATE is delivered to the handler with (channel, is_bot, content)",
      _dc_seen == [("999", False, "!status")])
check("discord: the message-content intent bit (1<<15) is set", N._DISCORD_INTENTS & (1 << 15))


# A QUIET session must outlive its own heartbeat. create_connection(timeout=40) is also the timeout of
# every later recv(), and an idle guild sends nothing but heartbeat ACKs — the first a full
# heartbeat_interval (~41s) after IDENTIFY. recv() raised first, the session "ended", and the bot
# re-IDENTIFYed every ~56s: ~1500 a day against Discord's limit of 1000, which resets the token.
# This fake behaves like websocket-client: a gap longer than the socket's timeout raises.
class _QuietWS(_FakeWS):
    def __init__(self, frames, gap):
        _FakeWS.__init__(self, frames)
        self._gap = gap
    def recv(self):
        if len(self._frames) == 1 and self.timeout is not None and self.timeout < self._gap:
            raise TimeoutError("Connection timed out")      # WebSocketTimeoutException's shape
        return _FakeWS.recv(self)


_dcq_seen = []
_dcq_ws = _QuietWS(['{"op":10,"d":{"heartbeat_interval":600000}}',
                    ('{"op":0,"s":1,"t":"MESSAGE_CREATE","d":{"channel_id":"7","author":{"bot":false},'
                     '"content":"!status"}}')], gap=600 + 5)     # the first ACK: one interval later
N.discord_gateway_run("A" * 50, lambda ch, is_bot, content, author=None: _dcq_seen.append(content),
                      _connect=lambda: _dcq_ws)
check("discord: a quiet session is not torn down before its first heartbeat ACK can arrive",
      _dcq_seen == ["!status"] and (_dcq_ws.timeout or 0) > 600,
      "recv timeout %r for a 600s heartbeat interval; delivered %r" % (_dcq_ws.timeout, _dcq_seen))
_dcq_seen2 = []
_dcq_ws2 = _QuietWS(['{"op":10,"d":{"heartbeat_interval":600000}}', '{"op":0}'], gap=10 ** 6)
N.discord_gateway_run("A" * 50, lambda ch, is_bot, content, author=None: _dcq_seen2.append(content),
                      _connect=lambda: _dcq_ws2)
check("discord: ...while a recv that really times out still ends the session (control)",
      _dcq_seen2 == [] and _dcq_ws2._frames == ['{"op":0}'], repr(_dcq_ws2._frames))

def _dc_heartbeats():
    return [t for t in _cwt.enumerate()
            if "discord_gateway_run" in getattr(getattr(t, "_target", None), "__qualname__", "")]


# Counted BEFORE the wake, while they still sleep: if the heartbeat's target stopped naming
# discord_gateway_run, the filter below would match nothing and the cleanup check pass on no
# threads at all. Three sessions ran above, so three heartbeats are asleep here.
_dc_hb_asleep = len(_dc_heartbeats())
check("discord: (setup) the heartbeat threads are found by the filter the cleanup uses",
      _dc_hb_asleep >= 3, "found %d" % _dc_hb_asleep)
_dc_wake.set()
_dc_hb_left = []
for _dc_th in _dc_heartbeats():
    try:
        _dc_th.join(5)
    except _EvTimeout04:   # eventlet's join RAISES its Timeout (not an Exception); reported below
        pass
    if _dc_th.is_alive():
        _dc_hb_left.append(_dc_th.name)
N.time = _dc_time_saved
check("discord: the test sessions' heartbeat threads end with this block, not with the run",
      not _dc_hb_left, repr(_dc_hb_left))

# player_slots parses gamedig's compact JSON into (count, max, name); a name with spaces/quotes
# round-trips and junk output is rejected. run_command is stubbed so no SSH/gamedig is needed.
_orig_rc = _sm_core.run_command
try:
    _sm_core.run_command = lambda *a, **k: ('{"c":7,"m":24,"n":"[EU] Bob\'s \\"Fun\\" Server","ok":true}', "", 0)
    check("player_slots: parses count/max/name from gamedig JSON",
          _sm_cron.player_slots(object(), "u", game_type="csgo", port=27015, query_type="csgo")
          == (7, 24, "[EU] Bob's \"Fun\" Server"))
    _sm_core.run_command = lambda *a, **k: ('{"c":0,"m":null,"n":"","ok":true}', "", 0)
    check("player_slots: null max + empty name -> (0, None, None)",
          _sm_cron.player_slots(object(), "u", game_type="csgo", port=27015, query_type="csgo") == (0, None, None))
    # A count or max that is not a JSON integer is unknown too — never a string or float that a
    # caller would compare with a number.
    _sm_core.run_command = lambda *a, **k: ('{"c":"7","m":24.5,"n":"S","ok":true}', "", 0)
    check("player_slots: a non-integer count/max is None, not passed through",
          _sm_cron.player_slots(object(), "u", game_type="csgo", port=27015, query_type="csgo") == (None, None, "S"),
          repr(_sm_cron.player_slots(object(), "u", game_type="csgo", port=27015, query_type="csgo")))
    # A gamedig FAILURE ({"error":...} -> ok=false) is 'unknown', NOT 0 players, so the caller can
    # fall back to the console instead of showing a bogus 0.
    _sm_core.run_command = lambda *a, **k: ('{"c":0,"m":null,"n":"","ok":false}', "", 0)
    check("player_slots: a failed query (ok=false) -> (None, None, None), not a fake 0",
          _sm_cron.player_slots(object(), "u", game_type="csgo", port=27015, query_type="csgo") == (None, None, None))
    _sm_core.run_command = lambda *a, **k: ("not json", "", 0)
    check("player_slots: junk output -> (None, None, None)",
          _sm_cron.player_slots(object(), "u", game_type="csgo", port=27015, query_type="csgo") == (None, None, None))
finally:
    _sm_core.run_command = _orig_rc

# Global ban: console_steamid_ban builds the right native ban/unban command from a VALIDATED SteamID,
# and refuses junk before anything reaches the console (send_console_command is stubbed to record it).
_gb_cmds = []
_orig_scc = _sm_core.send_console_command
try:
    _sm_core.send_console_command = lambda server, user, command, timeout=20, selfname=None: (_gb_cmds.append(command), ("", "", 0))[1]
    _ok, _reason = _sm_game.console_steamid_ban(object(), "u", "csgoserver", "STEAM_0:1:5")
    check("global-ban: ban builds 'banid 0 <id> kick; writeid'",
          _ok and _gb_cmds[-1] == "banid 0 STEAM_0:1:5 kick; writeid")
    _sm_game.console_steamid_ban(object(), "u", "csgoserver", "[U:1:11]", unban=True)
    check("global-ban: unban builds 'removeid <id>; writeid'", _gb_cmds[-1] == "removeid [U:1:11]; writeid")
    check("global-ban: an invalid SteamID is rejected before the console",
          _sm_game.console_steamid_ban(object(), "u", "s", "garbage; rm -rf") == (False, "invalid"))
finally:
    _sm_core.send_console_command = _orig_scc

# The REMOTE ignoreip drop-in (pushed to remotes over SSH) is built from the same validated entries.
_dropin = _sm_hosts._f2b_dropin_ignoreip_body(["9.9.9.9", "10.0.0.0/8", "bad; rm -rf /"])
check("remote-f2b: drop-in is a [DEFAULT] ignoreip block including localhost",
      "[DEFAULT]" in _dropin and "ignoreip = " in _dropin and "127.0.0.1/8" in _dropin)
check("remote-f2b: drop-in keeps the valid IP + CIDR entries", "9.9.9.9" in _dropin and "10.0.0.0/8" in _dropin)
check("remote-f2b: drop-in drops non-IP tokens (no shell metachars in the file)",
      not any(bad in _dropin for bad in (";", "$", "rm", "bad")))

# ── The maintenance probe that keeps a scheduled LinuxGSM update from reading as a crash. The
# monitor tests stub this function out wholesale, so the shell command it builds — the one place a
# real bug can hide — is only ever asserted here.
# Patch the module the function actually RESOLVES run_command from. _lgsm_maintenance_running
# used to live in app.py, so patching app.run_command intercepted it; it lives in monitoring now
# and looks the name up in monitoring's namespace, so patching app's would silently no-op and the
# stub would never be called. (That is exactly how this test failed during the move.)
from panel.services import monitoring as _mapp
from panel.services.monitoring import _lgsm_maintenance_running as _lmr

_sent = []


def _fake_run(remote, cmd, timeout=None):
    _sent.append(cmd)
    return ("BUSY\n", "", 0)


_GS = lambda **kw: NS(**dict(dict(short_name="gmodserver", game_type="gmod", name="Gmod",
                                  lgsm_name="gmodserver"), **kw))
_orig_rc = _mapp.run_command
try:
    _mapp.run_command = _fake_run
    check("maintenance probe: a running force-update reads as busy", _lmr(object(), _GS()) is True)
    _cmd = _sent[-1]
    check("maintenance probe: pgrep is scoped to that server's OWN unix user",
          "pgrep -u gmodserver " in _cmd or "pgrep -u 'gmodserver' " in _cmd, _cmd)
    check("maintenance probe: it matches the lgsm script name followed by a maintenance command",
          "gmodserver (update|u|force-update|fu|" in _cmd, _cmd)
    check("maintenance probe: monitor is NOT a maintenance command (it would mute every alert)",
          "|monitor" not in _cmd and "(monitor" not in _cmd, _cmd)
    check("maintenance probe: update-lgsm is NOT one either — it never stops the server",
          "update-lgsm" not in _cmd, _cmd)

    _mapp.run_command = lambda remote, cmd, timeout=None: ("IDLE\n", "", 0)
    check("maintenance probe: nothing running reads as idle", _lmr(object(), _GS()) is False)

    # The command text itself contains the word BUSY, so a substring test would latch on forever.
    _mapp.run_command = lambda remote, cmd, timeout=None: ("echo BUSYIDLE\nIDLE\n", "", 0)
    check("maintenance probe: an echoed command line is not mistaken for a busy answer",
          _lmr(object(), _GS()) is False)

    def _boom(remote, cmd, timeout=None):
        raise OSError("host unreachable")

    _mapp.run_command = _boom
    check("maintenance probe: a probe that cannot answer must NOT hide a real outage",
          _lmr(object(), _GS()) is False)

    _mapp.run_command = _fake_run
    check("maintenance probe: no unix user -> no probe at all",
          _lmr(object(), _GS(short_name="")) is False)
    check("maintenance probe: no game type -> no probe (a bare 'server' pattern would over-match)",
          _lmr(object(), _GS(game_type="", lgsm_name="server")) is False)
    _sent.clear()
    _lmr(object(), _GS(short_name="", game_type=""))
    check("maintenance probe: the guards short-circuit before any SSH round trip", not _sent)

    # short_name/game_type are pinned to [A-Za-z0-9._-]; "." is the one ERE metacharacter that fits.
    _sent.clear()
    _lmr(object(), _GS(game_type="cs.source", lgsm_name="cs.sourceserver"))
    check("maintenance probe: a dot in the name is matched literally, not as 'any character'",
          "cs[.]sourceserver" in _sent[-1], _sent[-1])
finally:
    _mapp.run_command = _orig_rc

# ── API tokens: only a HASH is ever stored ────────────────────────────────────────────────────
# Bearer tokens authenticate scripts as their owner and inherit that user's full RBAC, and app.py
# exempts Bearer requests from CSRF — yet nothing exercised any of it. These are the pure half; the
# lookup half (a disabled owner, a replayed hash) is asserted against the real DB in smoke_test.
import hashlib as _hl
from panel.db.models import User as _U, RemoteServer as _RS

_tu = _U(username="tok", password_hash="x")  # nosec B106 - an unsaved model; no password is ever checked against it
_plain = _tu.generate_api_token()
check("api token: the minted token is handed back in plaintext, once",
      isinstance(_plain, str) and _plain.startswith("lgsm_") and len(_plain) >= 32, _plain[:12])
check("api token: the plaintext is NOT what gets stored", _tu.api_token != _plain)
check("api token: what IS stored is its sha256 — a leaked DB yields no usable token",
      _tu.api_token == _hl.sha256(_plain.encode()).hexdigest())
_plain2 = _tu.generate_api_token()
check("api token: minting again replaces the old one", _plain2 != _plain and
      _tu.api_token == _hl.sha256(_plain2.encode()).hexdigest())
check("api token: has_api_token reports the stored state", _tu.has_api_token is True)
_tu.revoke_api_token()
check("api token: revoking clears it", _tu.api_token is None and _tu.has_api_token is False)

# ── Pinned SSH host key: the fingerprint an operator eyeballs before trusting a host ───────────
import base64 as _b64
_blob = b"\x00\x00\x00\x07ssh-rsa" + bytes(range(256)) * 2
_key = "ssh-rsa " + _b64.b64encode(_blob).decode()
_want = "ssh-rsa SHA256:" + _b64.b64encode(_hl.sha256(_blob).digest()).decode().rstrip("=")
eq("host key: the fingerprint is sha256 of the DECODED key, in OpenSSH form",
   _RS(host_key=_key).host_key_fingerprint, _want)
check("host key: it is the base64 digest, not hex, and unpadded",
      ":" in _want and "=" not in _want.split(":")[1] and len(_want.split(":")[1]) == 43, _want)
eq("host key: nothing pinned yet reads as empty, not as an error",
   _RS(host_key="").host_key_fingerprint, "")
for _bad in ("not base64 !!!", "ssh-rsa", "ssh-rsa ***", "\x00\xff"):
    eq("host key: malformed pin %r degrades to empty rather than raising" % _bad[:14],
       _RS(host_key=_bad).host_key_fingerprint, "")

# ── File manager: the protected-path guard on `rm -rf` ────────────────────────────────────────
# delete_path deletes the RESOLVED absolute path, so the guard has to judge the resolved path too.
# It used to read the raw string: "./lgsm" and "x/../serverfiles" looked like ordinary sub-paths
# while resolving onto the LinuxGSM control tree and the entire game install.
_SELF = "csgoserver"
for _p in ("lgsm", "lgsm/data", "/lgsm", "lgsm/", "serverfiles", "linuxgsm.sh", _SELF,
           ".ssh", ".bashrc", "", "/", ".", "..", "../..", "a/../.."):
    check("file guard: %r is protected from deletion" % _p,
          _sm_files._is_protected_path(_p, _SELF) is True)
# The bypasses. Each of these resolves onto something whose loss is unrecoverable.
for _p, _what in (("./lgsm", "the LinuxGSM control tree"),
                  (".//lgsm", "the LinuxGSM control tree"),
                  ("./serverfiles", "the game install"),
                  ("x/../serverfiles", "the game install"),
                  ("a/b/../../.ssh", "the host's SSH keys"),
                  ("./linuxgsm.sh", "the LinuxGSM launcher"),
                  ("./%s" % _SELF, "the server's own script"),
                  ("x/../../%s/lgsm" % _SELF, "the LinuxGSM control tree"),
                  ("../%s/serverfiles" % _SELF, "the game install"),
                  ("/../%s/.ssh" % _SELF, "the host's SSH keys")):
    check("file guard: %r cannot sneak past and take %s" % (_p, _what),
          _sm_files._is_protected_path(_p, _SELF) is True)


# ── a mount state that could not be READ must not be written back as "nothing mounted" ──────────
# gmod_current_mounts returned [] for a failed read as well as for "no mounts", and the uninstall
# path computes `remaining = [g for g in gmod_current_mounts(...) if g not in games]` and writes
# THAT back. So a blip turned "remove CS:S" into an empty mount.cfg that dropped every other mount
# the server had, and reported "Unmounted all content". Measured on the test host: a server
# mounting cstrike AND hl2mp, asked to remove only hl2mp with the read failing, ended with an empty
# mountcfg and lost cstrike.
_gm_orig = _sm_core.run_privileged
try:
    _gm = {"resp": ("", "", 0)}
    _sm_core.run_privileged = lambda s, v, a=(), **k: _gm["resp"]

    _REAL = ('"mountcfg"\n{\n\t"cstrike"\t"/home/gmodcontent/serverfiles/cstrike"\n'
             '\t"hl2mp"\t"/home/gmodcontent/serverfiles/hl2mp"\n}\n')
    _gm["resp"] = (_REAL, "", 0)
    eq("gmod mounts: a real mount.cfg parses to its games",
       _sm_gmod.gmod_current_mounts(NS(), "gmodserver"), ["cstrike", "hl2mp"])

    # An empty-but-READ mount.cfg is genuinely "nothing mounted".
    _gm["resp"] = ('"mountcfg"\n{\n}\n', "", 0)
    eq("gmod mounts: an empty mount.cfg is [] — really nothing mounted",
       _sm_gmod.gmod_current_mounts(NS(), "gmodserver"), [])
    # So is an absent file: the helper exits 0 and prints nothing.
    _gm["resp"] = ("", "", 0)
    eq("gmod mounts: an absent mount.cfg is [] too", _sm_gmod.gmod_current_mounts(NS(), "gmodserver"), [])

    # THE BUG: a failed read must be UNKNOWN, not "nothing mounted".
    for _desc, _r in (("a timed-out read", ("", "SSH command timed out", -1)),
                      ("a helper failure", ("", "some error", 1))):
        _gm["resp"] = _r
        check("gmod mounts: %s is unknown (None), not []" % _desc,
              _sm_gmod.gmod_current_mounts(NS(), "gmodserver") is None,
              repr(_sm_gmod.gmod_current_mounts(NS(), "gmodserver")))

    # And the consequence the None exists to prevent: `remaining` must never be computed from it.
    _src = open(os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                             "panel", "routes", "server_files.py"), encoding="utf-8").read()
    check("gmod mounts: the uninstall path skips the rewrite when mounts are unreadable",
          "_cur is None" in _src and "leaving " in _src, "guard missing in server_files.py")
    check("gmod mounts: ...and no longer computes `remaining` straight from the call",
          "remaining = [g for g in gmod_current_mounts(" not in _src)
finally:
    _sm_core.run_privileged = _gm_orig


# ── db_maintenance must find the database WITHOUT importing the panel package ───────────────────
# install.sh installs a root-owned copy of db_maintenance.py at /usr/local/lib/linuxgsm-panel/ and
# runs it with the SYSTEM python — deliberately, so root never executes the panel user's own
# interpreter or code — and writes panel.conf beside it recording db_path. Its comment says as much:
# "panel.conf records the one path it needs".
#
# _paths() imported panel.core.config instead, which is exactly what cannot work there. Every root
# run raised ModuleNotFoundError; install.sh logged "Database maintenance reported a non-fatal issue
# (rc=1) — continuing" and carried on. So on the primary (root / system-service) install the
# pre-update database step never ran: no integrity check, no refreshed rolling backup, and the rc=2
# branch that ABORTS an update to protect a database it could not repair could never fire, because
# the script died with rc=1 before checking anything. Seen on a real host mid-update:
#
#     File ".../db_maintenance.py", line 31, in _paths
#       from panel.core.config import DB_PATH
#   ModuleNotFoundError: No module named 'panel'
_pc_tmp = _lgd_tempfile                  # the tempfile module, imported once above

_pc_dir = _pc_tmp.mkdtemp(prefix="dbm-conf-")
_pc_orig_file = _dbm.__file__
try:
    # Pretend this module lives beside a panel.conf, as the root-owned copy does.
    _dbm.__file__ = os.path.join(_pc_dir, "db_maintenance.py")
    with open(os.path.join(_pc_dir, "panel.conf"), "w", encoding="utf-8") as _fh:
        _fh.write("db_path=/srv/panel/data/panel.db\ndata_dir=/srv/panel/data\npanel_dir=/srv/panel\n")
    eq("db_maintenance: panel.conf supplies the db path without importing panel",
       _dbm._paths(), ("/srv/panel/data/panel.db", "/srv/panel/data/panel.db.backup"))

    # A conf listing other keys first must still find db_path.
    with open(os.path.join(_pc_dir, "panel.conf"), "w", encoding="utf-8") as _fh:
        _fh.write("panel_dir=/srv/p\ndata_dir=/srv/p/data\ndb_path=/srv/p/data/panel.db\n")
    eq("db_maintenance: ...whatever order the keys are in",
       _dbm._paths()[0], "/srv/p/data/panel.db")

    # A conf with no db_path is not a usable answer — fall through to the import.
    with open(os.path.join(_pc_dir, "panel.conf"), "w", encoding="utf-8") as _fh:
        _fh.write("panel_dir=/srv/p\n")
    check("db_maintenance: a conf without db_path falls back to the panel import",
          _dbm._paths()[0].endswith("panel.db"), repr(_dbm._paths()))

    # No panel.conf at all: the in-checkout copy, where the import is the right answer.
    os.remove(os.path.join(_pc_dir, "panel.conf"))
    check("db_maintenance: with no panel.conf the checkout copy still works",
          _dbm._paths()[0].endswith("panel.db"), repr(_dbm._paths()))
    check("db_maintenance: ...and the rolling backup is always db_path + .backup",
          _dbm._paths()[1] == _dbm._paths()[0] + ".backup")
finally:
    _dbm.__file__ = _pc_orig_file
    _pc_sh = _sh                         # the shutil module, imported once above
    _pc_sh.rmtree(_pc_dir, ignore_errors=True)

# ── GMod content probes: "could not read" is not "not installed" ──────────────────────────────
# content_present used to be `return rc == 0`, so a probe that never ran came back as the positive
# claim "this game's content is NOT on the host". On the non-raising transports (tailscale, local)
# that is what every blip looks like — ("", "…timed out", -1), no exception; only paramiko raises —
# and all three callers acted on it: uninstall credited a removal it had not confirmed (the operator
# is told gigabytes were freed that are still on disk), ensure_content_update_cron read the empty
# sweep as an empty host and DELETED the weekly content-update cron, and install re-ran a multi-hour
# SteamCMD download over content already there. The probe has three answers now.
_gc_orig_rp, _gc_orig_rc = _sm_core.run_privileged, _sm_core.run_command
_gc_orig_wcc = _sm_core.write_content_cron
# A crontab holding an `update` line makes ensure_content_update_cron return early, so the uninstall
# and install blocks below see only the verbs they are about.
_GC_OWN_CRON = ("30 2 * * 0 /home/gmodcontent/cssserver update", "", 0)
_GC_TIMEOUT = ("", "SSH command timed out", -1)
_gc_state = {"present": ("", "", 1), "script": ("", "", 0), "crontab": _GC_OWN_CRON}
_gc_calls = []


def _gc_priv(server, verb, args=(), **kw):
    _gc_calls.append((verb, list(args)))
    if verb == "content-game-present":
        # A list in "present_seq" answers the probe once per entry, in order — the install path
        # probes the SAME game twice (before the download and after it) and the two answers are
        # different facts. A single fixed answer cannot express "absent, then installed".
        if _gc_state.get("present_seq"):
            return _gc_state["present_seq"].pop(0)
        return _gc_state["present"]
    if verb == "content-script-present":
        return _gc_state["script"]
    if verb == "crontab-list":
        return _gc_state["crontab"]
    return ("", "", 0)


try:
    _sm_core.run_privileged = _gc_priv
    _sm_core.run_command = lambda s, c, **k: (_gc_calls.append(("run_command", c)), ("", "", 0))[1]
    _sm_core.write_content_cron = lambda s, u, b, **k: (_gc_calls.append(("write-cron", [u])),
                                                        ("", "", 0))[1]

    # ── the probe itself ─────────────────────────────────────────────────────────────────────
    _gc_state["present"] = _GC_TIMEOUT
    check("gmod content probe: a probe that could not run is 'unknown', never 'not installed'",
          _sm_gmod.content_present(object(), "gmodcontent", "cstrike") is None)
    _gc_state["present"] = ("", "", 1)
    check("gmod content probe: rc 1 is still a real reading — the content is absent (positive control)",
          _sm_gmod.content_present(object(), "gmodcontent", "cstrike") is False)
    _gc_state["present"] = ("", "", 0)
    check("gmod content probe: rc 0 is still a real reading — the content is there (positive control)",
          _sm_gmod.content_present(object(), "gmodcontent", "cstrike") is True)

    # ── uninstall: only a CONFIRMED absence is reported as freed disk ─────────────────────────
    _gc_state["present"], _gc_calls[:] = _GC_TIMEOUT, []
    _uok, _urem, _umsg = _sm_gmod.uninstall_gmod_content(object(), "gmodcontent", ["cstrike"])
    check("gmod content uninstall: a removal it could not confirm is not reported as removed",
          _urem == [] and "unverified" in _umsg, "%r %r" % (_urem, _umsg))
    check("gmod content uninstall: ...and it still asked the host to remove it",
          ("content-game-remove", ["gmodcontent", "cstrike", "cssserver"]) in _gc_calls,
          str(_gc_calls))
    _gc_state["present"], _gc_calls[:] = ("", "", 1), []
    _uok, _urem, _umsg = _sm_gmod.uninstall_gmod_content(object(), "gmodcontent", ["cstrike"])
    check("gmod content uninstall: a confirmed removal is still reported as removed (positive control)",
          _urem == ["cstrike"] and "unverified" not in _umsg, "%r %r" % (_urem, _umsg))

    # ── the weekly update cron survives a host that stopped answering ─────────────────────────
    # An all-unreadable sweep used to be [] ("nothing is installed"), and [] removes the cron — so
    # every content game on that host silently stopped updating, and nothing puts the cron back.
    _gc_state["crontab"] = ("", "", 0)          # readable crontab, no update job of the user's own
    _gc_state["present"], _gc_calls[:] = _GC_TIMEOUT, []
    _cron_ok = _sm_gmod.ensure_content_update_cron(object(), "gmodcontent")
    check("gmod content cron: an unreadable install sweep does not delete the weekly update cron",
          _cron_ok is None and not any(v == "content-cron-remove" for v, _a in _gc_calls),
          str(_gc_calls))
    _gc_state["present"], _gc_calls[:] = ("", "", 1), []
    _cron_ok = _sm_gmod.ensure_content_update_cron(object(), "gmodcontent")
    check("gmod content cron: a host with nothing installed still drops the cron (positive control)",
          _cron_ok is True and ("content-cron-remove", ["gmodcontent"]) in _gc_calls, str(_gc_calls))
    # A game whose content is there but whose SCRIPT probe failed is the same unknown.
    _gc_state["present"], _gc_state["script"], _gc_calls[:] = ("", "", 0), _GC_TIMEOUT, []
    _cron_ok = _sm_gmod.ensure_content_update_cron(object(), "gmodcontent")
    check("gmod content cron: an unreadable script probe does not rewrite the cron either",
          _cron_ok is None and not any(v in ("content-cron-remove", "write-cron")
                                       for v, _a in _gc_calls), str(_gc_calls))
    _gc_state["script"], _gc_calls[:] = ("", "", 0), []
    _cron_ok = _sm_gmod.ensure_content_update_cron(object(), "gmodcontent")
    check("gmod content cron: an installed host still gets its cron written (positive control)",
          _cron_ok is True and ("write-cron", ["gmodcontent"]) in _gc_calls, str(_gc_calls))
    # `crontab -l` fails both for a user with no crontab and for a read that did not happen.
    _gc_state["crontab"], _gc_calls[:] = _GC_TIMEOUT, []
    _cron_ok = _sm_gmod.ensure_content_update_cron(object(), "gmodcontent")
    check("gmod content cron: an unreadable crontab is not read as 'this user automates nothing'",
          _cron_ok is None and all(v == "crontab-list" for v, _a in _gc_calls), str(_gc_calls))
    # ...but declining is not free — see the install check below for what it costs — so one blip on
    # a 10s read is not allowed to decide it. The read is retried before the cron is given up on.
    check("gmod content cron: an unreadable crontab is read TWICE before the cron is given up on",
          len(_gc_calls) == 2, str(_gc_calls))
    _gc_state["crontab"], _gc_calls[:] = ("", "no crontab for gmodcontent", 1), []
    _cron_ok = _sm_gmod.ensure_content_update_cron(object(), "gmodcontent")
    check("gmod content cron: a user with no crontab at all is still managed (positive control)",
          _cron_ok is True and ("write-cron", ["gmodcontent"]) in _gc_calls, str(_gc_calls))
    check("gmod content cron: ...and a crontab it CAN read is read once (positive control)",
          len([1 for v, _a in _gc_calls if v == "crontab-list"]) == 1, str(_gc_calls))

    # ── install: an unknown skips, it does not start a multi-hour download ────────────────────
    _gc_state["crontab"] = _GC_OWN_CRON
    _gc_state["present"], _gc_calls[:] = _GC_TIMEOUT, []
    _iok, _inst, _imsg = _sm_gmod.install_gmod_content(object(), "gmodcontent", ["cstrike"])
    check("gmod content install: an unreadable probe skips rather than re-downloading the content",
          _inst == [] and not any(v == "run_command" for v, _a in _gc_calls), str(_gc_calls))
    _gc_state["present"], _gc_calls[:] = ("", "", 1), []
    _sm_gmod.install_gmod_content(object(), "gmodcontent", ["cstrike"])
    check("gmod content install: a confirmed-absent game is still installed (positive control)",
          any(v == "run_command" and "cssserver auto-install" in a for v, a in _gc_calls),
          str(_gc_calls))

    # ── what the install SAYS about a host it could not read ──────────────────────────────────
    # The skip above is right; the sentence it produced was not. `msg` was
    # `"installed: …" if installed else "already present"`, so a run whose every probe timed out
    # installed nothing, skipped nothing it had actually seen, and still reported the positive
    # fact "already present" — the same defect as the probe's old `return rc == 0`, moved into the
    # return value. Nobody renders this today; it is the contract, and the contract was wrong.
    _gc_state["present"], _gc_calls[:] = _GC_TIMEOUT, []
    _iok, _inst, _imsg = _sm_gmod.install_gmod_content(object(), "gmodcontent", ["cstrike"])
    check("gmod content install: a probe that never answered is not reported as 'already present'",
          _inst == [] and "already present" not in _imsg and "could not check: cstrike" in _imsg,
          "%r" % (_imsg,))
    _gc_state["present"], _gc_calls[:] = ("", "", 0), []
    _iok, _inst, _imsg = _sm_gmod.install_gmod_content(object(), "gmodcontent", ["cstrike"])
    check("gmod content install: content the host CONFIRMED is there still says so (positive control)",
          "already present: cstrike" in _imsg and not any(v == "run_command" for v, _a in _gc_calls),
          "%r %s" % (_imsg, _gc_calls))
    # A mount-only game (no LinuxGSM installer) that is absent is not "already present" either.
    _gc_state["present"], _gc_calls[:] = ("", "", 1), []
    _iok, _inst, _imsg = _sm_gmod.install_gmod_content(object(), "gmodcontent", ["hl2"])
    check("gmod content install: a game the panel cannot install is not reported as present",
          "already present" not in _imsg and "no LinuxGSM installer: hl2" in _imsg, "%r" % (_imsg,))

    # ── a successful install whose update cron could not be written must SAY so ───────────────
    # The three-state cron read fixed one silent loss and opened another in the mirror image: a
    # `crontab -l` that blips now leaves the cron alone, and at the end of an install there is no
    # cron yet to leave alone. So the content lands and NOTHING ever updates it, reported as a log
    # warning to a caller that discards the return value. The message is the one channel out.
    _gc_state["crontab"] = _GC_TIMEOUT                       # unreadable, both attempts
    _gc_state["present_seq"] = [("", "", 1), ("", "", 0)]    # absent -> installed
    _gc_calls[:] = []
    _iok, _inst, _imsg = _sm_gmod.install_gmod_content(object(), "gmodcontent", ["cstrike"])
    check("gmod content install: an install whose weekly update cron was not written says so",
          _inst == ["cstrike"] and "weekly update cron not written" in _imsg, "%r" % (_imsg,))
    _gc_state["present_seq"] = []
    _gc_state["crontab"], _gc_calls[:] = _GC_OWN_CRON, []
    _gc_state["present_seq"] = [("", "", 1), ("", "", 0)]
    _iok, _inst, _imsg = _sm_gmod.install_gmod_content(object(), "gmodcontent", ["cstrike"])
    check("gmod content install: a managed cron is not reported as missing (positive control)",
          _inst == ["cstrike"] and "update cron" not in _imsg, "%r" % (_imsg,))
    _gc_state["present_seq"] = []
    # The uninstall says it too: its cron refresh is what drops the removed games from the cron.
    _gc_state["crontab"], _gc_state["present"], _gc_calls[:] = _GC_TIMEOUT, ("", "", 1), []
    _uok, _urem, _umsg = _sm_gmod.uninstall_gmod_content(object(), "gmodcontent", ["cstrike"])
    check("gmod content uninstall: a cron refresh that could not run is reported, not swallowed",
          _urem == ["cstrike"] and "update cron not refreshed" in _umsg, "%r" % (_umsg,))

    # ── the helper's own exit 2 is a failed call, not an absence ──────────────────────────────
    # content_present's docstring used to justify the third state with "`test -d` has no other exit
    # status to give". True of the REMOTE rendering (a bare `test -d`), false of the local one:
    # tools/panel-helper exits 2 for a verb it does not know or an argument it refuses, which is
    # exactly what a host whose panel has outrun its root-owned helper answers with. Classifying on
    # "anything but 0" would put that host in the "content is not installed" bucket — every game,
    # every run — so the classification is on the two statuses that ARE answers.
    _gc_state["crontab"] = _GC_OWN_CRON
    _gc_state["present"] = ("", "", 2)
    check("gmod content probe: the helper's exit 2 (unknown verb / bad argument) is 'unknown' too",
          _sm_gmod.content_present(object(), "gmodcontent", "cstrike") is None)
    _gc_state["present"], _gc_calls[:] = ("", "", 2), []
    _uok, _urem, _umsg = _sm_gmod.uninstall_gmod_content(object(), "gmodcontent", ["cstrike"])
    check("gmod content uninstall: ...so an old helper's rc 2 is not a confirmed removal either",
          _urem == [] and "unverified: cstrike" in _umsg, "%r %r" % (_urem, _umsg))
finally:
    _sm_core.run_privileged, _sm_core.run_command = _gc_orig_rp, _gc_orig_rc
    _sm_core.write_content_cron = _gc_orig_wcc

# ── ...and the operator hears about it: the removal card's own sentence ───────────────────────
# The three answers above stop at ssh_manager's boundary unless the route says what came back.
# uninstall_gmod_content keeps a game it could not re-probe OUT of `removed` on purpose, and the
# worker rendered `", ".join(removed) or "(none)"` with status "done" — so a host that stopped
# answering during the 120s removal told the operator "Removed from host: (none)", which reads as
# "there was nothing to remove". Gigabytes still on disk, a job reporting success, and nothing
# anywhere suggesting a second attempt.
from panel.routes.server_files import _gmod_removal_result as _grr   # noqa: E402

_grr_st, _grr_msg = _grr(["cstrike"], [])
check("gmod content removal: a removal the host would not confirm is not reported as done",
      _grr_st == "error" and "(none)" not in _grr_msg and "cstrike" in _grr_msg,
      "%r %r" % (_grr_st, _grr_msg))
check("gmod content removal: ...and the sentence tells the operator to run it again",
      "again" in _grr_msg and "still be on disk" in _grr_msg, "%r" % (_grr_msg,))
_grr_st2, _grr_msg2 = _grr(["cstrike", "tf"], ["cstrike"])
check("gmod content removal: a partial removal reports the confirmed half AND the rest",
      _grr_st2 == "error" and "Removed from host: cstrike" in _grr_msg2 and "of tf" in _grr_msg2,
      "%r %r" % (_grr_st2, _grr_msg2))
_grr_st3, _grr_msg3 = _grr(["cstrike"], ["cstrike"])
check("gmod content removal: a confirmed removal still reports done (positive control)",
      _grr_st3 == "done" and _grr_msg3 == "Removed from host: cstrike",
      "%r %r" % (_grr_st3, _grr_msg3))
_grr_st4, _grr_msg4 = _grr([], [])
check("gmod content removal: a host with no content storage still reports done (positive control)",
      _grr_st4 == "done" and "(none)" in _grr_msg4, "%r %r" % (_grr_st4, _grr_msg4))

# ── the repo's report tools: the branches a clean tree never reaches ──────────────────────────
# tools/route_coverage.py, tools/i18n_scan.py, tools/perf_bench.py and the Codacy gate each had a
# function too tangled to read, and each became a few named helpers. The suites run the scanners
# against the real tree, but a clean tree never reaches most of what those helpers decide: a route
# with a docstring, a JS escape, a translatable attribute, a report line for a gap, a table row for
# an endpoint that failed, an unreviewed Codacy issue. Nothing noticed when one of them broke.
# Each is driven here directly, on a PRIVATE instance of the script, so no other part's copy (or
# anything it stubbed) is touched.
import argparse as _tl_argparse  # noqa: E402
import ast as _tl_ast  # noqa: E402
import contextlib as _tl_ctx  # noqa: E402
import importlib.util as _tl_ilu  # noqa: E402
import inspect as _tl_inspect  # noqa: E402
import io as _tl_io  # noqa: E402
import sys as _tl_sys  # noqa: E402


def _tl_load(rel, name):
    """A private instance of a repo script, loaded from its path."""
    spec = _tl_ilu.spec_from_file_location(name, os.path.join(_UNIT_ROOT, *rel.split("/")))
    mod = _tl_ilu.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _tl_printed(fn, *args):
    """What fn(*args) prints, as a list of lines."""
    out = _tl_io.StringIO()
    with _tl_ctx.redirect_stdout(out):
        fn(*args)
    return out.getvalue().splitlines()


# route_coverage: the line it looks for is a route's first STATEMENT, past decorators + docstring.
_rc4 = _tl_load("tools/route_coverage.py", "route_coverage_p4")


def _rc4_deco(fn):
    return fn


@_rc4_deco
def _rc4_documented():
    """A docstring the tool has to step over."""
    return 1


def _rc4_bare():
    return 2


def _rc4_only_doc():
    """Nothing but a docstring."""


def _rc4_outer():
    def _rc4_nested():
        """Indented source: it only parses once it is dedented."""
        return 3
    return _rc4_nested


def _rc4_line_of(fn, text):
    """The file line in fn's source holding `text` (the answer, found without the tool)."""
    lines, start = _tl_inspect.getsourcelines(fn)
    return start + next(i for i, ln in enumerate(lines) if text in ln)


check("tools: route_coverage finds a decorated route's first statement past its docstring",
      _rc4._first_body_line(_rc4_documented) == _rc4_line_of(_rc4_documented, "return 1"),
      "%r" % _rc4._first_body_line(_rc4_documented))
check("tools: ...a route with no docstring starts at its first statement",
      _rc4._first_body_line(_rc4_bare) == _rc4_line_of(_rc4_bare, "return 2"))
check("tools: ...a nested (indented) def is dedented before it is parsed",
      _rc4._first_body_line(_rc4_outer()) == _rc4_line_of(_rc4_outer(), "return 3"),
      "%r" % _rc4._first_body_line(_rc4_outer()))
check("tools: ...a body that is only a docstring has no statement, and a builtin no source",
      _rc4._first_body_line(_rc4_only_doc) is None and _rc4._first_body_line(len) is None)

# i18n_scan: JS literals, escapes and comments; element attributes; the report's gap lines.
_i18n4 = _tl_load("tools/i18n_scan.py", "i18n_scan_p4")
_BS4 = chr(92)   # a backslash, spelled out so nothing on the way decodes the escape early
_i18n4_js = _i18n4._js_strings('a = "Em' + _BS4 + 'u2014dash" + ' + r''''It\'s\tok' // "not this one"
/* "nor
this" */ `Two
lines` "Last one"''')
check("tools: i18n_scan decodes a JS \\u escape to the character the browser shows",
      _i18n4_js[:1] == [("Em" + chr(0x2014) + "dash", 1)], repr(_i18n4_js[:1]))
check("tools: ...and \\' and \\t escapes, inside a single-quoted literal",
      _i18n4_js[1:2] == [("It's\tok", 1)], repr(_i18n4_js[1:2]))
check("tools: ...skips // and /* */ comments and keeps counting lines through them",
      _i18n4_js[2:] == [("Two\nlines", 3), ("Last one", 4)], repr(_i18n4_js[2:]))
check("tools: ...an unterminated literal or comment ends at the end of the file, not in a crash",
      _i18n4._js_strings('"never closed') == [("never closed", 1)]
      and _i18n4._js_strings("/* open") == [] and _i18n4._js_strings("x /") == [])
_i18n4_w = _i18n4._Walker()
_i18n4_w.feed(_i18n4._resolve_jinja(
    '<input placeholder="Type a name" title="Rename {{ server.name }}">'
    '<span data-no-i18n title="Not this one">x</span><a aria-label="Go &amp; see">y</a>'))
_i18n4_w.close()
check("tools: i18n_scan collects translatable attributes, decoded, and skips a per-request one",
      _i18n4_w.strings == {"Type a name": {"@placeholder"}, "Go & see": {"@aria-label"}},
      repr(_i18n4_w.strings))
_i18n4_missing = _tl_printed(_i18n4._print_missing,
                             {"Alpha text": {"b.html": {"text"}, "a.html": {"@title"}}})
check("tools: ...a string with no catalog entry is reported with every template it is in",
      _i18n4_missing == ["  MISSING  [a.html,b.html] 'Alpha text'"], repr(_i18n4_missing))
_i18n4_dyn = _tl_printed(_i18n4._print_dynamic,
                         {"entries": {"z.html": {"text"}}, "In catalog": {"a.html": {"text"}}},
                         {"In catalog": "En el catálogo"})
# In the catalog or not: the node it is welded into stays English either way (part63).
check("tools: ...a welded {{ }} string is reported, in the catalog or not",
      _i18n4_dyn == ["  DYNAMIC  [a.html] 'In catalog'", "  DYNAMIC  [z.html] 'entries'"], repr(_i18n4_dyn))

# The Codacy gate: which issues are unreviewed, the table, the stale list, and main()'s verdict.
_cg4 = _tl_load(".github/scripts/codacy_open_errors.py", "codacy_gate_p4")
_cg4_issues = [
    {"filePath": "a.py", "patternInfo": {"id": "x.rule1"}, "lineText": "foo(   bar )"},
    {"filePath": "b.py", "patternInfo": {"id": "z.rule3"}, "lineText": "evil()", "lineNumber": 9,
     "toolInfo": {"name": "Semgrep"}, "message": "bad"}]
_cg4_allow = {("a.py", "x.rule1", "foo( bar )"): {}, ("gone.py", "y.rule2", "stale line"): {}}
_cg4_unrev, _cg4_seen = _cg4._split_unreviewed(_cg4_issues, _cg4_allow)
check("tools: the Codacy gate waves through an accepted issue, matched on its normalised line",
      [_i.get("filePath") for _i in _cg4_unrev] == ["b.py"], repr(_cg4_unrev))
_cg4_table = _cg4._unreviewed_table(_cg4_unrev)
check("tools: ...an unreviewed one gets a row naming its file, line, tool and rule",
      "| `b.py` | 9 | Semgrep | `rule3` | bad |" in _cg4_table
      and "Nothing unreviewed. :white_check_mark:" not in _cg4_table, repr(_cg4_table))
check("tools: ...and with none unreviewed the summary says so",
      _cg4._unreviewed_table([]) == ["Nothing unreviewed. :white_check_mark:"])
_cg4_stale = "\n".join(_cg4._stale_lines(_cg4_allow, _cg4_seen))
check("tools: ...an accepted entry that matches nothing any more is listed for removal",
      "gone.py" in _cg4_stale and "a.py" not in _cg4_stale, _cg4_stale)
check("tools: ...and nothing is listed while every entry still matches",
      _cg4._stale_lines({_k: {} for _k in _cg4_seen}, _cg4_seen) == [])


class _Cg4Resp:
    def __init__(self, body):
        self._b = body

    def read(self):
        return self._b

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


_cg4_dir = _lgd_tempfile.mkdtemp(prefix="codacy-gate-p4-")
_cg4.ACCEPTED_FILE = _Path(_cg4_dir) / "accepted.json"
_cg4.ACCEPTED_FILE.write_text(_json_tg.dumps({"accepted": [
    {"filePath": "a.py", "patternId": "x.rule1", "lineText": "foo( bar )", "reason": "r"}]}),
    encoding="utf-8")
_cg4_sum = os.path.join(_cg4_dir, "summary.md")
_cg4_saved = (_r21d_urlopen_of(_cg4).urlopen, os.environ.pop("GITHUB_STEP_SUMMARY", None))
_cg4_out, _cg4_err = _tl_io.StringIO(), _tl_io.StringIO()
try:
    os.environ["GITHUB_STEP_SUMMARY"] = _cg4_sum
    _r21d_urlopen_of(_cg4).urlopen = (
        lambda req, timeout=None: _Cg4Resp(_json_tg.dumps({"data": _cg4_issues}).encode()))
    with _tl_ctx.redirect_stdout(_cg4_out), _tl_ctx.redirect_stderr(_cg4_err):
        _cg4_rc = _cg4.main()
finally:
    _r21d_urlopen_of(_cg4).urlopen = _cg4_saved[0]
    os.environ.pop("GITHUB_STEP_SUMMARY", None)
    if _cg4_saved[1] is not None:
        os.environ["GITHUB_STEP_SUMMARY"] = _cg4_saved[1]
check("tools: ...main() fails a run carrying one unreviewed issue, and counts it",
      _cg4_rc == 1 and "2 reported · 1 accepted · **1 unreviewed**" in _cg4_out.getvalue()
      and "1 unreviewed" in _cg4_err.getvalue(), "rc=%r %r" % (_cg4_rc, _cg4_out.getvalue()[:200]))
with open(_cg4_sum, encoding="utf-8") as _cg4_fh:
    check("tools: ...and appends the same summary to the job summary",
          _cg4_fh.read() == _cg4_out.getvalue())


# A 200 whose JSON is not the object the gate reads has to fail the run with a message. A JSON
# list met `page.get("data")` and escaped as an AttributeError, and so did a `data` of strings
# (at `i.get`) and a list-shaped `pagination`. The run failed, but its log was a stack trace. A
# bad LATER page counts as well: the issues were not all read, so page one alone is not "clean".
# The well-formed empty answer is the control that passes.
def _cg4_drive(*bodies):
    """main()'s exit code (or the exception it raised) and stdout, answering with `bodies`."""
    pages = iter(bodies)
    out, saved = _tl_io.StringIO(), _r21d_urlopen_of(_cg4).urlopen
    step_summary = os.environ.pop("GITHUB_STEP_SUMMARY", None)
    _r21d_urlopen_of(_cg4).urlopen = lambda req, timeout=None: _Cg4Resp(next(pages).encode())
    try:
        with _tl_ctx.redirect_stdout(out), _tl_ctx.redirect_stderr(_tl_io.StringIO()):
            rc = _cg4.main()
    except Exception as exc:  # noqa: BLE001 - the traceback IS the bug
        rc = type(exc).__name__
    finally:
        _r21d_urlopen_of(_cg4).urlopen = saved
        if step_summary is not None:
            os.environ["GITHUB_STEP_SUMMARY"] = step_summary
    return rc, out.getvalue()


_cg4_shapes = {_label: _cg4_drive(*_bodies) for _label, _bodies in (
    ("a list", ("[]",)),
    ("a list of issues", (_json_tg.dumps(_cg4_issues),)),
    ("data of strings", ('{"data": ["x"]}',)),
    ("pagination a list", ('{"data": [], "pagination": ["c"]}',)),
    ("a list on page two", ('{"data": [], "pagination": {"cursor": "p2"}}', "[]")),
    # review 1013a: a cursor still left after the 20-page bound is a list not all read.
    ("pages past the bound", ('{"data": [], "pagination": {"cursor": "c"}}',) * 20),
    ("clean", ('{"data": [], "pagination": {}}',)))}
check("tools: ...a 200 whose JSON is not the object it reads fails the run, with a message",
      {_k: _v[0] for _k, _v in _cg4_shapes.items()}
      == {"a list": 1, "a list of issues": 1, "data of strings": 1, "pagination a list": 1,
          "a list on page two": 1, "pages past the bound": 1, "clean": 0}
      and all("::error::" in _v[1] and "refusing to report it clean" in _v[1]
              for _k, _v in _cg4_shapes.items() if _k != "clean"),
      repr({_k: (_v[0], _v[1][:90]) for _k, _v in _cg4_shapes.items()}))
_sh.rmtree(_cg4_dir, ignore_errors=True)

# perf_bench: importing it boots the panel against data/, so its report steps are compiled out
# of the source and run with the runs stubbed — which is all they read.
_pb4_want = {"main", "_parse_args", "_sweep_servers", "_sweep_groups", "_print_server_row",
             "_print_server_table", "_print_server_scaling", "_print_group_table",
             "_print_group_scaling"}
_pb4_file = os.path.join(_UNIT_ROOT, "tools", "perf_bench.py")
with open(_pb4_file, encoding="utf-8") as _pb4_fh:
    _pb4_defs = [_n for _n in _tl_ast.parse(_pb4_fh.read()).body
                 if isinstance(_n, _tl_ast.FunctionDef) and _n.name in _pb4_want]
check("tools: perf_bench's sweep and report steps are all there to drive",
      {_n.name for _n in _pb4_defs} == _pb4_want, repr(sorted(_n.name for _n in _pb4_defs)))
_pb4_calls = []


def _pb4_row(path, queries, error=False):
    if error:
        return {"path": path, "status": 302, "error": True, "note": "redirect to /setup"}
    return {"path": path, "status": 200, "queries": queries, "p50_ms": 2.0, "p95_ms": 3.0,
            "kb": 10.0, "wire_kb": 2.0}


def _pb4_run_size(n, hosts, iterations, paths):
    _pb4_calls.append(("seed", n))
    return {"servers": n, "hosts": hosts, "monitor_ms": 1.5,
            "rows": [_pb4_row("/grows", 3 + n // 10), _pb4_row("/flat", 7),
                     _pb4_row("/broken", 0, error=True)],
            "restricted": [_pb4_row("/", 4), _pb4_row("/api/servers", 0, error=True)]}


def _pb4_run_group_size(groups, hosts, per_host, iterations):
    _pb4_calls.append(("group", groups))
    return {"groups": groups, "rows": [_pb4_row("/groups", 2 + groups), _pb4_row("(user) /", 5)]}


# Compiled under the file's real path, so coverage attributes these lines to tools/perf_bench.py.
# Under the bare name "perf_bench.py" it recorded <repo>/perf_bench.py, a file that does not
# exist, and the CI coverage job's `coverage xml` stopped with "No source for code".
_pb4_ns = {"argparse": _tl_argparse, "json": _json_tg, "PATHS": ["/grows", "/flat", "/broken"],
           "cleanup": lambda: _pb4_calls.append("cleanup"),
           "mark_setup_complete": lambda: _pb4_calls.append("flip"),
           "run_size": _pb4_run_size, "run_group_size": _pb4_run_group_size}
# exec, not an import: importing perf_bench runs its module body, which writes the panel's config
# under data/ and boots the app, so only the step definitions picked out above are run, on stubs.
# nosemgrep: python.lang.security.audit.exec-detected.exec-detected -- this repo's own tool's step definitions, run on stubs
exec(compile(_tl_ast.Module(body=_pb4_defs, type_ignores=[]), _pb4_file, "exec"),  # nosec B102 - this repo's own tool  # pylint: disable=exec-used
     _pb4_ns)
_pb4_dir = _lgd_tempfile.mkdtemp(prefix="perf-bench-p4-")
_pb4_json = os.path.join(_pb4_dir, "out.json")
_pb4_argv = _tl_sys.argv
try:
    _tl_sys.argv = ["perf_bench.py", "--sizes", "10,50", "--group-sizes", "2,20", "--json", _pb4_json]
    _pb4_lines = _tl_printed(_pb4_ns["main"])
finally:
    _tl_sys.argv = _pb4_argv
check("tools: perf_bench gives every size and every group count a virgin, flipped database",
      _pb4_calls == ["cleanup", "flip", ("seed", 10), "cleanup", "flip", ("seed", 50),
                     "cleanup", "flip", ("group", 2), "cleanup", "flip", ("group", 20)],
      repr(_pb4_calls))


def _pb4_line(*parts):
    """The first printed line holding every one of `parts`, or None."""
    return next((ln for ln in _pb4_lines if all(p in ln for p in parts)), None)


check("tools: ...an endpoint that did not answer 200 shows its status, for admin and user alike",
      _pb4_line("/broken ", "HTTP 302") and _pb4_line("(user) /api/servers", "HTTP 302")
      and _pb4_line("(user) / ", " 4 "), "\n".join(_pb4_lines[:20]))
check("tools: ...queries that grow with the server count are flagged, and flat ones are not",
      "QUERIES GROW WITH SERVER COUNT" in (_pb4_line("/grows", "queries") or "")
      and "QUERIES GROW" not in (_pb4_line("/flat", "queries") or "missing")
      and _pb4_line("/broken", "queries") is None, "\n".join(_pb4_lines))
check("tools: ...and the group axis flags the same way",
      "QUERIES GROW WITH GROUP COUNT" in (_pb4_line("/groups", "queries") or "")
      and "QUERIES GROW" not in (_pb4_line("(user) /", "queries") or "missing"),
      "\n".join(_pb4_lines))
with open(_pb4_json, encoding="utf-8") as _pb4_fh:
    _pb4_out = _json_tg.load(_pb4_fh)
check("tools: ...and --json writes both sweeps",
      [_r["servers"] for _r in _pb4_out["by_servers"]] == [10, 50]
      and [_r["groups"] for _r in _pb4_out["by_groups"]] == [2, 20], repr(_pb4_out)[:200])
_sh.rmtree(_pb4_dir, ignore_errors=True)


# ── db repair: no copy of the original, no repair (review 2026-10-08) ─────────────────────────────
# _aside() answers "" when the forensic copy fails (EIO on a bad sector, ENOSPC), and repair() went
# on to swap a rebuild — or the backup — over the original anyway, deleting its -wal with it. The
# rebuild is driven for real here, on a healthy file it would otherwise rebuild and rename over.
_rv4_dir = _tf.mkdtemp(prefix="rv4-dbm-")
_rv4_db = os.path.join(_rv4_dir, "panel.db")
_mk_db(_rv4_db, rows=50)
_rv4_bk = _rv4_db + ".backup"
_mk_db(_rv4_bk, rows=50)
with open(_rv4_db, "rb") as _fh:
    _rv4_before = _fh.read()
_rv4_ino = os.stat(_rv4_db).st_ino
_rv4_saved_aside = _dbm._aside
try:
    _dbm._aside = lambda _p: ""
    try:
        _rv4_ok, _rv4_msg = _dbm.repair(_rv4_db, _rv4_bk)
    except Exception as _e:
        _rv4_ok, _rv4_msg = repr(_e), ""
finally:
    _dbm._aside = _rv4_saved_aside
with open(_rv4_db, "rb") as _fh:
    _rv4_after = _fh.read()
check("db-maint: repair refuses when the original could not be copied aside",
      _rv4_ok is False and "aside" in _rv4_msg, "ok=%r msg=%r" % (_rv4_ok, _rv4_msg))
check("db-maint: ...and leaves the original file itself in place, byte for byte",
      _rv4_after == _rv4_before and os.stat(_rv4_db).st_ino == _rv4_ino)
_rv4_ok2, _rv4_msg2 = _dbm.repair(_rv4_db, _rv4_bk)
check("db-maint: ...while with the copy made, the same file is repaired as before (positive control)",
      _rv4_ok2 is True and "original kept at" in _rv4_msg2, "ok=%r msg=%r" % (_rv4_ok2, _rv4_msg2))
_sh.rmtree(_rv4_dir, ignore_errors=True)
