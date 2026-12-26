"""Engine families, player queries, the console, moderation and per-game backups.

Part of the SSH connection manager for remote LinuxGSM servers, which also supports local
execution for running on the panel's own machine (see the package docstring for how names
resolve across its submodules).
"""
import re
import threading
from panel.core import i18n, terminal
import time
from panel.ops.ssh_manager import (_core, cron, files, portscan)  # noqa: E402,F401  (module objects: the
# reference resolves at CALL time, which is what keeps a stub on the definition site
# visible to every caller — see the package docstring.



# ── Engine families ──────────────────────────────────────────────────────────
# Moderation (kick/ban/say) and the way we read a player list are per game ENGINE, not per game, so
# one classifier covers every LinuxGSM game of a family instead of a per-game table. Source and
# GoldSrc share the SAME console syntax (`status`, `kick "<name>"`, `banid`, `say`) and both print
# SteamIDs in `status`, so they're one "valve" family here. Anything not classified has no console
# moderation — its player list still shows via gamedig where available, just with no kick/ban/say.
# Keyed by LinuxGSM's own shortnames (lgsm/data/serverlist.csv; the unit suite holds every key to
# tests/unit/lgsm_shortnames.txt). "hl2mp", "insurgency", "gesource", "ship", "bm", "og" and "ag"
# were here and match no LinuxGSM game. Five games of the family were missing, so they had no
# console player list and no Kick, Ban or Say; each runs a binary a mapped game already runs:
#   * bb, opfor, ts, vs: Valve's HLDS (appid 90, `hlds_run -game <mod>`), the same engine as cs and
#     ahl. `status`, `kick`, `say`, `banid` and `writeid` are ENGINE commands there (ReHLDS
#     host_cmd.cpp / sv_main.cpp register them), so the mod's game DLL does not change them;
#   * zmr: Source SDK Base 2013 Dedicated Server (appid 244310), as sfc; its game DLL keeps the
#     SDK's `say` (zm-reborn/zmr-game mp/src/game/server/client.cpp).
# Games of these engines that ship their OWN engine build (sven, bd, dab, ahl2, bmdm, cc, em, ios,
# pvkii, bs, dys, jbep3, mcv, tf2c) are left out: nothing primary shows their console keeps these
# commands and this `status` layout, and a guessed command answers "Done." while nothing happened.
_ENG_VALVE = frozenset({
    # Source
    "gmod", "css", "cs2", "csgo", "tf2", "hl2dm", "hldms", "dods", "l4d", "l4d2",
    "ins", "nmrih", "zps", "fof", "bb2", "doi", "nd", "sfc", "zmr",
    # GoldSrc
    "cs", "cscz", "tfc", "dmc", "ns", "ricochet", "hldm", "ahl", "dod",
    "bb", "opfor", "ts", "vs",
})
# Quake3 / idTech3 — `status` gives slot numbers, kick/ban by slot. Keyed by LinuxGSM's own
# shortnames (lgsm/data/serverlist.csv): "quakelive", "et" and "jamp" were here and match no
# LinuxGSM game, while Jedi Knight II's "jk2" was missing, so its servers had no moderation.
# jk2server runs JK2MV (`jk2mvded`), whose src/server/sv_ccmds.cpp registers `status` and
# `clientkick` and no ban; `say` is the game module's (g_svcmds.c ConsoleCommand). Quake Live
# ("ql", `qzeroded`) is closed source: neither its `status` layout nor a kick by slot is
# published anywhere primary, and a guessed command answers "Done." while the player stays on,
# so it is left to gamedig's view-only list. jk3server (LinuxGSM v26.4.0) runs OpenJK
# (`openjkded.x86_64`), whose codemp/server/sv_ccmds.cpp registers `status` (the "cl score ping name
# address rate" table) and `clientkick`, and whose game module's g_svcmds.c handles `say`; it has
# no ban by slot (sv_banaddr takes an address), so its Ban is refused like jk2's.
_ENG_IDTECH3 = frozenset({
    "cod", "coduo", "cod2", "cod4", "codwaw", "q3", "etl", "rtcw", "wet", "jk2", "jk3",
})
# Minecraft — `list` gives names, kick/ban by name. LinuxGSM's Minecraft games are mc (vanilla
# Java), pmc (PaperMC) and mcb (Bedrock). "spigot", "paper", "bukkit", "forge", "fabric",
# "purpur", "mcbe" and "pocketmine" were here and match no LinuxGSM game. Its two proxies are left
# out: Velocity (vpmc) has no `list`, `kick`, `ban` or `say` at all (docs.papermc.io/velocity/
# built-in-commands), and Waterfall (wmc) has BungeeCord's `glist`/`alert` and no `ban` or `say`.
_ENG_MINECRAFT = frozenset({
    "mc", "pmc", "mcb",
})


def game_engine(game_type):
    """The moderation/query engine family for a LinuxGSM game.

    One of 'valve', 'idtech3', 'minecraft', or '' when the game has no console-based moderation the
    panel understands.
    """
    gt = (game_type or "").lower()
    if gt in _ENG_VALVE:
        return "valve"
    if gt in _ENG_IDTECH3:
        return "idtech3"
    if gt in _ENG_MINECRAFT:
        return "minecraft"
    return ""


# A Steam ID in either legacy (STEAM_0:1:2) or modern ([U:1:5]) form — the only shape we accept as a
# ban target, so a hostile name in a `status` line can never smuggle anything else into `banid`.
_STEAMID_RE = re.compile(r"STEAM_[0-9]:[0-9]:[0-9]+|\[U:[0-9]:[0-9]+\]")


def _strip_q3_colors(s):
    return re.sub(r"\^[0-9]", "", s or "")


_R17B_GAMEDIG_COLOR_RE = re.compile(r"\^(X.{6}|.)")


def _r17b_wide_strip(s):
    """A name as gamedig's quake3 protocol shows it: `^` and the character after it removed."""
    return _R17B_GAMEDIG_COLOR_RE.sub("", s or "").strip()


def _int_or_none(s):
    try:
        return int(str(s).strip())
    except (TypeError, ValueError):
        return None


def _sanitize_steamid(s):
    m = _STEAMID_RE.search(str(s or ""))
    return m.group(0) if m else ""


def _sanitize_slotnum(s):
    n = _int_or_none(s)
    return n if (n is not None and 0 <= n <= 128) else None


def capture_console(server, user, selfname=None, lines=180, since=None):
    """Read-only snapshot of the last `lines` of a LinuxGSM instance's live tmux console.

    Used to read a `status`/`list` reply back. rc 3 + NO_SESSION when the server isn't running.

    -J (join wrapped lines), because capture-pane otherwise returns the pane's VISUAL lines: every
    logical line is hard-wrapped at the pane width, mid-word, and both the console the user reads
    and the parsers below get the fragments. Measured against a live Minecraft server on a test
    host: 49 wrapped lines where there were 33 real ones, every one cut at exactly 80 columns
    ("...All dimensions are s" / "aved").

    The display is the visible half; the parsers are the damaging half. A vanilla `list` reply puts
    every online player on ONE line, so a 12-player server sends 160 characters and the panel
    received two 80-column fragments — _parse_minecraft_list then read ONE player, named "Ali",
    and eleven were gone. That count feeds the Players panel, the empty-server notification and
    reboot-when-empty, and the ids moderation acts on. Five players with ordinary names is enough
    to cross 80 columns.

    since=(history_size, cursor_y), the PANE_MARK a marked send printed: capture from that row on,
    and nothing above it — the reply to that send, never an older one. The row's number is
    history_size + cursor_y; tmux keeps it until its history is full, and then drops
    history_limit/10 rows at once (grid_collect_history), which shows as a history_size that went
    DOWN, and the start moves up by that many rows. A history that went down is counted as that
    collect ONLY when one was possible — the history at the mark was already within
    history_limit/10 of the limit. Otherwise something else shrank it: a resize reflows the pane
    and resets the history (grid_reflow), as when an admin attaches `./<script> console` from a
    terminal of another size. Subtracting then started the capture ABOVE the mark, in rows from
    before the send, and the parsers took the previous table as current. That is unknown (rc 4),
    as an unreadable pane is. Missing a second collect only starts the capture later, inside what
    is new: a reply cut short reads as unknown, never as an old table.

    A reflow need not shrink the history, though. Narrowing the pane rewraps every line longer
    than the new width, so the history GROWS, and the mark's row moves down by the rows the
    rewrap added — the capture still started above it, and the test above never ran. So the mark
    carries the pane's width too (since=(history_size, cursor_y, pane_width)), and a capture at
    any other width is unknown (rc 4), whichever way the pane was resized.
    """
    selfname = selfname or user
    if since is not None:
        hs, cy, width = int(since[0]), int(since[1]), int(since[2])
        start = (f'set -- $(tmux -L "$SOCK" display -p -t {selfname} '
                 '"#{history_size} #{history_limit} #{pane_width}"); '
                 f'[ -n "$3" ] && [ "$3" -eq {width} ] || exit 4; '
                 f's=$(( {hs} + {cy} - $1 )); '
                 f'if [ "$1" -lt {hs} ]; then t=$(( $2 / 10 )); [ "$t" -ge 1 ] || t=1; '
                 f'[ {hs} -gt $(( $2 - t )) ] || exit 4; s=$(( s - t )); fi; ')
        inner = (_core._tmux_live_socket_sh(selfname) + start
                 + f'tmux -L "$SOCK" capture-pane -p -J -t {selfname} -S "$s"')
    else:
        inner = _core._tmux_live_socket_sh(selfname) + f'tmux -L "$SOCK" capture-pane -p -J -t {selfname} -S -{int(lines)}'
    return _core.shell_as_game_user(server, user, inner, timeout=15, selfname=selfname)


# '#<userid> "<name>"' — the start of a Source/GoldSrc status row. Used to READ a row and, by
# negation, to tell the column header from a row: both carry the word "uniqueid" when a player
# picks the right name, and only one of them starts with a number.
_VALVE_ROW_RE = re.compile(r'\s*#\s*\d+\s+"([^"]*)"')
# The `status` table's header by its own shape: Source's "# userid name uniqueid connected …" and
# GoldSrc's "#      name userid uniqueid frag time …" (tabs in ReHLDS's other layout). "uniqueid"
# anywhere on a line that is not a row also took a player's chat line (`Bob : uniqueid`) printed
# after the table, and the rows after it were none. Longer than a player name may be (31), so no
# line starting with a name can be one.
_R14B_VALVE_HEADER_RE = re.compile(
    r"\s*#\s+(?:userid\s+name\s+uniqueid\s+connected|name\s+userid\s+uniqueid\s+frag\s+time)\b",
    re.I)


def _r14b_valve_header(ln):
    """Whether `ln` is a valve `status` table header (_R14B_VALVE_HEADER_RE)."""
    return _R14B_VALVE_HEADER_RE.match(ln) is not None


def _parse_valve_status(text):
    """Parse a Source/GoldSrc `status` reply into [{name, steamid, num, score, time}].

    Player rows start with '#' and carry a quoted name + a STEAM_/[U:..] id; bots have no id. Only
    the MOST RECENT table is used (rows after the last 'uniqueid' header), so players who left
    don't linger.

    Both halves of that are things a PLAYER CONTROLS, because their name is on the line:

      * The header scan looked for "uniqueid" anywhere in a line. A player called "my uniqueid"
        made their own row the header, so parsing started after it — naming themselves that and
        sitting at the bottom of the table returned an empty list, and mid-table it hid them AND
        everyone above them. The Players panel goes blank and _resolve_from_console — the only
        source of SteamIDs for a gamedig-sourced list — answers None for everybody. A header is a
        line that is NOT a player row, and that is now what is required.
      * The SteamID was searched for across the WHOLE line, and in a status row the name column
        comes BEFORE the uniqueid column. A persona name of "STEAM_0:1:11111111" won the search,
        so the row carried a SteamID of the player's choosing rather than their own. The admin
        clicks Ban, the browser posts that id back, moderate() re-validates its SHAPE and bans it —
        fleet-wide with scope "all", and into GlobalBan for a superadmin, which re-applies to
        servers added later. An arbitrary third party, permanently, while the attacker stays
        connected. The id is read from the text AFTER the closing quote now, where the column is.
    """
    lines = (text or "").splitlines()
    start = 0
    for i, ln in enumerate(lines):
        if _r14b_valve_header(ln):
            start = i + 1
    players, seen = [], set()
    for ln in lines[start:]:
        # A real player row is '#<userid> "<name>" …'. Requiring the leading '#' + number rejects the
        # '# userid name uniqueid' header AND stray chat/console lines that merely contain quotes.
        m = _VALVE_ROW_RE.match(ln)
        if not m:
            continue
        name = m.group(1).strip()
        if not name:
            continue
        steamid = _sanitize_steamid(ln[m.end():])
        key = (name, steamid)
        if key in seen:
            continue
        seen.add(key)
        players.append({"name": name[:64], "steamid": steamid, "num": None,
                        "score": None, "time": None})
    return players


# The `status` header by its own shape, from the start of the line. Two families:
#   "num score ping [guid] name lastmsg address …" — Quake III 1.32 (id's code/server/sv_ccmds.c
#     SV_Status_f), ET:Legacy (src/server/sv_ccmds.c, adds lastConnectTime), CoD (adds guid), and
#     CoD4X 1.8 — LinuxGSM's cod4server (`cod4x18_dedrun`) — which prints "playerid steamid" where
#     CoD prints "guid" (src/sv_cmds.c SV_Status_f, unless sv_legacymode). Without it no CoD4 table
#     had a header, so every Call of Duty 4 console player list read as unknown;
#   "cl score ping name address rate" — ioquake3 (code/server/sv_ccmds.c SV_Status_f), iortcw
#     (MP/code/server/sv_ccmds.c) and OpenJK (codemp/server/sv_ccmds.cpp). This family was never
#     recognised ("num" was required), so q3 and rtcw player lists were always unknown.
#   JK2MV (LinuxGSM's jk2server, src/server/sv_ccmds.cpp SV_Status_f) prints Quake III 1.32's
#     "num score ping name lastmsg address qport rate", the name cut to 15 visible characters.
# Matched as a substring test ("num", "score" and "ping" anywhere, not a row), a player's chat
# line `say: Bob: num score ping`, which a dedicated server echoes to its console after the real
# table, became the LAST header: the rows after it were none, and a full server read as
# confirmed-empty (the Players card, the bots' /players, and Kick/Ban finding nobody). Chat and
# every other log line start with their own tag or a name, never with these words, and the shape
# is longer than a player name may be.
_R14B_IDT3_HEADER_RE = re.compile(
    r"\s*num\s+score\s+ping\s+(?:guid\s+|playerid\s+steamid\s+)?name\s+lastmsg\s+address\b", re.I)
_R14B_IDT3_CL_HEADER_RE = re.compile(r"\s*cl\s+score\s+ping\s+name\s+address\s+rate\b", re.I)


def _r14b_idt3_table(lines):
    """(index of the first row after the LAST status header, that header's column names).

    (0, None) when there is no header.
    """
    start, cols = 0, None
    for i, ln in enumerate(lines):
        # ...and the header is a line that is NOT a player row. Every row begins with the slot
        # number and the header begins with the word "num" (or "cl"), so the anchored shape
        # separates them. Without that, a player called "numscoreping" — twelve characters, well
        # inside a CoD name limit — made their own row the header: last in the table it returned
        # an empty list, mid-table it dropped them and everyone above them, and either way the
        # slot numbers moderation needs came back None for the whole server.
        if _R14B_IDT3_HEADER_RE.match(ln) or _R14B_IDT3_CL_HEADER_RE.match(ln):
            start, cols = i + 1, ln.lower().split()
    return start, cols


def _idtech3_table_start(lines):
    """Index of the first row after the LAST status header (0 when there is none)."""
    return _r14b_idt3_table(lines)[0]


# An idTech3 `status` row: "num score ping guid name … lastmsg address …". The name may hold
# spaces, so it is whatever lies between the guid and the first "<lastmsg> <a.b.c.d:port>" after
# it. That was one pattern, `\s+(.+?)\s+\d+\s+<address>`, and the lazy name re-walked every run
# of blanks in the row at each character it grew by: quadratic in a row's blanks. The row is now
# read in the same order the pattern read it — each run of blanks is tried ONCE, as the gap in
# front of the lastmsg column — so the answers are the pattern's, in linear time.
# The ping column holds a number, or the client's state while it is not yet in the game:
# CNCT/ZMBI (Quake III 1.32, ET:Legacy, CoD; ET:Legacy's DEMO too; CoD4X's PRIM, a client that
# has loaded but not yet entered), CON/ZMB (ioquake3, iortcw, OpenJK). A row with a state word
# was not read at all. (The row-with-address pattern below and _R14B_IDT3_HEAD_FIELDS_RE spell
# the alternation out: part06's anchor gate reads a pattern only when it is one literal.)
_IDT3_ROW_HEAD_RE = re.compile(r"\s*(\d+)\s+(-?\d+)\s+(\d+|CNCT|ZMBI|PRIM|DEMO|CON|ZMB)\s+(\S+)(\s+)")
_IDT3_ADDR_RE = re.compile(r"\d+\s+\d{1,3}(?:\.\d{1,3}){3}:\d+")
_BLANKS_RE = re.compile(r"\s+")
# The fallback for rows with no address column: num score ping guid name(rest). The name starts on
# a non-blank (`\S.*`, not `.+`): a `.+` after `\s+` could split the blanks between them every way.
# Only the case where the row ENDS in blanks after the guid answers differently — there `.+` took
# one blank as the name — and the caller strips a name and skips an empty one, as it does a miss.
_IDT3_ROW_NOADDR_RE = re.compile(r"\s*(\d+)\s+(-?\d+)\s+(\d+)\s+([0-9A-Fa-f]{6,})\s+(\S.*)$")


def _idtech3_row_with_address(ln):
    """Return (num, score, ping, guid, name) for a row that has the address column, else None."""
    head = _IDT3_ROW_HEAD_RE.match(ln)
    if not head or head.end() >= len(ln):
        return None
    name_at = head.end()
    for gap in _BLANKS_RE.finditer(ln, name_at + 1):
        if _IDT3_ADDR_RE.match(ln, gap.end()):
            return head.groups()[:4] + (ln[name_at:gap.start()],)
    # The pattern's last resort: it gave the name a blank of the gap before it. So a row with NO
    # name (the guid, three or more blanks, then lastmsg and address) matched with a one-blank name,
    # which the caller skips. Returning None instead would hand that row to the fallback below,
    # and it would come back as a player named after its own lastmsg and address.
    if len(head.group(5)) >= 3 and _IDT3_ADDR_RE.match(ln, name_at):
        return head.groups()[:4] + (ln[name_at - 2],)
    return None


def _match_idtech3_row(ln):
    """Match one idTech3 status row, with or without the trailing address column (else None).

    The answer is (num, score, ping, guid, name).
    """
    row = _idtech3_row_with_address(ln)
    if row is None:
        m = _IDT3_ROW_NOADDR_RE.match(ln)
        row = m.groups() if m else None
    return row


def _r14b_idt3_row_by_columns(ln, cols):
    """(num, score, ping, id, name) for a row of a table with no guid column, else None.

    Those engines print the name padded, then the columns the header names after "name": ioq3,
    iortcw and OpenJK `^7<address> <rate>` (OpenJK right-aligns the address); Quake III 1.32
    `^7<lastmsg> <address> <qport> <rate>`; ET:Legacy the same plus lastConnectTime. So the row is
    read from the RIGHT, exactly as many fields as the header has after "name", and the name is
    what is left after the columns the header has BEFORE it: a name may hold spaces and digits.
    The colour codes go first, so the engine's own `^7` before the address is not part of either.
    Every field but the address must be a number, which a chat or log line does not end in.

    CoD4X prints two id columns between the ping and the name ("playerid steamid"). A fixed four
    fields made the playerid the name's first word; the head is split into as many fields as the
    header has up to "name", the name is the last of them, and `id` is the playerid (the column
    the CoD guid table's reader took as the guid), "" when there is none.
    """
    n_head = cols.index("name") + 1
    tail_cols = cols[n_head:]
    parts = _strip_q3_colors(ln).rsplit(None, len(tail_cols))
    head = parts[0].split(None, n_head - 1) if len(parts) == len(tail_cols) + 1 else []
    if len(head) != n_head or not _R14B_IDT3_HEAD_FIELDS_RE.fullmatch(" ".join(head[:3])):
        return None
    if not all(_R14B_INT_RE.fullmatch(v) for c, v in zip(tail_cols, parts[1:]) if c != "address"):
        return None
    return head[0], head[1], head[2], (head[3] if n_head > 4 else ""), head[-1]


_R14B_IDT3_HEAD_FIELDS_RE = re.compile(r"[0-9]+ -?[0-9]+ (?:[0-9]+|CNCT|ZMBI|PRIM|DEMO|CON|ZMB)")
_R14B_INT_RE = re.compile(r"-?[0-9]+")


def _parse_idtech3_status(text):
    """Parse a Quake3/CoD `status` reply into [{name, num, guid, steamid, score, time}].

    Rows are 'num score ping guid name … address …' (CoD), or the guid-less layouts read by
    _r14b_idt3_row_by_columns; the name can contain spaces + ^-colour codes. Only the most recent
    table (rows after the last status header) is kept.
    """
    lines = (text or "").splitlines()
    start, cols = _r14b_idt3_table(lines)
    by_columns = cols is not None and "guid" not in cols
    players, seen = [], set()
    for ln in lines[start:]:
        row = _r14b_idt3_row_by_columns(ln, cols) if by_columns else _match_idtech3_row(ln)
        if not row:
            continue
        num = _int_or_none(row[0])
        if num is None or num in seen:
            continue
        name = _strip_q3_colors(row[4]).strip()
        if not name:
            continue
        seen.add(num)
        players.append({"name": name[:64], "num": num, "guid": row[3], "steamid": "",
                        "score": _int_or_none(row[1]), "time": None})
    return players


# The `list` reply's OWN shape: the count prefix, anchored to the start of the line with nothing
# in front of it but the server's own bracketed log prefix ("[12:34:56] [Server thread/INFO]: ").
# A chat line carries the same prefix and then "<Steve> " or a plugin's tag before the message, so
# it cannot reach "There are". Both vanilla spellings of the count are accepted ("N of a max of M"
# and the older "N/M").
#
# The prefix is peeled off in a loop rather than written as `(?:\[[^\]]*\]\s*)*` inside the
# pattern. That form is a quantifier inside a quantifier, which is what ReDoS scanners look for.
# It happens to be linear — each repetition has to consume a literal `[`…`]`, so it cannot spin on
# an empty match — but this pattern is applied to a line a hostile player can write, and "I read
# the backtracking and it is fine" is a worse argument than not writing the shape at all. Each
# pass below removes at least two characters, so the loop is bounded by the line length.
_MC_LOG_PREFIX_RE = re.compile(r"^\s*\[[^\]]*\]\s*")
_MC_LIST_RE = re.compile(
    r"^:?\s*there are\s+(\d+)\s*(?:of a max of\s+\d+|/\s*\d+)\s+players online:",
    re.IGNORECASE)


def _mc_strip_log_prefix(line):
    """Strip the server's own bracketed log prefixes ('[12:34:56] [Server thread/INFO]: ')."""
    prev = None
    while prev != line:
        prev = line
        line = _MC_LOG_PREFIX_RE.sub("", line, count=1)
    return line.lstrip()


def _parse_minecraft_list(text):
    """Parse a Minecraft `list` reply into [{name, …}], or None when there is no reply at all.

    The reply reads 'There are N of M players online: Alice, Bob'; None when the capture holds no
    `list` reply at all.

    This kept the LAST line containing the bare substring "online:", and that is a line a PLAYER
    WRITES: a Minecraft server logs chat to the same stdout the tmux pane captures, so typing
    "online: Notch" in chat once a second lands an attacker-chosen line after the real reply, and
    the last match wins. The Players panel then showed exactly one connected player under the name
    the attacker picked — hiding everyone actually on, including them — and Kick on that row sent
    the admin's `kick` to that name. The two sibling parsers above were hardened against this same
    class (a player called "my uniqueid"; a player called "numscoreping") and now require a shape a
    chat line cannot forge; this one was the one left on a bare substring.

    And None, not [], when nothing matched. [] here means "confirmed empty", so a server that did
    not answer `list` inside the 0.8s capture window used to read as a server with nobody on it —
    or, with an older reply still in the pane, as the players who were on minutes ago. The count is
    cross-checked against the names for the same reason: a reply that arrived half-written (tmux
    wrapping, a capture taken mid-print) is unknown, never a short player list and never zero.
    """
    m, line = None, ""
    for ln in (text or "").splitlines():
        body = _mc_strip_log_prefix(ln)
        hit = _MC_LIST_RE.match(body)
        if hit:
            m, line = hit, body
    if m is None:
        return None
    after = line[m.end():]
    players, seen = [], set()
    for chunk in after.split(","):
        nm = re.sub(r"[^A-Za-z0-9_]", "", chunk)[:32]
        if nm and nm not in seen:
            seen.add(nm)
            players.append({"name": nm, "steamid": "", "num": None, "score": None, "time": None})
    # _int_or_none: the count is the game's own text, and int() raises past 4300 digits — out of
    # console_player_list, which promises never to. A count that is no number is no reply.
    if len(players) != _int_or_none(m.group(1)):
        return None     # a truncated or partial reply is UNKNOWN — not a shorter list, not zero
    return players


def _send_rc(result):
    """The rc of a send_console_command result, or 1 when it is not an (out, err, rc) tuple."""
    return result[2] if isinstance(result, tuple) and len(result) >= 3 else 1


def _r19b_send_failure(rc, err):
    """Why a console send failed, as an i18n.Sentence in the words of what actually happened.

    send_console_command documents ONE failure code: rc 3 with NO_SESSION, no tmux session, i.e.
    the server isn't running. Every other non-zero rc is the panel not reaching the MACHINE: -1 for
    a tailscale/local transport error, 255 for ssh, 1 for a refused `sudo -u`, 127 for no tmux.
    Each was answered "is the server running?" (moderation, the live console's send box), beside a
    page showing that server online. `err` is the command's own stderr, never exception text.
    The routes' _console_send_failure is this, translated for the viewer.
    """
    if rc == 3:
        return i18n.Sentence("That server isn't running, so there's no console session to send to.")
    lines = [ln.strip() for ln in (err or "").splitlines() if ln.strip()]
    if lines:
        return i18n.Sentence("The panel could not run that on the host: {why}", why=lines[-1][:200])
    return i18n.Sentence("The panel could not run that on the host, and it gave no reason.")


def _r19b_send_answer(result):
    """_r19b_send_failure for a send_console_command result that is not an (out, err, rc) tuple too."""
    err = result[1] if isinstance(result, tuple) and len(result) >= 3 else ""
    return _r19b_send_failure(_send_rc(result), err)


# What send_console_command(mark=True) prints before it types: the pane's history_size, cursor_y
# and pane_width.
_R13B_PANE_MARK_RE = re.compile(r"^PANE_MARK (\d{1,9}) (\d{1,6}) (\d{1,6})(?:\n|\Z)", re.M)


# The player-list command where a game's own differs from its engine's. JK2MV's bare `status` cuts
# every name to 15 visible characters (src/server/sv_ccmds.cpp SV_Status_f, Q_PrintStrCopy(…, 0,
# 15, …)) unless it is given `notrunc`: the Players card showed clipped names, and a Kick by name
# took the first exact match, so "LongPlayerNameA" resolved to a lower slot's "LongPlayerNameAB",
# and a name over 15 characters never matched at all. The header is the same either way; a long
# name only pushes the columns after it right, and the row is read from the right.
_R16B_LIST_CMD = {"jk2": "status notrunc"}


def _send_and_capture(server, user, eng, selfname, game_type=None):
    """Send the engine's player-list command and capture the reply: (out, rc), or None.

    None when the send itself failed or anything raised — the capture is never trusted then.
    """
    cmd = _R16B_LIST_CMD.get(game_type or "") or ("list" if eng == "minecraft" else "status")
    try:
        # The SEND's status, not just the capture's. send_console_command returns (out, err, rc)
        # like every other call here and rc is meaningful (3 + NO_SESSION for no live tmux session,
        # non-zero when `sudo -u` or the transport failed) — it was thrown away. On the tailscale
        # and local transports a failed send does not RAISE (_run_via_ssh_cli returns
        # ("", "SSH command timed out", -1)), so the `except` below never saw one; and the capture
        # is a SEPARATE round trip 0.8s later, which can perfectly well succeed after the send
        # failed. What came back then was whatever the pane already held — a PREVIOUS `status`
        # table — parsed and returned as the answer to a question the server was never asked:
        # players who had already disconnected, with their SteamIDs, on rows whose Ban fans out
        # fleet-wide and into GlobalBan. Same idiom moderate() and console_steamid_ban() use.
        #
        # And only what the pane printed AFTER the send. A send that worked with a reply slower
        # than 0.8s (a map change, a load spike) left the capture holding the previous `status`
        # table — the Players card's or a ban's own earlier send — and the parsers take the LAST
        # table, so that one was returned as current: players who had left, and a Ban by name
        # resolved to whoever held that name before. The send prints where the pane stood just
        # before it typed (mark=True), and the capture starts there: no reply yet is no table,
        # which is unknown.
        _sent = _core.send_console_command(server, user, cmd, timeout=12, selfname=selfname,
                                           mark=True)
        if _send_rc(_sent) != 0:
            return None
        mark = _R13B_PANE_MARK_RE.search(_sent[0] or "")
        if mark is None:
            return None
        time.sleep(0.8)   # let the server print its reply into the pane before we capture it
        out, _, rc = capture_console(server, user, selfname=selfname,
                                     since=(int(mark.group(1)), int(mark.group(2)),
                                            int(mark.group(3))))
    except Exception:
        return None
    return out, rc


# A valve reply's own count, printed above its table: "players : 2 humans, 1 bots (24 max)"
# (Source), "players : 2 active (32 max)" (GoldSrc), "players : 2 (24 max)" (Garry's Mod).
_R13B_VALVE_COUNT_RE = re.compile(
    r"\s*players\s*:\s*(\d+)\s+(?:humans?\s*,\s*(\d+)\s+bots?|active\b|\(\d+\s+max\))", re.I)


def _r13b_reply_complete(eng, out):
    """Whether a capture holds a whole valve/idTech3 reply.

    That is its table header, and for valve no fewer rows than its own `players :` line counts.
    The capture is only what the pane printed after the send (capture_console's `since`), so a
    reply that has not arrived has no header — and the parsers read rows with no header as a
    table that starts at the top, which made "no reply yet" an empty server. A valve reply caught
    part-way through printing had nothing to check it against, unlike Minecraft's (whose count
    _parse_minecraft_list compares): a short player list, read as the whole one.
    """
    lines = (out or "").splitlines()
    if eng == "idtech3":
        return _idtech3_table_start(lines) > 0
    head = None
    for i, ln in enumerate(lines):
        if _r14b_valve_header(ln):
            head = i
    if head is None:
        return False
    for ln in reversed(lines[:head]):
        m = _R13B_VALVE_COUNT_RE.match(ln)
        if m:
            return _r35a_valve_rows_cover(m, out)
    return True


def _r35a_valve_rows_cover(m, out):
    """Whether `out`'s table holds no fewer rows than the `players :` line `m` counts.

    _int_or_none, as _parse_minecraft_list: int() raised past 4300 digits, out of the callers that
    promise never to. A count that is no number is an incomplete reply.
    """
    want, bots = _int_or_none(m.group(1)), _int_or_none(m.group(2) or 0)
    if want is None or bots is None:
        return False
    return len(_parse_valve_status(out)) >= want + bots


def _parse_player_reply(eng, out):
    """Parse a captured player-list reply with the engine's own parser.

    None when the capture holds no complete reply (_r13b_reply_complete).
    """
    if eng == "minecraft":
        return _parse_minecraft_list(out)
    if not _r13b_reply_complete(eng, out):
        return None
    if eng == "idtech3":
        return _parse_idtech3_status(out)
    return _parse_valve_status(out)


def console_player_list(server, user, game_type, selfname=None):
    """Player list from the game's OWN console.

    The only source that yields the identifiers needed to kick/ban precisely (SteamIDs for valve,
    slot numbers for idTech3). Sends the list command, then captures + parses the pane. Returns a
    list (possibly empty), or None for a non-console game. Never raises.
    """
    eng = game_engine(game_type)
    if not eng:
        return None
    # NONE for "could not read", [] only for a table that really had no rows in it. These both
    # answered [], and player_list's `or []` then turned a stopped server into a confirmed-empty
    # one: the bot's /players said "no players connected" about a server that was down. Its own
    # docstring already draws the distinction ("an empty list for a confirmed-empty server, or
    # None when it can't be read"); only the code did not.
    got = _send_and_capture(server, user, eng, selfname, game_type)
    if got is None:
        return None
    out, rc = got
    if rc != 0 or not out or "NO_SESSION" in out:
        return None
    return _parse_player_reply(eng, out)


# The `hostname:` line of a valve/idTech3 `status` reply. The keyword must be the first thing on
# its line, blanks aside, and it is looked for line by line: the old pattern's `^\s*` in front of it
# crossed newlines and re-walked every blank line below each line start, quadratic in a run of
# empty lines.
_HOSTNAME_KEY_RE = re.compile(r"(?:hostname|sv_hostname)", re.IGNORECASE)


def _hostname_key_end(out):
    """Return where the keyword ends on the first line that starts with it, or -1 for none."""
    at = 0
    for line in out.split("\n"):
        m = _HOSTNAME_KEY_RE.match(line, len(line) - len(line.lstrip()))
        if m:
            return at + m.end()
        at += len(line) + 1
    return -1


def _status_hostname(out):
    r"""Return the server name a console `status` reply advertises, as its line holds it, or None.

    It answers what `^\s*(?:hostname|sv_hostname)\s*:?\s*(.+?)\s*$` (MULTILINE, IGNORECASE)
    captured, wherever console_status can tell the difference. That pattern's `(.+?)\s*$` retried
    the whole tail of the line at each character of the name: quadratic in a name holding a long run
    of blanks. What it captured is the first non-blank after the keyword (and after a colon, if
    one comes first), to the end of that line, and blanks before the name may span lines. After a
    colon with nothing but blanks to the end of the reply it captured a blank, which console_status
    reads as no name, or the colon itself when those blanks were all newlines.
    """
    end = _hostname_key_end(out)
    if end < 0:
        return None
    value = out[end:].lstrip()
    if value.startswith(":"):
        after = value[1:].lstrip()
        if not after:
            return None if value[1:].strip("\n") else ":"
        value = after
    return value.split("\n", 1)[0].rstrip()


def console_status(server, user, game_type, selfname=None):
    """One console `status`/`list` capture → (players, name), from a SINGLE round-trip.

    The parsed player list AND the server's advertised in-game name (the valve/idTech3 `hostname:`
    line). For monitoring._server_slots(allow_console=True), so a server gamedig can't query (e.g.
    no GSLT) isn't hit with two separate `status` sends per read — which would spam the very
    console an admin is watching. No background poll passes allow_console=True: the pollers never
    type into a console.

    Returns (None, None) for a non-console game or on failure — NOT ([], None). An empty list is
    "confirmed empty", and this returned it for a send that never arrived, a capture that failed
    and a game with no console at all, which is the same conflation console_player_list's contract
    exists to avoid. Never raises.
    """
    eng = game_engine(game_type)
    if not eng:
        return None, None
    # The send's status too — see _send_and_capture for what dropping it cost: the capture is a
    # separate round trip and succeeds happily after a send that never landed, so the pane's
    # PREVIOUS table was returned as the current one.
    got = _send_and_capture(server, user, eng, selfname, game_type)
    if got is None:
        return None, None
    out, rc = got
    if rc != 0 or not out:
        return None, None
    players = _parse_player_reply(eng, out)
    name = None
    if eng in ("valve", "idtech3"):
        advertised = _status_hostname(out)
        if advertised:
            name = " ".join(_strip_q3_colors(advertised).split())[:120] or None
    return players, name


def _gamedig_player_list(server, user, game_type=None, port=None, query_type=None):
    """Player list via gamedig — the PRIMARY source.

    Returns a list ([{name, …}], possibly empty for a confirmed-empty server) when gamedig could
    query the game, or None when it couldn't (no gamedig type, no port, or the query failed) so the
    caller can fall back to the console. Never raises. Names carry score/time where the game
    reports them; no kick/ban ids (those come from the console on demand).
    """
    if not _core.game_idents_ok(user):
        return None      # refused, which is "could not query" — never an empty server
    gdtype = cron._gamedig_type(game_type, query_type)
    port = _core._r20b_query_port(port)   # a REAL inf port row is "no port", not an OverflowError
    if not gdtype or not port:
        return None
    # Player fields are protocol-specific in gamedig: Source/valve exposes score + time (seconds
    # connected); Quake3/idTech3 (cod) exposes `frags` and no time. Pull score from score OR frags
    # so cod shows a score too; time stays null where the game doesn't report it. `c` is the
    # reply's own head count (_core.GAMEDIG_HUMANS_JQ), so an empty list can be told from an empty
    # server: see _gamedig_players_from_output.
    jqf = ('{p:[.players[] | {name:(.name // ""), '
           'score:(.raw.score // .score // .raw.frags // .frags // null), '
           'time:(.raw.time // .time // null)}], c:%s}' % _core.GAMEDIG_HUMANS_JQ)
    cmd = (f"gamedig --type {gdtype} {cron.gamedig_target(server, gdtype, port)} 2>/dev/null "
           f"| jq -c {_core._quote(jqf)} 2>/dev/null")
    try:
        out, _, _ = _core.shell_as_game_user(server, user, cmd, timeout=25)
    except Exception:
        return None
    return _gamedig_players_from_output(out)


def _gamedig_players_from_output(out):
    """The player list from the jq-reduced gamedig output ({p: list, c: head count}), or None.

    None when there is nothing to read — and when the list has no names while the reply's own count
    says someone is on. A Minecraft Bedrock reply never carries a list (numplayers is all its ping
    returns), nor does a Java server hiding its players or a Source server that does not answer
    A2S_PLAYER, and an empty list was read as a confirmed-empty server: the Players panel and the
    chat bot's /players said "no players connected" with people on. Unknown lets the on-demand
    console fallback answer instead.
    """
    line = next((ln.strip() for ln in reversed((out or "").splitlines())
                 if ln.strip().startswith("{")), "")
    if not line:
        return None
    try:
        import json as _json
        data = _json.loads(line)
    except (ValueError, TypeError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    rows = _gamedig_player_rows(data.get("p"))
    if not rows and data.get("c") != 0:
        return None      # nobody named, and the count is not a counted 0: unknown, not empty
    return rows


def _gamedig_player_rows(data):
    """Player rows from the decoded gamedig list (`p`): named entries only, name capped at 64."""
    players = []
    for p in (data if isinstance(data, list) else []):
        if isinstance(p, dict):
            name = str(p.get("name") or "").strip()
            if name:
                players.append({"name": name[:64], "steamid": "", "num": None,
                                "score": p.get("score"), "time": p.get("time")})
    return players


# The server page's Players card polls /playerlist every 15 s per open page, and each poll was its
# own `sudo -u <account> gamedig` run: two viewers of one server, or one viewer and a quick re-poll,
# paid twice for one answer. A list gamedig READ is kept this long, keyed by what was queried, and
# a second caller that arrives while a query is running waits for it instead of starting another.
#
# Longer than the page's 15 s period, plus a margin for the request itself: at 10 s it expired
# before every poll, so a lone viewer ran gamedig on every poll (measured 4 per minute, 2.4 s each)
# and the cache never answered. Now a lone viewer asks every other poll. What changes the list is
# never served from it: a read the page asks for itself (the refresh button, the re-read after a
# kick) replaces the entry, and a start, stop or restart drops the host's entries (forget_lists).
_PLAYERLIST_TTL = 20
_playerlist_cache = _core.register_remote_cache({})   # {(remote_id, port, gdtype): (expiry, list)}
_playerlist_locks = _core.register_remote_cache({})
_playerlist_guard = threading.Lock()


def _playerlist_lock(key):
    with _playerlist_guard:
        lock = _playerlist_locks.get(key)
        if lock is None:
            lock = _playerlist_locks[key] = threading.Lock()
        return lock


def _playerlist_hit(key):
    """The freshest shared answer for `key`: (True, list or None), or None when there is none.

    Two places hold one. This module's own reads (the timed poll's, and the refresh the page asks
    for), and the player poller's batch, which reads the same gamedig reply for the dashboard's
    counts every 45 s (cron.batch_list): with a batch list at hand the timed poll runs no gamedig of
    its own. The newer of the two answers. A batch reply whose list has no names while its count
    says someone is on is "cannot be read" (None), as _gamedig_players_from_output reads it.
    """
    now = time.time()
    hit = _playerlist_cache.get(key)
    own = (hit[0] - _PLAYERLIST_TTL, hit[1]) if hit and hit[0] > now else None
    batch = cron.batch_list(key)
    if batch is not None and (own is None or batch[0] > own[0]):
        rows = _gamedig_player_rows(batch[1].get("p"))
        return True, (rows if rows or batch[1].get("c") == 0 else None)
    if own is not None:
        return True, [dict(p) for p in own[1]]
    return None


def _gamedig_player_list_shared(server, user, game_type, port, query_type):
    """_gamedig_player_list through the short shared cache. Only a list gamedig read is stored."""
    key = _list_key(server, user, game_type, port, query_type)
    if key is None:
        return _gamedig_player_list(server, user, game_type, port, query_type)
    hit = _playerlist_hit(key)
    if hit is not None:
        return hit[1]
    with _playerlist_lock(key):
        hit = _playerlist_hit(key)
        if hit is not None:
            return hit[1]
        pl = _gamedig_player_list(server, user, game_type, port, query_type)
        _keep_list(key, pl)
        return pl


def _keep_list(key, pl):
    """Store a list gamedig read under `key` for the shared poll; None (no reading) stores nothing."""
    if pl is not None and key is not None:
        _playerlist_cache[key] = (time.time() + _PLAYERLIST_TTL, [dict(p) for p in pl])


def _list_key(server, user, game_type, port, query_type):
    """The shared cache's key for this read, or None when it is not one the cache holds."""
    gdtype = cron._gamedig_type(game_type, query_type)
    port = _core._r20b_query_port(port)   # a REAL inf port row is "no port": nothing to query
    if not _core.game_idents_ok(user) or not gdtype or not port:
        return None
    return (getattr(server, "id", None), port, gdtype)


def forget_lists(remote_id):
    """Drop every shared player list of one host: its servers were started, stopped or restarted."""
    for cache in (_playerlist_cache, cron._batch_lists):
        for key in [k for k in list(cache) if k[0] == remote_id]:
            cache.pop(key, None)


def player_list(server, user, game_type=None, port=None, query_type=None, selfname=None,
                allow_console=False, shared=False):
    """Connected players for the Players panel.

    gamedig is the PRIMARY source (names + score/time, and it never touches the game console). The
    game's own console (`status`/`list`) is only used when gamedig can't query the game AND the
    caller explicitly opts in with allow_console=True — so a background/timer poll never issues a
    console command; only an on-demand user action does.
    Returns [{name, steamid, num, score, time}] (steamid/num set only when the list came from the
    console), an empty list for a confirmed-empty server, or None when it can't be read over the
    network and the console wasn't allowed. Never raises.

    `shared=True` is for the page's timed poll: it may be answered by a list gamedig read in the
    last _PLAYERLIST_TTL seconds. An explicit refresh (after a kick, say) passes False and asks,
    and what it read becomes the shared list.
    """
    if shared:
        pl = _gamedig_player_list_shared(server, user, game_type, port, query_type)
    else:
        pl = _gamedig_player_list(server, user, game_type, port, query_type)
        # The fresh read replaces the shared one, so the next timed poll does not bring back a
        # list from before it (a kicked player, for up to _PLAYERLIST_TTL).
        _keep_list(_list_key(server, user, game_type, port, query_type), pl)
    if pl is not None:
        return pl                       # gamedig answered (players, or a confirmed-empty server)
    if allow_console and game_engine(game_type):   # explicit, on-demand console read only
        # No `or []`: None here means the console could not be read, which is not the same
        # answer as "nobody is playing" and is the distinction this function's contract turns on.
        return console_player_list(server, user, game_type, selfname=selfname)
    return None                         # can't read over the network; console not requested


def is_player_queryable(game_type, query_type=None):
    """True if the panel can show a live player list.

    That takes a console engine (valve/idTech3/Minecraft) or a gamedig type (built-in map or a
    per-server override).
    """
    return bool(game_engine(game_type)) or bool(cron._gamedig_type(game_type, query_type))


# Bedrock Dedicated Server's console has NO `ban` command. Banning on Bedrock is the allowlist
# (`allowlist add/remove`, renamed from `whitelist` in 1.18.10); `/ban` is Java-only. LinuxGSM's
# Bedrock game is "mcb"; "mcbe" was here too and matches no LinuxGSM game.
_MC_NO_BAN = frozenset({"mcb"})

# The idTech3 ban, per game, for the slot `status` printed; a game not here has no console command
# that bans one connected player by slot, and its Ban is refused (_mod_unsupported_reason).
# `banclient <slot>` was sent to all of them, and it bans only on the CoD engines (stock CoD and
# CoD4X register banClient, which writes the ban and drops the player). Elsewhere it did nothing:
#   * Quake III 1.32 (LinuxGSM's q3server runs id's q3ded), ioquake3 and iortcw: SV_BanNum_f only
#     sends `banUser <ip>` to id's authorize server — the player is not dropped, and no ban list
#     is written;
#   * JK2MV (LinuxGSM's jk2server) registers no ban at all; the game's `addip` takes an address
#     mask, not a slot;
#   * Enemy Territory / ET:Legacy: the engine has none, and the game's own `ban` takes a NAME
#     (ET:Legacy falls back to a name match when the slot is empty — another player).
# tmux send-keys exited 0 regardless, so the panel answered "Done." and wrote a success row while
# the player stayed on. iortcw (LinuxGSM's rtcwserver, `iowolfded`) keeps ioq3's address ban
# list: `banaddr <clientnum>` bans that client's address and writes serverbans.dat
# (SV_AddBanToList), but does not drop them, so the kick follows. It refuses an empty slot
# ("Playernum N does not exist") rather than resolve it to someone else.
_R15B_IDT3_BAN = {
    "cod": "banclient {n}", "coduo": "banclient {n}", "cod2": "banclient {n}",
    "cod4": "banclient {n}", "codwaw": "banclient {n}",
    "rtcw": "banaddr {n}; kicknum {n}",
}


def _r15b_can_ban(game_type):
    """Whether this game's console has a ban command the panel sends (see _R15B_IDT3_BAN)."""
    gt = (game_type or "").lower()
    if gt in _MC_NO_BAN:
        return False
    return game_engine(gt) != "idtech3" or gt in _R15B_IDT3_BAN


def moderation_caps(game_type):
    """Which moderation actions this game's console supports: {kick, ban, say}.

    Driven by the engine family, so every game of a family is covered. Non-console games get
    nothing (view-only).

    `ban` is dropped for Bedrock: _ENG_MINECRAFT covers mcb alongside the Java families, so
    this answered ban=True for a console with no ban command, the detail page rendered the button,
    and sending `ban <name>` into the pane got "Unknown command" while tmux send-keys exited 0 —
    "Done.", a success audit row, and the griefer still connected. The same for the idTech3
    games whose console cannot ban by slot (_R15B_IDT3_BAN).
    """
    if game_engine(game_type):      # valve, idtech3 and minecraft all support kick + say
        return {"kick": True, "ban": _r15b_can_ban(game_type), "say": True}
    return {"kick": False, "ban": False, "say": False}


# SECURITY: player names come FROM the game, so a hostile player can set a name containing console
# metacharacters. ';' chains commands (Source), quotes/backticks break arg parsing, and CR/LF would
# inject a whole new console line — strip them before the name/message goes into a console command.
_MOD_BAD_CHARS = str.maketrans({c: None for c in ';"`\r\n\t\x00'})


def _mod_sanitize(s, maxlen=64):
    return str(s or "").translate(_MOD_BAD_CHARS).strip()[:maxlen]


# What moderate() answers for a player name holding a control character (C0, or DEL), which
# send_console_command refuses to type: it is a keystroke to the pane, not text. Refused rather than
# stripped: "\x07Bob" stripped is "Bob", and kick "Bob" kicks whoever else is called that. It read as
# "Console not reachable — is the server running?" about a server that was running.
R18A_NAME_CONTROL = ("That player's name contains a control character, which can't be typed into the "
                     "console — kick or ban them from the server console directly.")


# What a kick or ban BY NAME answers for a name holding one of _MOD_BAD_CHARS' printable
# characters (`;`, `"` or a backtick; Steam persona names allow all three). Refused for the reason
# R18A_NAME_CONTROL is: stripped, "Bob;" is "Bob", and kick "Bob" kicks the innocent "Bob" while the
# griefer stays — or kicks no one and still answers "Done.".
R19B_NAME_UNTYPABLE = ("That player's name contains a character that can't be typed into the console "
                       "safely — kick or ban them from the server console directly.")


def _r19b_name_refusal(target):
    r"""Why a kick/ban by the name `target` is refused, or None when the name goes in as it is.

    Read on the name as the player list gave it, BEFORE _mod_sanitize: that strips the tab, CR, LF
    and NUL too, so a refusal read on its output never saw them and "Bo\tb" was kicked as "Bob". The
    ends are trimmed first: both player lists already trim every name they show.
    """
    raw = str(target or "").strip()[:64]
    if _core.console_has_control(raw):
        return R18A_NAME_CONTROL
    if raw != raw.translate(_MOD_BAD_CHARS):
        return R19B_NAME_UNTYPABLE
    return None


class _NoOnePlayer(dict):
    """An empty, falsy answer of _resolve_from_console that says why it found no one player."""

    __slots__ = ()


# Falsy and empty, so every caller that reads "no player" from a None still does (`hit or {}`,
# `p.get(...)`); the ones that must tell these apart from "nobody by that name" test them with `is`.
CONSOLE_UNREAD = _NoOnePlayer()         # the console list could not be read
CONSOLE_AMBIGUOUS = _NoOnePlayer()      # more than one listed player the name can mean
CONSOLE_LIST_UNREAD = ("Couldn't read the player list from the game's console just now, so the panel can't tell "
                       "which player that is. Try again.")
VALVE_NAME_SHARED = ("More than one connected player has that name, so a Kick by name could remove the wrong one. "
                     "Ban by SteamID, or kick them from the server console by their user id.")


def _resolve_from_console(server, user, game_type, name, selfname):
    """Find a player by name in the game's console list and return their {name, num, steamid, …}.

    Used to resolve the kick/ban identifier (slot number / SteamID) when the list on screen came
    from gamedig, which doesn't carry those ids. Returns the one listed player the name can mean,
    or None when it is no one, or more than one (the first of them could be the wrong player).
    A console that could not be read answers CONSOLE_UNREAD, not None: it measured nothing, and
    "Couldn't find that player" sent the admin looking for a player who may well be there. More
    than one match answers CONSOLE_AMBIGUOUS (also falsy), for the Kick by name that must refuse it.
    Only runs when someone actually clicks kick/ban — no continuous polling.
    """
    if not (name or "").strip():
        return None
    listed = console_player_list(server, user, game_type, selfname=selfname)
    if listed is None:
        return CONSOLE_UNREAD
    hits = console_name_matches(game_type, listed, name)
    return hits[0] if len(hits) == 1 else (CONSOLE_AMBIGUOUS if hits else None)


def console_name_matches(game_type, listed, name):
    """The players of a console list (`listed`) that the name `name`, as a list on screen shows it, can mean."""
    if game_engine(game_type) == "idtech3":
        return _r18b_idt3_matches(listed, name)
    # Source/GoldSrc: gamedig's valve protocol shows the name exactly as the console does (it
    # strips nothing), so only the same name is the same player. Colour-stripping here made a
    # departed "Bob" resolve to a connected "^1Bob" (or, with gamedig's wider stripping,
    # "^_^ Bob"), and a ban by name then banned THAT player's SteamID, fleet-wide with scope
    # "all".
    want = (name or "").strip()
    return [p for p in listed if want and (p.get("name") or "").strip() == want]


def _r18b_idt3_matches(listed, name):
    r"""The listed idTech3 players `name` can mean (the console list is already `^digit`-stripped).

    A name that still holds a `^` code came from the console list itself, so only the same name
    matches. Otherwise it may be gamedig's, which strips `^` and ANY character after it (its quake3
    protocol: /\^(X.{6}|.)/), as id's Quake III 1.32 and JK2MV's 1.02 colour mode read a colour
    code: the console keeps "^aBob" while gamedig shows "Bob", so every console name that strips
    to "Bob" is a candidate. "Bob", "^1Bob" and "^aBob" are all one "Bob" on screen, and taking the
    exact one first sent a Kick or an rtcw address ban aimed at "^aBob" to the plain "Bob".
    """
    want = _strip_q3_colors(name).strip()
    if want != _r17b_wide_strip(want):
        return [p for p in listed if _strip_q3_colors(p.get("name") or "").strip() == want]
    return [p for p in listed if want and _r17b_wide_strip(p.get("name")) == want]


_MOD_IDENT_KEYS = ("steamid", "num")


def _moderation_ident(ident):
    """The (steamid, num) a moderate() call was given, refusing any other keyword.

    They arrive as keywords only; an unknown one is the same TypeError a misspelled parameter
    always raised, so a typo cannot silently turn into a ban with no identifier.
    """
    unknown = sorted(set(ident) - set(_MOD_IDENT_KEYS))
    if unknown:
        raise TypeError("moderate() got an unexpected keyword argument %r" % unknown[0])
    return ident.get("steamid", ""), ident.get("num", "")


def _mod_unsupported_reason(game_type, eng, action):
    """Why an action this game's console cannot take was refused.

    Bedrock gets its own reason, because "isn't supported" is not actionable: BDS has no ban
    command at all (see _MC_NO_BAN), and banning there is the allowlist. Until moderation_caps
    dropped it, this fell through to the minecraft branch, sent `ban <name>` into the pane,
    and `tmux send-keys` exited 0 for a command the game answered with "Unknown command" — so
    the panel flashed "Done.", wrote a success audit row, counted the Bedrock servers in
    "Also banned on N other servers", and the griefer reconnected immediately. Same reasoning
    as the space-in-name refusal in _mod_minecraft_cmd: a ban that silently does nothing is worse
    than a button that says why it stopped.
    """
    if action == "ban" and eng == "minecraft" and (game_type or "").lower() in _MC_NO_BAN:
        return ("Bedrock servers have no ban command — remove the player from the "
                "server's allowlist instead.")
    if action == "ban" and eng == "idtech3":
        return ("This game's console has no command that bans a player by slot — kick them, "
                "and ban their address in the server's own config.")
    return "That action isn't supported for this game."


def _mod_say_cmd(message):
    """(console command, None) for an announcement, or (None, why) when there is nothing to say."""
    # An announcement's control characters are dropped, not refused: they are no part of what is
    # said, and send_console_command would refuse the whole line ("Console not reachable").
    msg = "".join(c for c in _mod_sanitize(message, 200) if not _core.console_has_control(c)).strip()
    if not msg:
        return None, "Nothing to announce."
    return "say %s" % msg, None


def _mod_valve_cmd(action, target, steamid, resolve):
    """(console command, None) for a Source/GoldSrc kick or ban, or (None, why) when refused.

    Kick by name, ban by SteamID; `resolve()` looks the player up on the console when the list on
    screen came from gamedig and carries no SteamID.
    """
    if action == "kick":
        nm = _mod_sanitize(target, 64)
        if not nm:
            return None, "No player selected."
        why = _r19b_name_refusal(target)
        if why:
            return None, why
        # The engine kicks the first player whose name matches, and Steam names are not unique: with
        # two "Bob"s connected it removed whichever came first while the audit row named the one the
        # admin meant. A console read that shows the name twice refuses; any other answer kicks by
        # name as before (an unread or unparsed console list is no evidence of a second player).
        if resolve() is CONSOLE_AMBIGUOUS:
            return None, VALVE_NAME_SHARED
        return 'kick "%s"' % nm, None
    sid = _sanitize_steamid(steamid)
    if not sid:      # list came from gamedig (no SteamID) — resolve it on the console now
        p = resolve()
        if p is CONSOLE_UNREAD:
            return None, CONSOLE_LIST_UNREAD
        sid = _sanitize_steamid(p.get("steamid")) if p else ""
    if not sid:
        return None, "Couldn't find that player's SteamID to ban them."
    # banid <0=permanent> <id> kick — the `kick` keyword boots them if they're connected
    # right now (banid without it only blocks future joins); writeid persists to the ban file.
    return "banid 0 %s kick; writeid" % sid, None


# What a kick or ban answers when the slot posted no longer holds the player named: idTech3 hands a
# freed slot to the next player who joins, so a list on screen that is a minute old kicked (or, on
# CoD, banned) whoever took the slot, while the audit row named the player who had left.
IDT3_SLOT_MOVED = ("That player is no longer in that slot (they left, or someone else joined in it). "
                   "Refresh the player list and try again.")
IDT3_LIST_UNREAD = ("Couldn't read the player list from the game's console just now, so the panel can't check who "
                    "is in that slot. Try again.")


def _idt3_slot_holds(listed, slot, name):
    """True when the console list, read now, has a player `name` can mean in slot `slot`."""
    here = [p for p in listed if _sanitize_slotnum(p.get("num")) == slot]
    return bool(here) and bool(_r18b_idt3_matches(here, name))


def _idt3_slot(num, resolve, target, listing):
    """(slot, None) for _mod_idtech3_cmd, or (None, why).

    The posted slot while it still holds `target`, else the slot the console list gives the name.
    """
    slot = _sanitize_slotnum(num)
    if slot is None:     # list came from gamedig (no slot number) — resolve it on the console now
        p = resolve()
        if p is CONSOLE_UNREAD:
            return None, CONSOLE_LIST_UNREAD
        slot = _sanitize_slotnum(p.get("num")) if p else None
    elif (target or "").strip() and listing is not None:
        listed = listing()
        if listed is None:      # the console was not read: no measurement of who holds the slot
            return None, IDT3_LIST_UNREAD
        if not _idt3_slot_holds(listed, slot, target):
            return None, IDT3_SLOT_MOVED
    if slot is None:
        return None, "Couldn't find that player on the server."
    return slot, None


def _mod_idtech3_cmd(action, num, resolve, game_type="", target="", listing=None):
    """(console command, None) for an idTech3 kick or ban by slot number, or (None, why).

    The ban is the game's own (_R15B_IDT3_BAN); moderate() has already refused a game with none.
    With a player's name (`target`) beside the slot, `listing()` reads the console's player list
    now and the slot is used only while it still holds that player.
    """
    slot, why = _idt3_slot(num, resolve, target, listing)
    if why:
        return None, why
    if action == "kick":
        return "clientkick %d" % slot, None
    ban = _R15B_IDT3_BAN.get((game_type or "").lower())
    if ban is None:
        return None, _mod_unsupported_reason(game_type, "idtech3", action)
    return ban.format(n=slot), None


def _mod_minecraft_cmd(action, target):
    """(console command, None) for a Minecraft kick or ban by name, or (None, why) when refused."""
    nm = _mod_sanitize(target, 64)
    if not nm:
        return None, "No player selected."
    why = _r19b_name_refusal(target)
    if why:
        return None, why
    # `kick <player> [reason]` — the name and the reason are separated by a SPACE, and
    # _MOD_BAD_CHARS does not strip one. That is right for Source and idTech3, whose consoles
    # separate on ';' and newline only, and wrong here: _ENG_MINECRAFT covers mcb (Bedrock),
    # whose gamertags may contain spaces, and a gamedig-sourced list carries the
    # raw name (only _parse_minecraft_list sanitises, and that is the console path). So a
    # player named "<someone else> griefing" sends the admin's kick to that someone else.
    # There is no quoting that is correct across Java and Bedrock, so this refuses
    # rather than guessing — a misdirected ban is worse than a button that says why it stopped.
    if re.search(r"\s", nm):
        return None, ("That player's name contains a space, which this game's console reads "
                      "as the start of the reason — kick or ban them from the server "
                      "console directly.")
    if nm.startswith("@"):
        # A target selector (@a every player, @e every entity, @r, @p, @s): `ban @a` banned everyone on.
        # No Java name or Bedrock gamertag starts with '@'.
        return None, R40_MC_SELECTOR
    return "%s %s" % ("kick" if action == "kick" else "ban", nm), None


R40_MC_SELECTOR = ("That name starts with '@', which this game's console reads as a target selector (every "
                   "player at once, for @a) — kick or ban them from the server console directly.")


def moderate(server, user, game_type, action, target="", message="", selfname=None, **ident):
    """Kick/ban a player or announce a message through the game's own console.

    Dispatched by engine:
      • valve (Source/GoldSrc): kick by name, ban by SteamID, say
      • idTech3 (CoD/Quake3):   kick/ban by slot number, say
      • minecraft:              kick/ban by name, say
    Names/messages are sanitized (and the SteamID/slot re-validated) so a hostile name can't inject
    a console command. Returns (ok, msg).

    The player's console identifiers come as keywords only — `steamid=` (valve) and `num=`
    (idTech3 slot) — and any other keyword is refused with a TypeError (see _moderation_ident).
    """
    steamid, num = _moderation_ident(ident)
    eng = game_engine(game_type)
    if action not in ("kick", "ban", "say") or not moderation_caps(game_type).get(action):
        return False, _mod_unsupported_reason(game_type, eng, action)

    def resolve():
        return _resolve_from_console(server, user, game_type, target, selfname)

    def listing():
        return console_player_list(server, user, game_type, selfname=selfname)

    if action == "say":
        cmd, why = _mod_say_cmd(message)
    elif eng == "valve":
        cmd, why = _mod_valve_cmd(action, target, steamid, resolve)
    elif eng == "idtech3":
        cmd, why = _mod_idtech3_cmd(action, num, resolve, game_type, target, listing)
    elif eng == "minecraft":
        cmd, why = _mod_minecraft_cmd(action, target)
    else:
        return False, "That action isn't supported for this game."
    if why:
        return False, why

    return _r16b_send_moderation(server, user, cmd, selfname, game_type, action)


def _r16b_send_moderation(server, user, cmd, selfname, game_type, action):
    """Send moderate()'s console command: (ok, msg).

    A ban pair whose ban can be refused is read back for that refusal (_r16b_ban_checked).
    """
    # _mod_sanitize drops only the characters that split a console line, so an ESC in an
    # announcement or a control byte in a player's name reached send_console_command, which refuses
    # the line, and its rc read here as a send that failed for another reason. The builders now
    # drop (_mod_say_cmd) or refuse (_r19b_name_refusal) them; this is the backstop for a line a
    # builder added later lets one through.
    if _core.console_has_control(cmd):
        return False, i18n.Sentence("A console command can't contain control characters or line breaks.")
    if action == "ban" and (game_type or "").lower() in _R16B_BAN_REFUSED:
        return _r16b_ban_checked(server, user, cmd, selfname, game_type)
    out = _core.send_console_command(server, user, cmd, timeout=15, selfname=selfname)
    rc = _send_rc(out)
    return (rc == 0), ("Done." if rc == 0 else _r19b_send_answer(out))


# What a ban command prints when it banned nothing, for the games whose ban is a command pair
# (_R15B_IDT3_BAN). iortcw's `banaddr <clientnum>` (MP/code/server/sv_ccmds.c SV_AddBanToList)
# refuses a bot or a local client and a full ban list, while the `kicknum` after it still drops the
# player: the panel answered "Done." and wrote a success row for a kick that was no ban, and the
# player could rejoin. Its other errors (an empty slot) are the kick's too.
#
# "supersedes" is two cases. "Error: Ban <net> supersedes ban <ip>" is a broader BAN already
# covering the address: the player stays banned, so that is not a refusal. "Error: Exception <net>
# supersedes ban <ip>" is an `exceptaddr` range that covers the player: the ban was NOT added,
# and it never will be while the exception stands (review 1012b) — that has its own answer.
#
# Each is a LINE PREFIX, matched at the start of a console line: the engine's `Error: ` begins the
# line, while a player who types the words in chat is echoed as `say: <name>: …`, so chat cannot
# turn a ban that landed into a reported refusal.
_R16B_BAN_REFUSED = {
    "rtcw": ("Error: Can ban players connected via the internet only",
             "Error: Maximum number of bans/exceptions exceeded",
             "Error: Exception "),
}
# The refusal (above) whose answer is the exception's, not the bot/full-list one.
_R17B_BAN_EXCEPTED = "Error: Exception "


def _r17b_ban_refusal(out, game_type):
    """The refusal prefix the ban's reply starts a line with, or None when it starts none."""
    for ln in (out or "").splitlines():
        ln = ln.strip()
        for w in _R16B_BAN_REFUSED[game_type.lower()]:
            if ln.startswith(w):
                return w
    return None


def _r16b_ban_checked(server, user, cmd, selfname, game_type):
    """Send a ban pair and read the reply for the ban's own refusal: (ok, msg) as moderate().

    A reply that has not arrived is not a refusal: the send worked, so it answers as before.
    """
    sent = _core.send_console_command(server, user, cmd, timeout=15, selfname=selfname, mark=True)
    if _send_rc(sent) != 0:
        return False, _r19b_send_answer(sent)
    mark = _R13B_PANE_MARK_RE.search(sent[0] or "")
    if mark is not None:
        time.sleep(0.8)   # let the server print its reply into the pane, as _send_and_capture
        try:
            out, _, rc = capture_console(server, user, selfname=selfname,
                                         since=tuple(int(g) for g in mark.groups()))
        except Exception:  # noqa: BLE001 - an unread reply is the old answer, not a failure
            out, rc = "", 1
        refused = _r17b_ban_refusal(out, game_type) if rc == 0 else None
        if refused == _R17B_BAN_EXCEPTED:
            return False, i18n.Sentence(
                "The player was kicked but not banned: an address exception on this server "
                "(exceptaddr) covers their address, so the server refused the ban. Remove the "
                "exception to ban them.")
        if refused:
            return False, i18n.Sentence(
                "The player was kicked but not banned: this server bans only players connected "
                "over the internet (not a bot or a local client), and its ban list must not be full.")
    return True, "Done."


def console_steamid_ban(server, user, selfname, steamid, unban=False):
    """Ban (or unban) a SteamID on ONE Source/GoldSrc server via its console.

    `banid 0 <id>; writeid` to ban, `removeid <id>; writeid` to lift, using the game's native
    persistent ban list. The SteamID is re-validated to STEAM_x:y:z / [U:x:y] so nothing
    injectable reaches the console.
    Only affects a RUNNING server (needs a live console). (ok, reason) where reason is a fixed word:
    'banned' / 'unbanned' / 'invalid' / 'offline' / 'failed'.
    """
    sid = _sanitize_steamid(steamid)
    if not sid:
        return False, "invalid"
    # the `kick` keyword boots a connected player too (banid alone only blocks future joins); unban lifts it
    cmd = ("removeid %s; writeid" % sid) if unban else ("banid 0 %s kick; writeid" % sid)
    out = _core.send_console_command(server, user, cmd, timeout=15, selfname=selfname)
    rc = out[2] if isinstance(out, tuple) and len(out) >= 3 else 1
    if rc == 3:
        return False, "offline"
    return (rc == 0), ("unbanned" if unban and rc == 0 else "banned" if rc == 0 else "failed")


def ensure_persistent_bans(server, user, selfname):
    """Make a Source server RELOAD its ban list on every (re)start.

    `banid`/`writeid` persist a SteamID ban to cfg/banned_user.cfg, but the engine only loads that
    file if the server config execs it — without the exec line a ban is silently lost on the next
    map change / restart and the player can rejoin (exactly what bit us: a flapping server dropped
    every ban). Append the exec lines to the LinuxGSM servercfg (`${selfname}.cfg` in the game's
    cfg dir), idempotently. Best-effort; returns True when the line is present/added, False on any
    failure or non-Source layout.
    """
    try:
        _vals = files.lgsm_get_values(server, user, selfname, ["servercfg"])
        if _vals is None:
            return False     # config unreadable: do not guess a filename and append to it
        raw = (_vals.get("servercfg") or "").strip()
        fname = (raw.replace("${selfname}", selfname).replace("$selfname", selfname)
                 or "%s.cfg" % selfname)
        if not re.match(r"^[A-Za-z0-9_.-]+\.cfg\Z", fname):     # guard the value going into `find`
            fname = "%s.cfg" % selfname
        # The home by its path, not `~`: `sudo -u` keeps the caller's HOME wherever a sudoers
        # env_keep holds it, and then this searched the panel account's own home, found nothing
        # and answered False — bans left unpersisted with only that False to say so. The game
        # account's home is /home/<account> by construction (cron.py's runner says the same).
        home = _core._quote("/home/%s/serverfiles" % user)
        inner = (
            f"F=$(find {home} -maxdepth 4 -path '*/cfg/{fname}' 2>/dev/null | head -1); "
            '[ -z "$F" ] && exit 1; '
            'grep -qiE "^[[:space:]]*exec[[:space:]]+banned_user" "$F" && exit 0; '
            'printf "\\n// panel: load persistent bans on every (re)start\\n'
            'exec banned_user.cfg\\nexec banned_ip.cfg\\n" >> "$F"'
        )
        _, _, rc = _core.shell_as_game_user(server, user, inner, timeout=15, selfname=selfname)
        return rc == 0
    except Exception:
        return False


def mod_restart_decision(status, players, force=False):
    """Decide how to handle the restart a mod change needs.

    Given the server `status` ('online'/'offline'/'unresponsive'/'unknown'), the current player
    count (int, or None when unknown), and whether the admin forced it. Pure/side-effect-free so it
    can be tested directly:
      'idle'    — server is stopped; nothing to do (the change loads on next start)
      'restart' — restart now (server is confirmed empty, or the admin forced it)
      'pending' — defer: players are online, or we can't confirm it's empty.

    Only a status of 'offline' is idle, and only STOPPED means offline. 'unresponsive' — a
    session running but not serving — falls through to 'pending' and keeps the request queued,
    because clearing it would throw away something the operator asked for without doing it.
    """
    if status == "offline":
        return "idle"
    if force:
        return "restart"
    if status == "online" and players == 0:
        return "restart"
    return "pending"


def _stale_backup_lock_sweep(user, home=None):
    """The shell that clears an ORPHANED backup.lock before a backup starts, run as the game user.

    LinuxGSM writes the lock once, at the start, so its mtime is the backup's start time — and a
    lock older than five minutes was deleted on the strength of a comment saying the panel "only
    ever runs one game backup at a time (serialised by a lock in app.py)". Neither half held. The
    lock that exists is _full_backup_lock in panel/core/panel_state.py, and it covers only the
    panel's scheduled and manual backup runners: the control bar's and the chat bots' `backup`
    maintenance action runs LinuxGSM's backup directly, outside it, and so does a host cron or an
    operator in the terminal. Any of those still archiving after five minutes had its lock deleted
    and a second backup of the same server started beside it.

    So an old lock is orphaned only when no `tar` is running as this user: LinuxGSM's backup is a
    tar of the install, and a game server runs none of its own. The match is on the process NAME
    (-x), never the command line — this snippet's own `bash -c` line contains the word `backup`,
    and a -f match would always find itself and never clear a stale lock again. `home` exists for
    the test; the panel always passes the account's own.

    One `tar` is not a backup: the file browser's folder download on a remote is `tar czf - …` as
    the account (files.stream_path), which writes the archive to its stdout. Any OTHER tar of the
    account's — LinuxGSM's writes a file (`tar … -hcf <backupdir>/…`), and one whose command line
    cannot be read is counted too — keeps the lock; a download alone no longer does (it kept an
    orphaned lock, and so refused the backup, for as long as someone was downloading a folder).
    """
    home = home or "/home/%s" % user
    return (f"b=; for p in $(pgrep -u {user} -x tar 2>/dev/null); do "
            "a=$(tr '\\0' ' ' < /proc/$p/cmdline 2>/dev/null) || a=; "
            'case "$a" in "tar czf - "*) ;; *) b=1 ;; esac; done; '
            f'[ -n "$b" ] || '
            f"find {home} -maxdepth 4 -name '*backup.lock' -mmin +5 -delete 2>/dev/null; ")


def _backup_players_online(server, user, game_type, port, query_type, selfname=None):
    """The skip message when players are connected (a backup would disconnect them), else None.

    An unknown count (None) is treated as empty — see run_game_backup — except for a running
    Valheim on -crossplay, whose count is never known (_lgc_vh_crossplay_skip).

    query_type, like every other player/version read in this file (_gamedig_player_list,
    _queried_version, is_player_queryable) and like the on-screen count in server_detail.
    This one call — the only one that decides whether to disconnect people — dropped it, so
    player_count resolved the gamedig type from the built-in map ALONE. A game the
    map does not cover (Project Zomboid, ARK, Mordhau, Killing Floor) whose operator set the
    per-server override precisely so the panel could query it resolved to "", answered None,
    and the rule above reads None as empty — so the hourly ticker ran LinuxGSM's `backup`,
    which STOPS the server, and disconnected everyone on it. The override exists for exactly
    the servers this guard was blind on.
    """
    pc = cron.player_count(server, user, game_type, port, query_type, selfname=selfname)
    if pc is not None and pc > 0:
        return f"{pc} player(s) online — backup skipped so nobody gets disconnected"
    if pc is None and (game_type or "").lower() == "vh":
        return _lgc_vh_crossplay_skip(server, user, selfname or user)
    return None


# Valheim's skip when its players cannot be counted. LinuxGSM starts vhserver with -crossplay by
# default (since v24.3.0), and a crossplay server has NO Steam query port (LinuxGSM set vh to
# querymode="1", session only, in v25.2.0 #4840), so gamedig never answers and the count is always
# unknown. Read as empty, that ran LinuxGSM's `backup` — which stops the server — every hour with
# players on it. LinuxGSM's own way out is in vhserver's _default.cfg: a Steam-only server drops
# -crossplay from startparameters, and then it answers the query.
LGC_VH_CROSSPLAY_SKIP = ("Valheim with -crossplay has no Steam query port, so the panel cannot tell "
                         "whether anyone is on — backup skipped so nobody gets disconnected. Stop the "
                         "server first, back up anyway, or remove -crossplay from startparameters (a "
                         "Steam-only server) so its players can be counted.")
# ...and its bound. A Valheim that never stops (the usual community server) skipped every backup for
# good, and LinuxGSM's default config is that server. Valheim's own console lines were not used to
# count players instead: their wording is not documented, nothing here could check it against a
# real log, they are not in LinuxGSM's console log once logFile is set, and a miscount is wrong in
# the bad direction whichever way it errs (a missed join disconnects a player; a missed leave stops
# backups again). So once the skip has lasted a whole backup interval past due, the panel backs up
# anyway and says so (routes/_shared._lgc_vh_anyway): a world at most one interval older than its
# schedule promises, and players disconnected for the length of one backup.
LGC_VH_BACKED_UP_ANYWAY = ("Valheim with -crossplay: its players cannot be counted and it had gone a whole "
                           "backup interval past due, so it was backed up anyway — anyone on was "
                           "disconnected while it ran. Remove -crossplay from startparameters (a "
                           "Steam-only server) so its players can be counted.")


def _lgc_vh_crossplay_skip(server, user, selfname):
    """LGC_VH_CROSSPLAY_SKIP for a Valheim that runs with -crossplay; None when it is stopped or off it.

    A config that could not be read counts as LinuxGSM's default, which has -crossplay; a server
    whose state could not be read counts as running: neither is evidence that nobody is on.
    Running is LinuxGSM's `<selfname>-started.lock` (written by start, removed by stop) AND a live
    `<selfname>` tmux session: only stop removes the lock, so after a crash it stays, and a server
    that was down read as running and went without its backup for as long as it stayed down.
    """
    vals = files.lgsm_get_values(server, user, selfname, ["startparameters"])
    if vals is not None and "-crossplay" not in (vals.get("startparameters") or "").split():
        return None
    out, _, _ = _core.shell_as_game_user(server, user, _lgc_vh_up_sh(user, selfname), timeout=15,
                                         selfname=selfname)
    if "LGC_DOWN" in (out or "").split():
        return None
    return LGC_VH_CROSSPLAY_SKIP


def _lgc_vh_up_sh(user, selfname):
    """Shell printing LGC_UP when `selfname` has its started.lock and a live tmux session, else LGC_DOWN.

    The session by its EXACT name on any of its sockets (`has-session -t` matches by prefix, so
    vhserver would answer for vhserver-2): LinuxGSM's `<selfname>-<uid>` sockets, and the bare
    `<selfname>` one of releases before the uid file.
    """
    return (f"[ -f /home/{user}/lgsm/lock/{selfname}-started.lock ] || {{ echo LGC_DOWN; exit 0; }}; "
            f"for s in {selfname} $(ls -1 /tmp/tmux-$(id -u) 2>/dev/null | grep -F -- '{selfname}-'); do "
            f"TERM=screen tmux -L \"$s\" list-sessions -F '#{{session_name}}' 2>/dev/null "
            f"| grep -Fqx -- '{selfname}' && {{ echo LGC_UP; exit 0; }}; done; echo LGC_DOWN")


# ── fastdl's prompts, per LinuxGSM release ──────────────────────────────────────────────────────
# Piped, every fn_prompt_yn reads one line, so the answers are POSITIONAL. command_fastdl.sh asks:
#   up to v26.4.0: "Overwrite existing directory?" [Y/n] (only when ${webdir}/fastdl exists; N
#                  aborts), "Force clients to download files?" [Y/n] (gmod only), "Continue?" [Y/n].
#   v26.5.0 (#5100): "Rebuild Fastdl directory from scratch? This deletes everything in it." [y/N]
#                  (only when ${webdir}/fastdl exists), then the same two.
# On v26.5.0 a Y to the first one deletes the whole directory, files LinuxGSM did not write
# included (an index.html, a .htaccess, another server's files in a shared webdir), and re-bzip2s
# everything; N is its incremental run. Up to v26.4.0 every answer the panel wants is Y and the
# old eight are kept: up to v26.3.0 a prompt with no answer left looped for ever on EOF, so a
# surplus is the safe side there. On v26.5.0 the list is exact: a leading N where no rebuild
# question comes would land on gmod's "Force clients" or on "Continue?" and abort, and an
# unexpected extra prompt then ends with "Unable to read an answer" (exit 2) rather than a guess.
_LG265_FASTDL_RELEASE = (26, 5, 0)
_LG265_DIR_YES, _LG265_DIR_NO = "LG265_DIR", "LG265_NODIR"


def fastdl_answers(server, user, selfname, game_type):
    """The keystrokes for `fastdl` on this account's LinuxGSM release (see above), or None.

    None when the release could not be read, and the caller then does not run fastdl. Elsewhere an
    unread release keeps the old behaviour (lgsm_data.release_at_least), but here the old answers
    are the destructive ones: on an account that really runs v26.5.0 their first Y is "Rebuild
    from scratch?", which deletes ${webdir}/fastdl. A script already on v26.5.0 needs no modules
    read (update-lgsm only ever moves them to the newest release); anything older does, since
    modules that differ from it mean LinuxGSM updates first (_lg265_fastdl_runs_new).
    """
    from panel.ops.ssh_manager import hosts
    script_tag, modules_tag = hosts.lgsm_versions(server, user, selfname)
    if not _lg265_fastdl_runs_new(script_tag, modules_tag):
        if script_tag is None or modules_tag is None:
            return None
        return ["Y"] * 8
    gmod = ["Y"] if game_type == "gmod" else []
    return (["N"] if _lg265_fastdl_dir_exists(server, user, selfname) else []) + gmod + ["Y"]


def _lg265_fastdl_runs_new(script_tag, modules_tag):
    """Whether `fastdl` will run on v26.5.0 or later, given the script's and the modules' release.

    The modules are shared by every instance in the account, so they can be newer than the
    script; and when the two differ LinuxGSM runs update-lgsm before the command, which installs
    the newest release (v26.5.0 or later). Taking that as v26.4.0 sent Y to "Rebuild from
    scratch?", and LinuxGSM cleared the directory (seen on the test host). If that update fails,
    the leading N lands on v26.4.0's "Continue?", which stops before anything is touched.
    """
    from panel.services import lgsm_data
    return (lgsm_data.release_at_least(script_tag, _LG265_FASTDL_RELEASE)
            or lgsm_data.release_at_least(modules_tag, _LG265_FASTDL_RELEASE)
            or bool(script_tag and modules_tag and script_tag != modules_tag))


def _lg265_fastdl_dir_exists(server, user, selfname):
    """Whether LinuxGSM will find ${webdir}/fastdl, so it asks its rebuild question.

    webdir is ${rootdir}/public_html unless a config sets it; rootdir is the script's directory,
    the account's home in the panel's layout. A read that failed counts as NO directory: with
    the answers that follows, a directory that is there gets Y to "Rebuild" and nothing to
    "Continue?", which ends the run with exit 2 before anything is cleared (fn_clear_old_fastdl runs
    after the preview). The other guess would answer N to "Continue?" and abort with exit 0, a
    FastDL that did nothing reported as done.
    """
    home = "/home/%s" % user
    vals = files.lgsm_get_values(server, user, selfname, ["webdir"])
    if vals is None:
        # The config could not be read, which is not "webdir is unset": testing the default
        # directory then could answer N to a "Rebuild" LinuxGSM never asks (a custom webdir with
        # no fastdl folder yet), which it takes as No to "Continue?" — exit 0, nothing done.
        return False
    webdir = (vals.get("webdir") or "").strip() or home + "/public_html"
    webdir = webdir.replace("${rootdir}", home).replace("$rootdir", home)
    if "$" in webdir or not webdir.startswith("/"):
        return False                   # a value only LinuxGSM's own bash could expand
    out, _, _ = _core.read_as_game_user(
        server, user, "[ -d %s ] && echo %s || echo %s" % (
            _core._quote(webdir.rstrip("/") + "/fastdl"), _LG265_DIR_YES, _LG265_DIR_NO),
        timeout=15, selfname=selfname)
    return _LG265_DIR_YES in (out or "").split()


def _backup_space_refusal(server, user, headroom_note):
    """The refusal message when the next archive will not fit on the disk, else None.

    Pre-flight space check: if there STILL isn't room for the archive after freeing what we can,
    don't even start LinuxGSM's backup. A backup that runs out of space mid-write half-fills the
    disk with a partial archive and can leave a stale lock behind — far worse than not starting.
    We estimate the next archive from the largest existing one; with none to go by we let it try.
    """
    try:
        # `or []`: this is only the ESTIMATE, and an unreadable listing means no estimate —
        # which the `_est and _total` guard below already treats as "let it try". It must
        # not BLOCK a backup, for the same reason a failed df must not.
        _bks = cron.list_game_backups(server, user) or []
        _est = max((b.get("size", 0) for b in _bks), default=0)
        _disk = cron.backup_disk_info(server, user)
        _free, _total = _disk.get("free", 0), _disk.get("total", 0)
        # Only enforce when we actually read the disk (total > 0); a failed df reads as 0/0 and must
        # NOT block an otherwise-fine backup.
        if _est and _total and _free < int(_est * 1.05):
            note = " after clearing what old backups it could" if headroom_note else ""
            return (f"Not enough disk space to back up{note}: the archive needs about "
                    f"{cron._fmt_size(int(_est * 1.05))} but only {cron._fmt_size(_free)} is free on the host. "
                    f"Lower this server's 'keep' count, remove old backups, or free space on the disk.")
    except Exception:
        _core._log.debug("backup pre-flight space check failed", exc_info=True)
    return None


def _backup_failure_reason(out, err):
    """The most relevant LinuxGSM line from a failed backup, so the panel can show WHY it failed."""
    clean = terminal.strip_escapes(((out or "") + "\n" + (err or ""))).strip()
    reason = ""
    for line in reversed(clean.splitlines()):
        low = line.lower()
        if any(k in low for k in ("fail", "error", "unable", "no space", "not enough", "denied", "cannot")):
            reason = line.strip()
            break
    if not reason and clean.splitlines():
        reason = clean.splitlines()[-1].strip()
    return (reason or "backup failed")[-200:]


def _run_linuxgsm_backup(server, user, selfname):
    """Run LinuxGSM's `backup` as the game user: (ok, lock_refused, out, err, rc).

    The orphaned-lock sweep has already run, in run_game_backup, ahead of the headroom prune.
    """
    # When the instance is running, LinuxGSM's `backup` warns + counts down, then STOPS the
    # server, archives it, and RESTARTS it (verified on a live box: ~1.5 min outage for a 6.5G
    # GMod install). It doesn't strictly need a y/N answer, but we feed a few harmless "y"s as a
    # safety net for any version that does prompt. The stream is bounded, so it can't hang.
    #
    # Through run_as_game_user, the one path every other LinuxGSM action takes. This was its own
    # `sudo -u <account> … ./<script> backup`, and the server LinuxGSM restarts at the end of a
    # backup was started from the panel's cgroup with it: on a system install the next panel
    # restart ended it. On the panel's own host the helper's lgsm-command gives the action a scope
    # of its own before it drops to the account; on a remote it is the same shell form as before.
    # Plus the minutes LinuxGSM v26.4.0 may spend warning players before it stops the server
    # (warnplayerstimer): a run cut off mid-countdown is a backup that never started.
    from panel.services import lgsm_players
    out, err, rc = _core.run_as_game_user(
        server, user, "backup", answers=["y", "y", "y"], selfname=selfname,
        timeout=lgsm_players.timeout_for(server, user, selfname, "backup", 3600))
    ok = rc == 0
    # LinuxGSM can exit 0 while REFUSING to back up because a (possibly stale) lock exists —
    # "Lockfile found: Backup is currently running". No archive is created, so this is NOT a
    # success; reporting it as one is what makes the UI show "✓ Backed up" with no actual backup.
    _blob = ((out or "") + " " + (err or "")).lower()
    lock_refused = "lockfile found" in _blob or "backup is currently running" in _blob
    if lock_refused:
        ok = False
    return ok, lock_refused, out, err, rc


def _bkprune_after_success(server, user, keep):
    """Prune to the newest `keep` — called only after a backup that WORKED.

    LinuxGSM leaves the archive of a failed run behind (a full disk, the 3600 s timeout), the prune
    keeps the newest `keep` by mtime, and that partial archive is the newest: pruned after a
    failure, each one deleted one more good backup, until a host on an hourly schedule and a tight
    disk had only partial archives left.
    """
    try:
        cron.prune_game_backups(server, user, keep)
    except Exception:
        _core._log.debug("game backup prune failed", exc_info=True)


# ── the partial archive a FAILED backup leaves ─────────────────────────────────────────────────
# LinuxGSM's command_backup.sh writes `tar … -f ~/lgsm/backup/<selfname>-<YYYY-MM-DD-HHMMSS>.tar.<ext>`
# under its final name, and when tar fails it says FAIL and leaves the file. Since the prune runs
# only after a success, that partial then holds one of the `keep` slots until newer backups push it
# out. Removing it is only safe when it is PROVABLY this run's and the run is PROVABLY over:
#   * this run's — its name was not in a listing taken just before the run, it has LinuxGSM's
#     name for this instance, and the host says it was last written after that listing;
#   * over — LinuxGSM itself exited with one of its own codes, 1 to 4 (core_exit.sh). A timeout,
#     a transport failure (-1; ssh's 255), a signal (128+) or a lock refusal proves nothing: the
#     tar may still be writing, or the archive may be another run's;
#   * and still over at the moment of the rm: no backup.lock anywhere in the home and no tar
#     running as the account, checked in the same command (a cron backup may have started since).
# Any doubt — a listing that did not finish, two candidates, an unreadable mtime — removes nothing.
_BKPART_DONE = "__LGSMP_BKPART_DONE__"
_BKPART_GONE = "__LGSMP_BKPART_REMOVED__"
_BKPART_LGSM_FAIL_RCS = frozenset({1, 2, 3, 4})


def _bkpart_listing(server, user, extra=""):
    """(host_now, {name: mtime}) of ~/lgsm/backup/*.tar.*, or None when it did not provably run.

    An mtime that could not be read is None: the name still counts as present. Never raises: it
    runs before every backup, and a listing that failed must not stop one. `extra`: more shell
    run in the same round trip before the end marker (_lg265_bk_after); its lines are not T or F.
    """
    out = _lg265_bk_listing_out(server, user, extra)
    return _bkpart_parse(out) if out is not None else None


def _lg265_bk_listing_out(server, user, extra=""):
    """_bkpart_listing's raw answer, or None when it did not provably run to its end marker."""
    bdir = "/home/%s/lgsm/backup" % user
    cmd = ('printf "T\\t%%s\\n" "$(date +%%s)"; '
           'for f in %s/*.tar.*; do [ -e "$f" ] || continue; '
           'printf "F\\t%%s\\t%%s\\n" "$(basename "$f")" "$(stat -c%%Y "$f" 2>/dev/null)"; '
           'done; %sprintf "%%s\\n" %s') % (_core._quote(bdir), extra, _BKPART_DONE)
    try:
        out, _, rc = _core.shell_as_game_user(server, user, cmd, timeout=20)
    except Exception:       # paramiko raises: no listing, and never a reason not to back up
        _core._log.debug("backup listing for the partial-archive check failed", exc_info=True)
        return None
    out = out or ""
    if rc != 0 or not out.rstrip().endswith(_BKPART_DONE):
        return None
    return out


def _bkpart_parse(out):
    """_bkpart_listing's (host_now, {name: mtime}) from its T and F lines; None without a T."""
    now, names = None, {}
    for line in out.splitlines():
        parts = line.split("\t")
        if parts[0] == "T" and len(parts) == 2 and parts[1].isdecimal():
            now = int(parts[1])
        elif parts[0] == "F" and len(parts) >= 2:
            mt = parts[2] if len(parts) == 3 else ""
            names[parts[1]] = int(mt) if mt.isdecimal() else None
    return (now, names) if now is not None else None


def _bkpart_candidate(before, after, selfname):
    """The one archive `after` has that `before` did not, written since; None on any doubt."""
    started, had = before
    _now, has = after
    new = [n for n, mt in has.items() if n not in had and _bkpart_ours(n, mt, selfname, started)]
    # A name the listing could not read the mtime of is not "old": with one in the new set, the
    # set is not known, so nothing is chosen.
    if len(new) != 1 or any(n not in had and mt is None for n, mt in has.items()):
        return None
    return new[0]


def _bkpart_ours(name, mtime, selfname, started):
    """True when a name new since the listing has LinuxGSM's shape for `selfname`, written since."""
    return (name.startswith(selfname + "-") and cron._game_backup_name_ok(name)
            and mtime is not None and mtime >= started)


def _bkpart_remove(server, user, name, started):
    """Remove ~/lgsm/backup/<name> if nothing is backing up now and it was written since `started`.

    True only when the host says it removed it.
    """
    path = _core._quote("/home/%s/lgsm/backup/%s" % (user, name))
    home = _core._quote("/home/%s" % user)
    cmd = ("command -v pgrep >/dev/null 2>&1 || exit 3; "
           f"pgrep -u {_core._quote(user)} -x tar >/dev/null 2>&1 && exit 3; "
           f'[ -z "$(find {home} -maxdepth 4 -name "*backup.lock" -print -quit 2>/dev/null)" ] '
           "|| exit 3; "
           f"[ -f {path} ] && [ ! -L {path} ] || exit 3; "
           f"m=$(stat -c %Y -- {path} 2>/dev/null) && [ \"$m\" -ge {int(started)} ] || exit 3; "
           f"rm -f -- {path} && printf %s {_BKPART_GONE}")
    out, _, rc = _core.shell_as_game_user(server, user, cmd, timeout=30)
    return rc == 0 and _BKPART_GONE in (out or "")


def _bkpart_cleanup(server, user, selfname, before, rc, lock_refused, text_failed=False):
    """Remove the partial archive of a backup that provably failed: a note for the message, or "".

    `text_failed`: LinuxGSM printed its own backup failure and still exited 0 (see
    _BKVERIFY_FAIL_RE) — a normal exit, so the run is as over as one that exited 1.
    """
    if before is None or lock_refused:
        return ""
    if rc not in _BKPART_LGSM_FAIL_RCS and not (rc == 0 and text_failed):
        return ""
    try:
        after = _bkpart_listing(server, user)
        name = _bkpart_candidate(before, after, selfname) if after else None
        return _r13b_bkpart_judge(server, user, name, before[0]) if name else ""
    except Exception:
        _core._log.debug("partial backup cleanup failed", exc_info=True)
    return ""


def _r13b_bkpart_judge(server, user, name, started):
    """Read this run's archive, and remove it only when the read PROVES it broken: a note, or "".

    A failure LinuxGSM reported is not proof the archive is broken. v26.3.0 prints "FAIL: Problem
    identifying the previous backup directory for exclusion", then "Backup created" and exits 0
    with the archive whole; text alone removed two such archives on a live host (#416's rule). A
    later step failing (the restart after the backup) exits 1 the same way. So the archive is read
    first: whole is kept, empty or not readable to the end is removed, and anything the read could
    not settle (the host not answering, a read that timed out, no decompressor) removes nothing.
    """
    code = _r13b_bkverify_code(server, user, name, started)
    if code is None:
        return " Its archive (%s) reads to the end, so it was kept." % name
    if code in _R13B_BKVERIFY_BROKEN:
        return _r32b_bkpart_note(server, user, name, started)
    return ""


def _r32b_bkpart_note(server, user, name, started):
    """The note for a partial archive the read proved broken: removed, or kept and said so.

    _bkpart_remove refuses while any tar runs as the account (a folder download is one), a backup
    lock is held, or the file is not this run's — the safe side. The message then said nothing, and
    a broken archive stayed in the backup list beside the good ones, looking like a backup.
    """
    if _bkpart_remove(server, user, name, started):
        return " Removed the partial archive it left (%s)." % name
    return (" The partial archive it left (%s) could not be removed just now — delete it from the "
            "backup list." % name)


# ── a backup that says it worked ───────────────────────────────────────────────────────────────
# LinuxGSM's exit code does not prove the archive is whole. In command_backup.sh (upstream
# fef128fb) a failed tar runs `fn_script_log_fail "Backup in progress: FAIL"` (l.157), which sets
# exitcode=1 — and then fn_backup_prune's `fn_script_log_pass "Pruning: Cleared …"` (l.196/208)
# and fn_backup_start_server -> command_start.sh's `fn_script_log_pass "Started …"` (l.149/155)
# each set exitcode=0 again (core_messages.sh: fn_script_log_pass), and core_exit.sh (l.282) exits
# with that 0. So a backup of a RUNNING server whose tar failed exits 0, the panel said "Backed up"
# and pruned — keeping the broken archive and deleting the oldest good one, the loss #403 closed for
# a non-zero exit.
#
# So exit 0 is a success only with proof: no failure line of LinuxGSM's own backup in the output,
# and this run's archive — named by LinuxGSM's "Completed: <name>" line (up to v26.4.0; see
# _LG265_BK_LOGGED_RE), else its script log's "Backup created: <name>", else the one archive the
# before/after listings show is new — exists on the host, is not empty, and reads to the end with
# `tar -tf` (GNU tar picks the decompressor from the content: zstd, gzip/pigz, or none, which is
# what fn_select_compression chooses between). Anything less is reported as not confirmed, and
# nothing is pruned. The read is the size of the archive: it runs as the game user, niced, under a
# host-side `timeout` of _BKVERIFY_TIMEOUT seconds inside a transport timeout a little longer, so it
# is bounded the way the 3600 s backup itself is, and over the same transport (no hub-blocking call).
# The gap after "in progress" stops at the next "in progress": the same lines match (a FAIL after an
# earlier one also follows the last one before it), and no scan runs past the next one, so a line of
# them repeated is read in time linear in its length, not its square.
_BKVERIFY_FAIL_RE = re.compile(r"\[\s*FAIL\s*\]\s*Backup\b"
                               r"|\bin progress\b(?:(?!\bin progress\b)[^\n])*\bFAIL\b")
_BKVERIFY_NAME_RE = re.compile(r"Completed:\s*([A-Za-z0-9._-]+)")
# LinuxGSM v26.5.0 (#5117) prints nothing in place when its output is not a terminal, and the panel
# never gives it one: "Completed: <name>" is HELD and then replaced by whatever in-place message
# comes next — the restart's (stoponbackup="on", the default, so every backup of a running server),
# "Pruning", or an alert's "Sending ..." — so it reaches the panel only from a backup followed by
# nothing. The script log has the name whatever the terminal: command_backup.sh's
# `fn_script_log_pass "Backup created: <name>.<ext>, total size N"`, in log/script/<selfname>-
# script.log. The restart's command_start.sh then MOVES that log to <selfname>-script-<date>.log
# (its log rotation), so the newest few of both names are read, newest first.
_LG265_BK_LOGGED_RE = re.compile(r"PASS: Backup created: ([A-Za-z0-9._-]+), total size\b")
_BKVERIFY_TIMEOUT = 1700
_BKVERIFY_OK = "__LGSMP_BKVERIFY_OK__"
_BKVERIFY_WHY = {"MISSING": "the archive is not there", "EMPTY": "the archive is empty",
                 "OLD": "the archive was not written by this run",
                 "CORRUPT": "the archive does not read to the end (incomplete or damaged)",
                 "UNREAD": "the archive could not be read through here (the read timed out, or "
                           "this host has no decompressor for it)"}
# The answers that PROVE an archive broken, so a cleanup may remove it (_r13b_bkpart_judge).
_R13B_BKVERIFY_BROKEN = frozenset({"EMPTY", "CORRUPT"})


def _bkverify_text_failed(out, err):
    """True when LinuxGSM's own backup printed a FAIL, whatever it exited with."""
    return bool(_BKVERIFY_FAIL_RE.search(terminal.strip_escapes((out or "") + "\n" + (err or ""))))


def _bkverify_name(server, user, selfname, before, out):
    """Name this run's archive, or None if unknown.

    From its "Completed:" line, else LinuxGSM's script log, else the one new archive.
    """
    m = _BKVERIFY_NAME_RE.search(terminal.strip_escapes(out or ""))
    if m and _lg265_own_archive(m.group(1), selfname):
        return m.group(1)
    if before is None:
        return None
    after, logged = _lg265_bk_after(server, user, selfname)
    if _lg265_logged_is_this_run(logged, before, after):
        return logged
    return _bkpart_candidate(before, after, selfname) if after else None


def _lg265_own_archive(name, selfname):
    """`name` is a LinuxGSM backup archive of `selfname`'s, by its shape."""
    return name.startswith(selfname + "-") and cron._game_backup_name_ok(name)


def _lg265_logged_is_this_run(logged, before, after):
    """The script log's archive name is this run's.

    Only an archive the earlier listing did not have (a log line from an older backup names one it
    did), and present now when the listing read. The archive check that follows also refuses one
    older than this run (_r13b_bkverify_code's OLD).
    """
    return bool(logged) and logged not in before[1] and (after is None or logged in after[1])


def _lg265_bk_after(server, user, selfname):
    """(the after-listing or None, the archive name LinuxGSM's script log last logged or None).

    One round trip: the listing, then the last "Backup created" line of the newest of
    <selfname>-script.log and its rotated copies (see _LG265_BK_LOGGED_RE).
    """
    if not _core.game_idents_ok(user, selfname):
        return _bkpart_listing(server, user), None
    logs = _core._quote("/home/%s/log/script/%s-script" % (user, selfname))
    extra = ("for f in $(ls -1t %s.log %s-*.log 2>/dev/null | head -n 3); do "
             "l=$(grep -a 'PASS: Backup created: ' \"$f\" 2>/dev/null | tail -n 1); "
             '[ -n "$l" ] && { printf "C\\t%%s\\n" "$l"; break; }; done; ' % (logs, logs))
    out = _lg265_bk_listing_out(server, user, extra)
    if out is None:
        return None, None
    logged = None
    for line in out.splitlines():
        m = _LG265_BK_LOGGED_RE.search(line) if line.startswith("C\t") else None
        if m and _lg265_own_archive(m.group(1), selfname):
            logged = m.group(1)
    return _bkpart_parse(out), logged


def _bkverify_archive(server, user, name, started):
    """None when ~/lgsm/backup/<name> is whole, else why not (a reason for the message)."""
    code = _r13b_bkverify_code(server, user, name, started)
    return None if code is None else _BKVERIFY_WHY.get(code, "the host could not be asked")


def _r13b_bkverify_code(server, user, name, started):
    """None when ~/lgsm/backup/<name> is whole, else a _BKVERIFY_WHY key ("ASK": no answer).

    CORRUPT only when tar itself said so. A read that timed out (timeout's 124, or 125-127 for
    timeout/tar not running) and an archive whose decompressor this host lacks are UNREAD: tar's
    failure there says nothing about the archive, and a cleanup must not take it as proof.
    """
    path = _core._quote("/home/%s/lgsm/backup/%s" % (user, name))
    since = (f'[ "$(stat -c %Y -- {path})" -ge {int(started)} ] || {{ echo OLD; exit 0; }}; '
             if started is not None else "")
    cmd = (f"[ -f {path} ] && [ ! -L {path} ] || {{ echo MISSING; exit 0; }}; "
           f"[ -s {path} ] || {{ echo EMPTY; exit 0; }}; " + since +
           f"case {path} in *.zst) d=zstd;; *.gz) d=gzip;; *.xz) d=xz;; *.bz2) d=bzip2;; "
           "*) d=;; esac; "
           '[ -z "$d" ] || command -v "$d" >/dev/null 2>&1 || { echo UNREAD; exit 0; }; '
           f"timeout {_BKVERIFY_TIMEOUT} nice -n 10 tar -tf {path} >/dev/null 2>&1; r=$?; "
           f'if [ "$r" = 0 ]; then printf %s {_BKVERIFY_OK}; '
           'elif [ "$r" -ge 124 ]; then echo UNREAD; else echo CORRUPT; fi')
    try:
        out, _, rc = _core.shell_as_game_user(server, user, cmd, timeout=_BKVERIFY_TIMEOUT + 100)
    except Exception:
        _core._log.debug("backup archive check failed", exc_info=True)
        return "ASK"
    out = (out or "").strip()
    if rc == 0 and out == _BKVERIFY_OK:
        return None
    return out if rc == 0 and out in _BKVERIFY_WHY else "ASK"


def _bkverify_unconfirmed(server, user, selfname, before, out, named=None):
    """None when this run's archive is proven whole, else why it is not (no prune follows).

    `named`, a list, gets the archive's name appended when it is known.
    """
    name = _bkverify_name(server, user, selfname, before, out)
    if name and named is not None:
        named.append(name)
    if not name:
        return "which archive it wrote could not be found"
    return _bkverify_archive(server, user, name, before[0] if before else None)


def _bkverify_success(server, user, selfname, before, out, keep, headroom_note, made=None):
    """run_game_backup's answer to an exit-0 run: pruned and "Backed up" only once it is proven.

    `made`, a list, gets the proven archive's name (run_game_backup's `made`).
    """
    named = []
    why = _bkverify_unconfirmed(server, user, selfname, before, out, named=named)
    if not why and made is not None:
        made.extend(named[:1])
    if why:
        return False, ("LinuxGSM said the backup finished, but it is not confirmed: %s. "
                       "No old backups were removed." % why), False
    _bkprune_after_success(server, user, keep)
    return True, ("Backed up — " + headroom_note if headroom_note else "Backed up"), False


def _r13b_bk_warned(server, user, selfname, before, output, keep, headroom_note, made=None):
    """run_game_backup's answer to an exit-0 run whose output has a LinuxGSM backup FAIL line.

    The archive decides, not the text (_r13b_bkpart_judge): one that reads to the end is a backup —
    kept, the old ones pruned as after any success, and LinuxGSM's line passed on as a warning.
    One the read proves broken is removed; anything else is left where it is.
    """
    out, err = output
    reason = _backup_failure_reason(out, err)
    name = _bkverify_name(server, user, selfname, before, out)
    if not name:
        return False, (reason + " Which archive it wrote could not be found, so nothing was "
                                "removed."), False
    started = before[0] if before else None
    code = _r13b_bkverify_code(server, user, name, started)
    if code is None:
        _bkprune_after_success(server, user, keep)
        if made is not None:
            made.append(name)
        msg = ("Backed up, with a warning from LinuxGSM: %s. The archive (%s) was checked and "
               "reads to the end." % (reason, name))
        return True, (msg + " " + headroom_note if headroom_note else msg), False
    note = ""
    if code in _R13B_BKVERIFY_BROKEN and started is not None:
        note = _r32b_bkpart_note(server, user, name, started)
    return False, reason + " (" + _BKVERIFY_WHY.get(code, "the host could not be asked") + ")." + note, False


# ── LinuxGSM v26.4.0's own postponed backup ───────────────────────────────────────────────────────
# With stoponlyifnoplayers on, a `backup` that would stop a server with players on prints "Backup
# postponed until the server is empty", writes lgsm/lock/<selfname>-backup-request.lock (its first
# line the epoch it was asked) and EXITS 0. LinuxGSM's monitor then runs `backup` itself once the
# server is empty, removes the lock when that archive is written, and appends "alerted" to it when
# it has sent its own backup-postponed alert after 24 hours (command_monitor.sh,
# fn_monitor_check_backup_request). Read as an exit-0 backup, the panel found no new archive and
# reported a FAILED backup, alerted on it and moved the clock. And left alone, the panel's hourly
# retry and LinuxGSM's monitor would both back the server up the moment it emptied.
_LG264_BK_END = "__LGSMP_LG264_BK__"
# The host epoch of the request each instance was last seen waiting on, (remote id, user, selfname):
# a request gone since, with an archive written after it, was LinuxGSM's monitor taking the backup.
# In memory: after a panel restart that one backup may be taken twice, never skipped.
_lg264_bk_waiting = _core.register_remote_cache({})


def _lg264_bk_request(server, user, selfname):
    """Read LinuxGSM's pending backup request for an instance; None when the read did not happen.

    {"requested": epoch or None (no request), "alerted": bool, "monitor": bool} — monitor: the
    instance has <selfname>-monitoring.lock AND its account's crontab runs `<selfname> monitor`
    (the panel's Autostart), the two things LinuxGSM's monitor needs to ever run the request. A
    commented-out line runs nothing, so it does not count. The line is matched in both forms the
    panel writes (cron.lgc_cron_core and the older full path) and with LinuxGSM's `m` alias.
    """
    if not _core.game_idents_ok(user, selfname):
        return None
    lock = "/home/%s/lgsm/lock/%s" % (user, selfname)
    req = _core._quote(lock + "-backup-request.lock")
    cmd = ("R=-; [ -f %s ] && R=$(head -n 1 %s 2>/dev/null); A=0; grep -qx alerted %s 2>/dev/null && A=1; "
           "M=0; [ -f %s ] && crontab -l 2>/dev/null | grep -v '^[[:space:]]*#' | grep -qE %s && M=1; "
           "printf '%%s\\t%%s\\t%%s\\t%%s\\n' \"$R\" \"$A\" \"$M\" %s"
           % (req, req, req, _core._quote(lock + "-monitoring.lock"),
              _core._quote(cron.lgc_cron_cmd_ere(user, selfname, "monitor|m")),
              _LG264_BK_END))
    try:
        out, _err, _rc = _core.shell_as_game_user(server, user, cmd, timeout=20, selfname=selfname)
    except Exception:
        return None
    for line in (out or "").splitlines():
        parts = line.strip().split("\t")
        if len(parts) == 4 and parts[3] == _LG264_BK_END:
            r = parts[0].strip()
            return {"requested": None if r == "-" else _r37b_epoch_or_zero(r), "alerted": parts[1] == "1",
                    "monitor": parts[2] == "1"}
    return None


def _r37b_epoch_or_zero(r):
    """The request lock's first line as an epoch; 0 for anything else.

    The game account writes that file, so the line is capped before int() (an epoch is ten
    digits): past CPython's 4300-digit limit int() raised ValueError out of every backup of the
    server, the pre-wipe one included.
    """
    return int(r) if r.isascii() and r.isdecimal() and len(r) <= 12 else 0


def _lg264_bk_note(sentence, code, req=None):
    """A backup answer's message that also carries what LinuxGSM's request says (lgsm_players.Note)."""
    from panel.services import lgsm_players
    return lgsm_players.note(sentence, code, requested=(req or {}).get("requested"),
                             alerted=bool((req or {}).get("alerted")))


def _lg264_bk_taken(server, user, since):
    """Whether LinuxGSM's monitor wrote a backup since `since` (host epoch): the newest finished archive."""
    newest = (cron.list_game_backups(server, user) or [{}])[0]
    return not newest.get("in_progress") and (newest.get("created") or 0) >= since


def _lg264_bk_before(server, user, selfname, keep):
    """run_game_backup's answer when LinuxGSM's own postponed backup decides it, else None.

    A request LinuxGSM's monitor will run is left to it (skipped, not run twice). A request that
    has gone since it was last seen, with an archive written after it, was the monitor's backup:
    that is the backup, pruned as after any success, and nothing is run again.
    """
    from panel.services import lgsm_players
    key = (getattr(server, "id", None), user, selfname)
    req = _lg264_bk_request(server, user, selfname)
    if req is None:
        return None
    if req["requested"] is not None and req["monitor"]:
        _lg264_bk_waiting[key] = req["requested"]
        return False, _lg264_bk_note(lgsm_players.BACKUP_QUEUED, "lgsm_postponed", req), True
    since = _lg264_bk_waiting.pop(key, None)
    if req["requested"] is None and since and _lg264_bk_taken(server, user, since):
        _bkprune_after_success(server, user, keep)
        return True, _lg264_bk_note(lgsm_players.BACKUP_DONE_BY_LGSM, "lgsm_done"), False
    return None


def _lg264_bk_after(server, user, selfname, out):
    """run_game_backup's answer when LinuxGSM postponed the backup it was just asked for, else None."""
    from panel.services import lgsm_players
    oc = lgsm_players.outcome(out)
    if oc is None or oc["kind"] != "backup":
        return None
    req = _lg264_bk_request(server, user, selfname)
    if req is not None and req.get("requested") is not None:
        _lg264_bk_waiting[(getattr(server, "id", None), user, selfname)] = req["requested"]
    # An unread request leaves Autostart unknown (None): not "Autostart is off".
    msg = lgsm_players.outcome_message(oc, "backup", monitor=None if req is None else req["monitor"])
    return False, _lg264_bk_note(msg, "lgsm_postponed", req), True


def _bk_after_run(server, user, selfname, before, run, keep, headroom_note, made=None):
    """run_game_backup's answer once LinuxGSM's `backup` has run: run = _run_linuxgsm_backup's tuple."""
    ok, lock_refused, out, err, rc = run
    lg = _lg264_bk_after(server, user, selfname, out) if rc == 0 else None
    if lg is not None:
        return lg
    text_failed = _bkverify_text_failed(out, err)
    if ok and not text_failed:
        return _bkverify_success(server, user, selfname, before, out, keep, headroom_note, made)
    if ok:
        return _r13b_bk_warned(server, user, selfname, before, (out, err), keep, headroom_note, made)
    if lock_refused:
        return False, ("A backup lock was in the way — a previous backup may still be running, or it "
                       "left a stale lock. Try again in a minute."), False
    # Surface the most relevant LinuxGSM line so the panel can show WHY it failed.
    return False, (_backup_failure_reason(out, err)
                   + _bkpart_cleanup(server, user, selfname, before, rc, lock_refused,
                                     text_failed)), False


# (server id, account) -> the archive the last run_game_backup proved it wrote (last_backup_made).
_LAST_MADE = {}


def last_backup_made(server, user):
    """The name of the archive the last run_game_backup for `user` on `server` proved it wrote, or None.

    A restore names its pre-restore archive by it, never by "the newest new name" (an upload
    finished meanwhile would be that). Cleared when the next run starts.
    """
    return _LAST_MADE.get((getattr(server, "id", None), user))


def run_game_backup(server, user, selfname=None, keep=3, game_type=None, port=None, force=False, **opts):
    """Run LinuxGSM's own `backup` for a game instance, then prune to the newest `keep`.

    The backup archives serverfiles into ~/lgsm/backup/. Runs AS THE GAME USER, non-interactively
    (like a cron backup). Long-running — archives can be large.

    LinuxGSM's `backup` STOPS a running server for the duration, which disconnects
    anyone playing. So unless `force=True`, we first check the live player count and,
    if anyone is on, SKIP rather than kick them. Returns (ok, message, skipped):
      - (True, note, False)   backup completed
      - (False, reason, False) backup attempted but failed
      - (False, "N player(s) online …", True) skipped because players were connected
    An unknown/unqueryable player count (None) is treated as empty, so games gamedig
    can't query still back up on schedule (matching the daily-restart behaviour) —
    which is exactly why `query_type` has to be threaded in (see below).

    The name of the archive it proved it wrote is kept for last_backup_made.

    `opts`: `query_type` (above), and `before` (no arguments), called once the backup is going ahead:
    after LinuxGSM's postponed check and the player check, before anything is archived. The panel
    dumps the server's databases into its files there, so a backup skipped for players online dumps
    nothing. Any other keyword is a TypeError, as it was before they moved here.
    """
    unknown = set(opts) - {"query_type", "before"}
    if unknown:
        raise TypeError("run_game_backup() got unexpected keyword(s): %s" % ", ".join(sorted(unknown)))
    query_type, before = opts.get("query_type"), opts.get("before")
    selfname = selfname or user
    _LAST_MADE.pop((getattr(server, "id", None), user), None)
    # Refused before the player query, the headroom prune and the listing, which would otherwise
    # each reach the host first: the backup itself is refused by shell_as_game_user anyway.
    if not _core.game_idents_ok(user, selfname):
        return False, _core.GAME_ACCOUNT_REFUSED[1], False
    keep = max(1, int(keep))
    # LinuxGSM's own postponed backup first, force or not: `force` overrides the panel's player
    # check, and LinuxGSM's stoponlyifnoplayers postpones a forced run all the same.
    lg = _lg264_bk_before(server, user, selfname, keep)
    if lg is not None:
        return lg
    if not force:
        skip = _backup_players_online(server, user, game_type, port, query_type, selfname)
        if skip:
            return False, skip, True
    if before is not None:
        before()
    # A crashed/killed/timed-out earlier backup can leave LinuxGSM's backup.lock behind, after
    # which every backup refuses with "Lockfile found: Backup is currently running". See
    # _stale_backup_lock_sweep for when a lock counts as orphaned. It runs BEFORE the headroom
    # prune, not just before LinuxGSM: the prune skips while any lock is listed (another backup
    # may be running), and an orphaned lock the sweep was about to delete made it skip too — on
    # a tight disk the backup was then refused for space, "lower 'keep'", for up to an hour over
    # a lock problem (review 1016f). A lock that survives the sweep is one LinuxGSM honours.
    _core.shell_as_game_user(server, user, _stale_backup_lock_sweep(user) + "true", timeout=60)
    # Smart retention: if the disk is nearly full, delete old backups BEFORE creating the new one
    # so the backup succeeds instead of aborting for lack of space.
    headroom_note = cron._ensure_backup_headroom(server, user, keep)
    refusal = _backup_space_refusal(server, user, headroom_note)
    if refusal:
        return False, refusal, False
    # Taken last, just before the run: the headroom prune above may have removed archives.
    before = _bkpart_listing(server, user)
    made = []
    result = _bk_after_run(server, user, selfname, before, _run_linuxgsm_backup(server, user, selfname),
                           keep, headroom_note, made)
    if made:
        _LAST_MADE[(getattr(server, "id", None), user)] = made[0]
    return result


# One row of the command table the instance script prints with no arguments:
# "start         st   | Start the server.". The description is read after the pattern, not by
# it: `\|\s+(.+?)\s*$` retried its trailing `\s*$` at every character of the description, which
# is quadratic in a description holding a long run of blanks.
_CMD_ROW_HEAD_RE = re.compile(r"\s*([a-z][a-z0-9-]*)\s+([a-z]{1,4})\s+\|(?=\s)")


def _command_table_row(line):
    r"""Return (cmd, short, desc) for one command-table row, or None.

    It answers what `^\s*([a-z][a-z0-9-]*)\s+([a-z]{1,4})\s+\|\s+(.+?)\s*$` answered on one
    line: the description is the text after the bar with its blanks trimmed. When there is only
    blank after the bar, that pattern needed two blanks and captured the last one, so it still does.
    """
    m = _CMD_ROW_HEAD_RE.match(line)
    if not m:
        return None
    rest = line[m.end():]
    desc = rest.strip()
    if not desc:
        if len(rest) < 2:
            return None
        desc = rest[-1]
    return m.group(1), m.group(2), desc


def list_server_commands(server, user, selfname=None):
    """Run the LinuxGSM instance script with no arguments to read its command list.

    The list varies per game. Returns a list of {"cmd", "short", "desc"} dicts.
    """
    selfname = selfname or user
    out, err, _ = _core.shell_as_game_user(server, user, f"cd /home/{user} && ./{selfname}",
                                           timeout=30, selfname=selfname)
    text = terminal.strip_escapes((out or "") + "\n" + (err or ""))
    cmds, seen = [], set()
    for line in text.splitlines():
        row = _command_table_row(line)
        if row:
            cmd, short, desc = row
            if cmd not in seen:
                seen.add(cmd)
                cmds.append({"cmd": cmd, "short": short, "desc": desc})
    return cmds


# Port descriptions we DON'T open by default — only the ports players actually need
# to connect should be exposed. 'Client' is outbound (nothing listens). SourceTV is
# an optional spectator relay. RCON/telnet is remote admin and a security risk to
# expose to the internet (and on Source it rides the game port anyway). Users can
# still open any of these manually from the firewall page if they want them.
_NONESSENTIAL_PORT_DESCS = ("client", "sourcetv", "source tv", "rcon", "telnet")

# The other rows of `details`' port table that players need, beside Game and Query. Every row label
# LinuxGSM prints (lgsm/modules/info_messages.sh, v26.4.0) was gone through; these are the ones a
# client connects to:
#   ReliableMessaging   Satisfactory's 8888/tcp — without it nobody can join (#4813, #4976);
#   Server API          Satisfactory's 7777/tcp, the API the client queries before it joins;
#   Raw UDP...          ARK's "RAW UDP Socket" and Conan Exiles' "Raw UDP" (the game port + 1);
#   Beacon              Mordhau's and The Front's beacon (LAN Beacon is not: "lan beacon" starts "lan");
#   Queue               The Isle's join queue;
#   Voice               TeamSpeak 3's voice port and Arma 3's (both the game port; "Voice (unused)" is not);
#   File Transfer       TeamSpeak 3's file transfer — avatars, icons and channel files.
# Left closed with the admin and outbound rows: RCON, Telnet, Web Interface, API (Project CARS'
# HTTP API), RMI, Shutdown, Mod Server, Stats, BattleEye (RCon), LAN, Steam / Steam: Auth /
# Steamworks P2P (the server's own connection to Steam), App (Rust+), Files, Unknown.
_LGC_PLAYER_PORT_DESCS = ("reliablemessaging", "server api", "raw udp", "beacon", "queue",
                          "file transfer")
# Matched whole, not as a prefix: "Voice (unused)" is Arma 3's spare port.
_LGC_PLAYER_PORT_EXACT = frozenset({"voice"})
# Don't Starve Together's "Game: Master" is the port its shards talk to each other on, not one a
# player reaches; its "Game: Server" is.
_LGC_NOT_PLAYER_DESCS = frozenset({"game: master"})
# Per game: an HTTP row that players download from — MTA's resources and Just Cause 3 Multiplayer's
# client packages. Elsewhere "HTTP" is a web admin or status page.
_LGC_PLAYER_HTTP_GAMES = frozenset({"mta", "jc3"})
# MTA's HTTP row is opened (players download resources from it unless httpdownloadurl points
# elsewhere), but it is also the server that hosts MTA's web interface — the webadmin and
# resourcebrowser resources, behind HTTP basic auth over plain HTTP. It stays open and the operator
# is told (lgc_admin_port_notes).
LGC_MTA_HTTP_NOTE = ("MTA's HTTP port {port} is open for players' resource downloads, and it also "
                     "serves MTA's web admin, which asks for a password over plain HTTP: give every "
                     "MTA account with admin rights a strong password.")


def lgc_admin_port_notes(game_type, ports, opened):
    """Sentences for the opened ports that also serve an admin page: MTA's HTTP (its web admin).

    `ports` is detect_game_ports' "ports" (every row), `opened` the ports the firewall took.
    """
    if (game_type or "").lower() != "mta":
        return []
    opened = set(opened or ())
    http = sorted({p["port"] for p in ports or ()
                   if (p.get("desc") or "").strip().lower() == "http" and p.get("port") in opened})
    return [i18n.Sentence(LGC_MTA_HTTP_NOTE, port=p) for p in http]


# TeamSpeak 3's "Query" rows are ServerQuery — its admin console (raw, SSH, HTTP, HTTPS) — not a
# server-browser query, so for ts3 no Query row is opened.
_LGC_ADMIN_QUERY_GAMES = frozenset({"ts3"})


def _lgc_player_port(desc, game_type=None):
    """Whether a `details` port row with this description is one a player connects to.

    With no `game_type`, a row whose meaning is the game's (Query, HTTP) is NOT one: TeamSpeak's
    Query rows are its ServerQuery admin console, and a caller that forgot to say which game this
    is must not open that to the internet. Every caller that opens ports passes it.
    """
    d = (desc or "").strip().lower()
    if d.startswith(_NONESSENTIAL_PORT_DESCS) or d in _LGC_NOT_PLAYER_DESCS:
        return False
    gt = (game_type or "").lower()
    if d.startswith("query"):
        return bool(gt) and gt not in _LGC_ADMIN_QUERY_GAMES
    if d.startswith("http"):
        return gt in _LGC_PLAYER_HTTP_GAMES and d == "http"
    return (d.startswith(("game",) + _LGC_PLAYER_PORT_DESCS) or d in _LGC_PLAYER_PORT_EXACT)


# One row of `details`' DESCRIPTION / PORT / PROTOCOL table: "Game  27015  udp". The description
# may hold spaces, so it runs to the first gap followed by a 2-5 digit port and a protocol. That was
# `([A-Za-z][A-Za-z0-9/+ .-]*?)\s+(\d{2,5})\s+(tcp|udp|both|raw)\b`, whose lazy description re-walked
# every later run of blanks at each character it grew by: quadratic in a row's blanks. "(", ")" and
# ":" are in it because LinuxGSM's own labels use them — TeamSpeak's "Query (SSH)", Arma 3's "Voice
# (unused)", Don't Starve Together's "Game: Server" — and a row that did not parse ENDED the table:
# TeamSpeak's File Transfer row was never read, and no row of Don't Starve Together's at all.
_PORT_ROW_DESC_RE = re.compile(r"[A-Za-z][A-Za-z0-9/+ .():-]*", re.I)
_PORT_ROW_TAIL_RE = re.compile(r"\s+(\d{2,5})\s+(tcp|udp|both|raw)\b", re.I)


def _port_table_row(s):
    """Return (desc, port, protocol) as the old row pattern captured them, or None.

    Each gap inside the longest description the charset allows is tried once, in order, which is
    exactly the order the lazy description tried them in; within a gap every position answered the
    same, so its first is the one it took.
    """
    head = _PORT_ROW_DESC_RE.match(s)
    if not head:
        return None
    for gap in _BLANKS_RE.finditer(s, 1, head.end() + 1):
        tail = _PORT_ROW_TAIL_RE.match(s, gap.start())
        if tail:
            return s[:gap.start()], tail.group(1), tail.group(2)
    return None


def _parse_details_port_table(text):
    """The DESCRIPTION/PORT/PROTOCOL table from `details`: (ports, the first "Game" port or None)."""
    ports, game_port, in_table = [], None, False
    for line in text.splitlines():
        s = line.strip()
        if re.match(r"DESCRIPTION\s+PORT\s+PROTOCOL", s, re.I):
            in_table = True
            continue
        if not in_table:
            continue
        row = _port_table_row(s)
        if not row:
            in_table = False  # blank/other line → table ended
            continue
        desc, port, proto = row[0].strip(), int(row[1]), row[2].lower()
        ports.append({"desc": desc, "port": port, "protocol": proto})
        if game_port is None and desc.lower().startswith("game"):
            game_port = port
    return ports, game_port


def detect_game_ports(server, user, selfname=None, game_type=None):
    """Parse LinuxGSM `details` for a server's ports and decide which to open.

    We open only what a player needs to reach the server: the Game port, a separate Query port
    (for server-browser visibility), and the other rows players connect to (_lgc_player_port:
    Satisfactory's ReliableMessaging, ARK's raw UDP socket, ...). Optional/admin/outbound ports
    (SourceTV, RCON/telnet, Client, web admin) are deliberately left CLOSED — e.g. Garry's Mod
    lists Game 27015 + SourceTV 27020, but only 27015 is needed. `game_type` decides the few rows
    whose meaning is the game's (TeamSpeak's Query is its admin console); without it those rows
    are not opened (_lgc_player_port), so a caller reading only `game_port` may omit it. Returns:
      {"game_port": int|None, "open_ports": [ports to open], "ports": [all parsed],
       "answered": whether `details` printed its port table or its Server IP line at all,
       "started": its Status line — True for STARTED, False for STOPPED, None for neither}.

    "answered" tells the two kinds of no game port apart: a `details` that never ran (a timeout, a
    refused account — try again), and one that ran and has no port to report ("Server IP:
    0.0.0.0:0", "Game 0 tcp"). A game that keeps its port in its own config prints that when the
    config is missing or does not set the port. Most such games get a default config at install
    (Minecraft's server.properties already says 25565); only some, Vintage Story among them, write
    theirs the first time they start.
    """
    out, _, _ = _core.run_as_game_user(server, user, "details", timeout=45, selfname=selfname)
    text = terminal.strip_escapes(out or "")
    ports, game_port = _parse_details_port_table(text)
    # Open only the inbound ports players need. Everything else (SourceTV, RCON, Client, …) is
    # left closed so we don't expose more than the game needs. It was Game + Query only, and
    # Satisfactory's 8888/tcp ReliableMessaging was never opened: behind the panel's ufw nobody
    # could join a new Satisfactory server.
    open_ports = sorted({p["port"] for p in ports if _lgc_player_port(p["desc"], game_type)})
    if game_port is None:
        found = _r42m_ip_line_port(text)
        game_port = found if found is not None else (open_ports[0] if open_ports else None)
    # Always ensure the game port itself is opened, even if the details table used an
    # unexpected description for it.
    if game_port and game_port not in open_ports:
        open_ports = sorted(set(open_ports) | {game_port})
    answered = bool(re.search(r"DESCRIPTION\s+PORT\s+PROTOCOL|(?:server|internet)\s+ip:", text,
                              re.I))
    return {"game_port": game_port, "open_ports": open_ports, "ports": ports,
            "answered": answered, "started": _details_started(text)}


_R42M_IP_LABEL_RE = re.compile(r"(?:server|internet)\s+ip:", re.I)
_R42M_PORT_TAIL_RE = re.compile(r"(\d{2,5})[ \t\r]*")


def _r42m_ip_line_port(text):
    r"""The port ending the first `Server IP:` / `Internet IP:` line of `details` that has one, or None.

    The port that ENDS the line: the first `:digits` in `Internet IP: [2001:db8::1234]:27015` is
    part of the IPv6 address, and was read as game port 1234. What
    `re.search(r"(?:server|internet)\s+ip:[^\n]*:(\d{2,5})[ \t\r]*(?:\n|\Z)", text, re.I)` found,
    in time linear in the text: that search ran `[^\n]*` to the end of the line at every label, and
    `details` prints the server's name (the game account's config text) first, on one line. Only
    the line's last colon can be the port's, so every label ending on one line gets the same
    answer, and the line is read once.
    """
    text = text or ""
    failed_eol = -1
    for m in _R42M_IP_LABEL_RE.finditer(text):
        if m.end() <= failed_eol:
            continue
        eol = text.find("\n", m.end())
        eol = len(text) if eol < 0 else eol
        colon = text.rfind(":", m.end(), eol)
        tail = _R42M_PORT_TAIL_RE.fullmatch(text, colon + 1, eol) if colon >= 0 else None
        if tail:
            return int(tail.group(1))
        failed_eol = eol
    return None


def _details_started(text):
    """`details`' Status line: True for STARTED, False for STOPPED, None when it has neither."""
    status = _r39c_details_status(text)
    return status == "started" if status else None


def _r39c_details_status(text):
    """The state LinuxGSM's own Status line in `details` gives: "started", "stopped", or None.

    LinuxGSM prints "Status:<tab>STARTED|STOPPED" twice (info_messages.sh: in the game server block
    and again as the very last line, fn_info_messages_statusbottom), and both come AFTER the
    server name, description and start parameters, which are the game's config text. A
    description reading "Wipe status: stopped until Thursday" (or one whose newline starts a line
    with "Status: stopped") was read first and decided a running server was offline. So only a
    line that IS a Status line counts, and the last one wins.
    """
    found = re.findall(r"^[ \t]*status:[ \t]*(started|stopped)\b", text or "", re.I | re.M)
    return found[-1].lower() if found else None


def get_server_status(server, game_server, distinguish_unresponsive=False):
    """Get the status of a LinuxGSM game server: 'online', 'offline' or 'unknown'.

    LinuxGSM has no `status` command; `details` prints a "Status: STARTED/STOPPED"
    line, so we run that and parse it.

    STARTED is a weaker claim than it reads. LinuxGSM's check is "is there a tmux session
    with this name" (check_status.sh counts `tmux list-sessions`), and for most of the games
    here what runs inside that session is a WRAPPER — srcds_run, hlds_run, the Java launcher
    — which outlives the game binary and relaunches it in a loop. A server that crashed, or
    one whose config stops it booting at all, therefore reports STARTED indefinitely while
    nobody can connect to it. Seen on the test box: the tmux session and `./srcds_run` alive,
    no game process, `details` cheerfully STARTED.

    So STARTED is confirmed against the only signal that means what a player means by online:
    is the server's port actually listening. That is already what /api/servers and the monitor
    report from, so this makes the panel's answers agree instead of the detail page
    contradicting the dashboard and overwriting it in the database.

    Two things this deliberately does NOT do:

      * downgrade on a failed scan. _remote_listening_ports answers None when it could not
        read the host, and None is not "nothing is listening" — see empty-is-not-a-measurement.
      * downgrade a server with no port on record. There is nothing to confirm against, so
        LinuxGSM's answer stands.

    STOPPED is left authoritative as it always was: no session means no server, whatever else
    happens to be holding the port.

    `distinguish_unresponsive` separates the two things this otherwise folds into "offline":
    STOPPED, where nothing is running at all, and STARTED-but-not-serving, where a session is
    very much running. Callers that only care whether players can connect want them folded, and
    get that by default. A caller deciding whether there is anything to act ON must not: the
    deferred restart/stop sweep read "offline" as "already stopped", cleared the operator's
    queued request and did nothing — so a "stop when empty" issued against a crashed server (the
    exact state this port check was added to detect) was silently dropped, as was one that
    happened to land in the seconds between a restart and the port binding.
    """
    out, err, _ = _core.run_as_game_user(
        server, game_server.short_name, "details", timeout=30,
        selfname=game_server.lgsm_name,
    )
    text = (out or "") + "\n" + (err or "")
    # Strip ANSI color codes, then read the "Status:" line specifically. (Scanning
    # the whole blob is unsafe: the details output includes a query-check URL
    # containing "ismygameserver.online", which collides with a naive "online" check.)
    status = _r39c_details_status(terminal.strip_escapes(text))
    if status == "started":
        if _really_serving(server, game_server):
            return "online"
        # A session IS running; it is just not serving anyone. For most callers that is
        # the same thing as offline and always has been. For a caller deciding whether
        # there is something to ACT on it is not: see distinguish_unresponsive.
        return "unresponsive" if distinguish_unresponsive else "offline"
    if status == "stopped":
        return "offline"
    return "unknown"


def _really_serving(server, game_server):
    """Is the game's own port listening on the host? True unless we can prove otherwise.

    Split out from get_server_status so the cross-check has one place to be stubbed and
    tested. Returns True for "we could not tell" as well as for "yes", because the caller
    uses it to DOWNGRADE LinuxGSM's answer and an unreadable host must never do that.
    """
    # The port as a number, or "no port": a row holding REAL infinity (a hand-edited or restored
    # database) passed `if not port`, was never in the scanned set, and a STARTED server read
    # offline — where a server with no port on record keeps LinuxGSM's answer.
    port = _core._r20b_query_port(getattr(game_server, "port", None))
    if not port:
        return True
    try:
        ports = portscan._remote_listening_ports(server)
    except Exception:
        return True
    if ports is None:          # the scan failed; that is not an empty set
        return True
    return portscan.game_port_listening(getattr(game_server, "game_type", None), port, ports,
                                        getattr(game_server, "short_name", None))


# ── Which build of the game is actually installed ─────────────────────────────────────────────
# Two independent answers, because no single one covers the games this panel manages:
#
#   ON DISK   SteamCMD records the installed build in serverfiles/steamapps/appmanifest_<appid>.acf
#             — the same "buildid" LinuxGSM's own `update` compares against Steam. It is a build
#             number rather than a marketing version, but it is exact, it is there whether or not
#             the server is running, and it moves every time an update lands.
#
#   REPORTED  The running game answers a query with the version string players see (Source's
#             A2S_INFO, idTech3's getstatus \shortversion\, Minecraft's handshake). That is the
#             friendlier number, and for the NON-SteamCMD games — the whole Call of Duty family,
#             which has no `update` command at all — it is the only one that exists.
#
# So read both, prefer the reported string for display, and keep the build alongside it. Neither
# read is on a render path: the detail page fetches this once, asynchronously, after it has drawn.
_version_cache = _core.register_remote_cache({})
_VERSION_TTL = 600        # a build only changes when an update runs, and that invalidates it anyway


def _steam_build(server, user, selfname=None):
    """{appid, build, updated} from the SteamCMD app manifest on disk, or {} when there is none.

    {} for a game that has none (non-Steam games, or files not downloaded yet). One SSH round trip.
    Never raises.

    The appid comes from LinuxGSM's own config rather than from whichever manifest happens to
    sort first: serverfiles/steamapps/ can hold several (a game plus a dependency), and picking
    the wrong one reports a build number that never moves when the game updates.
    """
    selfname = selfname or user
    sh = (
        f"cd /home/{user} 2>/dev/null || exit 0; "
        # appid="740" in _default.cfg (quoted or not) — keep only the digits.
        f"a=$(grep -hoE '^[[:space:]]*appid=[\"'\"'\"']?[0-9]+' "
        f"lgsm/config-lgsm/{selfname}/_default.cfg 2>/dev/null | head -1 | tr -dc 0-9); "
        "m=\"\"; "
        "if [ -n \"$a\" ] && [ -f \"serverfiles/steamapps/appmanifest_$a.acf\" ]; then "
        "m=\"serverfiles/steamapps/appmanifest_$a.acf\"; fi; "
        # Fall back to the only manifest there is, for a game whose config names no appid.
        "if [ -z \"$m\" ]; then for f in serverfiles/steamapps/appmanifest_*.acf; do "
        "if [ -f \"$f\" ]; then m=\"$f\"; break; fi; done; fi; "
        "if [ -n \"$m\" ]; then awk -F'\"' "
        "'$2==\"appid\"{print \"appid=\" $4} $2==\"buildid\"{print \"build=\" $4} "
        "$2==\"LastUpdated\"{print \"updated=\" $4}' \"$m\"; fi; "
        # Paper/Purpur/Spigot write the build they are running to this file, which is the only
        # on-disk version a Minecraft server has — its jar carries it inside the archive.
        "if [ -f serverfiles/version_history.json ]; then sed -n "
        "'s/.*\"currentVersion\"[[:space:]]*:[[:space:]]*\"\\([^\"]*\\)\".*/reported=\\1/p' "
        "serverfiles/version_history.json | head -1; fi"
    )
    try:
        out, _, _ = _core.shell_as_game_user(server, user, sh, timeout=20, selfname=selfname)
    except Exception:
        return {}
    got = {}
    for line in (out or "").splitlines():
        key, _, val = line.strip().partition("=")
        if key in ("appid", "build", "updated", "reported") and val:
            got[key] = val[:64]
    if "updated" in got:
        got["updated"] = _int_or_none(got["updated"])
    return got


def _queried_version(server, user, game_type=None, port=None, query_type=None):
    """The version string the RUNNING game reports, via gamedig, or "" if it can't be read.

    Several protocols spell it differently and some report it as a number, so take the first of
    the known fields that has a value and stringify it — rather than trusting one path and showing
    nothing for every game that uses another.
    """
    if not _core.game_idents_ok(user):
        return ""
    gdtype = cron._gamedig_type(game_type, query_type)
    port = _core._r20b_query_port(port)   # as _gamedig_player_list
    if not gdtype or not port:
        return ""
    jqf = ('[.version, .raw.version, .raw.shortversion, .raw.gamever, '
           '.raw.vanilla.raw.version.name] | map(select(. != null and . != "") | tostring) '
           '| .[0] // empty')
    cmd = (f"gamedig --type {gdtype} {cron.gamedig_target(server, gdtype, port)} 2>/dev/null "
           f"| jq -r {_core._quote(jqf)} 2>/dev/null")
    try:
        out, _, _ = _core.shell_as_game_user(server, user, cmd, timeout=25)
    except Exception:
        return ""
    # A version is a short token; anything longer is gamedig noise that got past the redirect.
    val = (out or "").strip().splitlines()
    return val[0].strip()[:48] if val and val[0].strip() != "null" else ""


def _version_detail(info):
    """The long form of a version, for the hover text — "where did this number come from".

    Built here rather than in the browser because it is prose assembled from several optional
    parts, and the panel's UI strings are translated by matching whole text nodes against a
    catalog: a sentence stitched together in JavaScript from three dynamic pieces could never
    match one. One string, one place, and the page only has to display it.
    """
    bits = []
    if info.get("reported"):
        bits.append("reported by the running server")
    if info.get("build"):
        bits.append("Steam build %s" % info["build"])
    if info.get("appid"):
        bits.append("app %s" % info["appid"])
    if info.get("updated"):
        # Date only: the hour Steam happened to push a build is noise next to which build it is.
        # UTC, not localtime: the panel process's timezone has no business deciding what date a
        # build carries, and the browser reading it is frequently in a different one anyway.
        # The epoch is an appmanifest's LastUpdated, which the game account can write: one past
        # time_t made gmtime raise, and game_version ("Never raises") lost the whole reading.
        try:
            bits.append("files updated %s (UTC)"
                        % time.strftime("%Y-%m-%d", time.gmtime(info["updated"])))
        except (OverflowError, OSError, ValueError, TypeError):
            pass  # no date to show; the build and app id still are
    return " \u00b7 ".join(bits)


def game_version(server, user, game_type=None, port=None, query_type=None, selfname=None,
                 force=False):
    """What's installed for one game server: {reported, build, appid, updated, label}.

    `reported` is the version the game itself answers with (empty when it's offline or doesn't
    answer), `build` the SteamCMD build id on disk (empty for a non-Steam game), `updated` the
    epoch Steam last updated those files, and `label` the single string to show — which is why
    it's built here and not in a template: "unknown" is a real answer for a game that is neither
    SteamCMD-based nor currently running, and the caller shouldn't have to re-derive that.

    Cached for _VERSION_TTL, because nothing but an update moves any of it. Never raises.
    """
    key = getattr(server, "id", None), user
    now = time.time()
    if not force:
        hit = _version_cache.get(key)
        if hit and hit[0] > now:
            return hit[1]
    info = _steam_build(server, user, selfname=selfname)
    reported = _queried_version(server, user, game_type, port, query_type) or info.get("reported", "")
    out = {"reported": reported, "build": info.get("build", ""),
           "appid": info.get("appid", ""), "updated": info.get("updated")}
    if reported:
        out["label"] = reported
    elif out["build"]:
        out["label"] = f"build {out['build']}"
    else:
        out["label"] = ""
    out["detail"] = _version_detail(out)
    # Don't cache a total miss: it's what an unreachable host and a mid-install server both look
    # like, and pinning "unknown" for ten minutes outlasts either.
    if out["label"]:
        _version_cache[key] = (now + _VERSION_TTL, out)
    return out


def _register_version_invalidation():
    """Forget a host's cached versions when its row is DELETED.

    A table without AUTOINCREMENT (one panel/db/id_sequence.py could not rebuild) hands a deleted
    row's id straight to the next INSERT, so there a newly added host inherits whatever the
    deleted one left in any map keyed by host id. panel_state's note on that says it has already
    bitten this codebase
    twice, both times showing a new server the previous one's state. Here it would take a recycled
    host id AND a game user of the same name to surface, but the whole point of a version readout
    is that the number is right, so it gets closed rather than reasoned about.

    An event rather than a call in the delete route, for the reason the SSH pool's twin above
    gives: the invariant belongs where the row goes away, not at each of the places that remove
    one. Never raises — a cache that failed to prune must not turn into a failed commit.
    """
    from sqlalchemy import event
    from panel.db.models import RemoteServer

    @event.listens_for(RemoteServer, "after_delete")
    def _forget_versions(_mapper, _connection, target):
        try:
            invalidate_game_version(target.id)
        except Exception:
            _core._log.debug("version-cache prune failed for a deleted remote", exc_info=True)


def invalidate_game_version(remote_id=None, user=None):
    """Forget cached versions so the next read is fresh.

    Call after an update/validate, which is the one thing that changes the answer.

    The cache is keyed by (host id, game user), which is what the instance actually is: the same
    short_name can exist on two different hosts. Called with neither argument it clears everything,
    which is the right blast radius for a host-wide change.
    """
    if remote_id is None and user is None:
        _version_cache.clear()
        return
    for k in [k for k in _version_cache
              if (remote_id is None or k[0] == remote_id) and (user is None or k[1] == user)]:
        _version_cache.pop(k, None)


_register_version_invalidation()
