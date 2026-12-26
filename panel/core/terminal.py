r"""Rendering terminal output as a terminal would.

Game-server consoles, LinuxGSM and JLine all write control sequences into their logs, and the panel
shows that text to people. Every module that displays or parses such output needs the same treatment,
so it lives here once rather than as a regex per call site.

It exists because it had drifted: four incompatible ANSI patterns across 16 sites (one SGR-only, so
`\x1b[K` survived and rendered as a literal "[K"; one CSI-only, so `\x1b>` survived and rendered as
">"), and two carriage-return renderers implementing OPPOSITE rules — each documenting the other as
wrong. The overwrite semantics below are the correct ones: a `\r` returns the cursor to column 0, it
does not start a new line and it does not erase what it does not overwrite.

No imports beyond `re`, so anything in the codebase can use it.
"""
import re

# CSI: ESC [ params intermediates final. Covers colour (m), erase-line (K), cursor moves, and the
# private modes JLine uses (\x1b[?2004h bracketed paste, \x1b[?1l app-cursor).
CSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
# OSC: ESC ] ... terminated by BEL or ESC \ (window titles).
OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
# Two-byte escapes: ESC followed by one character — ESC>, ESC=, ESC(B. A CSI-only pattern leaves
# these behind, and they render as stray ">" / "=>" text.
ESC2_RE = re.compile(r"\x1b[ -/]*[0-~]")


# The C0 control bytes that MEAN something here and must survive: newline and tab render, and \r
# and \b are consumed by apply_carriage_returns / apply_backspaces below. Every other one (NUL,
# BEL, VT, FF, the rest) has no rendering meaning in a console line.
_C0_KEEP = "\n\t\r\b"
_C0_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def _strip_c0(text):
    """Every C0 control except the four in _C0_KEEP. ESC is handled by its own patterns first."""
    return _C0_RE.sub(lambda m: "" if m.group(0) not in _C0_KEEP else m.group(0), text)


def strip_escapes(text):
    r"""Strip escape sequences and meaningless control characters from `text`.

    OSC, CSI and two-byte escape sequences are removed, and every control character that carries
    no rendering meaning is dropped. `\r` and `\b` are KEPT — they do carry meaning; see
    apply_carriage_returns / apply_backspaces — as are `\n` and `\t`.
    """
    if not text:
        return text
    text = ESC2_RE.sub("", CSI_RE.sub("", OSC_RE.sub("", text)))
    # Any ESC still standing is a sequence that never completed: a log read mid-write, or ESC
    # followed by something none of the three grammars accept. Player names and chat reach this
    # text, so those bytes are authored, not accidental.
    #
    # ESC used to be the ONLY one removed, while this module's docstring promises that "the one
    # guarantee this module owes its callers is that control bytes do not reach the page". NUL,
    # BEL, VT and FF all survived it — a player can put any of them in their name — so the
    # guarantee was a claim rather than a property. _strip_c0 is what makes it true.
    return _strip_c0(text.replace("\x1b", ""))


def apply_carriage_returns(line):
    r"""Apply every `\r` in one line, as a terminal renders it.

    The cursor returns to column 0 and what follows OVERWRITES from there, leaving any tail it does
    not cover.

    NOT `line.split("\r")[-1]`. That looks equivalent and is not: a line merely ENDING in `\r` —
    every line of a CRLF log — yields "" and the content is silently lost.
    """
    if not line or "\r" not in line:
        return line
    # Read from the last segment back: each one adds only what the later ones did not cover, so a line of
    # many `\r` takes time that grows with the line, not with its square.
    out, covered = [], 0
    for seg in reversed(line.split("\r")):
        if len(seg) > covered:
            out.append(seg[covered:])
            covered = len(seg)
    return "".join(out)


def apply_backspaces(line):
    """Apply every BS (0x08) in one line, as a terminal renders it.

    JLine echoes a typed command by rewriting it in place as it applies syntax colour, so without
    this every erased attempt remains: "say hi" arrives as "ssasay  hi".
    """
    if not line or "\b" not in line:
        return line
    out = []
    for ch in line:
        if ch == "\b":
            if out:
                out.pop()
        else:
            out.append(ch)
    return "".join(out)


def render_line(line):
    r"""Render one line as it would appear on screen.

    Escapes stripped, `\r` overwrites and backspaces applied.
    """
    return apply_backspaces(apply_carriage_returns(strip_escapes(line)))


def render(text):
    r"""Render multi-line text as it would appear on screen.

    `\r\n` is a line break; a bare `\r` is an overwrite within its line.
    """
    if not text:
        return text
    return "\n".join(render_line(ln) for ln in text.replace("\r\n", "\n").split("\n"))


# ── The same rendering, with COLOUR kept ──────────────────────────────────────────────────────
# LinuxGSM colours its output — `[  OK  ]` green, `[ FAIL ]` red, `[ INFO ]` blue — and that is
# most of what makes a long `update` readable at a glance in a terminal. The panel threw all of it
# away, because every display path went through strip_escapes, which is right for the paths that
# PARSE this text and wrong for the one that shows it to a person.
#
# WHY THE LINE STAYS A STRING. The obvious shape is to return [(text, style), …] and send that to
# the browser. But the console's payload is a line of text at every layer — the socket push, the
# /api/console window, the browser's scrollback and its overlap de-duplication all key on line
# strings — so a structured payload would ripple through all four. Instead the line keeps its type
# and this narrows what may appear in it: CR and backspace are applied here (where the semantics
# already live and are already tested), every other escape is removed, and what survives is ONLY
# `ESC[<codes>m` with codes from the allowlist below. The browser then has one trivial pattern to
# split on rather than a terminal emulator to implement.
#
# WHY CR/BS CANNOT JUST RUN OVER THE RAW STRING. apply_carriage_returns does index arithmetic on
# the line, so an escape sequence left in place would be counted as several columns and the
# overwrite would land in the wrong spot — silently, and only on the lines that use \r, which is
# exactly the download-progress spool this was added to show. So the text is carried as (char,
# style) pairs while those rules are applied, and only coalesced into runs at the end.

# SGR parameters worth keeping. Colour, bold/dim/italic/underline/reverse/strike and their resets.
# An allowlist rather than "any digits": it bounds what the browser has to understand, and a code
# nothing renders is noise on the page rather than colour.
_SGR_ALLOWED = frozenset(
    [0, 1, 2, 3, 4, 7, 9, 21, 22, 23, 24, 27, 29, 39, 49]
    + list(range(30, 38)) + list(range(40, 48))
    + list(range(90, 98)) + list(range(100, 108))
)

# One pass over the line: an SGR sets style, any other escape is dropped, everything else is text.
_TOKEN_RE = re.compile(
    r"(?P<sgr>\x1b\[(?P<codes>[0-9;]*)m)"
    r"|(?P<osc>\x1b\][^\x07\x1b]*(?:\x07|\x1b\\))"
    r"|(?P<csi>\x1b\[[0-9;?]*[ -/]*[@-~])"
    r"|(?P<esc2>\x1b[ -/]*[0-~])"
)


# What 39 (default foreground) and 49 (default background) each clear: the normal and the bright
# range of that plane.
_SGR_CLEARS = {
    39: frozenset(range(30, 38)) | frozenset(range(90, 98)),
    49: frozenset(range(40, 48)) | frozenset(range(100, 108)),
}

# The EXTENDED colour introducers — foreground, background and underline colour.
_SGR_EXTENDED = (38, 48, 58)


def _sgr_apply(style, codes):
    """Return the style after an SGR. `style` is a tuple of active codes, oldest first.

    A reset (0, or an empty parameter list — `ESC[m` means `ESC[0m`) clears everything; 39/49
    clear just the foreground/background. Anything else is appended, and a repeat of the same code
    is not added twice, so a spool that re-asserts its colour on every line does not grow an
    unbounded style.
    """
    out = list(style)
    nums = _sgr_params(codes)
    i = 0
    while i < len(nums):
        n = nums[i]
        # 38/48/58 are the EXTENDED colour introducers and they CONSUME the parameters after
        # them: `38;5;n` is one 256-colour instruction, `38;2;r;g;b` one truecolor instruction.
        # Reading those sub-parameters as if each were its own attribute is not a near miss, it
        # is arbitrary formatting from arithmetic: Minecraft turns a plugin's §x hex colour into
        # exactly this, so `48;2;1;9;3` became dim + bold + STRIKETHROUGH + italic and struck a
        # line through an Essentials warning and the URL under it. The panel does not render
        # extended colour, so the whole instruction is consumed and dropped.
        if n in _SGR_EXTENDED:
            i += _sgr_extended_width(nums, i)
            continue
        out = _sgr_code(out, n)
        i += 1
    return tuple(out)


def _sgr_params(codes):
    """Parse an SGR's parameter string (`1;31` of `ESC[1;31m`) into its list of integer codes.

    An absent or empty string is a reset, `[0]`.
    """
    nums = []
    for part in (codes or "0").split(";"):
        part = part.strip()
        # `ESC[;32m` — an empty field is 0. A field too long to be any real code is -1, which no
        # rule below acts on: int() of more than 4300 digits RAISES (CPython's int_max_str_digits),
        # and the console poller renders every chunk through here — one such sequence in a log
        # made each tick raise before it advanced, so that console re-read the same chunk forever.
        nums.append((int(part) if len(part) <= 4 else -1) if part.isdecimal() else 0)
    return nums


def _sgr_extended_width(nums, i):
    """Count the parameters the extended-colour instruction starting at `nums[i]` occupies.

    `38;5;n` is three, `38;2;r;g;b` is five. Anything else after the introducer is malformed, and
    only the introducer itself is dropped.
    """
    nxt = nums[i + 1] if i + 1 < len(nums) else None
    return 3 if nxt == 5 else 5 if nxt == 2 else 1   # malformed: drop just the introducer


def _sgr_code(out, n):
    """Apply one SGR code `n` to `out`, the list of active codes, and return the resulting list.

    0 clears everything, a code outside _SGR_ALLOWED changes nothing, 39/49 clear their colour
    plane, and any other code is appended unless it is already active.
    """
    if n == 0:
        return []
    if n not in _SGR_ALLOWED:
        return out
    clears = _SGR_CLEARS.get(n)
    if clears is not None:
        return [c for c in out if c not in clears]
    if n not in out:
        out.append(n)
    return out


def render_line_colour(line):
    r"""Render one line as it would appear on screen, with colour kept as canonical `ESC[<codes>m`.

    Same rendering rules as render_line — escapes removed, `\r` overwrites, backspaces applied —
    except that SGR is carried through instead of dropped. Returns a plain string; the only
    control bytes that can survive are the SGR sequences this function writes itself.
    """
    if not line:
        return line
    # (char, style) pairs, so the overwrite rules below count COLUMNS and not escape bytes.
    cells, style, col = [], (), 0
    pos = 0
    for m in _TOKEN_RE.finditer(line):
        text, pos = line[pos:m.start()], m.end()
        for ch in text:
            col = _put(cells, col, ch, style)
        if m.group("sgr") is not None:
            style = _sgr_apply(style, m.group("codes"))
    for ch in line[pos:]:
        col = _put(cells, col, ch, style)
    # A lone ESC that completed none of the grammars above — a log read mid-write, or an authored
    # byte from a player name. strip_escapes drops those and so does this: the guarantee that no
    # control byte reaches the page except the SGR written here is the whole point.
    # ...and every other control character that carries no meaning here. \r and \b never
    # reach a cell (_put consumes them), so what is left to drop is NUL, BEL, VT, FF and
    # friends. strip_escapes drops the same set — the guarantee that no control byte reaches
    # the page except the SGR written here is the whole point, and it was only true of ESC.
    cells = [c for c in cells if c[0] == "\t" or not _C0_RE.match(c[0])]
    return _coalesce(cells)


def _put(cells, col, ch, style):
    r"""Write one character at the cursor and return the new column.

    `\r` returns to column 0 WITHOUT erasing (see apply_carriage_returns); `\b` steps back over the
    previous cell.
    """
    if ch == "\r":
        return 0
    if ch == "\b":
        return max(0, col - 1)
    if ch != "\t" and _C0_RE.match(ch):
        # NUL, BEL and the rest take no column, as render_line drops them BEFORE its \r arithmetic.
        # Dropped only afterwards (below), one in a player's name shifted every later `\r` overwrite
        # on that line one column right, so the colour console and render_line disagreed.
        return col
    if col < len(cells):
        cells[col] = (ch, style)
    else:
        cells.append((ch, style))
    return col + 1


def _coalesce(cells):
    """Join (char, style) pairs back into a string, emitting an SGR only where the style CHANGES.

    Each sequence is ABSOLUTE — the full active set, not a delta — so a run never depends on what
    the reader happens to have open and cannot leak its colour into the next one.
    """
    out, cur = [], ()
    for ch, style in cells:
        if style != cur:
            out.append("\x1b[0m" if not style
                       else "\x1b[" + ";".join(str(c) for c in style) + "m")
            cur = style
        out.append(ch)
    if cur:
        out.append("\x1b[0m")      # never end a line mid-style
    return "".join(out)


def render_colour(text):
    """Multi-line text as it would appear on screen, colour kept. See render_line_colour."""
    if not text:
        return text
    return "\n".join(render_line_colour(ln) for ln in text.replace("\r\n", "\n").split("\n"))


# ── LinuxGSM's own per-line timestamp ─────────────────────────────────────────────────────────
# LinuxGSM can stamp the console log AT WRITE TIME: with `logtimestamp="on"` it pipes the tmux
# capture through `gawk '{ print strftime("[%Y-%m-%d %H:%M:%S]"), $0 }'` (command_start.sh). That
# is the only way a line written while nobody was watching can carry a real time — the panel tails
# the file and can date only what it saw arrive, so without this the whole of history is blank.
#
# The stamp is in the HOST's local time and carries no offset, which is why the panel had to learn
# each host's timezone first (see panel/core/clock.py and RemoteServer.timezone). Parsed here,
# converted there.
LOG_TS_RE = re.compile(r"^\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\]\s?")


def split_log_timestamp(line):
    """("YYYY-MM-DD HH:MM:SS", rest) for a LinuxGSM-stamped line, else (None, line).

    The stamp is REMOVED from the text, because the panel shows it in the gutter — leaving it
    inline would print the same time twice on every line. Only the exact shape LinuxGSM writes is
    matched: a game that happens to print something bracket-shaped of its own keeps it.
    """
    if not line:
        return None, line
    m = LOG_TS_RE.match(line)
    return (m.group(1), line[m.end():]) if m else (None, line)
