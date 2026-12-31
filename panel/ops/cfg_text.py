r"""Reading a LinuxGSM config file as the bash that sources it does.

A LinuxGSM config is a bash script: a value may be quoted, hold a reference to another setting, run on over
several lines, or be followed by a comment or a second command. read_settings reads the plain assignments of
one, so the settings form shows, the console masks and a save replaces what the game is really started with
(OWASP Input Validation Cheat Sheet, "Parse Safely, Then Validate": judge the form that is actually used).

It reads; it never runs anything. A substitution (`$(...)`, a backtick, `${x:-y}`) stays as it is written.
One pass over the text: every character is looked at a fixed number of times, whatever the file holds.
"""
import re
from typing import NamedTuple

# An assignment at the start of a line. Blanks around `=` are allowed although bash would then run the name
# as a command: a save writes such a line back in the form that works.
_ASSIGN_RE = re.compile(r"[ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*")
# A second assignment on the same line, after `;` or blanks.
_NEXT_RE = re.compile(r"(?:[ \t]*;[ \t]*|[ \t]+)([A-Za-z_][A-Za-z0-9_]*)=")
# What may follow a value on its line and be kept by a save: nothing, or a comment.
_REST_RE = re.compile(r"[ \t\r]*\Z|([ \t]+#.*)", re.DOTALL)
# A reference to another setting or variable, `$name` or `${name}`: the only expansion a value the panel
# writes may keep live.
REF_RE = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))")
# Runs of ordinary characters, outside quotes and inside double ones.
_PLAIN_RUN = re.compile(r"[^\\'\"`$\s;&|<>()]+")
_QUOTED_RUN = re.compile(r"[^\\\"`$]+")
_ANSI_QUOTED_RE = re.compile(r"\$'(?:[^'\\]|\\.)*'", re.DOTALL)
_BACKTICK_RE = re.compile(r"`(?:[^`\\]|\\.)*`", re.DOTALL)
_SUB_TOKEN_RE = re.compile(r"\\.|\$\(|\$\{|[\"'`(){}]", re.DOTALL)
_WORD_ENDS = frozenset(" \t\n;&|<>()")

# Names a config may refer to although no config file sets them: linuxgsm.sh sets these before it sources the
# files (GameServerManagers/LinuxGSM v26.6.0, linuxgsm.sh), and the account's login environment has the rest.
LGSM_NAMES = frozenset((
    "version", "shortname", "gameservername", "commandname", "rootdir", "selfname", "lockdir", "sessionname",
    "socketname", "lgsmdir", "logdir", "lgsmlogdir", "steamcmddir", "serverfiles", "modulesdir", "functionsdir",
    "tmpdir", "datadir", "configdir", "configdirserver", "configdirdefault", "userinput", "HOME", "USER", "LOGNAME",
    "PATH", "PWD", "SHELL", "HOSTNAME", "LANG", "TERM", "UID", "EUID", "TMPDIR", "XDG_RUNTIME_DIR"))


class Setting(NamedTuple):
    """One assignment: its value as bash makes it (references left as written), and where it stands.

    `parts`: the value as (text, name) pieces, `name` set for a live reference. `first` and `last`: its line
    numbers, from 0. `tail`: the comment after it. `plain`: it is alone on one line, so a save can replace it.
    `unclosed`: it opens a quote that never closes.
    """

    key: str
    value: str
    parts: tuple
    first: int
    last: int
    tail: str
    plain: bool
    unclosed: bool = False


def _token_step(tok, stack):
    """Read one token inside a substitution, whose open brackets and quotes are `stack` (innermost last)."""
    if tok[0] == "\\":
        return
    ctx = stack[-1]
    if tok == ctx:
        stack.pop()
    elif tok in ("$(", "${"):
        stack.append(")" if tok == "$(" else "}")
    elif tok in ('"', "`"):
        stack.append(tok)
    elif tok == "(" and ctx == ")":
        stack.append(")")


def _sub_end(text, i, end, quoted):
    """Where the `$(...)` or `${...}` that starts at `i` ends, or -1 when it does not close before `end`."""
    stack = [")" if text[i + 1] == "(" else "}"]
    pos = i + 2
    while stack:
        m = _SUB_TOKEN_RE.search(text, pos, end)
        if m is None:
            return -1
        pos = m.end()
        if m.group() != "'":
            _token_step(m.group(), stack)
            continue
        # A single quote is an ordinary character between double quotes, a `${...}` inside them included.
        ctx = next((c for c in reversed(stack) if c != "}"), '"' if quoted else "")
        if ctx != '"':
            pos = text.find("'", pos, end) + 1
            if not pos:
                return -1
    return pos


def _expansion(text, i, end, quoted):
    """(piece, where it ends) for the `$` or backtick at `i`; the end is -1 when it never closes."""
    ref = REF_RE.match(text, i, end)
    if ref:
        return (ref.group(), ref.group(1) or ref.group(2)), ref.end()
    if text[i] == "`":
        m = _BACKTICK_RE.match(text, i, end)
        stop = m.end() if m else -1
    elif text[i + 1:min(i + 2, end)] in ("(", "{"):
        stop = _sub_end(text, i, end, quoted)
    elif not quoted and text[i + 1:min(i + 2, end)] == "'":
        m = _ANSI_QUOTED_RE.match(text, i, end)
        stop = m.end() if m else -1
    else:
        stop = i + 1        # a `$` that begins nothing the panel reads: `$1`, `$$`, or the last character
    return (text[i:stop], None), stop


def _escaped(text, i, end, quoted):
    r"""What bash makes of the backslash at `i` and the character after it."""
    nxt = text[i + 1:min(i + 2, end)]
    if nxt == "\n":
        return ""           # a line continued on the next one
    if not nxt or (quoted and nxt not in '\\"`$'):
        return "\\" + nxt
    return nxt


def _single_quoted(text, i, end):
    """(piece, where it ends) for the single quote at `i`; the end is -1 when it never closes."""
    stop = text.find("'", i + 1, end)
    return (text[i + 1:stop], None), stop + 1 or -1


def _piece(text, i, end, quoted):
    """(piece, where it ends) for the character at `i`, which is no run of ordinary ones; None ends the word."""
    c = text[i]
    if c == "\\":
        return (_escaped(text, i, end, quoted), None), min(i + 2, end)
    if c in "$`":
        return _expansion(text, i, end, quoted)
    if c == "'":
        return _single_quoted(text, i, end)
    if c in _WORD_ENDS or (c == "\r" and text[i + 1:i + 2] in ("", "\n")):
        return None
    return (c, None), i + 1     # another kind of blank (a form feed, U+2028): an ordinary character to bash


def _word(text, i, end):
    """(pieces, where it ends) for the bash word at `i`; the end is -1 when a quote never closes before `end`."""
    parts, quoted = [], False
    while 0 <= i < end:
        run = (_QUOTED_RUN if quoted else _PLAIN_RUN).match(text, i, end)
        if run:
            parts.append((run.group(), None))
            i = run.end()
        elif text[i] == '"':
            quoted = not quoted
            i += 1
        else:
            got = _piece(text, i, end, quoted)
            if got is None:
                break
            parts.append(got[0])
            i = got[1]
    return tuple(parts), -1 if quoted else i


def _as_written(line):
    """The value of a line that is no plain assignment: its text, less one pair of quotes around all of it."""
    val = line.strip()
    return val[1:-1] if len(val) >= 2 and val[0] in "\"'" and val[-1] == val[0] else val


def _statement(text, m, first, end):
    """The assignment `m` starts on line `first`: (its Setting, the next one's match on its line, its line's end).

    None when a quote never closes.
    """
    start = m.end()
    parts, stop = _word(text, start, end)
    if stop < 0:
        return None
    eol = text.find("\n", stop, end)
    eol = end if eol < 0 else eol
    rest, after = _REST_RE.match(text, stop, eol), None
    if rest is None:
        after = _NEXT_RE.match(text, stop, eol)
        if after is None and text[start:start + 1] not in ('"', "'"):
            parts = ((_as_written(text[start:eol]), None),)     # `key=two words`, `key=(a list)`: as it is written
    last = first + text.count("\n", start, stop)
    tail = (rest.group(1) or "").rstrip() if rest else ""
    return Setting(m.group(1), "".join(text for text, _name in parts), parts, first, last, tail,
                   rest is not None and first == last), after, eol


def _line_settings(text, m, line, end):
    """The assignments from the one `m` starts on `line` to the end of its line, and where that is (-1: never closed)."""
    out, eol = [], -1
    while m is not None:
        got = _statement(text, m, line, end)
        if got is None:
            return out, -1
        row, m, eol = got
        out.append(row._replace(plain=False) if out else row)
        line = row.last
    return out, eol


def read_settings(text):
    """Every plain assignment of a LinuxGSM config `text`, in order (a later one wins), as Setting rows.

    A quote that never closes makes bash stop at it. That line is read alone, as it is written and not `plain`,
    and so are the ones after it.
    """
    out, pos, line, whole = [], 0, 0, True
    text = text or ""
    size = len(text)
    while pos < size:
        eol = text.find("\n", pos)
        eol = size if eol < 0 else eol
        m = _ASSIGN_RE.match(text, pos, eol)
        if m:
            got, stop = _line_settings(text, m, line, size if whole else eol)
            if stop < 0:
                whole, stop, value = False, eol, _as_written(text[m.end():eol])
                got = [Setting(m.group(1), value, ((value, None),), line, line, "", False, True)]
            out += got
            line += text.count("\n", pos, stop)
            eol = stop
        pos, line = eol + 1, line + 1
    return out


def by_key(settings):
    """{key: [its Setting rows, in order]}."""
    where = {}
    for s in settings:
        where.setdefault(s.key, []).append(s)
    return where


def known_names(settings):
    """The names a reference may mean: what `settings` set, and what LinuxGSM and the login environment do."""
    return LGSM_NAMES.union(s.key for s in settings)


def is_cut(setting, known):
    """Whether bash makes `setting` shorter than it is written: it refers to a name nothing sets."""
    return any(name is not None and name not in known for _text, name in setting.parts)


def bash_value(setting, known):
    """`setting`'s value with each reference to a name nothing sets gone, as bash leaves it."""
    return "".join(text for text, name in setting.parts if name is None or name in known)


def cut_settings(texts, secret):
    """{key: (as written, as bash reads it)} of the settings `secret(key)` names that bash cuts short.

    `texts`: the config files in the order LinuxGSM sources them (the last assignment of a key wins).
    """
    settings = [s for text in texts for s in read_settings(text)]
    known = known_names(settings)
    return {k: (s.value, bash_value(s, known)) for k, s in {s.key: s for s in settings}.items()
            if secret(k) and is_cut(s, known)}
