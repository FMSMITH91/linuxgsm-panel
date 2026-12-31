"""Game secrets masked out of console text before a browser or a chat bot is sent it.

A game's console echoes what it was started with, and some games print their own passwords: Project
Zomboid starts as `-servername <name> -adminpassword <password>` (LinuxGSM's pzserver _default.cfg
startparameters) and writes that line into the console log and the tmux pane. The panel's console
reaches anyone who may view a server's console (VIEW_CONSOLE), which is less than reading its
configs (VIEW_FILES), so every console text path runs its text through mask() first:

* the live stream (the poller's pushes), the page's window read (/api/console), its read from a
  place (?place=1) and the catch-up on return: server_files._console_shown_text;
* the panel's own lines in the console and their replay (`panel_lines`): _shared._console_push;
* the chat bots' /console and !console tail: bots.commands._console_text.

Masked for every viewer, the superadmin too. The stream is one push to a room, and the page stitches
the push and the window together by their exact text, so two viewers cannot be shown two versions of
a line. Whoever may read the configs reads the values there.

Two kinds of masking, applied to the text as it is shown (after its colour is rendered):

1. The VALUES of this server's secret LinuxGSM settings, wherever they appear: the settings LinuxGSM
   itself masks for every command but `details` (LGSM_MASKED_KEYS), any setting named like one
   (_SECRET_NAME_RE: steampass, a webhook, an alert token), and every setting kept in
   secrets-common.cfg or secrets-<instance>.cfg, the files LinuxGSM gives for secrets
   (lgsm/config-default/config-lgsm/secrets-*-template.cfg). Read with the panel's own config read
   (ssh_manager.lgsm_cfg_texts: the five files in one round trip), cached per server for _TTL
   seconds, never once per line.
2. The value after a flag or key named like a secret (_ARG_RE): `-adminpassword X`, `+rcon_password
   "X"`, `+sv_setsteamaccount X`, `?ServerAdminPassword=X`, `rcon.password=X`. For what the panel
   cannot read, or has not read yet: a config read that failed, a value changed since the cache.

Both are deterministic for a given cache, so the poller's push and the page's window of the same
line are the same text, and the stitching between them still matches.
"""
import itertools
import re
import time

from panel.core.panel_state import register_server_state
from panel.ops import cfg_text, ssh_manager as _sm

MASK = "********"

# LinuxGSM v26.6.0 (master 98be8a98, 2026-11-13), lgsm/modules/info_messages.sh,
# fn_info_messages_password_strip: the settings LinuxGSM replaces with ******** in every command's
# output except `details`.
LGSM_MASKED_KEYS = frozenset((
    "serverpassword", "rconpassword", "adminpassword", "statspassword", "httppassword",
    "telnetpassword", "wsapikey", "gslt", "betapassword", "authtoken", "usertoken", "apikey",
    "gspassword", "eosclientsecret"))
# Any other setting named like a secret: steampass (SteamCMD's login), the alert webhooks and tokens,
# a game's own *password. Matched against the lower-cased key.
_SECRET_NAME_RE = re.compile(r"pass(?:word|wd|phrase)?\Z|password|token|secret|apikey|gslt|webhook")
# Indices into lgsm_cfg_texts' list (_core.LGSM_CFG_ORDER) of secrets-common.cfg and
# secrets-<instance>.cfg: every setting in them is a secret.
_SECRETS_FILES = (2, 4)
# Values that are not secrets, whatever their setting is called: unset, switches, the mask itself.
_NOT_SECRET = frozenset(("", "true", "false", "on", "off", "yes", "no", "none", "null", "not set",
                         MASK.lower()))
# Shorter values are not masked by value: a two-letter password would mask those letters all
# through the console (`details`' own masking keeps the same floor). The flag form still masks it.
_MIN_VALUE = 3
# At most this many values are looked for in the console: each one scans the whole text, at every poll. A server has a
# handful; past this (or with configs longer than _MAX_CFG in all) its console text is withheld, never shown with
# some of the secrets left in it.
_MAX_VALUES = 500
_MAX_CFG = _sm._core.LGSM_CFG_READ_MAX
WITHHELD = MASK + " (hidden: this server's LinuxGSM config holds more secret settings than the panel can mask)"
# How long a server's values are trusted, and how soon a read that failed is tried again.
_TTL = 120.0
_RETRY = 30.0

# The word in a flag or key that makes the value after it a secret.
_KEY_NAME_WORDS = (r"(?:password|passwd|passwort|passphrase|pass(?![a-z])|pwd?(?![a-z])|secret|token"
                   r"|api_?key|auth_?key|gslt|setsteamaccount)")
# A flag (`-adminpassword X`, `+rcon_password X`) takes the next token after blanks, or after SGR
# colour codes the console kept; a key (`ServerPassword=X`, `password: X`) only after `=` or `:`.
# Either starts a word, or follows a colour code (render_colour writes them as ESC[Nm, ESC[NNm and
# ESC[N;NNm).
# Every repeat is bounded and no two repeats overlap on the same characters, so a hostile line
# costs a constant per position: no catastrophic backtracking.
_ARG_RE = re.compile(
    r"(?:(?<![\w.+-])|(?<=\x1b\[\dm)|(?<=\x1b\[\d\dm)|(?<=\x1b\[\d;\d\dm))(?P<key>(?P<flag>[-+]{1,2})?[\w.]{0,40}?" + _KEY_NAME_WORDS + r"[\w.]{0,40})"
    r"(?P<sep>[ \t]{0,8}[=:][ \t]{0,8}|(?(flag)(?:[ \t]|\x1b\[[0-9;]{0,32}m){1,16}|(?!)))"
    r"(?P<value>\"[^\"\n]{0,256}\"|'[^'\n]{0,256}'|[^\s\"'?&;,\x1b]{1,256})",
    re.IGNORECASE)

# A console command that SETS a secret: a statement whose first word names one (`rcon_password X`,
# `sv_password "X"`, `sv_setsteamaccount X`), its value after blanks. _ARG_RE takes a blank-separated
# value only after a -flag or +flag, because in console OUTPUT "password is wrong" is prose; a typed
# command is a statement, so its value is read as one. Statements end at `;` or a line end, as the
# Source and GoldSrc consoles split them. Anchored at a statement start, every repeat bounded.
_SET_RE = re.compile(r"(?P<head>(?:^|(?<=;))[ \t]{0,64}[\w.]{0,40}?" + _KEY_NAME_WORDS + r"[\w.]{0,40}[ \t]{1,16})"
                     r"(?P<value>[^;\n]{1,512})", re.IGNORECASE | re.MULTILINE)

# Words that follow a flag in prose rather than as its value ("set via -adminpassword option").
# A real secret spelled like one of these is still masked by its value from the config.
_PROSE_AFTER_FLAG = frozenset(("option", "options", "argument", "parameter", "flag", "switch", "setting", "value",
                               "is", "was", "to", "for", "and", "or", "changed", "set", "given", "used", "from"))

# server id -> (monotonic time it is good until, frozenset of values). Registered, so a deleted
# server's values are dropped rather than applied to whichever server takes its id.
_values = register_server_state({})


def _is_secret_key(key, in_secrets_file):
    """Whether a LinuxGSM setting holds a secret: in a secrets file, LinuxGSM's own list, or by its name."""
    low = key.lower()
    return in_secrets_file or low in LGSM_MASKED_KEYS or bool(_SECRET_NAME_RE.search(low))


def _maskable(value):
    """Whether a secret setting's value is masked wherever it appears in the console.

    Not an unexpanded reference (rconpassword="${adminpassword}" is never printed as written; the
    value it names is masked on its own), a switch, or a value shorter than _MIN_VALUE.
    """
    return len(value) >= _MIN_VALUE and value.strip().lower() not in _NOT_SECRET and "${" not in value


def _shown_forms(setting, known):
    """The texts a secret `setting` may be printed as, of those worth masking.

    As written, and as bash leaves it when it refers to a name nothing sets (`Pa$word1` starts the game with
    `Pa`); a value over several lines by its lines, since the console is masked line by line.
    """
    return [part for value in (setting.value, cfg_text.bash_value(setting, known)) for part in value.split("\n")
            if _maskable(part)]


def _found_values(texts):
    """Every text a secret setting in the config `texts` may be printed as (_shown_forms), as a set."""
    rows = [(i, s) for i, text in enumerate(texts) for s in cfg_text.read_settings(text)]
    known = cfg_text.known_names(s for _i, s in rows)
    return {part for i, s in rows if _is_secret_key(s.key, i in _SECRETS_FILES) for part in _shown_forms(s, known)}


def secret_values(texts):
    """The secret values in an instance's LinuxGSM config texts (lgsm_cfg_texts' list), as a set.

    More than _MAX_VALUES of them (or configs longer than _MAX_CFG in all, which are not read through) is a set one
    longer than _MAX_VALUES: mask_text withholds the text then.
    """
    if sum(len(text) for text in texts or ()) > _MAX_CFG:
        return {str(n) for n in range(_MAX_VALUES + 1)}
    found = _found_values(texts or ())
    return set(itertools.islice(found, _MAX_VALUES + 1))


def refresh(gs, now=None):
    """Return the server's cached secret values, read from its LinuxGSM config when the cache is stale.

    At most one read per _TTL per server (a failed one is tried again after _RETRY and keeps what
    was known). A row with no id is never read for. Never raises.
    """
    sid = getattr(gs, "id", None)
    if sid is None:
        return frozenset()
    now = time.monotonic() if now is None else now
    got = _values.get(sid)
    if got is not None and got[0] > now:
        return got[1]
    try:
        texts = _sm.lgsm_cfg_texts(gs.remote, gs.short_name, gs.lgsm_name or gs.short_name,
                                   read_only=True)
    except Exception:
        texts = None
    if texts is None:
        keep = got[1] if got is not None else frozenset()
        _values[sid] = (now + _RETRY, keep)
        return keep
    vals = frozenset(secret_values(texts))
    _values[sid] = (now + _TTL, vals)
    return vals


def forget(server_id):
    """Drop a server's cached values, so its next console text reads them again."""
    _values.pop(server_id, None)


def _arg_mask(m):
    """_ARG_RE's replacement: the flag or key kept, its value masked (not a switch or a next flag)."""
    return m.group(0) if _kept_as_written(m) else m.group("key") + m.group("sep") + MASK


def _kept_as_written(m):
    """Whether _ARG_RE's match is not a secret after all: a switch, prose about the flag, or the next flag."""
    value = m.group("value")
    bare = value.strip("\"'").strip().lower()
    if bare in _NOT_SECRET or bare == "not":
        return True
    spaced_flag = bool(m.group("flag")) and "=" not in m.group("sep") and ":" not in m.group("sep")
    # "changed via -adminpassword option" is prose about the flag; `-password -port 27015` is an
    # empty password followed by the next flag.
    return spaced_flag and (bare in _PROSE_AFTER_FLAG or value[0] in "-+")


def mask_text(text, values=()):
    """`text` with each of `values` masked (longest first) and every secret flag's or key's value.

    With more than _MAX_VALUES of them, every line that has text is withheld instead (WITHHELD).
    """
    if not text:
        return text
    if len(values) > _MAX_VALUES:
        return "\n".join(WITHHELD if line.strip() else line for line in text.split("\n"))
    for value in sorted(values, key=len, reverse=True):
        if value in text:
            text = text.replace(value, MASK)
    return _ARG_RE.sub(_arg_mask, text)


def mask(server_id, text):
    """`text` masked with whatever this server's cache holds; never reads the config."""
    got = _values.get(server_id)
    return mask_text(text, got[1] if got is not None else ())


def _set_mask(m):
    """_SET_RE's replacement: the statement's name kept, its value masked (not an empty or switch value)."""
    bare = m.group("value").strip().strip("\"'").strip().lower()
    return m.group(0) if bare in _NOT_SECRET else m.group("head") + MASK


def mask_command(server_id, text):
    """A typed console command as the audit log and the sender's notice keep it.

    mask() (this server's cached values and every secret flag), then each statement that sets a
    secret. The audit log is read by VIEW_LOGS holders, who may not read the server's configs, and
    the notice rides in the session cookie (OWASP Logging Cheat Sheet, "Data to exclude"). Never
    reads the config: the console the sender is typing into keeps the cache current, and the send
    path gains no host round trip.
    """
    if not text:
        return text
    return _SET_RE.sub(_set_mask, mask(server_id, text))


def mask_for(gs, text):
    """`text` masked for this server, its config read first when the cache is stale (refresh)."""
    if not text:
        return text
    return mask_text(text, refresh(gs))
