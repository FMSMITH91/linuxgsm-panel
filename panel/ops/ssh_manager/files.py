"""LinuxGSM config read/write, the file browser and downloads.

Part of the SSH connection manager for remote LinuxGSM servers, which also supports local
execution for running on the panel's own machine (see the package docstring for how names
resolve across its submodules).
"""
import contextlib
import contextvars
import re
import subprocess  # nosec B404 - every call site below passes an argv LIST, never a shell string
from panel.core import i18n, terminal
from panel.core.stdin_chunks import StdinChunks
from panel.ops import cfg_text, folder_hold
from panel.security import privileged as _priv
import posixpath as _pp
import unicodedata as _ud
from panel.ops.ssh_manager import (_core, cron)  # noqa: E402,F401  (module objects: the
# reference resolves at CALL time, which is what keeps a stub on the definition site
# visible to every caller — see the package docstring.



# ── LinuxGSM config + file management ──────────────────────────
# All operations run AS THE GAME USER (`sudo -u <user>`) and are confined to that
# user's home dir, so they can never touch the panel host or other accounts.

# Curated "common settings" surfaced as a form (only those present in the game's
# _default.cfg are shown). Everything else is editable via the raw config editor.
_COMMON_CFG_KEYS = [
    ("servername", "Server name"), ("hostname", "Hostname"),
    ("ip", "Bind IP"), ("port", "Game port"), ("queryport", "Query port"),
    ("clientport", "Client port"), ("rconport", "RCON port"),
    ("maxplayers", "Max players"), ("slots", "Slots"), ("maxclients", "Max clients"),
    ("defaultmap", "Default map"), ("map", "Map"), ("gamemode", "Game mode"),
    ("gametype", "Game type"), ("tickrate", "Tickrate"),
    ("serverpassword", "Server password"), ("rconpassword", "RCON password"),
    ("adminpassword", "Admin password"), ("steamuser", "Steam user"),
]
# The value is `(?:\S.*)?` rather than `.*`: after `\s*`, a `.*` that may also start on a blank
# let the two split a run of blanks every possible way before failing, which is quadratic in the
# run. Starting on a non-blank leaves one way, and the groups are the ones `\s*(.*)$` gave.
_CFG_LINE_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*((?:\S.*)?)$")

# LinuxGSM settings the "every setting" form must not offer. With `logtimestamp="on"` LinuxGSM
# pipes the console through gawk, which block-buffers, and the panel's live console freezes (see
# routes/server_files.py's log-timestamps route, which only ever turns it OFF). _default.cfg
# carries both keys, so the grouped form rendered them as text inputs and a save posted "on"
# straight past that route's refusal. The format means nothing without the switch.
_CFGFORM_HIDDEN_KEYS = frozenset({"logtimestamp", "logtimestampformat"})


def _parse_cfg(text):
    """The settings a LinuxGSM config text assigns, as bash reads them (panel/ops/cfg_text.py): {key: value}."""
    return {s.key: s.value for s in cfg_text.read_settings(text)}


# The account check is _core.game_idents_ok — the same one the command builder applies — and not
# a copy of its pattern here. models._validate_shell_ident is a SQLAlchemy @validates hook: it
# fires on ASSIGNMENT, and never on rows loaded from the database, so a row written before the
# validator existed, or restored from a tampered backup, reaches this code unchecked — and `user`
# is interpolated into `sudo -u {user}` and into /home/{user}. This module kept its own copy of
# the pattern until the builders moved behind one check (GHSA-hh39-76g3-wxcx); two copies of a
# security rule is how one of them stops being the rule.


# A folder of the account's home every file operation of this context stays in (confined_to), "" for
# the whole home. A website's file manager is held to the site's document root this way: the same
# lexical and host-side checks, one level further in.
_CONFINE = contextvars.ContextVar("lgsm_files_confine", default="")


@contextlib.contextmanager
def confined_to(rel):
    """Hold every file operation in the block to the folder `rel` of the account's home.

    _safe_abspath refuses a path outside it by its text, and the host-side guards (_guarded,
    _protected_resolved, the SSH download) by where it resolves, a symbolic link included, as they
    already do for the home. Removing or renaming the folder itself is refused as the home's is.
    The guards' whole command is also held to the folder by the host's kernel (panel/ops/folder_hold.py):
    a website's own code can swap a folder for a link between a guard's check and the write.
    """
    sub = _pp.normpath(str(rel or "")).strip("/")
    if not sub or sub == "." or sub.startswith("..") or not _is_text(sub):
        raise ValueError("not a folder inside the home: %r" % (rel,))
    token = _CONFINE.set(sub)
    try:
        yield
    finally:
        _CONFINE.reset(token)


def _confine_root(user):
    """The absolute folder this context's file operations stay in: the confined folder, else the home."""
    sub = _CONFINE.get()
    return f"/home/{user}/{sub}" if sub else f"/home/{user}"


def _confine_guard(user, var):
    """Shell refusing (exit 9, _OUTSIDE_HOME) when "$var" resolves outside the confined folder ("" when none).

    The folder is resolved on the host as the home is (_r21b_real_home's sentinel form), and the
    literal form is accepted too: a path realpath resolved never passes through a link.
    """
    if not _CONFINE.get():
        return ""
    rq = _core._quote(_confine_root(user))
    return (f"cr=$(cd -P -- {rq} 2>/dev/null && pwd -P && printf x) && cr=${{cr%?x}} || cr={rq}; "
            f'case "${var}" in {rq}|{rq}/*|"$cr"|"$cr"/*) : ;; *) echo {_OUTSIDE_HOME}; exit 9 ;; esac; ')


class FolderNotHeld(Exception):
    """The host's kernel cannot hold a command to the confined folder, so it was not run (folder_hold.NOT_HELD)."""


def _held(user, sh):
    """`sh`, held to this context's confined folder by the host's kernel ("" of one: unchanged)."""
    return folder_hold.held_sh(_confine_root(user), sh) if _CONFINE.get() else sh


def _run_guarded(server, user, sh, **kw):
    """shell_as_game_user of a guard's command; FolderNotHeld when the host could not hold it to its folder."""
    got = _core.shell_as_game_user(server, user, sh, **kw)
    if _CONFINE.get() and (got[0] or "").lstrip().startswith(folder_hold.NOT_HELD):
        _core._log.warning("website files: a host has no Landlock, so nothing was read or changed there")
        raise FolderNotHeld()
    return got


def _safe_abspath(user, relpath):
    """Resolve a user-supplied relative path under /home/<user>, rejecting any traversal outside it.

    Returns the absolute path or None.

    Also rejects an unsafe `user`: every file operation funnels through here, so this is the one
    place that can refuse a malformed identifier before it reaches a shell command. The SAME test
    the command builder applies (_core.game_idents_ok), so a name this lets through is never one
    the builder then raises on in the middle of a download.
    """
    if not _core.game_idents_ok(user):
        return None
    home = f"/home/{user}"
    rel = str(relpath) if relpath else ""   # tolerate non-str input without crashing
    if not _is_text(rel):
        # A lone surrogate (JSON can carry one) names no file. It passed here, and the editor's
        # save then raised while encoding the command: a generic 500 and no audit row.
        return None
    ap = _pp.normpath(_pp.join(home, rel.lstrip("/")))
    root = _confine_root(user)
    if ap == root or ap.startswith(root + "/"):
        return ap
    return None


# Sentinel a guarded command prints when the path escaped the home dir on the HOST.
_OUTSIDE_HOME = "__OUTSIDE_HOME__"


def _r12b_outside_home(out):
    """Whether a guarded command's output is the guard's refusal: the sentinel as its first output.

    The guard runs before anything else and prints only that. A substring test read a listing with
    a file of that name in it, or a file whose text holds it, as "outside the home" and refused it.
    """
    return (out or "").lstrip().startswith(_OUTSIDE_HOME)


def _r21b_real_home(hq):
    """Shell setting "$h" to the home `hq` names, resolved ON THE HOST (`hq` itself if it cannot be).

    The guards below compare a RESOLVED path (`realpath -m`, `cd -P`) with the home. Against the
    literal `/home/<user>` only, a host whose /home is a symlink (`/home -> /data/home`, as some
    images set up) resolved every path to /data/home/<user>/..., so the file browser answered
    "outside the home" for the home itself, and delete, rename, create and download refused
    everything. Each guard accepts the literal form too: where /home is no link the two are one, and
    a path realpath resolved never passes through a /home that IS one.

    Every substitution here and in the guards ends in an `x` the shell cannot strip, removed after:
    `$(...)` drops every trailing newline, and a name may end in one.
    """
    return f"h=$(cd -P -- {hq} 2>/dev/null && pwd -P && printf x) && h=${{h%?x}} || h={hq}; "


# The paths of a game account's home that decide who can sign in to the account, or that run when
# someone does: sshd's ~/.ssh (authorized_keys, rc, environment), the host-trust files rsh and
# HostbasedAuthentication read (.rhosts, .shosts), Kerberos' .k5login and the .k5users ksu reads,
# bash's start-up and logout files with what the distributions' own ~/.bashrc sources (Debian and
# Ubuntu: ~/.bash_aliases; Fedora and RHEL: every file in ~/.bashrc.d), the variables pam_env reads at
# sign-in, and ~/.forward, whose `|command` lines a local mail server runs as the account (cron mails a
# job's output to it).
#
# And every folder in the home the account's own systemd user manager reads when it starts, with what
# it starts from there. An add-on turns lingering on for its account (addon-account-prepare), so that
# manager runs from boot with nobody signed in. From the systemd manuals (checked 2026-11-19):
#   * units and drop-ins: ~/.config/systemd/user and user.control (systemd.unit(5), "User Unit Search
#     Path"), ~/.local/share/systemd/user ($XDG_DATA_HOME), and the manager's own user.conf beside
#     them (systemd-user.conf(5)): the whole of ~/.config/systemd and ~/.local/share/systemd;
#   * the environment it gives every service: ~/.config/environment.d (environment.d(5));
#   * tmpfiles: ~/.config/user-tmpfiles.d and ~/.local/share/user-tmpfiles.d (tmpfiles.d(5)), which the
#     user unit systemd-tmpfiles-setup.service applies at every start (`systemd-tmpfiles --user --create
#     --remove --boot`, WantedBy=basic.target): an `f`, `w`, `L` or `C` line there writes, appends to,
#     links or copies any path the account owns, ~/.ssh/authorized_keys or a unit included;
#   * the session bus it starts: ~/.local/share/dbus-1 (services the bus starts as the account when
#     anything asks for their name);
#   * Podman's Quadlet files and settings: ~/.config/containers (a .container file with WantedBy= is
#     started at boot with no symlink to make, podman-systemd.unit(5)).
# The user generators run from system folders only (systemd.generator(7)), and the rest of the search
# paths are in /etc, /usr or $XDG_RUNTIME_DIR (/run/user), which no game account's file tools reach.
#
# A key, a line or a unit put there opens a shell or runs code as the account outside the panel, with
# no audit, that outlives the grant it was made with. ONE list for every tool that writes the home:
# the file browser and the SFTP service never write, upload, create or rename onto one, nor make or
# rename a folder above one (~/.config, ~/.local, ~/.local/share: a folder renamed into place would
# bring its own units): a write judged on the path RESOLVED on the host (_login_guard), where the
# inside-the-home check is made, a create or rename by the name it lands at (those refuse any link
# on the way); and a game restore keeps the account's own and takes none from the archive
# (game_restore.KEEP). Not listed: crontabs (in /var/spool/cron, outside every home already) and
# ~/.config/autostart (only a graphical session starts what it names, and a game host has none).
_LOGIN_DIRS = (".ssh", ".bashrc.d", ".config/systemd", ".config/environment.d", ".config/containers",
               ".config/user-tmpfiles.d", ".local/share/systemd", ".local/share/user-tmpfiles.d",
               ".local/share/dbus-1")
# Every folder above a sign-in folder (.config for .config/systemd): itself, not what else it holds.
_LOGIN_ABOVE = tuple(sorted({"/".join(d.split("/")[:i]) for d in _LOGIN_DIRS for i in range(1, d.count("/") + 1)}))
_LOGIN_FILES = (".bashrc", ".profile", ".bash_profile", ".bash_login", ".bash_logout", ".bash_aliases",
                ".pam_environment", ".rhosts", ".shosts", ".k5login", ".k5users", ".forward")
_LOGIN_MARK = "__LOGIN_FILE__"
LOGIN_FILE_REFUSED = ("This path controls signing in to the game server's account or what it starts on its own "
                      "(SSH keys, shell start-up files, user services), so the file browser does not change it. "
                      "Nothing was changed.")


def _is_login_path(rel, above=True):
    """Whether `rel` (relative to the game account's home) names a sign-in path, as written.

    A sign-in file, anything in or at a sign-in folder (a prefix match on whole components), or
    (`above`) a folder above one. Making a new, empty folder passes above=False: an empty ~/.config
    starts nothing, and a game's own files go there (Unity games keep theirs in ~/.config/unity3d).
    Only a folder renamed into place there brings units with it, and a rename still asks about it.
    """
    r = _pp.normpath(str(rel or "").lstrip("/"))
    return (r in _LOGIN_FILES or (above and r in _LOGIN_ABOVE)
            or any(r == d or r.startswith(d + "/") for d in _LOGIN_DIRS))


def _login_guard(hq, var):
    """Shell refusing (exit 13, _LOGIN_MARK) when "$var", a path resolved on the host, is a sign-in path.

    Made relative to the literal home `hq` or the real one "$h" (_r21b_real_home sets it), so a link
    to ~/.ssh, or a home under a linked /home, is judged by where the write really lands.
    """
    q = _core._quote
    pats = "|".join([f"{q(d)}|{q(d)}/*" for d in _LOGIN_DIRS] + [q(f) for f in _LOGIN_FILES + _LOGIN_ABOVE])
    return (f'lr=${{{var}#{hq}/}}; case "${var}" in "$h"/*) lr=${{{var}#"$h"/}} ;; esac; '
            f'case "$lr" in {pats}) echo {_LOGIN_MARK}; exit 13 ;; esac; ')


def _guarded(user, abspath, inner):
    """Prefix `inner` with a check that `abspath` still resolves inside /home/<user> ON THE HOST.

    _safe_abspath is lexical. normpath collapses '..' correctly, but it cannot see symlinks,
    because the path lives on the remote machine and Python is not there. A symlink planted under
    the game user's home — by a malicious mod, by the game itself, or by anyone with shell as that
    user — therefore passes the Python check and resolves somewhere else entirely by the time the
    command runs. The only place that can be settled is where the path actually exists.

    Folded into the existing command rather than run as its own probe: the file browser issues one
    of these per navigation, and a second SSH round trip per keystroke-ish action is a real cost.

    `realpath -m` resolves a path whose last component does not exist yet, which uploads to a new
    filename need. If realpath is absent the check falls back to the unresolved path and the guard
    degrades to the lexical answer — no worse than before this existed, and never a hard failure on
    a minimal image.
    """
    aq = _core._quote(abspath)
    return _held(user, _r21b_real_home(_core._quote(f"/home/{user}"))
                 + f"p=$(realpath -m {aq} 2>/dev/null && printf x) && p=${{p%?x}} || p={aq}; "
                 + _inside_sh(user) + inner)


def _inside_sh(user):
    """Shell refusing (exit 9, _OUTSIDE_HOME) when "$p" is outside the home, or the confined folder."""
    hq = _core._quote(f"/home/{user}")
    return (f'case "$p" in {hq}|{hq}/*|"$h"|"$h"/*) : ;; *) echo {_OUTSIDE_HOME}; exit 9 ;; esac; '
            + _confine_guard(user, "p"))


# ── Acting on what was checked ─────────────────────────────────────────────────────────────────
# A check of a path and a later use of that path are two lookups, and whatever runs as the account can
# swap a folder on the way for a symbolic link between them. For a game server that gains nothing (the
# game IS the account). A website's own code is held in a container with only its document root to
# write, so a swap there made the panel, which is outside the container, act anywhere in the account's
# home. OWASP Path Traversal Prevention Cheat Sheet, "Symbolic Links and Race Conditions": enforce
# containment where the file is opened, not on the string before. Its first choice, openat2 with
# RESOLVE_BENEATH, has no shell form, so each command here holds the folder or the file itself, asks
# the kernel which one it holds, judges THAT, and from then on acts on `./name` or on the descriptor.
#
# `/bin/pwd -P` (getcwd) and not the shell's own `pwd`: bash answers with the name it remembers having
# changed to, which a swap during the `cd` makes a different folder from the one it is in.
_HELD_DIR = "d=$(/bin/pwd -P 2>/dev/null && printf x) && d=${d%?x} || { echo " + _OUTSIDE_HOME + "; exit 9; }; "


def _in_folder_sh(user, inner):
    """Shell entering the folder "$p" (a guard's), judging the one it is now in, then running `inner` there."""
    return f'cd -P -- "$p" || exit 1; {_HELD_DIR}p=$d; ' + _inside_sh(user) + inner


def _open_file_sh(user):
    """Shell opening the file "$p" on descriptor 8 and judging the file that was opened; status 1 when it cannot be."""
    return ('{ exec 8<"$p"; } 2>/dev/null && p=$(readlink /proc/self/fd/8 && printf x) && p=${p%?x} && { '
            + _inside_sh(user) + "}")


def _guarded_write(user, abspath, inner):
    """_guarded for a command that writes "$p": a sign-in path there is refused too (_login_guard)."""
    return _guarded(user, abspath, _login_guard(_core._quote(f"/home/{user}"), "p") + inner)


# The file's bytes travel on the command's STDIN as base64, never in the command: the `sudo -u <acct>
# bash -c '...'` text is an argv that any local account reads in /proc/<pid>/cmdline (no hidepid by
# default) and that sudo logs as COMMAND=, and a config written this way carries RCON and admin
# passwords, a steampass and alert tokens. Sent in slices of _WRITE_B64_STEP bytes of file (a
# multiple of 3, so each slice's base64 joins the next with no padding), so a large upload is never
# held as one base64 copy. With no argv limit to fit, every file is ONE command.
_WRITE_B64_STEP = 49152
# The write's deadline: a minute, plus a second per 128 KB of base64, so a 50 MB upload over a slow
# link is not cut off part-way (it was a minute PER 50 KB chunk before).
_WRITE_B64_RATE = 131072


def _b64_stdin(data_bytes):
    """`data_bytes` as base64, in slices, for a command's stdin (run_command's stdin_text)."""
    import base64 as _b64
    view = memoryview(data_bytes)
    return StdinChunks(_b64.b64encode(view[i:i + _WRITE_B64_STEP])
                       for i in range(0, len(view), _WRITE_B64_STEP))


def _keep_mode(dest, staged):
    """Shell fragment copying `dest`'s permission bits onto `staged`.

    Both are shell WORDS, already quoted or expanded (`"./$nm"`). For a write that renames `staged`
    over `dest`. True when `dest` does not exist yet. When it exists and the chmod fails, the
    fragment fails, so the save is refused rather than landing with a silently changed mode.
    """
    return f"{{ [ ! -e {dest} ] || chmod --reference={dest} {staged}; }}"


# A write's staged copy: hidden, beside its target, its name random so that nobody can plant a link at
# it. (The fixed `<name>.paneltmp` it replaces was opened through a symbolic link waiting there, and
# two saves of one file shared it.) The shell removes its own on every exit it lives to see; one that
# was killed outright leaves it, and the next write into that folder removes any older than a day.
_STAGE_PREFIX = ".paneltmp-"
_STAGE_SWEEP = (f"find . -maxdepth 1 -type f -name '{_STAGE_PREFIX}??????????' -mmin +1440 -delete "
                "2>/dev/null; ")


def _r23b_console_frag(user, selfname):
    """Host-side refusal of a write whose resolved target ("$p") is the live console's log.

    A save renames a staged copy over the name, which gives the file a NEW inode, and tmux
    pipe-pane goes on appending to the old one it opened: saving the console log (to clear it) or
    uploading over it, directly or through a link to it, left the panel's live console showing
    nothing new until the server restarted, under "Saved". Rename and create already refuse it.
    Only while the server's console is attached (_console_guard): a stopped server's log is
    written like any file. Empty without `selfname`, which the console's path is built from.

    ...and in EVERY state, a FILE strictly above a console path once resolved (`log`, `log/console`,
    or `disk/logs` while `log -> disk/logs` dangles): it stops LinuxGSM making its log folders on the
    next start, which create and rename already refuse (_r32j_console_dest_guard). The console's
    log file itself is not above anything, so a stopped server's log is still written.
    """
    if not selfname:
        return ""
    return 't="$p"; ' + _console_guard(user, selfname) + _r32j_console_dest_guard(user, selfname, "p",
                                                                                   above=True)


def _write_folder_sh(user, selfname=None):
    """Shell entering the folder of the resolved target "$p", making what is missing of it, and judging each.

    The target is the one the guard resolved, not the name asked for. A rename onto a name replaces a
    SYMLINK there with a regular file, so saving a home's convenience link (`server.cfg ->
    serverfiles/.../server.cfg`) answered "Saved" while the file the game reads kept the old text, and
    the link was gone. Every read follows the link (the editor showed the target), so the write does
    too; and a link to a file not created yet may name its folder before that exists.

    From the deepest folder that exists, each missing one is made and entered by its own name, and the
    folder the shell is then in is judged (k) before anything is made in it: `mkdir -p` on the whole
    path followed whatever a folder on it had been swapped for. Leaves the target as "./$nm".
    """
    k = (f"k() {{ {_HELD_DIR}p=$d/$rest$nm; " + _inside_sh(user)
         + _login_guard(_core._quote(f"/home/{user}"), "p") + _r23b_console_frag(user, selfname) + "}; ")
    return (k + 'nm=${p##*/}; rest=; up=${p%/*}; '
            'while [ -n "$up" ] && [ ! -d "$up" ]; do rest=${up##*/}/$rest; up=${up%/*}; done; '
            'cd -P -- "${up:-/}" || exit 1; k; '
            'while [ -n "$rest" ]; do seg=${rest%%/*}; rest=${rest#*/}; '
            '[ -d "./$seg" ] || mkdir -- "./$seg" || [ -d "./$seg" ] || exit 1; '
            'cd -P -- "./$seg" || exit 1; k; done; ')


def _write_file_as_user(server, user, abspath, data_bytes, selfname=None, before=""):
    """Write bytes to a file as the game user, in ONE command, the bytes on its stdin as base64.

    Round trips are the whole cost here. Every run_command is a separate SSH exec, and uploading a
    folder of several hundred small Lua files once took minutes when each file cost three; each
    file is one command.

    The bytes never appear in the command (see _WRITE_B64_STEP): the command's text is visible to
    every local account and to sudo's log, and the stdin is not.

    The command writes a staged copy and `mv`s it into place. Decoding straight over the
    destination left the real file truncated when a write failed part-way; a rename within the
    same directory is atomic, so the destination is either the old file or the whole new one.

    A rename also replaces the destination's INODE, and the staged copy was created under the game
    user's umask — so without _keep_mode every save reset the file to 0644. Editing LinuxGSM's own
    0755 launch script stripped its exec bit (start and the monitor cron then fail with "permission
    denied", silently, long after the save said "Saved"), and a hand-placed 0600 file became
    world-readable. The destination's mode is on the staged copy before its first byte; a new
    file keeps the umask default, which is what `>` gave it before.

    With `selfname`, a target that resolves to the live console's log is refused on the host
    (_r23b_console_frag) before any byte is staged. `before` is shell run with the target "./$nm" in
    the folder the command is in, before anything is staged (write_file's _CR_CHECK).
    """
    ok, msg = _write_one_shot(server, user, abspath, data_bytes, selfname, before)
    if not ok:
        # A host-side refusal's mark (_r31j_console_mark), as its fixed text.
        said = next((text for mark, text in _r34b_write_marks() if mark in (msg or "")), None)
        if said:
            return False, said
    return ok, msg


def _r34b_write_marks():
    """(mark, fixed text) of each host-side write refusal (_r23b_console_frag), in its order."""
    return ((_RENAME_CONSOLE_MARK, WRITE_CONSOLE), (_R31J_CONSOLE_UNREAD_MARK, R31J_CONSOLE_UNREAD),
            (_R32J_RESERVED_MARK, R34B_WRITE_RESERVED), (_LOGIN_MARK, LOGIN_FILE_REFUSED))


def _write_one_shot(server, user, abspath, data_bytes, selfname=None, before=""):
    """Write `data_bytes` in ONE guarded command: decode stdin to a staged copy, keep mode, rename."""
    # `mv -T`: the destination is the file's own name, never a directory to move INTO. Plain
    # `mv -f tmp cfg`, with a folder named cfg there, put the file inside it as cfg/<staged name>
    # and exited 0 — "Uploaded", a success audit row, and no file at `cfg`. -T refuses instead,
    # and the staged copy is removed rather than left beside it.
    # Staged in the resolved target's own folder, so the rename stays inside one directory.
    # Created exclusively (noclobber's O_EXCL, which never follows a link) and written, measured and
    # given its mode through descriptor 9 only: its name is visible to whatever else writes in that
    # folder, and a link put there after it was made would be followed by a second open of the name.
    # `base64 -d` is the one reader of stdin in the command; a refusal before it leaves it unread.
    # The staged copy must hold every byte sent before it is renamed into place: a stdin cut short
    # (the connection stalled, the panel stopped) ends the decode early with exit 0 at a 4-character
    # boundary, and the part decoded so far replaced the file as "Saved".
    dest, held = '"./$nm"', "/proc/self/fd/9"
    inner = (_login_guard(_core._quote(f"/home/{user}"), "p") + _write_folder_sh(user, selfname) + before
             + _STAGE_SWEEP
             + f"s=$(mktemp -u ./{_STAGE_PREFIX}XXXXXXXXXX) || exit 1; trap 'rm -f -- \"$s\"' EXIT; "
             # Private until it has the mode of the file it replaces, when there is one.
             f"[ ! -e {dest} ] || umask 077; set -C; exec 9>\"$s\" || exit 1; "
             f"{_keep_mode(dest, held)} && base64 -d >&9 "
             f"&& [ \"$(stat -Lc %s {held})\" -eq {len(data_bytes)} ] "
             f"&& mv -f -T -- \"$s\" {dest}")
    timeout = 60 + (len(data_bytes) * 4 // 3) // _WRITE_B64_RATE
    out, e, rc = _run_guarded(server, user, _guarded(user, abspath, inner),
                              timeout=timeout, selfname=selfname,
                              stdin_text=_b64_stdin(data_bytes))
    if _r12b_outside_home(out):
        return False, "Invalid path"
    # A host that warns on every command (stderr) must not hide what the command itself answered.
    mark = _r31j_console_mark(out) or (_CR_MARK if rc != 0 and _CR_MARK in (out or "") else "")
    if mark:
        return False, mark
    return (rc == 0), (e or out or "")


# Applied at the top of every config/mods entry point below. _safe_abspath already rejects an
# unsafe `user` for the eight PATH-taking functions, and this is the other half of the same
# module: seven builders interpolated `user` into `sudo -u {user}` and `/home/{user}`, and
# `selfname` into the bash -c script BODY, with no validation at all. Demonstrated with
# user="x; id > /tmp/pwned; #": the injection lands in the OUTER shell, before sudo, as the panel
# user. Not reachable from a request today — every caller passes gs.short_name / gs.lgsm_name,
# which models._validate_shell_ident pins on assignment — which is exactly the residual threat the
# note above _safe_abspath describes, left open on seven of this module's fifteen builders.
def _idents_ok(*names):
    """True when every name is a safe Unix ident (so it can be interpolated into a command)."""
    return _core.game_idents_ok(*names)


def _lgsm_cfg_dir(user, selfname):
    return f"/home/{user}/lgsm/config-lgsm/{selfname}"


def _lgsm_frame(path, tag):
    """Shell printing `path` base64'd between this tag's begin/end sentinels (see lgsm_read_config).

    A file that is not there is an empty frame (LinuxGSM has not written it). A file that IS there
    and could not be read prints no frame at all, but _r31b_unread_mark(tag): it was `base64 … |
    tr` with base64's failure hidden by the pipe, so an instance cfg the account cannot read came
    back as an empty frame — "an empty file" — and the Raw tab's Save wrote "" over it.
    """
    b, e, q = "__LGSMP_%s_B__" % tag, "__LGSMP_%s_E__" % tag, _core._quote(path)
    return (f"x=; if [ -e {q} ]; then x=$(base64 {q} 2>/dev/null) || x={_r31b_unread_mark(tag)}; fi; "
            f"case \"$x\" in __LGSMP_*) printf %s \"$x\" ;; *) printf %s {_core._quote(b)}; "
            f"printf %s \"$x\" | tr -d '\n'; printf %s {_core._quote(e)} ;; esac; ")


def _r31b_unread_mark(tag):
    """What _lgsm_frame prints for a file that is there and could not be read."""
    return "__LGSMP_%s_UNREAD__" % tag


def _unframe_lgsm_sections(body, inst, optional=()):
    """Decode the DEFAULT/COMMON/INSTANCE frames into {tag: text}, or None if any is missing/bad.

    A tag in `optional` that has no frame decodes to "" instead (see lgsm_read_config's secrets).
    """
    sect = {}
    for tag in ("DEFAULT", "COMMON", "INSTANCE") + tuple(optional):
        b, e = "__LGSMP_%s_B__" % tag, "__LGSMP_%s_E__" % tag
        i, j = body.find(b), body.find(e)
        if (i == -1 or j < i) and tag in optional:
            sect[tag] = ""
            continue
        if i == -1 or j < i:
            _core._log.warning("lgsm_read_config: no %s frame for %s — reporting a failed read", tag, inst)
            return None
        enc = body[i + len(b):j].strip()
        try:
            import base64 as _b64
            sect[tag] = _b64.b64decode(enc, validate=True).decode("utf-8", "replace") if enc else ""
        except Exception:
            _core._log.warning("lgsm_read_config: %s frame for %s was not valid base64", tag, inst)
            return None
    return sect


def _curated_cfg_settings(merged, defaults, instance, common):
    """The curated "common" quick list: each _COMMON_CFG_KEYS entry the merged config carries."""
    settings = []
    for key, label in _COMMON_CFG_KEYS:
        if key in merged:
            settings.append({
                "key": key, "label": label, "value": merged[key],
                "default": defaults.get(key, ""),
                "overridden": key in instance or key in common,
            })
    return settings


def _cfg_section_title(line):
    r"""Return the title of a `#### Section ####` header of _default.cfg, or None for any other line.

    It answers what `^#{3,}\s+(.+?)\s+#{3,}\s*$` answered on the stripped line. That pattern
    tried its closing `\s+#{3,}` at every character of the title, and a title holding a long run of
    blanks made each try walk the run again: quadratic. Here the leading and trailing runs of '#'
    are cut off and what lies between is read once. It has to open and close on a blank; the title
    is it with the blanks trimmed, and when it is ONLY blanks (three or more), the old pattern's
    answer was the one blank next to its last, which is kept rather than quietly changed.
    """
    s = line.strip()
    body = s.lstrip("#")
    lead = len(s) - len(body)
    body = body.rstrip("#")
    trail = len(s) - lead - len(body)
    if lead < 3 or trail < 3 or len(body) < 3 or not (body[0].isspace() and body[-1].isspace()):
        return None
    return body.strip() or body[-2]


def _grouped_cfg_settings(default_text, merged, defaults, instance, common):
    """EVERY setting, grouped by _default.cfg's "#### Section ####" headers.

    So any LinuxGSM setting is editable (not just the curated ones). Empty sections are dropped.
    """
    groups = []
    cur = None
    for line in default_text.split("\n"):     # only a newline ends a line, as for bash
        title = _cfg_section_title(line)
        if title is not None:
            cur = {"section": title, "settings": []}
            groups.append(cur)
            continue
        if line.strip().startswith("#"):
            continue
        m = _CFG_LINE_RE.match(line)
        if m and m.group(1) not in _CFGFORM_HIDDEN_KEYS:
            key = m.group(1)
            if cur is None:
                cur = {"section": "Server Settings", "settings": []}
                groups.append(cur)
            cur["settings"].append({
                "key": key, "value": merged.get(key, ""),
                "default": defaults.get(key, ""),
                "overridden": key in instance or key in common,
            })
    return [g for g in groups if g["settings"]]


def lgsm_read_config(server, user, selfname):
    """Read a game's LinuxGSM config: the curated common settings plus the raw instance cfg.

    The settings are merged in linuxgsm.sh's sourcing order (_core.LGSM_CFG_ORDER): _default.cfg <
    common.cfg < secrets-common.cfg < <selfname>.cfg < secrets-<selfname>.cfg; the raw instance cfg
    text is for the advanced editor.
    """
    if not _idents_ok(user, selfname):
        return {"settings": {}, "raw": "", "error": "Invalid account or script name"}
    d = _lgsm_cfg_dir(user, selfname)
    inst = f"{d}/{selfname}.cfg"
    # Each section is FRAMED and base64'd (_lgsm_frame), for two reasons a plain
    # `echo ===MARKER; cat file` could not give.
    #
    # 1. The marker was emitted with `echo` AFTER a `cat`, so it only landed on its own line if the
    #    previous file ended with a newline. A common.cfg without one produced `a=1===INSTANCE`,
    #    which matches nothing — `cur` stayed COMMON, sec["INSTANCE"] stayed empty, and `raw` came
    #    back "". The Raw tab then showed an EMPTY editor for a real config, and Save wrote that ""
    #    straight over it. Measured on a live host: a 5-line fctrserver.cfg rendered as 0 bytes with
    #    error=None. A sentinel that cannot fuse to file content is the fix; base64 guarantees it,
    #    because the encoded body cannot contain the marker's characters.
    # 2. The same byte fidelity read_file needed: the transport decodes in text mode, so CRLF became
    #    LF on the way to an editor whose Save writes the result back byte-exact.
    #
    # And a section whose frame is MISSING means the read never ran — not "an empty file". That is
    # the destructive case read_file already names: rc was discarded here (`out, _, _ =`), so a
    # timed-out or sudo-refused read returned {"raw": "", "error": None} and the editor offered to
    # save it back.
    #
    # The two secrets files are read too: linuxgsm.sh sources secrets-common.cfg after common.cfg
    # and secrets-<selfname>.cfg LAST, so a webhook or password kept there (the file LinuxGSM gives
    # for exactly that) is the value the server runs with. Their frames are printed BEFORE the
    # INSTANCE one, so a read that reached INSTANCE printed them as well; a missing one is "".
    inner = (_lgsm_frame(d + "/_default.cfg", "DEFAULT") + _lgsm_frame(d + "/common.cfg", "COMMON")
             + _lgsm_frame(d + "/secrets-common.cfg", "SECRETS_COMMON")
             + _lgsm_frame(f"{d}/secrets-{selfname}.cfg", "SECRETS_INSTANCE")
             + _lgsm_frame(inst, "INSTANCE"))
    out, _, _ = _core.shell_as_game_user(server, user, inner, timeout=20, selfname=selfname)
    sect = _unframe_lgsm_sections(out or "", inst, optional=("SECRETS_COMMON", "SECRETS_INSTANCE"))
    if sect is None:
        unread = any(_r31b_unread_mark(t) in (out or "") for t in ("DEFAULT", "COMMON", "INSTANCE"))
        return {"settings": {}, "raw": "", "merged": {}, "instance": {},
                "error": R31B_CFG_UNREADABLE if unread else
                "Could not read the config — the host did not answer."}
    defaults = _parse_cfg(sect["DEFAULT"])
    # "overridden" means set anywhere above _default.cfg; the secrets files count with their pair.
    common = {**_parse_cfg(sect["COMMON"]), **_parse_cfg(sect["SECRETS_COMMON"])}
    instance_text = sect["INSTANCE"]
    instance = {**_parse_cfg(instance_text), **_parse_cfg(sect["SECRETS_INSTANCE"])}
    merged = dict(defaults)
    merged.update(_parse_cfg(sect["COMMON"]))
    merged.update(_parse_cfg(sect["SECRETS_COMMON"]))
    merged.update(_parse_cfg(instance_text))
    merged.update(_parse_cfg(sect["SECRETS_INSTANCE"]))
    # A password bash cuts short is shown as the game gets it, and named (never printed) on the page.
    cut = _cut_secrets([sect[t] for t in ("DEFAULT", "COMMON", "SECRETS_COMMON", "INSTANCE", "SECRETS_INSTANCE")])
    merged.update({k: got for k, (_written, got) in cut.items()})
    settings = _curated_cfg_settings(merged, defaults, instance, common)
    groups = _grouped_cfg_settings(sect["DEFAULT"], merged, defaults, instance, common)
    out = {"path": inst, "raw": instance_text, "settings": settings, "groups": groups,
           "players": _lg264_player_settings(merged, defaults, instance, common), "cut_secrets": sorted(cut)}
    out.update(_lgc_read_flags(selfname, merged))
    # Each setting's help from _default.cfg's comments, and the file its value comes from.
    from panel.services import lgsm_cfg_form
    out.update(lgsm_cfg_form.annotate(groups, sect["DEFAULT"], {t: _parse_cfg(x) for t, x in sect.items()},
                                      selfname))
    return out


def _cut_secrets(texts):
    """The passwords, tokens and keys in `texts` (config files in sourcing order) that bash cuts short.

    `Pa$word1` between double quotes is `Pa` to bash, which reads `$word1` as a variable nothing sets.
    """
    from panel.services import lgsm_cfg_form
    return cfg_text.cut_settings(texts, lgsm_cfg_form.is_secret_name)


def _lgc_read_flags(selfname, merged):
    """The Config tab's per-game notices for a config read that succeeded (`merged`: its values).

    Project Zomboid (whose script is always pzserver) still on LinuxGSM's CHANGE_ME: the page warns,
    with a one-click fix (routes/pz_admin.py). CS:GO (csgoserver): the App ID note only where it
    applies — a gslt is set and LinuxGSM runs the game as another App ID than 730 (v26.3.0's
    clientappid, default 4465480). Not for clientappid 730 (still CS2's csgo_legacy), "" (left
    unmanaged) or unset (a release before v26.3.0, which does not switch), nor without a gslt,
    which has nothing to stop working.
    """
    if selfname == "pzserver":
        return {"lgc_pz_default_admin": merged.get("adminpassword") == LGC_PZ_DEFAULT_ADMIN}
    if selfname == "csgoserver":
        return {"lgc_csgo_appid_note": (bool((merged.get("gslt") or "").strip())
                                        and (merged.get("clientappid") or "").strip() not in ("", "730"))}
    return {}


def _lg264_player_settings(merged, defaults, instance, common):
    """Return LinuxGSM v26.4.0's player protection as this config has it, for the editor's controls.

    `supported`: this instance's _default.cfg has warnplayerstimer, which LinuxGSM rewrites from
    the release the script runs — v26.4.0 and later. Earlier releases have neither setting
    (v26.1.0 has no stoponlyifnoplayers anywhere), so there the editor offers neither.
    `startparameters_set`: the instance or common config overrides startparameters (TF2's
    -norestart notice reads it).
    """
    def val(k):
        return str(merged.get(k, "")).strip()
    return {"supported": "warnplayerstimer" in defaults,
            "stoponlyifnoplayers": val("stoponlyifnoplayers"),
            "warnplayerstimer": val("warnplayerstimer"),
            "querymode": val("querymode"),
            "startparameters": val("startparameters"),
            "startparameters_set": "startparameters" in instance or "startparameters" in common}


# lgsm_read_config's answer when a LinuxGSM config file is there and the game's account cannot read
# it: the host did answer, so "the host did not answer" was not the reason.
R31B_CFG_UNREADABLE = ("A LinuxGSM config file for this server is there but the game's account can't "
                       "read it, so the config can't be shown or saved here. Check its owner and "
                       "permissions.")


# Printed by the `details` script AFTER LinuxGSM has finished, so its presence is the one thing
# that separates "details ran and named no config file" from "details never ran".
_DETAILS_DONE = "__LGSMP_DETAILS_DONE__"
# Printed ahead of `details`, followed by the home as `pwd -P` resolves it ON THE HOST.
_R21B_REAL_HOME_MARK = "__LGSMP_REAL_HOME__="


def _r21b_reported_config_rel(text, user):
    """The config file `details` named, relative to the home it is under; None if it named none.

    Either home: /home/<user>, or the one `pwd -P` printed after _R21B_REAL_HOME_MARK.
    """
    homes = [f"/home/{user}/"]
    m = re.search("^" + re.escape(_R21B_REAL_HOME_MARK) + r"(/\S*?)/?$", text, re.M)
    if m:
        homes.append(m.group(1) + "/")
    path = _r42m_config_file_path(text)
    home = next((h for h in homes if path.startswith(h)), None)
    return None if home is None else path[len(home):]


_R42M_CONFIG_FILE_RE = re.compile(r"config file", re.I)
_R42M_TOKEN_RE = re.compile(r"[ \t]*(\S+)")
# Not only .cfg: Minecraft's is server.properties, Project Zomboid's an .ini, 7 Days to Die's an
# .xml and Factorio's a .json, and `details` names each of them on this same line.
_R42M_CONFIG_PATH_RE = re.compile(r"/\S+\.(?:cfg|ini|properties|xml|json|txt|conf)", re.I)


def _r42m_config_file_path(text):
    r"""The path on the first `config file ...: /path.ext` line of `details` output, or "".

    What `re.search(r"config file[^:\n]*:[ \t]*(/\S+\.(?:cfg|...))(?!\S)", text, re.I)` found,
    in time linear in the text. That search ran `[^:\n]*` to the end of the line at EVERY "config
    file", and `details` prints the server's name (the game account's own config text) first, on
    one line, unbounded: a name of "config file" repeated stalled the whole panel. Here each line is
    read once: a "config file" is tried at the first colon after it on its line, and a later one
    before that same colon would be tried there again, so the search resumes after the colon.
    """
    for line in (text or "").split("\n"):
        pos = 0
        while True:
            m = _R42M_CONFIG_FILE_RE.search(line, pos)
            colon = line.find(":", m.end()) if m else -1
            if colon < 0:
                break
            tok = _R42M_TOKEN_RE.match(line, colon + 1)
            if tok and _R42M_CONFIG_PATH_RE.fullmatch(tok.group(1)):
                return tok.group(1)
            pos = colon + 1
    return ""


def lgsm_game_config(server, user, selfname):
    """Locate and read the game's OWN server config file by parsing LinuxGSM `details`.

    E.g. a Source server.cfg or cod's serverfiles/main/<name>.cfg. This is the
    file where in-game settings like sv_maxclients actually live for many games.
    Returns {rel, content, exists, error}. A `details` run that never completed answers
    "the host did not answer" — NOT "this game has no config file", which is a claim about
    the game that a failed read never established.
    """
    if not _idents_ok(user, selfname):
        return {"rel": "", "content": "", "exists": False,
                "error": "Invalid account or script name"}
    # SENTINEL, for the same reason lgsm_read_config frames its sections and list_game_backups
    # requires its DONE marker: `./<selfname> details` is a 45-second LinuxGSM invocation on a
    # possibly-busy host, and when it does NOT run the tailscale and local transports return
    # ("", "…timed out", -1) without raising. No output then matches the `config file:` regex, and
    # this used to answer "No editable game config file was reported for this game." — a statement
    # about the GAME made from a read that never reached the host. The admin concludes their
    # server.cfg does not exist and stops looking. The sentinel only lands if the script ran to
    # the end, so "details said nothing" and "details never answered" stay tellable apart.
    # The real home first: LinuxGSM names its files by its own resolved root (`readlink -f` of the
    # script), so on a host whose /home is a symlink every path it prints is under /data/home, and
    # the `/home/<user>/` test below answered "no editable game config" for a config that is there.
    inner = (f"cd /home/{_core._quote(user)} && {{ printf '%s%s\\n' {_R21B_REAL_HOME_MARK} \"$(pwd -P)\"; "
             f"./{_core._quote(selfname)} details 2>&1; printf %s {_core._quote(_DETAILS_DONE)}; }}")
    o, _, _ = _core.shell_as_game_user(server, user, inner, timeout=45, selfname=selfname)
    text = terminal.strip_escapes(o or "")
    if _DETAILS_DONE not in text:
        _core._log.warning("lgsm_game_config: no DONE marker for %s — reporting a failed read", selfname)
        return {"rel": None, "content": "", "exists": False,
                "error": "Could not read the game config — the host did not answer."}
    rel = _r21b_reported_config_rel(text.replace(_DETAILS_DONE, ""), user)
    if rel is None:
        return {"rel": None, "content": "", "exists": False,
                "error": "No editable game config file was reported for this game."}
    content, err = read_file(server, user, rel)
    return {"rel": rel, "content": content or "", "exists": err is None, "error": err}


def lgsm_cfg_texts(server, user, selfname, read_only=False):
    """The text of each of an instance's LinuxGSM config files, in one read: a list in _core.LGSM_CFG_ORDER.

    For a reader that must see the files as LinuxGSM does, not merged by _parse_cfg (the world
    reset: services/world_reset.cfg_values). A file that is not there is "". Returns None when any
    file is there and could not be read, or the read did not come back: a file the panel could not
    see may hold the very setting that matters, so no answer is made up for it.

    `read_only`: through read_as_game_user, the read-only path the console's own reads take (the
    console's secret masking, services/console_secrets), with a shorter timeout.
    """
    if not _idents_ok(user, selfname):
        return None
    inner = lgsm_cfg_texts_sh(user, selfname)
    if read_only:
        out, _, _ = _core.read_as_game_user(server, user, inner, timeout=10, selfname=selfname)
    else:
        out, _, _ = _core.shell_as_game_user(server, user, inner, timeout=20, selfname=selfname)
    return lgsm_cfg_texts_from(out)


def lgsm_cfg_texts_sh(user, selfname):
    """The shell lgsm_cfg_texts runs: each config file framed, in _core.LGSM_CFG_ORDER.

    For a caller that reads more in the same command (services/cod_mods lists the mod folders with it).
    """
    d = _lgsm_cfg_dir(user, selfname)
    return "".join(_lgsm_frame(d + "/" + f.format(inst=selfname), "W%d" % i)
                   for i, f in enumerate(_core.LGSM_CFG_ORDER))


def lgsm_cfg_texts_from(out):
    """The config texts lgsm_cfg_texts_sh printed into `out`, or None (see lgsm_cfg_texts)."""
    texts = []
    for t in ("W%d" % i for i in range(len(_core.LGSM_CFG_ORDER))):
        body = out or ""
        b, e = "__LGSMP_%s_B__" % t, "__LGSMP_%s_E__" % t
        i, j = body.find(b), body.find(e)
        if i == -1 or j < i:
            return None
        try:
            import base64 as _b64
            texts.append(_b64.b64decode(body[i + len(b):j].strip(), validate=True).decode("utf-8", "replace"))
        except ValueError:
            return None
    return texts


def lgsm_get_values(server, user, selfname, keys):
    """Return {key: value} for `keys` from the merged LinuxGSM config.

    Merged in linuxgsm.sh's sourcing order (_core.LGSM_CFG_ORDER): _default < common <
    secrets-common < instance < secrets-instance, the last one read wins. Missing keys come back as
    "". Used by focused editors (alerts). The secrets files were left out, so a webhook kept in
    secrets-<selfname>.cfg (where LinuxGSM says to keep it) read back stale or blank.

    Returns **None when the config could not be read at all**, which is a different answer from
    "every one of these settings is unset" and has to stay tellable apart.

    This was `out, _, _ = run_command(...)` with `2>/dev/null` and the rc discarded. run_command
    does not raise on the tailscale or local transports — it returns ("", "…timed out", -1) — so a
    hiccup produced an empty `out`, an empty `merged`, and a confident dict of "" for every key.
    The Alerts card (panel/routes/server_files.py) renders exactly that as "every provider off, no
    webhook, no token", and its Save posts the form back, so ONE failed read followed by one Save
    wrote those blanks over the operator's real Discord/Telegram credentials. The write half of
    this pair already learned it: lgsm_write_config below FRAMES its read and aborts the write when
    the frame is missing, with a comment describing the same measured data loss.

    The frame is what makes the two cases distinguishable. `cat … 2>/dev/null` on three files that
    are all legitimately absent (a fresh instance) and a read that never happened both produce "";
    the trailing sentinel only appears if the command really ran to the end.

    An `echo` follows each file. The three were concatenated with nothing between them, so a file
    whose last line had no newline FUSED with the next file's first line: common.cfg ending in
    `discordalert="on"` followed by an instance cfg opening with its webhook read back as
    discordalert=`on"discordwebhook="https://…` and NO discordwebhook at all. The Alerts card then
    showed an empty webhook, and its Save wrote "" over the real one. lgsm_read_config met the same
    fusion and frames each file; a blank line between them is all this parser needs.
    """
    if not _idents_ok(user, selfname):
        return None
    d = _lgsm_cfg_dir(user, selfname)
    inner = "".join(f"cat {_core._quote(d + '/' + f.format(inst=selfname))} 2>/dev/null; echo; "
                    for f in _core.LGSM_CFG_ORDER) + f"printf %s {_core._quote(_READ_END)}"
    out, _, _ = _core.shell_as_game_user(server, user, inner, timeout=20, selfname=selfname)
    body = out or ""
    if _READ_END not in body:
        return None
    merged = _parse_cfg(body[:body.rfind(_READ_END)])
    return {k: merged.get(k, "") for k in keys}


# Project Zomboid's admin password as LinuxGSM ships it. Since v26.3.0 (#4991) pzserver's
# _default.cfg has `adminpassword="CHANGE_ME"` and starts the game with `-adminpassword
# ${adminpassword}`, so a new server no longer stops at the password prompt — it comes up with an
# admin account anyone who has read LinuxGSM's config can log in to.
LGC_PZ_DEFAULT_ADMIN = "CHANGE_ME"
# Letters and digits only: startparameters passes the value unquoted, so a blank would split it and a
# leading `-` would read as another option.
_LGC_PW_ALPHABET = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def lgc_new_admin_password(length=20):
    """A random admin password for a game config (about 117 bits at the default length)."""
    import secrets as _secrets
    return "".join(_secrets.choice(_LGC_PW_ALPHABET) for _ in range(length))


LGC_PZ_ALREADY_SET = "This server's admin password is no longer LinuxGSM's default — nothing has been changed."


def lgc_pz_set_admin_password(server, user, selfname, only_if_default=True):
    """Give Project Zomboid a random adminpassword in its instance cfg. -> (ok, message).

    `only_if_default`: change it only while it is LinuxGSM's CHANGE_ME (or unset), so an install
    retried, or a second click, never replaces a password the operator chose. The password is
    neither returned nor logged: it is the instance cfg's adminpassword, where Files & Config
    shows it.
    """
    # The read and the write are one step under the cfg's lock: a settings save choosing a password
    # between them was overwritten by a random one (lgsm_write_config takes the same RLock again).
    with _core.lgc_config_lock(server, user, selfname):
        if only_if_default:
            cur = lgsm_get_values(server, user, selfname, ["adminpassword"])
            if cur is None:
                return False, LGSM_CONFIG_UNREAD
            if cur.get("adminpassword", "") not in ("", LGC_PZ_DEFAULT_ADMIN):
                return False, LGC_PZ_ALREADY_SET
        return lgsm_write_config(server, user, selfname, {"adminpassword": lgc_new_admin_password()})


# The end of lgsm_write_config's refusal of a key secrets-<selfname>.cfg also sets: the one write
# refusal that names things (the keys and the script), so write_failure_reason knows it by its end.
LGSM_TIMESTAMPS_REFUSED = ("Turning LinuxGSM's log timestamps on freezes the live console, so the "
                           "panel only turns them off — nothing has been changed.")
LGSM_CONFIG_UNREAD = "Could not read the current config — nothing has been changed."
_CFG_UNSAFE_TAIL = "Edit it in the raw editor — nothing has been changed."
_SECRETS_SHADOW_TAIL = ("here would not take effect. Edit it in that file — nothing has been "
                        "changed.")


def lgsm_write_config(server, user, selfname, updates, literal=False):
    """Apply key→value updates to the instance <selfname>.cfg.

    Replaces an existing uncommented line, else appends. Other files (_default/common) are left
    alone. A change to a key that secrets-<selfname>.cfg also sets is refused: linuxgsm.sh sources
    that file after the instance cfg, so the write would say "Saved" and change nothing.

    A setting that holds a credential (lgsm_cfg_form.is_secret_name) is text: every `$` in it is written as
    that character. In any other, `${name}` stays a reference, and so does `$name` when something sets that name.

    `literal`: every value is text, not configuration. `${name}` in one is written as those characters
    instead of being kept live (_cfg_dq_escape), for a form open to people who may not read the config files:
    LinuxGSM sources every config into one shell, so a live `${steampass}` in a webhook's token sent that
    password to the webhook (OWASP Secrets Management Cheat Sheet, 2.3 "Access Control"). A value that is
    already in effect as posted is left as it is, so one somebody with the files wrote as `${name}` stays live.
    """
    if not _idents_ok(user, selfname):
        return False, "Invalid account or script name"
    refused = _cfg_write_refusal(updates)
    if refused:
        return False, refused
    # Read, merge and write under the cfg's lock: two saves that both read before either wrote
    # left only the second one's view (the PZ admin-password fix holds it across its own read too).
    with _core.lgc_config_lock(server, user, selfname):
        return _lgc_write_config_locked(server, user, selfname, updates, literal)


def _is_text_setting(key, literal=False):
    """Whether a `$` in setting `key` is always that character: it holds a credential, or the save is `literal`."""
    from panel.services import lgsm_cfg_form
    return literal or lgsm_cfg_form.is_secret_name(key)


def _refs_need_read(updates, literal):
    """Whether a value in `updates` has a `$` that only the config files can settle: in text, or a bare `$name`."""
    return any(_is_text_setting(k, literal) or bare
               for k, v in updates.items() for _braced, bare in cfg_text.REF_RE.findall(str(v)))


def _settle_refs(server, user, selfname, updates, literal):
    """(the updates still to write, the names a bare `$name` may mean, the secrets bash cuts short), or None.

    None when the config could not be read. The read is made only for a value whose `$` needs one. A value
    written as text that is already in effect as posted is left out, so `${adminpassword}` in the file stays
    live; one bash cuts short is not in effect as posted, so it is written.
    """
    if not _refs_need_read(updates, literal):
        return updates, None, {}
    texts = lgsm_cfg_texts(server, user, selfname)
    if texts is None:
        return None
    settings = [s for text in texts for s in cfg_text.read_settings(text)]
    current = {s.key: s.value for s in settings}
    cut = cfg_text.cut_settings(texts, lambda key: _is_text_setting(key, literal))

    def in_effect(key, val):
        return (cfg_text.REF_RE.search(str(val)) and _is_text_setting(key, literal) and key not in cut
                and _r12b_cfg_value(val) == current.get(key))
    return ({k: v for k, v in updates.items() if not in_effect(k, v)},
            cfg_text.known_names(settings).union(updates), cut)


def _lgc_write_config_locked(server, user, selfname, updates, literal=False):
    """lgsm_write_config's read-merge-write, under _core.lgc_config_lock."""
    settled = _settle_refs(server, user, selfname, updates or {}, literal)
    if settled is None:
        return False, LGSM_CONFIG_UNREAD
    updates, known, cut = settled
    d = _lgsm_cfg_dir(user, selfname)
    inst = f"{d}/{selfname}.cfg"
    secrets = {}
    lines = _read_instance_cfg_lines(server, user, selfname, inst, secrets)
    if lines is None:
        return False, LGSM_CONFIG_UNREAD
    updates, refused = _against_secrets(updates, secrets, cut, selfname)
    if refused:
        return False, refused
    if not updates:
        return True, ""
    unsafe = _apply_cfg_updates(lines, updates, literal, known)
    if unsafe:
        return False, i18n.Sentence("{name}.cfg sets {keys} in a way this save would break: over several lines, with a "
                                    "quote that is never closed, or with another command on the line. Edit it in the "
                                    "raw editor — nothing has been changed.", keys=", ".join(unsafe), name=selfname)
    content = "\n".join(lines).rstrip("\n") + "\n"
    # The warning timer every stop budgets for (lgsm_players) is read again after this write.
    from panel.services import lgsm_players
    lgsm_players.forget(server, user, selfname)
    # selfname: the instance cfg may be a link to the live console's log (the account can make
    # one), and replacing that through the link silenced the console (_r23b_console_frag).
    return _write_file_as_user(server, user, inst, content.encode("utf-8", "surrogateescape"), selfname)


# The most settings one lgsm_write_config takes, and the most text they may add up to. LinuxGSM's
# _default.cfg files hold about 110 settings (rustserver 111, csgoserver 109), and the Settings tab
# posts only the ones changed; the text bound is read_file's own default (1 MiB), past which the
# editor could not open the file the save wrote. A request is refused whole before anything is read.
CFG_UPDATE_MAX_KEYS = 1000
CFG_UPDATE_MAX_CHARS = 1048576
LGSM_CONFIG_TOO_BIG = ("That is more settings, or more text, than one save takes — nothing has been "
                       "changed.")


def _cfg_updates_too_big(updates):
    """Whether `updates` holds more keys, or more key and value text, than one save takes."""
    if not isinstance(updates, dict):
        return False
    if len(updates) > CFG_UPDATE_MAX_KEYS:
        return True
    return sum(len(str(k)) + len(str(v)) for k, v in updates.items()) > CFG_UPDATE_MAX_CHARS


def _cfg_write_refusal(updates):
    """Why lgsm_write_config refuses `updates` before reading anything, or None.

    A map past CFG_UPDATE_MAX_KEYS / CFG_UPDATE_MAX_CHARS is refused first (OWASP Denial of Service
    Cheat Sheet, input validation: bound what a request may make the server do). logtimestamp is
    only ever turned off (_turns_logtimestamp_on); LinuxGSM v26.4.0's
    stoponlyifnoplayers / warnplayerstimer take only the values LinuxGSM acts on
    (lgsm_players.bad_setting, which also writes a good timer back as LinuxGSM reads it).
    """
    if _cfg_updates_too_big(updates):
        return LGSM_CONFIG_TOO_BIG
    if _turns_logtimestamp_on(updates):
        return LGSM_TIMESTAMPS_REFUSED
    from panel.services import lgsm_players
    return lgsm_players.bad_setting(updates) if isinstance(updates, dict) else None


def _turns_logtimestamp_on(updates):
    """Whether `updates` sets logtimestamp to anything but off.

    Every writer of the instance cfg comes through lgsm_write_config, so this is where
    "logtimestamp is only ever turned off" holds whichever form or request asked.
    """
    return ("logtimestamp" in (updates or {})
            and str(updates["logtimestamp"]).strip().strip('"').lower() != "off")


def _r12b_cfg_value(val):
    """A posted value as _apply_cfg_updates writes it (a line break is a space), to compare with a read one."""
    return str(val).replace("\r", " ").replace("\n", " ")


def _against_secrets(updates, secrets, cut, selfname):
    """(`updates` without what secrets-<selfname>.cfg gives already, None), or (None, why they are refused).

    `cut`: a password the secrets file cuts short is not in effect as it is written there. The refusal is one
    whole sentence (an i18n.Sentence); its English still ends with _SECRETS_SHADOW_TAIL, which
    write_failure_reason recognises it by.
    """
    given = dict(secrets, **{k: got for k, (written, got) in cut.items() if secrets.get(k) == written})
    keys = _shadowed_by_secrets(updates, given)
    if keys:
        return None, i18n.Sentence("{keys} is set in secrets-{name}.cfg, which LinuxGSM reads after {name}.cfg, "
                                   "so a change here would not take effect. Edit it in that file — nothing "
                                   "has been changed.", keys=", ".join(keys), name=selfname)
    # A key posted with the value secrets-<selfname>.cfg already gives it is in effect as it is;
    # writing it would copy the secret into the instance cfg, the file people back up and share,
    # which is what the secrets file is there to keep it out of.
    return {k: v for k, v in updates.items() if k not in given}, None


def _shadowed_by_secrets(updates, secrets):
    """The keys `updates` changes that secrets-<selfname>.cfg also sets, sorted."""
    return sorted(k for k, v in (updates or {}).items()
                  if k in secrets and _r12b_cfg_value(v) != secrets[k])


def _read_instance_cfg_lines(server, user, selfname, inst, secrets=None):
    """The instance cfg's lines ([] when it does not exist yet), or None when the read failed.

    None means the caller must not write: see the comment below for the data loss that caused.
    `secrets`, a dict, is filled with what secrets-<selfname>.cfg sets (LinuxGSM sources it after
    the instance cfg). Its frame is printed BEFORE the instance read, so a read that answered for
    the instance cfg reached it too; a missing or bad frame leaves the dict empty.
    """
    # The read is FRAMED, and a read that did not happen ABORTS the write.
    #
    # This was `cat … 2>/dev/null` with the rc discarded (`out, _, _ =`). run_command does not raise
    # on a transport failure — it returns ("", "…timed out", -1) — so a hiccup made `out` empty,
    # `lines` empty, and the join below wrote a config containing ONLY the keys being updated,
    # OVER the real instance config, and returned ok=True. Measured on a live host: a 5-line,
    # 189-byte fctrserver.cfg became one line, `port="34197"`. That runs during an install, a port
    # change and every alert/config edit.
    #
    # `2>/dev/null` also hid the difference that matters: a MISSING instance cfg is legitimate (a
    # fresh instance has none, and appending the updates is the right thing), while a failed read
    # is not. The sentinels tell those apart — the same fix, for the same reason, as read_file.
    _probe = (
        _lgsm_frame(f"{_pp.dirname(inst)}/secrets-{selfname}.cfg", "SECRETS_INSTANCE")
        + f"if [ ! -f {_core._quote(inst)} ]; then echo __NOFILE__; "
        # base64's own status: piped into tr, a file the account cannot read printed an EMPTY
        # frame, read as an empty config, and the updates alone were written over it.
        f"elif x=$(base64 {_core._quote(inst)} 2>/dev/null); then "
        f"printf %s {_core._quote(_READ_BEGIN)}; printf %s \"$x\" | tr -d '\n'; "
        f"printf %s {_core._quote(_READ_END)}; fi"
    )
    out, _, _ = _core.shell_as_game_user(server, user, _probe, timeout=15, selfname=selfname)
    body = _take_secrets_frame(out or "", inst, secrets)
    if body.strip() == "__NOFILE__":
        return []                       # no instance cfg yet — the updates become the file
    return _framed_cfg_lines(body, inst)


def _take_secrets_frame(body, inst, secrets):
    """`body` without its secrets-<selfname>.cfg frame, whose settings fill `secrets` (a dict)."""
    _sb, _se = "__LGSMP_SECRETS_INSTANCE_B__", "__LGSMP_SECRETS_INSTANCE_E__"
    # A secrets file that could not be read is no settings, as a missing frame always was; its mark
    # must not be left in `body`, where it would hide the instance read's __NOFILE__.
    body = body.replace(_r31b_unread_mark("SECRETS_INSTANCE"), "")
    _si, _sj = body.find(_sb), body.find(_se)
    if _si == -1 or _sj <= _si:
        return body
    try:
        import base64 as _b64
        _enc = body[_si + len(_sb):_sj].strip()
        if secrets is not None and _enc:
            secrets.update(_parse_cfg(_b64.b64decode(_enc, validate=True).decode("utf-8", "replace")))
    except Exception:
        _core._log.warning("lgsm_write_config: secrets frame for %s was not valid base64", inst)
    return body[:_si] + body[_sj + len(_se):]


def _framed_cfg_lines(body, inst):
    """The instance cfg's lines from its framed read, or None when the frame is missing or bad.

    Byte-faithful for the lines a save does not change: undecodable bytes are kept as surrogates
    (the writer encodes them back the same way) and only a newline ends a line, as it does for the
    bash that sources the file. `errors="replace"` turned a Latin-1 "Café" into "Caf" + U+FFFD on the
    next save of any other key, and str.splitlines() also split at U+2028, U+0085, form feeds and the
    like, so a value holding one was broken into two lines and the server's cfg no longer parsed.
    """
    i, j = body.find(_READ_BEGIN), body.rfind(_READ_END)
    if i == -1 or j <= i:
        _core._log.warning("lgsm_write_config: could not read %s — refusing to write", inst)
        return None
    try:
        import base64 as _b64
        _framed = body[i + len(_READ_BEGIN):j].strip()
        _cur = _b64.b64decode(_framed, validate=True).decode("utf-8", "surrogateescape") if _framed else ""
    except Exception:
        _core._log.warning("lgsm_write_config: framed body for %s was not valid base64", inst)
        return None
    lines = _cur.split("\n")
    if lines[-1] == "":
        lines.pop()         # the file's last newline ends a line; it does not start an empty one
    return lines


# What is special inside a bash double-quoted string, and its escaped form.
_CFG_SPECIAL_RE, _CFG_ESCAPED = re.compile(r'([\\"`$])'), r"\\\1"


def _cfg_dq_escape(val, known=None):
    r"""`val` escaped for the inside of a bash double-quoted string, `${name}` / `$name` kept live.

    LinuxGSM SOURCES its cfg files as bash, as the game account, on every start, update and
    monitor run, so whatever is not escaped here is live shell: a backslash at the end would escape
    the closing quote and break the whole file, and `$(…)` or a backtick would run a command from the
    cron monitor every five minutes. `\`, `"`, backtick and every `$` that does not begin a plain
    parameter reference are escaped; cfg_text undoes exactly this, so the settings form reads back
    what it saved.

    `known`: the names a bare `$name` may refer to (None: any). `Win $cash` is text, not a reference
    to a variable nothing sets, which bash would leave out. `${name}` is always kept.
    """
    out, i = [], 0
    for m in cfg_text.REF_RE.finditer(val):
        out.append(_CFG_SPECIAL_RE.sub(_CFG_ESCAPED, val[i:m.start()]))
        live = known is None or m.group(1) or m.group(2) in known
        out.append(m.group(0) if live else "\\" + m.group(0))
        i = m.end()
    out.append(_CFG_SPECIAL_RE.sub(_CFG_ESCAPED, val[i:]))
    return "".join(out)


def _cfg_line(key, val, literal, known):
    """The line that sets `key` to `val` (one line of text) in a LinuxGSM config."""
    escaped = _CFG_SPECIAL_RE.sub(_CFG_ESCAPED, val) if _is_text_setting(key, literal) else _cfg_dq_escape(val, known)
    return f'{key}="{escaped}"'


def _unsafe_cfg_keys(where, settings, updates):
    """The keys whose lines a save cannot replace alone, sorted: they hold more than the one setting.

    A quote that never closes counts whatever is saved: what follows it, an added line too, is inside it.
    """
    changed = {k for k, rows in where.items() if k in updates and not all(s.plain for s in rows)
               and _r12b_cfg_value(updates[k]) != _r12b_cfg_value(rows[-1].value)}
    return sorted(changed.union(s.key for s in settings if s.unclosed))


def _apply_cfg_updates(lines, updates, literal=False, known=None):
    """Set each valid key in `lines` IN PLACE; return the keys that could not be ([]: all of them were set).

    A key's uncommented lines are replaced, a comment after the value kept; one that is not there is
    appended. When a key to change is set over several lines, or shares its line with another command,
    nothing is changed and the return names it (_unsafe_cfg_keys).

    `literal`: every `$` in a value is escaped, `${name}` included (lgsm_write_config), as it always is
    in a setting that holds a credential. `known`: see _cfg_dq_escape.

    EVERY uncommented line for the key, not the first: LinuxGSM sources the file, so the LAST
    assignment wins (and _parse_cfg reads it the same way). A hand-edited cfg holding the key twice
    had only its first line rewritten — the save said "Saved", the server kept the old value, and
    the form read the old value back.

    The lines are read once (cfg_text.read_settings), so a save costs lines + keys. Matching
    every key against every line cost keys x lines, and each new key appended a line, so a map of
    20,000 new keys held the panel's one event loop (every user's console) for about 12 seconds.
    """
    settings = cfg_text.read_settings("\n".join(lines))
    where = cfg_text.by_key(settings)
    updates = {k: v for k, v in (updates or {}).items() if re.match(r"^[A-Za-z_][A-Za-z0-9_]*\Z", k or "")}
    unsafe = _unsafe_cfg_keys(where, settings, updates)
    if unsafe:
        return unsafe
    for key, val in updates.items():
        newline = _cfg_line(key, _r12b_cfg_value(val), literal, known)
        if key not in where:
            lines.append(newline)
        for s in where.get(key, ()):
            if s.plain:             # one that is not holds the posted value already (_unsafe_cfg_keys)
                lines[s.first] = newline + s.tail
    return []


# --- Mods / addons (LinuxGSM mods-install / mods-remove) --------------------
# LinuxGSM's mods-install/mods-remove print a list of mods and `read` one selection — the mod's
# text id (e.g. "sourcemod"), NOT a number. Typing "abort"/"exit" makes the command print the
# list then exit cleanly, so we list by feeding "abort" and act by feeding the chosen id — via a
# bash here-string. The two lists use DIFFERENT formats (verified on a live Garry's Mod server):
#   mods-install (available): a description line, then a " * <id>" line under it.
#   mods-remove  (installed):  one line per mod, "<id> - <name> - <desc>".
_MOD_AVAIL_RE = re.compile(r"^\s*\*\s+(\S+)\s*$")               # available: " * <id>"
# installed: "<id> - <name> - …". The rest starts on a non-blank (`\S.*`, not `.+`) so the blanks
# after the dash cannot be split between two quantifiers; its only caller strips the line first,
# so the rest never ends in a blank and this answers what `.+` did.
_MOD_INST_RE = re.compile(r"^([A-Za-z0-9._-]+)\s+-\s+(\S.*)$")
_MOD_ID_OK = re.compile(r"^[A-Za-z0-9._-]+\Z")                   # safe id charset (guards here-string)


def _strip_ansi(s):
    return terminal.strip_escapes(s or "")


def _parse_mods_available(out):
    """Parse the mods-install list: id is on a ' * <id>' line, name from the description line above.

    LinuxGSM prints TWO sections: an 'Installed addons/mods' block of bare ' * <id>' lines (already
    installed, NO description above them) and then 'Available addons/mods' where each ' * <id>' is
    preceded by a 'Name - desc - url' line. Only the Available block carries real, named entries — the
    Installed block's ids would otherwise be emitted named after the section header ('Installed
    addons/mods') AND duplicate the real Available rows, so we skip that section and de-dupe by id.
    """
    mods = []
    prev = ""
    in_installed = False
    seen = set()
    for raw in (out or "").splitlines():
        line = _strip_ansi(raw).rstrip()
        low = line.strip().lower()
        if low in _MODS_SECTIONS:   # a section header: which one decides whether rows count
            in_installed, prev = _MODS_SECTIONS[low], ""
            continue
        m = _MOD_AVAIL_RE.match(line)
        if m and _MOD_ID_OK.match(m.group(1)):
            mod_id = m.group(1)
            if not in_installed and mod_id not in seen:
                seen.add(mod_id)
                mods.append(_available_mod(mod_id, prev))
        else:
            prev = _mod_description_line(line, prev)
    return mods


# The two mods-install section headers, and whether each one is the skip section. "Installed"
# rows are bare ' * <id>' lines with no name; "Available" is back to the real, described list.
_MODS_SECTIONS = {"installed addons/mods": True, "available addons/mods": False}


def _available_mod(mod_id, prev):
    """One available mod, named from the description line above its ' * <id>' line."""
    name = prev.split(" - ")[0].strip() if prev else mod_id
    return {"id": mod_id, "name": name or mod_id, "desc": prev}


def _mod_description_line(line, prev):
    """The latest real description line: `line` unless it is blank or an === rule, else `prev`."""
    t = line.strip()
    if t and set(t) != {"="}:   # remember the latest real description line, skip === rules
        return t
    return prev


def _game_supports_mods(text):
    """False for games with no LinuxGSM mods installer (e.g. cod).

    Running mods-install/-remove on them prints 'Error! Unknown command' followed by a usage banner
    ('LinuxGSM - <Game> - Version v…') that would otherwise be misparsed as an installed mod.
    """
    return "unknown command" not in (text or "").lower()


def _parse_mods_installed(out):
    """Parse the mods-remove list: one '<id> - <name> - <desc>' line per installed mod."""
    mods = []
    for raw in (out or "").splitlines():
        m = _MOD_INST_RE.match(_strip_ansi(raw).strip())
        if m and m.group(1) != "LinuxGSM":   # skip the 'LinuxGSM - <Game> - Version …' banner line
            name = m.group(2).split(" - ")[0].strip()
            mods.append({"id": m.group(1), "name": name or m.group(1), "desc": m.group(2)})
    return mods


# Tokens the mods menus really print — taken from the live Garry's Mod and Call of Duty captures
# in tests/unit/part03.py, not guessed: the command's own title ("<Game> Installing/Removing
# Mods"), the section headers ("Available/Remove addons/mods"), the empty-install answer ("No
# installed mods or addons were found"), and the no-installer answer ("Unknown command" + the
# "LinuxGSM - <Game> - Version …" usage banner). Any ONE of them proves the host answered.
_MODS_ANSWERED_RE = re.compile(
    r"addons/mods|installing mods|removing mods|no installed mods|unknown command|linuxgsm", re.I)


def _mods_read_ok(text):
    """True when the mods menu really answered — a positive token, never the absence of one.

    `supported` (below) is `"unknown command" not in text`, which is True of "" as well, so a read
    that NEVER HAPPENED came back as ([], True): "this game has a mods installer, and it lists
    nothing". run_as_game_user does not raise on the local or tailscale transports — it returns
    ("", "SSH command timed out", -1) — and a refused account/script name returns
    ("", "invalid account or script name", 1) the same way. Both parsed to "no mods", which the
    Mods card renders as "This game doesn't have any LinuxGSM-installable mods." — a claim about
    the GAME, made from a read that never reached the host, that simultaneously hides the Remove
    button for every mod that IS installed. `supported` has no state for "we could not look", so
    the mods list gets one: None. (Same third state as browse_dir's `unreadable` and
    list_game_backups' None.)
    """
    return bool(_MODS_ANSWERED_RE.search(text or ""))


def mods_available(server, user, selfname, timeout=60):
    """Return (available_mods, supported).

    `supported` is False for games with no LinuxGSM mods installer (e.g. cod), where mods-install
    answers 'Unknown command' — so the UI can hide the whole card rather than show an empty one.

    The list is **None when the host did not answer at all**, which is a different thing from "this
    game has no mods" and has to stay tellable apart — see _mods_read_ok.
    """
    out, err, _ = _core.run_as_game_user(server, user, "mods-install", timeout=timeout,
                                         selfname=selfname, answers=["abort"])
    text = (out or "") + "\n" + (err or "")
    supported = _game_supports_mods(text)
    if not _mods_read_ok(text):
        return None, supported
    return (_parse_mods_available(text) if supported else []), supported


def mods_installed(server, user, selfname, timeout=60):
    """Return (installed_mods, supported).

    See mods_available for `supported` and for why the list is None when the read did not happen.
    """
    out, err, _ = _core.run_as_game_user(server, user, "mods-remove", timeout=timeout,
                                         selfname=selfname, answers=["abort"])
    text = (out or "") + "\n" + (err or "")
    supported = _game_supports_mods(text)
    if not _mods_read_ok(text):
        return None, supported
    return (_parse_mods_installed(text) if supported else []), supported


def mods_action(server, user, selfname, which, mod_id, timeout=600):
    """Install or remove a mod by its LinuxGSM id (e.g. "sourcemod").

    `which` is 'install' or 'remove'. Returns (out, err, rc). We feed the id then a "Y":
    mods-remove always asks "Continue?" before deleting files, and mods-install asks it too when
    the mod is already installed (both default to Y). The id is validated to a safe charset first,
    so nothing but a bare id + Y is ever fed to the command. Verified install+remove on a live
    Garry's Mod box.
    """
    if not _MOD_ID_OK.match(mod_id or ""):
        return "", "invalid mod id", 1
    cmd = "mods-install" if which == "install" else "mods-remove"
    out, err, rc = _core.run_as_game_user(server, user, cmd, timeout=timeout, selfname=selfname,
                                          answers=[mod_id, "Y"])
    return out, err, rc


# Files/dirs whose deletion would break LinuxGSM or the game install — protected
# from the file browser's delete (they can still be edited where that makes sense).
def _is_protected_path(relpath, selfname):
    """True if `relpath` (relative to the game user's home) must not be deleted."""
    # Normalise BEFORE inspecting. delete_path deletes the resolved absolute path, so a guard that
    # reads the raw string is judging a different path than the one `rm -rf` receives: "./lgsm" and
    # "x/../serverfiles" look like ordinary sub-paths here while resolving onto the LinuxGSM control
    # tree and the whole game install.
    #
    # Normalised RELATIVE to the home, and anything that climbs out of it is refused. This used to
    # normalise against "/", where ".." is swallowed: "x/../../gs/lgsm" became "gs/lgsm", top "gs",
    # not protected — while _safe_abspath resolved the same string under /home/gs to /home/gs/lgsm,
    # the LinuxGSM control tree, and delete_path ran `rm -rf` on it. A path that leaves the home
    # and walks back in by name is never one the file browser builds.
    r = _pp.normpath(str(relpath or "").lstrip("/"))
    if r == ".." or r.startswith("../"):
        return True  # climbs out of the home dir, whatever it names on the way back in
    r = r.strip("/")
    if not r or r == ".":
        return True  # the home dir itself
    parts = r.split("/")
    top = parts[0]
    # The whole LinuxGSM control tree (script data, module cache, configs).
    if top == "lgsm":
        return True
    # Critical top-level entries (deleting these bricks the server or your login).
    if len(parts) == 1 and r in _protected_top_names(selfname):
        return True
    return False


def _protected_top_names(selfname):
    """The top-level entries of a game home that _is_protected_path protects by name.

    Plus `lgsm`, which it protects with everything under it. One list, for it and for
    delete_path's host-side check, so the two cannot disagree.
    """
    return {"serverfiles", "linuxgsm.sh", selfname or "",
            ".ssh", ".bashrc", ".profile", ".bash_logout", ".bash_history", ".wget-hsts"} - {""}


_PROTECTED_MARK = "__PROTECTED__"
# What _protected_resolved prints on stderr when the parent directory is not there to resolve.
_NO_SUCH_DIR = "No such directory"


def _here(name):
    """`name`'s last component as a shell word naming it in the folder the shell is in (_HELD_DIR)."""
    return _core._quote("./" + _pp.basename(name))


def _protected_resolved(user, ap, selfname, inner):
    """Prefix `inner` with delete_path's protected-path check, made ON THE HOST.

    The check is made against the path `rm` will actually remove.

    _is_protected_path reads the TEXT of the path, and _guarded only asks whether the resolved
    path stays inside the home. Neither sees a symlinked DIRECTORY on the way: with `x -> lgsm`
    (or `x -> .`) planted in the home by the game account, a mod, or anything else running as it,
    "x/config-lgsm" is not protected by name, resolves inside the home, and `rm -rf` walked the
    link and removed the LinuxGSM config tree — or "x/lgsm", the whole control tree.

    The parent is resolved with `cd -P`/`pwd -P` and the last component is NOT: `rm` removes a
    symlink itself rather than what it points at, so the path that matters is "real parent + the
    name as given". The same check as _is_protected_path runs on that. The shell stays in that folder
    and `inner` acts on `./<name>` there (_HELD_DIR), so a folder on the way that is swapped for a link
    after the check changes nothing.
    """
    home = f"/home/{user}"
    hq = _core._quote(home)
    names = "|".join(_core._quote(n) for n in sorted(_protected_top_names(selfname)))
    # "$h" (the real home) and "$d" (the real parent) through _r21b_real_home's sentinel: a folder
    # whose name ENDS in a newline lost it to `$(...)`, so "$t" named the sibling without it, and
    # `rm -rf -- "$t"` removed `foo/bar` when `foo<LF>/bar` was asked for.
    return _held(user, _r21b_real_home(hq)
                 + f"cd -P -- {_core._quote(_pp.dirname(ap))} 2>/dev/null || {{ echo '{_NO_SUCH_DIR}' >&2; exit 1; }}; "
                 + _HELD_DIR +
                 f't="$d"/{_core._quote(_pp.basename(ap))}; '
                 f'case "$t" in {hq}/*) r=${{t#{hq}/}} ;; "$h"/*) r=${{t#"$h"/}} ;; '
                 f'*) echo {_OUTSIDE_HOME}; exit 9 ;; esac; ' + _confine_guard(user, "t") +
                 f'case "$r" in lgsm|lgsm/*|{names}) echo {_PROTECTED_MARK}; exit 8 ;; esac; '
                 + inner)


def browse_dir(server, user, relpath="", selfname=None):
    """List a directory in the game user's home (dirs first).

    Each entry is flagged `protected` when deleting it would break LinuxGSM/the game. Returns None
    on a path-traversal attempt, and {"outside_home": True, ...} for a path that is fine as text but
    resolves outside the home ON THE HOST (a symlinked folder pointing elsewhere).
    """
    ap = _safe_abspath(user, relpath)
    if ap is None:
        return None
    # The folder resolved, and `%Y`: a symlinked folder is a folder. Plain find does not descend a symlinked
    # starting point — it printed nothing and exited 0, so `log/server` (LinuxGSM's own link, which
    # stays inside the home) read as "this folder is empty" — and `%y` types a link
    # `l`, so the parent listed it as a file whose editor said "File not found". `%Y` is the
    # target's type (`N` for a dangling link, which stays a file). A link whose target is OUTSIDE the home (a serverfiles
    # moved to a bigger disk) still lists as a folder, but _guarded refuses to open it: containment
    # in the home is the boundary, so that is reported as such rather than as "Invalid path".
    # Listed from inside the folder (_in_folder_sh), which is the link's target already.
    inner = _in_folder_sh(user, "find . -maxdepth 1 -mindepth 1 -printf '%Y\\t%s\\t%f\\0' 2>/dev/null")
    out, _, rc = _run_guarded(server, user, _guarded(user, ap, inner), timeout=20)
    if _r12b_outside_home(out):
        return {"path": (relpath or "").strip("/"), "entries": [], "outside_home": True}
    # A read that FAILED prints nothing, and so does a genuinely empty directory — rc is the only
    # thing that tells them apart, and without it the browser rendered "this folder is empty"
    # about a folder it never reached. That is the most alarming possible way to be wrong about
    # somebody's game files. `unreadable` rather than None: None already means path traversal and
    # the route answers it with "Invalid path", which would be a second wrong statement.
    if rc != 0:
        return {"path": (relpath or "").strip("/"), "entries": [], "unreadable": True}
    base = (relpath or "").strip("/")
    return {"path": base, "entries": _browse_entries(out, base, selfname)}


def _listing_records(out):
    """The records of a `find -printf` listing whose format ends in NUL, split on that NUL.

    NUL, because no filename can hold one, and because every transport strips its whole stdout
    (_core._finish, the Tailscale ssh path and the paramiko path all return `out.strip()`).
    Records ended with a newline lost whatever whitespace ended the name `find` printed LAST,
    along with the newline: `server.cfg ` was listed as `server.cfg`, so its row named a different
    path — Rename said "no longer there", Delete said "Deleted" and left it, and beside a real
    `server.cfg` both rows carried the same path and acted on the real file. strip() leaves a NUL
    alone, so the last record keeps its name whole. A newline, U+2028, U+0085 or any other line
    break a name holds is part of the name now, not the end of a record (str.splitlines() breaking
    on those cut a name short the same way).
    """
    return (out or "").split("\0")


def _browse_entries(out, base, selfname):
    """The tab-separated `find -printf` listing (type, size, name) as entries, dirs first."""
    entries = []
    for line in _listing_records(out):
        parts = line.split("\t")
        if len(parts) >= 3:
            typ, size = parts[0], parts[1]
            name = "\t".join(parts[2:])
            rel = f"{base}/{name}" if base else name
            entries.append({"name": name, "is_dir": typ == "d",
                            "size": int(size) if size.isdecimal() else 0,
                            "protected": _is_protected_path(rel, selfname)})
    entries.sort(key=lambda e: (not e["is_dir"], e["name"].lower()))
    return entries


# Sentinels framing a file's bytes on the wire — see read_file for why they are needed.
_READ_BEGIN = "__LGSMP_FILE_BEGIN__"
_READ_END = "__LGSMP_FILE_END__"


def read_file(server, user, relpath, max_bytes=1048576, exact=False):
    """Read a text file from the game user's home. Returns (content, error).

    Refuses binaries and files larger than max_bytes; with `exact`, one that is not UTF-8 text too
    (else what is not shows as U+FFFD, and write_file refuses to save it back).
    """
    ap = _safe_abspath(user, relpath)
    if ap is None:
        return None, "Invalid path"
    # The body is FRAMED, because both transports strip: _core._finish returns
    # (out or "").strip() and the paramiko branch does out.strip(). So the editor was handed a
    # copy of the file with its leading blank lines and its trailing newline removed, and
    # write_file wrote that back verbatim — open any config, press Save without typing, and the
    # file loses its trailing newline. (stream_path does NOT strip, so download and edit
    # disagreed about the same file.) Framing keeps the fix inside this function: the strip can
    # only reach the whitespace OUTSIDE the sentinels.
    #
    # ...and it is BASE64 inside the frame, because framing cannot reach the other way the
    # transport rewrites a file: both read paths decode in TEXT mode, and Python's universal
    # newlines turn every CRLF into LF before this function ever sees the bytes. The write path is
    # byte-exact (it base64s too), so the damage was asymmetric and silent — open a CRLF config in
    # the editor, press Save without typing, and every line ending in the file is permanently
    # converted. Measured against a real host: 'alpha\r\nbeta\r\ngamma\n' on disk came back as
    # 'alpha\nbeta\ngamma\n'. UT2004's .ini files and anything pasted from Windows are CRLF.
    # Encoding on the host means no byte can be altered in transit, which is the same reason
    # _write_file_as_user has always done it in the other direction.
    held = "/proc/self/fd/8"
    inner = (
        'if [ ! -f "$p" ]; then echo __NOFILE__; exit 0; fi; '
        # Opened once, and the file that was opened is the one judged, measured and read.
        f"{_open_file_sh(user)} || {{ echo __UNREADABLE__; exit 0; }}; "
        # `stat -Lc`, matching stat_path below. Every OTHER operator in this script — [ -f ],
        # [ -s ], grep, base64 — dereferences a symlink; `stat -c %s` does not, it reports the
        # length of the link's own target string (tens of bytes). So for a symlink the cap was
        # applied to the LINK while the read followed it to the target, and the 1 MB refusal this
        # whole line exists for simply did not apply: a convenience link like
        # `latest.log -> serverfiles/.../errors.log` pointing at a multi-GB log was base64'd
        # whole, buffered as one Python string and serialised into a JSON response.
        f"sz=$(stat -Lc %s {held} 2>/dev/null); "
        # ...and a size we could not READ must refuse, not pass. `[ "" -gt N ]` is a bash
        # "integer expression expected" error whose non-zero status makes the `if` false, so an
        # unreadable size fell through to the uncapped read. Exiting with no output at all puts it
        # on the unframed path below, which already says "could not read" rather than guessing.
        f"case \"$sz\" in ''|*[!0-9]*) exit 0;; esac; "
        f"if [ \"$sz\" -gt {int(max_bytes)} ]; then echo __TOOBIG__; exit 0; fi; "
        # Text or binary by grep's own status, never by "did `.` match": `.` needs a character on
        # some line, so a file of blank lines (an empty file the editor saved with one Enter in it)
        # exited 1 and was refused as "Binary file", and a file the game account cannot read
        # exited 2 and said the same, pointing at a download that fails too. The empty pattern
        # matches any line; -I still makes a file with a NUL in it no match (1); 2 is a read error.
        f"rc=0; [ ! -s {held} ] || {{ grep -qI '' {held} 2>/dev/null; rc=$?; }}; "
        # base64's own status decides the frame (see _lgsm_frame): piped into tr, a read that failed
        # after grep's printed an empty frame, which the editor showed, and saved, as an empty file.
        f"case $rc in 0) if x=$(base64 {held} 2>/dev/null); then "
        f"printf %s {_core._quote(_READ_BEGIN)}; printf %s \"$x\" | tr -d '\\n'; "
        f"printf %s {_core._quote(_READ_END)}; else echo __UNREADABLE__; fi;; "
        f"1) echo __BINARY__;; *) echo __UNREADABLE__;; esac"
    )
    out, _err, _rc = _run_guarded(server, user, _guarded(user, ap, inner), timeout=20)
    return _read_file_reply(out, _rc, exact)


# What read_file's script prints INSTEAD of a frame, and what each one tells the editor.
_READ_REFUSALS = {
    "__NOFILE__": "File not found",
    "__TOOBIG__": "File is too large to edit in the browser",
    "__BINARY__": "Binary file — download/replace via upload instead",
    "__UNREADABLE__": "The game account can't read this file, so it can't be opened or downloaded here.",
}


def _decode_read_frame(framed, exact=False):
    """The (content, error) for the base64 text between read_file's sentinels."""
    if not framed:
        return "", None          # a genuinely empty file, framed and confirmed
    try:
        import base64 as _b64
        # errors="replace" matches what the text transport did for a file that is not valid
        # UTF-8: grep -qI calls it text, and the editor still has to show something.
        return _b64.b64decode(framed, validate=True).decode("utf-8", "strict" if exact else "replace"), None
    except UnicodeDecodeError:
        return None, NOT_EXACT
    except Exception:
        # No path in the line: it is the browser's text (OWASP Logging Cheat Sheet, "Data to exclude").
        _core._log.warning("read_file: the framed body was not valid base64")
        return None, "Could not read that file — the host did not answer. Nothing has been changed."


def _read_file_reply(out, _rc, exact=False):
    """Turn read_file's script output into (content, error) — see read_file."""
    if _r12b_outside_home(out):
        return None, "Invalid path"
    stripped = (out or "").strip()
    if stripped in _READ_REFUSALS:
        return None, _READ_REFUSALS[stripped]
    # First BEGIN, LAST end: a file that happens to contain a sentinel still round-trips unless it
    # contains both, in that order, which no real config does.
    body = out or ""
    i = body.find(_READ_BEGIN)
    j = body.rfind(_READ_END)
    if i != -1 and j > i:
        return _decode_read_frame(body[i + len(_READ_BEGIN):j].strip(), exact)
    # No frame, and none of the three sentinels above: the read never got as far as `cat`. This
    # used to `return body, None` — i.e. "" with no error — and that is destructive, not merely
    # wrong. run_command does not raise on the local or Tailscale transports; it returns
    # ("", "…timed out", -1), and a `sudo -u` refusal puts its message on stderr with empty stdout.
    # So a transient failure reached api_server_file as 200 {"content": ""}, the editor showed an
    # empty file, and pressing Save wrote "" over the real config.
    #
    # The sentinel framing already distinguishes "got as far as cat" from "did not"; it just has to
    # say so. (The repo's own "empty is not a measurement", with a destructive consequence rather
    # than a merely wrong readout.)
    _core._log.warning("read_file: no sentinel frame (rc=%s) — reporting a failed read", _rc)
    return None, "Could not read that file — the host did not answer. Nothing has been changed."


# ── logtimestamp through the file browser ──────────────────────────────────────────────────────
# lgsm_write_config refuses turning LinuxGSM's `logtimestamp` on (it freezes the live console —
# see _CFGFORM_HIDDEN_KEYS), but the raw editor, the Config card's Raw tab and an upload write a
# whole file and never came through it. These refuse the same thing on those paths.
#
# WHICH FILES. linuxgsm.sh sources lgsm/config-lgsm/<gameservername>/ _default.cfg, common.cfg,
# secrets-common.cfg, <instance>.cfg and secrets-<instance>.cfg (_core.LGSM_CFG_ORDER), and on
# every run copies lgsm/config-default/config-lgsm/<gameservername>/_default.cfg over the first
# when the two differ — so that template is a way in too. Any `.cfg` under either tree is refused:
# a name that is not sourced today becomes the instance cfg of the next instance installed.
#
# WHAT COUNTS AS ON. LinuxGSM tests `[ "${logtimestamp}" == "on" ]`. A value that reads "on" once
# bash's quotes and backslashes are gone is refused, in any case (`On` does not turn it on, but it
# is one keystroke from doing so and nobody means it), and so is a value with `$` or a backtick,
# which this cannot evaluate. "off", "" and a commented-out line are allowed; spaces around `=`
# (which bash would run as a command, not an assignment) are judged like an assignment.
_RAWLTS_REFUSED = ("This file sets LinuxGSM's logtimestamp on, which freezes the panel's live "
                   "console, so it can't be saved into a LinuxGSM config. Set it to \"off\" or "
                   "comment the line out — nothing has been changed.")
_RAWLTS_UNCHECKED = ("This file sets LinuxGSM's logtimestamp on, which freezes the panel's live "
                     "console, and the host could not be asked whether the file is a LinuxGSM "
                     "config — nothing has been changed.")
_RAWLTS_ASSIGN_RE = re.compile(
    r"(?<![\w$])logtimestamp\s*=\s*((?:\"[^\"]*(?:\"|$)|'[^']*(?:'|$)|[^\s;&|\"'])*)", re.IGNORECASE)
_RAWLTS_CFG_DIRS = ("/lgsm/config-lgsm/", "/lgsm/config-default/config-lgsm/")
_RAWLTS_HOST_PATTERNS = "*/lgsm/config-lgsm/*.cfg|*/lgsm/config-default/config-lgsm/*.cfg"
_RAWLTS_HIT, _RAWLTS_CLEAR = "__RAWLTS_CFG__", "__RAWLTS_NOTCFG__"


def _rawlts_code(line):
    """`line` without its comment: from the first `#` that starts a word outside quotes, as bash."""
    quote, prev = None, " "
    for i, c in enumerate(line):
        if quote:
            if c == quote:
                quote = None
        elif c in "\"'":
            quote = c
        elif c == "#" and (prev.isspace() or prev in ";&|("):
            return line[:i]
        prev = c
    return line


def _rawlts_turns_on(data):
    """True when the text (str or bytes) has an uncommented line that sets logtimestamp on."""
    if isinstance(data, bytes):
        # An upload can be 50 MB of anything: only decode one that names the key at all.
        if not re.search(rb"(?i)logtimestamp", data):
            return False
        data = data.decode("utf-8", "replace")
    for line in (data or "").splitlines():
        for m in _RAWLTS_ASSIGN_RE.finditer(_rawlts_code(line)):
            val = re.sub(r"[\"'\\]", "", m.group(1)).strip().lower()
            if val == "on" or "$" in val or "`" in val:
                return True
    return False


def _rawlts_host_says_cfg(server, user, ap):
    """Whether `ap`, resolved ON THE HOST, is a LinuxGSM config: True / False, None when unknown.

    A path that does not read as one can still land in one through a symlinked folder (the write
    replaces the last name, so its real parent counts) or a link at the name itself (counted too:
    refusing that is the safe side). One round trip, made only for a file that turns the key on.
    """
    q = _core._quote
    inner = (f"a=$(realpath -m {q(ap)} 2>/dev/null) || a={q(ap)}; "
             f"b=$(realpath -m {q(_pp.dirname(ap))} 2>/dev/null)/{q(_pp.basename(ap))} "
             f"|| b={q(ap)}; "
             f'for p in "$a" "$b"; do case "$p" in {_RAWLTS_HOST_PATTERNS}) '
             f"echo {_RAWLTS_HIT}; exit 0 ;; esac; done; echo {_RAWLTS_CLEAR}")
    out, _, rc = _core.shell_as_game_user(server, user, inner, timeout=15)
    out = out or ""
    if rc != 0 or (_RAWLTS_HIT in out) == (_RAWLTS_CLEAR in out):
        return None                 # it did not run, or said both or neither: not an answer
    return _RAWLTS_HIT in out


def _rawlts_cfg_path(ap):
    r"""Whether `ap` is a LinuxGSM config file by its name: under a config-lgsm folder, ending in .cfg.

    Plain string tests on the path's last line, which is what /lgsm/config-…/.*\.cfg\Z matched (`.`
    stops at a line break): that regex, searched, started again at every repeat of the folder name, so
    a path of many repeats took quadratic time.
    """
    last = ap.rsplit("\n", 1)[-1]
    return last.endswith(".cfg") and any(d in last for d in _RAWLTS_CFG_DIRS)


def _rawlts_refusal(server, user, ap, data):
    """Why writing `data` at `ap` is refused for turning logtimestamp on, else None."""
    if not _rawlts_turns_on(data):
        return None
    if _rawlts_cfg_path(ap):
        return _RAWLTS_REFUSED
    is_cfg = _rawlts_host_says_cfg(server, user, ap)
    if is_cfg is None:
        return _RAWLTS_UNCHECKED
    return _RAWLTS_REFUSED if is_cfg else None


# write_file's answer for contents that cannot be written as UTF-8 (a lone surrogate in JSON).
R14B_NOT_TEXT = "The file contents must be text."
# ...and for text the editor could not show, or a save could not keep, exactly as the file has it.
NOT_EXACT = ("This file has characters that are not UTF-8 text, so the editor cannot show them, and saving "
             "it here would destroy them. Download it, edit it in its own encoding, then upload it. "
             "Nothing was saved.")
MIXED_LINE_ENDS = ("This file mixes Windows and Unix line endings in the part you edited, so saving it here "
                   "would change lines you did not touch. Download it, edit it, then upload it. "
                   "Nothing was saved.")
# Asked in the write's own command: the file there now has carriage returns, and the text sent has none
# (a browser's text box turns every line ending into LF). Printed instead of writing.
_CR_MARK = "__HAS_CR__"
_CR_CHECK = ("if [ -f \"./$nm\" ] && LC_ALL=C grep -q \"$(printf '\\r')\" \"./$nm\" 2>/dev/null; "
             f"then echo {_CR_MARK}; exit 14; fi; ")


def _same_run(a, b, room):
    """How many items `a` and `b` start with in common, at most `room`."""
    for n, (x, y) in enumerate(zip(a[:room], b[:room])):
        if x != y:
            return n
    return room


def _middle_ends(old, new, ends):
    """The line endings for the edited lines `new` that replaced `old` (which ended with `ends`), or None.

    One ending all through the old lines is the new lines' too. Where the old lines mix them, a line's
    own ending is known only when no line moved: as many lines as before, and none of the changed ones
    the text of another.
    """
    if len(set(ends)) == 1:
        return ends[:1] * len(new)
    was = set(old)
    if len(old) == len(new) == len(ends) and all(o == n or n not in was for o, n in zip(old, new)):
        return ends
    return None


def _keep_line_ends(original, edited):
    """`edited` (its lines ended with LF by a text box) with the line endings `original` has, or None.

    Every line nobody changed keeps the ending it had. None when that cannot be told: the edited part
    mixed endings and its lines moved.
    """
    parts = re.split(r"(\r\n|\r|\n)", original)
    old, ends, new = parts[0::2], parts[1::2], edited.split("\n")
    room = min(len(old), len(new))
    head = _same_run(old, new, room)
    tail = _same_run(old[::-1], new[::-1], room - head)
    stop_old, stop_new = len(old) - tail, len(new) - tail
    kept, changed, last = ends[:min(head, len(new) - 1)], ends[head:stop_old], ends[stop_old:]
    # The lines whose ending has to be found: the edited ones, and an old last line that had none.
    want = len(new) - 1 - len(kept) - len(last)
    if want > 0:
        near = (kept or ends)[-1:] or ["\n"]
        mid = _middle_ends(old[head:stop_old], new[head:stop_new], changed) if changed else near * want
        if mid is None:
            return None
        changed = (mid + near * want)[:want]
    else:
        changed = []
    out = "".join(ln + end for ln, end in zip(new, kept + changed + last + [""]))
    # A lone CR that came to stand before a LF would read as one ending, not two.
    return out if re.sub(r"\r\n?", "\n", out) == edited else None


def _exact_refusal(server, user, relpath, content):
    """Why saving `content` would destroy text the editor could not show, else None.

    U+FFFD stands in the editor for every byte that is not UTF-8 text (_decode_read_frame). A file that
    really holds that character is exact, and one that is not there yet has nothing to lose.
    """
    if "\ufffd" not in content:
        return None
    was, err = read_file(server, user, relpath, exact=True)
    return err if was is None and err != _READ_REFUSALS["__NOFILE__"] else None


def _write_kept_ends(server, user, ap, relpath, content, selfname):
    """write_file's write: the file's own line endings kept when the text came from a text box."""
    if "\r" in content:
        return _write_file_as_user(server, user, ap, content.encode(), selfname)     # sent as it is meant
    ok, msg = _write_file_as_user(server, user, ap, content.encode(), selfname, before=_CR_CHECK)
    if ok or _CR_MARK not in (msg or ""):
        return ok, msg
    was, err = read_file(server, user, relpath)
    if was is None:
        return False, err
    kept = _keep_line_ends(was, content)
    if kept is None:
        return False, MIXED_LINE_ENDS
    return _write_file_as_user(server, user, ap, kept.encode(), selfname)


# An instance's _default.cfg is LinuxGSM's copy of lgsm/config-default/config-lgsm/<game>/_default.cfg,
# put back over it on every run when the two differ ("WHICH FILES", above): a change saved into it
# said "Saved" and was gone at the next start, stop or monitor run. Its settings belong in
# <instance>.cfg, which the Config tab writes; the file editor says so when it opens one.
CMPC_DEFAULT_CFG_REFUSED = ("LinuxGSM puts its own copy of _default.cfg back every time it runs, so a "
                            "change saved here would be lost. Set it in the server's own config on "
                            "the Config tab instead — nothing has been changed.")
_CMPC_DEFAULT_CFG_RE = re.compile(r"/home/[^/]+/lgsm/config-lgsm/[^/]+/_default\.cfg")


def write_file(server, user, relpath, content, selfname=None):
    """Write text content to a file in the game user's home.

    `selfname` (the LinuxGSM script name) refuses the live console's log, by name and resolved,
    while the server's console is attached (_r23b_console_frag).

    What nobody edited is written back as it was: the file's own line endings are kept
    (_write_kept_ends), and a file the editor could not show exactly is refused (_exact_refusal).
    """
    ap = _safe_abspath(user, relpath)
    if ap is None:
        return False, "Invalid path"
    if _CMPC_DEFAULT_CFG_RE.fullmatch(ap):
        return False, CMPC_DEFAULT_CFG_REFUSED
    if _is_login_path(_pp.relpath(ap, f"/home/{user}")):
        return False, LOGIN_FILE_REFUSED     # by name here; resolved on the host (_login_guard)
    if not _is_text(content or ""):
        return False, R14B_NOT_TEXT        # a lone surrogate: .encode() below raised, a 500
    text = content or ""
    refusal = _rawlts_refusal(server, user, ap, text) or _exact_refusal(server, user, relpath, text)
    if refusal:
        return False, refusal
    return _write_kept_ends(server, user, ap, relpath, text, selfname)


# upload_file returns this as its message when the target exists and overwrite wasn't granted.
# A sentinel rather than prose so the route can answer with a machine-readable conflict instead of
# the UI having to pattern-match an error string.
UPLOAD_EXISTS = "__EXISTS__"
UPLOAD_CHECK_FAILED = ("Couldn't check whether that file already exists on the host — "
                       "nothing was uploaded. Try again.")


def stat_upload_targets(server, user, reldir, names):
    """For each requested filename, the existing entry's size + mtime — omitted if the name is free.

    Lists the directory ONCE and filters locally rather than stat-ing each name: the names come
    straight from a browser file picker, so this keeps them out of the remote shell command
    entirely. Returns None on a path-traversal attempt, matching browse_dir.
    """
    apdir = _safe_abspath(user, reldir)
    if apdir is None:
        return None
    # The folder resolved, as browse_dir: plain find does not descend a symlinked starting point, so in a folder
    # the browser opens through a link (LinuxGSM's own log/server) it listed nothing, no conflict
    # was found, and an upload onto an existing file looped on "already existed — re-drop".
    inner = _in_folder_sh(user, "find . -maxdepth 1 -mindepth 1 -printf '%y\\t%s\\t%T@\\t%f\\0' 2>/dev/null")
    out, err, rc = _run_guarded(server, user, _guarded(user, apdir, inner), timeout=20)
    if _r12b_outside_home(out):
        return None
    # A listing that did not RUN is not a listing with nothing in it. rc was discarded here, so an
    # unreachable host produced out="" -> no matches -> the caller answered {"existing": [],
    # "checked": true}: "we looked, nothing conflicts". That is the false clear the upload-check
    # route exists to prevent, and its own except branch already handles this correctly ("An
    # unreachable host is the ordinary case here ... it must not answer 'nothing exists'") — it
    # was simply never reached, because run_command returns ("", "...", -1) instead of raising for
    # the local and Tailscale transports. An empty directory still exits 0, so this only fires
    # when the command itself failed.
    if rc != 0:
        raise ConnectionError((err or out or "could not list the upload directory").strip()[:200])
    return _upload_conflicts(names, _upload_dir_entries(out))


def _upload_dir_entries(out):
    """Map each name to {is_dir, size, mtime}, from the tab-separated `find -printf` listing.

    Read as _browse_entries reads it (_listing_records), or a name ending in whitespace, or holding
    a line break, is never found here and an upload onto it is not flagged as a conflict.
    """
    present = {}
    for line in _listing_records(out):
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        typ, size, mtime = parts[0], parts[1], parts[2]
        # Name last and re-joined: a filename may legitimately contain a tab.
        nm = "\t".join(parts[3:])
        try:
            mt = int(float(mtime))
        except (TypeError, ValueError, OverflowError):
            mt = 0
        present[nm] = {"is_dir": typ == "d",
                       "size": int(size) if size.isdecimal() else 0, "mtime": mt}
    return present


def _upload_conflicts(names, present):
    """The requested names that already exist in `present`, each once, in request order."""
    hits = []
    seen = set()
    for n in (names or []):
        # Same normalisation upload_file applies, so the check and the write agree on the name.
        base = _pp.basename(str(n or "").replace("\x00", ""))
        if base and base not in seen and base in present:
            seen.add(base)
            hits.append(dict(present[base], name=base))
    return hits


def upload_file(server, user, reldir, filename, data_bytes, overwrite=True, selfname=None):
    """Upload a file into a directory in the game user's home.

    overwrite=False refuses when the target already exists, returning UPLOAD_EXISTS. The UI asks
    first, but the check and the write are two round trips — without a server-side refusal a file
    created in between is silently clobbered, and a caller that never checks never asks at all.
    `selfname` refuses the live console's log, as write_file does.
    """
    apdir = _safe_abspath(user, reldir)
    if apdir is None:
        return False, "Invalid path"
    fn = _pp.basename((filename or "").replace("\x00", ""))
    if not fn or fn in (".", ".."):
        return False, "Invalid filename"
    # The rules a rename's or a created file's name meets (OWASP File Upload Cheat Sheet, "Filename
    # Safety"): a control character, a direction override or a space at either end made a name
    # that reads as another one in the file list and the audit log.
    problem = name_problem(fn)
    if problem:
        return False, problem
    target = _pp.join(apdir, fn)
    if not (target.startswith(f"/home/{user}/")):
        return False, "Invalid path"
    if _CMPC_DEFAULT_CFG_RE.fullmatch(target):
        # As write_file refuses it: an upload over LinuxGSM's _default.cfg said "Uploaded" and was
        # put back at LinuxGSM's next run. (A rename onto it is refused already: the name is taken.)
        return False, CMPC_DEFAULT_CFG_REFUSED
    if _is_login_path(_pp.relpath(target, f"/home/{user}")):
        return False, LOGIN_FILE_REFUSED     # by name here; resolved on the host (_login_guard)
    refusal = _r23b_upload_refusal(server, user, target, (data_bytes, overwrite), selfname)
    if refusal:
        return False, refusal
    return _write_file_as_user(server, user, target, data_bytes, selfname)


def _r23b_upload_refusal(server, user, target, upload, selfname):
    """Why upload_file must not write `upload` = (bytes, overwrite) at `target`, else None.

    In order: a logtimestamp the console cannot survive, and (without overwrite) a name already
    taken or a check that did not run. The live console's log is refused on the host, while the
    server runs (_r23b_console_frag); `selfname` is kept for the callers.
    """
    data_bytes, overwrite = upload
    return (_rawlts_refusal(server, user, target, data_bytes or b"")
            or (None if overwrite else _existing_target_refusal(server, user, target)))


def _existing_target_refusal(server, user, target):
    """Why a no-overwrite upload must not proceed (UPLOAD_EXISTS, or a failed check), else None."""
    chk = f"test -e {_core._quote(target)} && echo __YES__ || true"
    out, _, rc = _run_guarded(server, user, _guarded(user, target, chk), timeout=15)
    if _r12b_outside_home(out):
        return "Invalid path"
    # The probe prints NOTHING when the file is absent, so silence is its ordinary success —
    # rc is what separates that from a read that never ran. Without it, a failed check read as
    # "no file there" and the upload went ahead and replaced a file the caller had explicitly
    # asked not to overwrite.
    if rc != 0:
        return UPLOAD_CHECK_FAILED
    if "__YES__" in (out or ""):
        return UPLOAD_EXISTS
    return None


DELETE_REFUSED = "Refusing to delete this path"
DELETE_PROTECTED = "This file/folder is protected — deleting it would break the server."
# Deleting the console's log does not stop tmux pipe-pane: it goes on appending to the inode it
# opened, so the console reads a path nothing writes to until the next start, and the space is not
# freed while the server runs. LinuxGSM's start moves the old log aside and begins a new one.
# Shown only while the server's console is attached (_console_guard): a stopped server's log and
# its folders are deleted like any other, and its next start makes them again (install_logs.sh).
DELETE_CONSOLE = ("The live console reads this path — deleting it would stop the console until the "
                  "server restarts, and would not free its space while the server runs. Each start "
                  "begins a fresh console log.")


def _delete_refusal(user, relpath, selfname, ap):
    """Why delete_path must refuse this path, else None.

    The home root, anything outside it and a protected path. The live console's log and the
    folders above it are the host's to refuse (_console_guard), because only the host can say
    whether the server is running: a stopped server's are deleted like any other.
    """
    if ap is None or ap in (f"/home/{user}", _confine_root(user)) or not (relpath or "").strip("/"):
        return DELETE_REFUSED
    if _is_protected_path(relpath, selfname):
        return DELETE_PROTECTED
    return None


def delete_path(server, user, relpath, selfname=None):
    """Delete a file or directory (recursively) in the game user's home.

    Refuses the home root, anything outside it, protected LinuxGSM/game paths (_delete_refusal)
    and, while the server runs, the live console's log or a folder above it (_console_guard).
    """
    ap = _safe_abspath(user, relpath)
    refusal = _delete_refusal(user, relpath, selfname, ap)
    if refusal:
        return False, refusal
    # `./<name>` in the folder _protected_resolved entered and judged, so what is removed is exactly
    # what was judged.
    # _console_guard: the console's path as named and RESOLVED, so a folder the logs reach through
    # a link (`log -> disk/logs`, then deleting disk) is refused as `log` is, while the server runs.
    inner = _console_guard(user, selfname) + f"rm -rf -- {_here(ap)} && echo __OK__"
    # The most destructive of the six, so it gets a host-side resolution check: a symlink under
    # the home dir must not turn `rm -rf` loose on whatever it points at — nor on a protected tree
    # reached through a symlinked directory. _protected_resolved is that check, and its containment
    # test is made on what `rm` removes: the real parent plus the name, the LINK itself when the
    # name is one. It used to run inside _guarded too, whose `realpath -m` follows the final link,
    # so a link in the home pointing out of it (`bin/libstdc++.so.6 -> /usr/lib/...`, a mod's
    # stale link) could not be deleted at all — "Refusing to delete this path" for a file the
    # account owns, although only the link was ever going to be touched.
    out, e, rc = _run_guarded(
        server, user, _protected_resolved(user, ap, selfname, inner), timeout=30, selfname=selfname)
    return _files_delete_outcome(out, e, rc)


def _files_delete_outcome(out, e, rc):
    """delete_path's (ok, message) from what its guarded host-side `rm -rf` printed."""
    if _r12b_outside_home(out):
        return False, DELETE_REFUSED
    # The two host-side refusals, by their marks (_protected_resolved, _console_guard).
    for mark, message in ((_PROTECTED_MARK, DELETE_PROTECTED), (_RENAME_CONSOLE_MARK, DELETE_CONSOLE),
                          (_R31J_CONSOLE_UNREAD_MARK, R31J_CONSOLE_UNREAD)):
        if mark in (out or ""):
            return False, message
    if rc == 0 and "__OK__" in (out or ""):
        return True, "Deleted"
    return False, e or out or "Delete failed"


def delete_failure_reason(msg):
    """`msg` when it is one of delete_path's fixed refusals, else None (it may be the host's text)."""
    return msg if msg in (DELETE_REFUSED, DELETE_PROTECTED, DELETE_CONSOLE, R31J_CONSOLE_UNREAD) else None


def write_failure_reason(msg):
    """`msg` when it is one of the panel's fixed write refusals, else None.

    write_file, upload_file and lgsm_write_config answer a failure with either a fixed text — a
    path out of the home (decided lexically, or by the host's _guarded check), a bad filename, a
    logtimestamp the console cannot survive, an existence check or a config read that did not run,
    a key the secrets file shadows — or the host's own output. An audit row may carry the first,
    never the second.
    """
    if not isinstance(msg, str):
        return None
    if msg in _WRITE_REASONS or msg.endswith((_SECRETS_SHADOW_TAIL, _CFG_UNSAFE_TAIL)):
        return msg
    return None


# ── Renaming a file or folder, within its own folder ───────────────────────────────────────────
# rename_path's message when the new name is already taken, before the move or by something that
# appeared between the check and the move. A sentinel, like UPLOAD_EXISTS, so the route answers a
# machine-readable conflict rather than the page pattern-matching prose.
RENAME_EXISTS = "__RENAME_EXISTS__"
# Linux's NAME_MAX: the most one path component holds on ext4, xfs and btrfs. Counted in UTF-8
# BYTES, because that is what the filesystem counts — 128 two-byte characters are already too many.
RENAME_NAME_MAX = 255
# The fixed text for a rename the host never confirmed. It is said the same way whichever transport
# failed: paramiko raises, the Tailscale and local transports return ("", "...", -1), and neither
# says whether `mv` ran before the link went — so this does not claim that nothing changed.
RENAME_UNCONFIRMED = ("The host didn't confirm the rename. Reload the file browser to see whether "
                      "it happened before trying again.")
RENAME_PROTECTED = "This file/folder is protected — renaming it would break the server."
RENAME_REFUSED = "Refusing to rename this path."
RENAME_CONSOLE = ("The live console reads this path — renaming it would stop the console until the "
                  "server restarts.")
_RENAME_CONSOLE_MARK = "__RENAME_CONSOLE__"
# _console_guard's answer when the path is the console's and whether the server runs could not be
# read: refused, since "no session found" from a read that did not run is not a measurement.
_R31J_CONSOLE_UNREAD_MARK = "__CONSOLE_UNREAD__"
R31J_CONSOLE_UNREAD = ("Couldn't check whether the server is running, and the live console reads this "
                       "path while it runs, so nothing was changed. Try again in a moment.")
WRITE_CONSOLE = ("The live console reads this file — replacing it would stop the console until the "
                 "server restarts. Nothing was saved.")
# A save or upload whose resolved target is a folder the console's log goes in (_r23b_console_frag).
R34B_WRITE_RESERVED = ("LinuxGSM keeps the server's log folders at this path — a file here would stop "
                       "the next start from making them. Nothing was saved.")
RENAME_EDGE_SPACE = ("A name can't start or end with a space — it would look just like the name "
                     "without one.")
# Unicode's Bidi_Control characters. Each makes the text after it display in another order, so a
# name holding one shows as something else: "\u202egnp.sh" displays as "hs.png".
_BIDI_CONTROLS = frozenset("\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e"
                           "\u2066\u2067\u2068\u2069")
_RENAME_LINKED = "__RENAME_LINKED__"
_RENAME_GONE = "__RENAME_GONE__"
_RENAME_TAKEN = "__RENAME_TAKEN__"
_RENAME_MVFAIL = "__RENAME_MVFAIL__"
_RENAME_DONE = "__RENAME_DONE__"
_RENAME_GONE_MSG = "That file or folder is no longer there. Reload the file browser."


def rename_name_problem(name):
    """Why `name` cannot be the new name of a file or folder, or None when it can.

    name_problem's rules, with an empty name asked for as a NEW one.
    """
    if not isinstance(name, str) or not name:
        return "Enter a new name."
    return name_problem(name)


def name_problem(name):
    """Why `name` cannot be the name of a file or folder, or None when it can.

    One path component of a Linux filename: not empty, not '.' or '..', no '/', valid UTF-8, at
    most RENAME_NAME_MAX bytes, and nothing that makes the name read as something else: no control
    character (Cc: NUL, newline, DEL, U+0085...), no line or paragraph separator (U+2028, U+2029),
    no text-direction control, and no whitespace at either end. A name is refused with the reason,
    never quietly changed into one that passes. Shared by rename_path, create_path and upload_file
    (after it keeps the basename and drops a NUL, as it always has), so its wording names none of them.
    """
    if not isinstance(name, str) or not name:
        return "Enter a name."
    if name in (".", ".."):
        return "'.' and '..' are not names a file or folder can have."
    if "/" in name:
        return "A name can't contain a slash (/) — it names one thing in this folder, never a path."
    return _rename_char_problem(name) or _rename_edge_problem(name)


def _rename_edge_problem(name):
    """Refuse whitespace at either end of a new name (whatever str.strip() would remove).

    `server.cfg ` shows exactly as `server.cfg` does: a trailing space typed by mistake (a phone
    keyboard's autocomplete adds one) made a second "server.cfg" row, and the one the user meant to
    delete or edit was easy to confuse with the real config. The name is not trimmed into one that
    passes: it is refused with the reason, as every other rule here is.
    """
    if name != name.strip():
        return RENAME_EDGE_SPACE
    return None


def _rename_char_problem(name):
    """name_problem's character and length rules, for a name that is one component."""
    kinds = {_ud.category(c) for c in name}
    if "Cc" in kinds:
        return "A name can't contain control characters."
    if kinds & {"Zl", "Zp"}:
        return "A name can't contain a line or paragraph separator."
    if not _BIDI_CONTROLS.isdisjoint(name):
        return ("A name can't contain text-direction characters — they make a name display as "
                "something it isn't.")
    try:
        size = len(name.encode("utf-8"))
    except UnicodeEncodeError:          # a lone surrogate: JSON can carry one, no filename can
        return "That name isn't valid text."
    if size > RENAME_NAME_MAX:
        return "That name is too long (255 bytes at most)."
    return None


def rename_refusal(user, relpath, new_name, selfname=None):
    """Why renaming `relpath` to `new_name` is refused before the host is asked, else None.

    The home itself, anything outside it, a path that is not valid text, a protected path (by
    delete_path's rules: renaming `lgsm` or `serverfiles` away breaks the server exactly as deleting
    it does), a bad new name, the name it already has, and a new name that is itself protected or
    the console's where it would land. The live console's log or a folder above it is the host's to
    refuse, while the server runs (_console_guard).
    """
    ap = _safe_abspath(user, relpath) if isinstance(relpath, str) else None
    if ap is None or ap in (f"/home/{user}", _confine_root(user)) or not relpath.strip("/") or not _is_text(relpath):
        return RENAME_REFUSED
    return (rename_name_problem(new_name)
            or _rename_ends_refusal(user, relpath, ap, new_name, selfname))


def _rename_ends_refusal(user, relpath, ap, new_name, selfname):
    """rename_refusal's rules about the two ends — what is renamed, and the name it would take."""
    home = f"/home/{user}"
    if _is_protected_path(relpath, selfname):
        return RENAME_PROTECTED
    if new_name == _pp.basename(ap):
        return "That is already its name."
    # A name the console reads, too, as create_refusal refuses it: a FILE renamed to `log` (the
    # name is free only while there is no log folder) leaves LinuxGSM unable to open the console's
    # on the next start, so this holds whether or not the server runs.
    dest = _pp.relpath(_pp.join(_pp.dirname(ap), new_name), home)
    if _is_protected_path(dest, selfname) or dest in _console_paths(selfname):
        return "That name is reserved for LinuxGSM or the game's account — choose another."
    if _is_login_path(relpath) or _is_login_path(dest):
        # Either end. By name only: the host refuses a rename or create whose folder is reached
        # through a link (_RENAME_LINKED, _CREATE_LINKED), so the name judged is where it lands.
        return LOGIN_FILE_REFUSED
    return None


def _is_text(s):
    """True when `s` can be written as UTF-8, as a filename on the host and an audit row are."""
    try:
        s.encode("utf-8")
    except UnicodeEncodeError:          # a lone surrogate: JSON can carry one, no filename can
        return False
    return True


def _console_paths(selfname):
    """The paths, relative to the home, that the live console reads: its log and the two folders.

    GameServer.console_log is log/console/<lgsm_name>-console.log, a fixed path. tmux pipe-pane
    keeps appending to the file it opened, so renaming the log or a folder above it while the
    server runs leaves the console reading a path nothing writes to, until the next restart.
    Delete has the same reach. Write, upload, rename and delete refuse these while the server's
    console is attached (_console_guard); create, and rename's new name, refuse them always (a
    file at `log` stops LinuxGSM making its log folders on the next start).
    """
    paths = {"log", "log/console"}
    if selfname:
        paths.add(f"log/console/{selfname}-console.log")
    return paths


def _console_guard(user, selfname):
    """Host-side: refuse when "$t" is the console's path, or a folder above it, while the server runs.

    A home can move its logs through a symlink (`log -> disk/logs`): renaming disk/logs breaks the
    console as surely as renaming log, and only the host can see that. Each console path is taken
    twice: RESOLVED (realpath -m, what a folder the logs reach through a link is) and with only
    its folder resolved (how "$t" is formed: the real parent plus the name, so the link `log`
    itself is the console's too). "$t" is refused when it is one of them or above one.

    Only while the server's console is attached (_r31j_console_live_sh): pipe-pane holds the log
    open only then. A stopped server's log, `log/console` and `log` are an ordinary file and
    folders, and its next start makes them again (LinuxGSM's install_logs.sh), so refusing them
    then freed nothing and said something false. A running state that cannot be read refuses.
    """
    q = _core._quote
    paths = " ".join(q(f"/home/{user}/{p}") for p in sorted(_console_paths(selfname)))
    return (f'for c in {paths}; do r=$(realpath -m "$c" 2>/dev/null || printf %s "$c"); '
            'b=$(realpath -m "${c%/*}" 2>/dev/null || printf %s "${c%/*}")/"${c##*/}"; '
            f'for x in "$r" "$b"; do case "$x" in "$t"|"$t"/*) {_r31j_console_live_sh(selfname)} ;; '
            'esac; done; done; ')


# A new name (create's, rename's) that IS the console's log path or a folder above it once links are
# resolved: refused in every state, as create_refusal and rename_refusal refuse `log` by its text.
_R32J_RESERVED_MARK = "__R32J_RESERVED__"


def _r32j_console_dest_guard(user, selfname, var, folder=False, above=False):
    """Host-side: refuse when the NEW name "$<var>" is a console path, or above one, once resolved.

    create_refusal and rename_refusal refuse `log`, `log/console` and the console log by their TEXT
    whether or not the server runs: a FILE there stops LinuxGSM making its log folders on the next
    start. A home whose `log` is a link (`log -> disk/logs`) moves those paths, and while the link
    dangles (a stopped server whose log folder is not made yet) `disk/logs` is free: a file created
    or renamed there blocked the next start the same way, and _console_guard only refuses while the
    console is attached. Resolved as _console_guard does, by the game account (never as root), and
    nothing is followed: the name is only compared.

    A FOLDER (`folder`) is refused only at the console log's own path. At `disk/logs` or above it a
    folder is what LinuxGSM makes itself, and it is what repairs the dangling link: LinuxGSM's
    `mkdir -p log` fails on one.

    `above`: only a name strictly ABOVE a console path (a file write's target, _r23b_console_frag),
    so the console log's own path, a file that may be written while the server is stopped, passes.
    """
    q = _core._quote
    if folder:
        names = [p for p in _console_paths(selfname) if p.endswith(".log")]
        hit = '"${%s}"' % var
    elif above:
        names, hit = sorted(_console_paths(selfname)), '"${%s}"/*' % var
    else:
        names, hit = sorted(_console_paths(selfname)), '"${%s}"|"${%s}"/*' % (var, var)
    if not names:
        return ""
    paths = " ".join(q(f"/home/{user}/{p}") for p in names)
    return (f'for c in {paths}; do r=$(realpath -m "$c" 2>/dev/null || printf %s "$c"); '
            'b=$(realpath -m "${c%/*}" 2>/dev/null || printf %s "${c%/*}")/"${c##*/}"; '
            f'for x in "$r" "$b"; do case "$x" in {hit}) echo {_R32J_RESERVED_MARK}; exit 8 ;; '
            'esac; done; done; ')


def _r31j_console_live_sh(selfname):
    """Shell for a console path that was hit: refuse while the console is attached, or unread.

    Exit 11 (refused) while the server's console is attached, 12 when that cannot be read, and
    carry on when it is not.

    Attached is the console's own test (_core._tmux_live_socket_sh): a live `<selfname>` session
    on one of the account's `<selfname>-*` tmux sockets, which is what pipe-pane writes the log
    from. Also the bare `<selfname>` socket a LinuxGSM older than its uid file made
    (core_legacy.sh), as host_reboot's _session_sh counts it: refusing there too is the safe
    side. It runs in a subshell, so "none live" (3) is an answer here rather than the end of the
    command. A tmux folder that exists but cannot be listed, or any other exit, is no answer.
    """
    if not selfname:
        return f"echo {_R31J_CONSOLE_UNREAD_MARK}; exit 12"
    q = _core._quote(selfname)
    return ('( D=/tmp/tmux-$(id -u); { [ ! -e "$D" ] || { [ -r "$D" ] && [ -x "$D" ]; }; } || exit 4; '
            f'[ -e "$D"/{q} ] && tmux -L {q} list-sessions -F "#{{session_name}}" 2>/dev/null '
            f'| grep -Fxq -- {q} && exit 0; '
            + _core._tmux_live_socket_sh(selfname) + 'exit 0 ) >/dev/null 2>&1; lv=$?; '
            f'if [ "$lv" = 0 ]; then echo {_RENAME_CONSOLE_MARK}; exit 11; fi; '
            f'if [ "$lv" != 3 ]; then echo {_R31J_CONSOLE_UNREAD_MARK}; exit 12; fi')


def _r31j_console_mark(out):
    """A write's host-side console mark in `out` (refused while running, unread, or above a console path)."""
    return next((m for m in (_RENAME_CONSOLE_MARK, _R31J_CONSOLE_UNREAD_MARK, _R32J_RESERVED_MARK, _LOGIN_MARK)
                 if m in (out or "")), "")


def _r21b_named_folder(user, folder):
    """Shell test: "$d" (the resolved folder) is `folder`, the one the browser named.

    As named, or as named under the real home "$h" (_r21b_real_home, which _protected_resolved
    sets): on a host whose /home is a symlink, `cd -P` puts every folder under /data/home, and
    rename and create refused every folder as "reached through a symlink".
    """
    q = _core._quote
    rest = folder[len("/home/%s" % user):]
    return f'{{ [ "$d" = {q(folder)} ] || [ "$d" = "$h"{q(rest)} ]; }}'


def _rename_inner(ap, new_name, user, selfname=None):
    """The host-side rename, run after _protected_resolved has set "$d" (real parent) and "$t".

    * "$d" is the source's folder resolved with `cd -P`. Anything but the folder the browser named
      means a symlink on the way, and the rename is refused rather than followed: delete_path's
      check only asks where the link LEADS, and a rename has two ends to keep in one place.
    * The live console's log, or a folder it is in, reached by its resolved path (_console_guard).
    * Both names are taken in "$d" itself, the folder the shell is in, so the two ends cannot part.
    * `mv -T` takes the destination as a name, never as a folder to move INTO — a symlink to a
      folder sitting at the new name would otherwise swallow the source — and `-n` never replaces.
      GNU mv (coreutils 8.29 and later) does `-n -T` as one renameat2(RENAME_NOREPLACE), so a name
      appearing during the move is refused by the kernel. uutils' mv, the default from Ubuntu
      25.10, checks and then renames; where GNU's is installed beside it, as `gnumv`, that is used.
    * Whether it moved is read from the filesystem, by the source's device:inode turning up at the
      new name, never from mv's exit status: coreutils 9.2 changed what `mv -n` returns when it
      skips, and uutils is another implementation again. A name that appeared between the check
      and the move is reported as taken, never clobbered.
    """
    q = _core._quote
    old, new = _here(ap), _here(new_name)
    taken = f"[ -e {new} ] || [ -L {new} ]"
    return (f'{_r21b_named_folder(user, _pp.dirname(ap))} || {{ echo {_RENAME_LINKED}; exit 10; }}; '
            + _console_guard(user, selfname) +
            f'si=$(stat -c %d:%i -- {old} 2>/dev/null) || {{ echo {_RENAME_GONE}; exit 7; }}; '
            f'n="$d"/{q(new_name)}; '
            # A folder renamed onto the link's target repairs it, as create's folder does.
            + f'if [ -d {old} ] && [ ! -L {old} ]; then :; '
            + _r32j_console_dest_guard(user, selfname, "n", folder=True)
            + 'else :; ' + _r32j_console_dest_guard(user, selfname, "n") + 'fi; ' +
            f'if {taken}; then echo {_RENAME_TAKEN}; exit 6; fi; '
            'm=mv; command -v gnumv >/dev/null 2>&1 && m=gnumv; '
            f'"$m" -n -T -- {old} {new}; '
            f'if [ "$(stat -c %d:%i -- {new} 2>/dev/null)" = "$si" ]; then echo {_RENAME_DONE}; exit 0; fi; '
            f'if {taken}; then echo {_RENAME_TAKEN}; exit 6; fi; '
            f'echo {_RENAME_MVFAIL}; exit 1')


def rename_path(server, user, relpath, new_name, selfname=None):
    """Rename a file or folder in the game user's home to `new_name`, in the same folder.

    -> (ok, message); message is RENAME_EXISTS when the new name is taken. Never overwrites.

    Guarded as delete_path is — _safe_abspath, then _protected_resolved on the host, in the same
    command as the move — plus _rename_inner's own refusals: a source reached through a symlinked
    folder, and a destination that exists (even as a dangling symlink). Not _guarded: `mv` moves
    a link, not its target, and following the final link refused renaming one that points out of
    the home (see delete_path).
    """
    refusal = rename_refusal(user, relpath, new_name, selfname)
    if refusal:
        return False, refusal
    ap = _safe_abspath(user, relpath)
    inner = _rename_inner(ap, new_name, user, selfname)
    out, e, rc = _run_guarded(
        server, user, _protected_resolved(user, ap, selfname, inner), timeout=30, selfname=selfname)
    return _rename_outcome(out, e, rc)


# Sentinel -> (ok, message), first match wins. _OUTSIDE_HOME and _PROTECTED_MARK are delete_path's
# own, printed by the guards rename_path shares with it.
_RENAME_OUTCOMES = (
    (_OUTSIDE_HOME, RENAME_REFUSED),
    (_PROTECTED_MARK, RENAME_PROTECTED),
    (_R32J_RESERVED_MARK, "That name is reserved for LinuxGSM or the game's account — choose another."),
    (_LOGIN_MARK, LOGIN_FILE_REFUSED),
    (_RENAME_CONSOLE_MARK, RENAME_CONSOLE),
    (_R31J_CONSOLE_UNREAD_MARK, R31J_CONSOLE_UNREAD),
    (_RENAME_LINKED, "Refusing to rename through a symbolic link: open the folder it points to "
                     "and rename it there."),
    (_RENAME_GONE, _RENAME_GONE_MSG),
    (_RENAME_TAKEN, RENAME_EXISTS),
    (_RENAME_MVFAIL, "The host refused the rename — the file may belong to another account or "
                     "be in use. Nothing was renamed."),
)


def _rename_outcome(out, e, rc):
    """rename_path's (ok, message) from what its guarded host-side command printed.

    Fixed text only: the host's stderr is logged, never returned, and an answer with no sentinel
    in it — a timeout or a dropped link on the transports that return rather than raise — is
    RENAME_UNCONFIRMED.
    """
    out = out or ""
    if rc == 0 and _RENAME_DONE in out:
        return True, "Renamed"
    for mark, message in _RENAME_OUTCOMES:
        if mark in out:
            return False, message
    if _NO_SUCH_DIR in (e or ""):
        return False, _RENAME_GONE_MSG
    _core._log.warning("rename_path: the host did not confirm the rename (rc=%s): %s",
                       rc, (e or "")[:200])
    return False, RENAME_UNCONFIRMED


# ── Creating an empty file or folder ───────────────────────────────────────────────────────────
# create_path's message when the name is already taken, before the create or by something that
# appeared between the check and it. A sentinel, as RENAME_EXISTS is, so the route answers a
# machine-readable conflict.
CREATE_EXISTS = "__CREATE_EXISTS__"
CREATE_KINDS = ("file", "folder")
# The fixed text for a create the host never confirmed — said the same way whichever transport
# failed, and without claiming that nothing was made (see RENAME_UNCONFIRMED).
CREATE_UNCONFIRMED = ("The host didn't confirm it was created. Reload the file browser to see "
                      "whether it was before trying again.")
CREATE_REFUSED = "Refusing to create anything in this folder."
CREATE_RESERVED = "That name is reserved for LinuxGSM or the game's account — choose another."
CREATE_CONSOLE = ("The live console uses this path — creating something there could stop the "
                  "console until the server restarts. Choose another name.")
CREATE_NO_DIR = "That folder is no longer there. Reload the file browser."
CREATE_LINKED = ("Refusing to create through a symbolic link: open the folder it points to and "
                 "create it there.")
CREATE_HOST_REFUSED = ("The host refused to create it — the folder may belong to another account. "
                       "Nothing was created.")
_CREATE_LINKED = "__CREATE_LINKED__"
_CREATE_TAKEN = "__CREATE_TAKEN__"
_CREATE_FAIL = "__CREATE_FAIL__"
_CREATE_DONE = "__CREATE_DONE__"


def create_refusal(user, reldir, name, kind, selfname=None):
    """Why creating `name` in the folder `reldir` is refused before the host is asked, else None.

    `kind` is "file" or "folder". A kind that is neither, a folder outside the home or one that is not valid text, a name
    name_problem refuses, and a destination that is a protected path (by delete_path's rules:
    anything in lgsm/, or a reserved top-level name such as serverfiles or .ssh) or one the live
    console reads (_console_paths). The folder may be the home itself: that is where a game's own
    top-level files live.
    """
    if kind not in CREATE_KINDS:
        return CREATE_REFUSED
    ap = _safe_abspath(user, reldir) if isinstance(reldir, str) else None
    if ap is None or not _is_text(reldir):
        return CREATE_REFUSED
    problem = name_problem(name)
    if problem:
        return problem
    rel = _pp.relpath(_pp.join(ap, name), f"/home/{user}")
    if _is_protected_path(rel, selfname):
        return CREATE_RESERVED
    if rel in _console_paths(selfname):
        # Whether or not the server runs: a file at `log` or `log/console` stops LinuxGSM making
        # the log folders on its next start, so the reserved wording, true in every state.
        # CREATE_CONSOLE is the host's answer while the console is attached (_console_guard).
        return CREATE_RESERVED
    if _is_login_path(rel, above=kind != "folder"):
        return LOGIN_FILE_REFUSED     # by name only, as rename_refusal says why
    return None


def _create_inner(dest, kind, user, selfname=None):
    """The host-side create, run after _protected_resolved has set "$d" (real folder) and "$t".

    * "$d" is the folder resolved with `cd -P`. Anything but the folder the browser named means a
      symlink on the way, and the create is refused rather than followed — as _rename_inner does.
    * The live console's log, or a folder it is in, reached by its resolved path (_console_guard).
    * A name already there, even as a dangling symlink, is taken.
    * Nothing is ever replaced: `mkdir` fails on an existing name, and bash's noclobber makes `>`
      open the file O_EXCL — a name that appeared after the check is refused by the kernel.
    * Whether it was made is read from the filesystem, never from the exit status alone: the new
      name must then be a folder (or a regular file), and not a symlink.
    """
    here = _here(dest)
    taken = f"[ -e {here} ] || [ -L {here} ]"
    if kind == "folder":
        make, is_kind = f"mkdir -- {here} 2>/dev/null", f"[ -d {here} ] && [ ! -L {here} ]"
    else:
        make, is_kind = f"( set -o noclobber; : > {here} ) 2>/dev/null", f"[ -f {here} ] && [ ! -L {here} ]"
    return (f'{_r21b_named_folder(user, _pp.dirname(dest))} || {{ echo {_CREATE_LINKED}; exit 10; }}; '
            + _console_guard(user, selfname)
            + _r32j_console_dest_guard(user, selfname, "t", folder=kind == "folder") +
            f'if {taken}; then echo {_CREATE_TAKEN}; exit 6; fi; '
            f'if {make} && {is_kind}; then echo {_CREATE_DONE}; exit 0; fi; '
            f'if {taken}; then echo {_CREATE_TAKEN}; exit 6; fi; '
            f'echo {_CREATE_FAIL}; exit 1')


def create_path(server, user, reldir, name, kind, selfname=None):
    """Create an empty file or folder called `name` in the folder `reldir` of the game user's home.

    -> (ok, message); message is CREATE_EXISTS when the name is taken. Never replaces anything.

    Guarded as rename_path is — create_refusal first, then _protected_resolved on the host, in the
    same command as the create, plus _create_inner's own refusals: a folder reached through a
    symlink, and a name that exists. Runs as the game account, so what it makes is the account's.
    """
    refusal = create_refusal(user, reldir, name, kind, selfname)
    if refusal:
        return False, refusal
    dest = _pp.join(_safe_abspath(user, reldir), name)
    inner = _create_inner(dest, kind, user, selfname)
    # selfname=: the script name is written into this command (the protected names, the console
    # path), so the builder checks it — a loaded row's lgsm_name went in unchecked (review 1011d).
    out, e, rc = _run_guarded(
        server, user, _protected_resolved(user, dest, selfname, inner), timeout=30, selfname=selfname)
    return _create_outcome(out, e, rc)


# Sentinel -> (ok, message), first match wins; the first three are the guards create_path shares
# with delete_path and rename_path.
_CREATE_OUTCOMES = (
    (_OUTSIDE_HOME, CREATE_REFUSED),
    (_PROTECTED_MARK, CREATE_RESERVED),
    (_R32J_RESERVED_MARK, CREATE_RESERVED),
    (_LOGIN_MARK, LOGIN_FILE_REFUSED),
    (_RENAME_CONSOLE_MARK, CREATE_CONSOLE),
    (_R31J_CONSOLE_UNREAD_MARK, R31J_CONSOLE_UNREAD),
    (_CREATE_LINKED, CREATE_LINKED),
    (_CREATE_TAKEN, CREATE_EXISTS),
    (_CREATE_FAIL, CREATE_HOST_REFUSED),
)


def _create_outcome(out, e, rc):
    """create_path's (ok, message) from what its guarded host-side command printed.

    Fixed text only, as _rename_outcome: the host's stderr is logged, never returned, and an answer
    with no sentinel in it is CREATE_UNCONFIRMED. A folder that is not there (the `cd -P` of
    _protected_resolved failed) says so.
    """
    out = out or ""
    if rc == 0 and _CREATE_DONE in out:
        return True, "Created"
    for mark, message in _CREATE_OUTCOMES:
        if mark in out:
            return False, message
    if _NO_SUCH_DIR in (e or ""):
        return False, CREATE_NO_DIR
    _core._log.warning("create_path: the host did not confirm the create (rc=%s): %s",
                       rc, (e or "")[:200])
    return False, CREATE_UNCONFIRMED


# ── Downloads: the read side of the file browser ───────────────────────────────────────────────
# read_file() serves the EDITOR — text only, 1 MB cap, whole body in memory — and deliberately
# refuses a binary. A download is the opposite shape: any file the game user can read, at any size,
# so the bytes are streamed rather than buffered, exactly as a backup download already is.

def stat_path(server, user, relpath):
    """Type and size of one entry under the game user's home, for a download.

    Returns {"type": "f"|"d", "size": int, "name": str, "rel": str}, or None when the path escapes
    the home directory, does not exist, or is neither a regular file nor a directory. The route
    needs all four: the type picks file-vs-archive, the size becomes a Content-Length so the
    browser can show real progress instead of a spinner, the name is what the file is saved as,
    and `rel` is the CANONICAL relative path — "." for the home directory itself, which is the
    one thing the route has to recognise and turn down with an explanation.
    """
    ap = _safe_abspath(user, relpath)
    if ap is None:
        return None
    # `[ -d ]` / `[ -f ]` rather than `stat -c %F`: both dereference symlinks (which the guard has
    # already confirmed stay inside the home dir), and neither depends on coreutils' locale — %F
    # prints a TRANSLATED string, so parsing it would work on an English host and fail elsewhere.
    inner = (f"if [ -d {_core._quote(ap)} ]; then echo d 0; "
             f"elif [ -f {_core._quote(ap)} ]; then echo f $(stat -Lc %s {_core._quote(ap)} 2>/dev/null); "
             f"else echo __NOFILE__; fi")
    out, _, _ = _run_guarded(server, user, _guarded(user, ap, inner), timeout=20)
    if _r12b_outside_home(out):
        return None
    parts = (out or "").strip().split()
    if not parts or parts[0] not in ("d", "f"):
        return None
    if parts[0] == "f" and not (len(parts) > 1 and parts[1].isdecimal()):
        # A file whose size stat could not read (gone between the two tests, or stat failing) was
        # sized 0, and the download became an EMPTY file under the real name, with a 200 and a
        # Content-Length of 0 (review 1016f). Not a measurement: no answer, as for a missing path.
        return None
    size = int(parts[1]) if len(parts) > 1 else 0
    return {"type": parts[0], "size": size, "name": _pp.basename(ap),
            "rel": _pp.relpath(ap, f"/home/{user}")}


# Shell archiving the folder "$nm" of the folder it is in to stdout. What the account may not read is left out and
# named in PANEL-DOWNLOAD-NOTES.txt beside the folder, as the helper's game-dir-tar does: tar alone ends with an error
# for it, after all the rest was sent, and the whole download was thrown away. The folder stays entered on descriptor 7
# while tar takes the note from its own. --ignore-failed-read alone covers no folder that cannot be listed before tar
# 1.35, so what find names is excluded too.
_TAR_FOLDER = (
    'miss=$(find "./$nm" \\( -type f ! -readable -o -type d ! \\( -readable -executable \\) \\) -prune -print 2>/dev/null '
    "| cut -c3-); "
    'if [ -z "$miss" ]; then tar czf - -- "$nm"; exit; fi; '
    'exec 7<. || exit 3; t=$(mktemp -d) || exit 3; trap \'rm -rf -- "$t"\' EXIT; '
    "{ echo \"These files and folders are not in this archive, because the account it was made with may not read them:\"; "
    'echo; printf "%s\\n" "$miss" | sed "s/^/  /"; } > "$t/PANEL-DOWNLOAD-NOTES.txt" || exit 3; '
    'printf "%s\\n" "$miss" > "$t/miss" || exit 3; '
    'tar czf - --ignore-failed-read --anchored --no-wildcards -X "$t/miss" -C "$t" PANEL-DOWNLOAD-NOTES.txt '
    '-C /proc/self/fd/7 -- "$nm"')


def _download_body(user, as_tar):
    """The shell that reads a download, as the game account. It takes the PATH ON STDIN.

    Everywhere else in this module a path is shell-quoted into the command. That is correct, but a
    download over SSH parses the string TWICE — once when the local `ssh` argv is assembled, again
    by the remote shell — and two-level quoting is exactly where this kind of bug hides. So no part
    of what the caller chose appears in the command at all: the text below is fixed, the relative
    path arrives on stdin as data, and the shell only ever handles it as a variable.

    `user` is still interpolated. It is a game-server account name from the panel's own database,
    not request input, and `_safe_abspath` has already refused anything that is not a plain Unix
    user name — and the home directory is BUILT from it here rather than taken from `$HOME`, which
    sudo may or may not reset.

    The containment check is the same one `_guarded` makes, against the resolved path: a relative
    path cannot climb out with `..` (the panel sends a canonical one), but a symlink under the home
    directory can still point anywhere, and only the host can resolve that. What is read is what was
    judged: the file opened (_open_file_sh), or the entry of the folder entered (_HELD_DIR).
    """
    home = "/home/%s" % user
    hq = _core._quote(home)
    # `$(cat)` rather than `read -r`, so a newline inside a name survives — but command
    # substitution strips every TRAILING newline, and a name may END in one: `cfg/foo<LF>` read as
    # `cfg/foo`, a different file, whose first N bytes (N = the real file's size, from stat_path)
    # were saved under the other name with a 200. So each substitution ends in an `x` the shell
    # cannot strip, removed after: the path's own, realpath's (with the newline it prints), and the
    # tar's folder and name are cut from $p by expansion, not by `$(dirname)` / `$(basename)`.
    # -- everywhere, so a name can never be read as an option.
    body = (f"rel=$(cat; printf x); rel=${{rel%x}}; home={hq}; " + _r21b_real_home(hq)
            + 'p=$(realpath -m "$home/$rel" 2>/dev/null && printf x) && p=${p%?x} || p="$home/$rel"; '
            + _inside_sh(user))
    if as_tar:
        return (body + 'nm=${p##*/}; up=${p%/*}; cd -P -- "${up:-/}" || exit 1; ' + _HELD_DIR + 'p=$d/$nm; '
                + _inside_sh(user) + _TAR_FOLDER)
    return body + _open_file_sh(user) + " || exit 1; cat <&8"


def _remote_read_command(user, as_tar):
    """The remote command that reads a download over SSH: _download_body as the game account."""
    return _core.game_user_cmd(user, _download_body(user, as_tar))


def _local_download_argv(user, rel, ap, as_tar):
    """The argv that reads a download on the panel's own host AS THE GAME USER, or None if refused.

    Held to a folder (confined_to), it is the shell the SSH hosts run, with the path on its stdin: the
    helper's verbs keep a read inside the home and know no narrower folder.

    The helper opens the file only after dropping supplementary groups, gid and uid
    to the game user, and redoes the containment check there — the same reasoning as
    game-backup-read. The fallback for a host that has no helper yet keeps the one
    property that matters, reading AS THE GAME USER, and stays an argv: no shell is
    involved on either branch, so the caller's path is never text anything parses.
    """
    if _CONFINE.get():
        return cron._as_user_argv(user, "bash", "-c", _core.GAME_SHELL_CWD + _download_body(user, as_tar))
    if _core.helper_present():
        try:
            return _priv.helper_argv("game-dir-tar" if as_tar else "game-file-read", [user, rel])
        except _priv.VerbError:
            # Unreachable while `rel` is canonical and non-root, which stream_path guarantees —
            # but this feeds a GENERATOR, and an exception raised in one comes
            # out of the middle of a streaming response, where Flask can no longer turn
            # it into an error page. The browser would get a truncated file and a 200.
            # A refusal has to end the stream, not corrupt it.
            _core._log.debug("download: the helper refused the path", exc_info=True)
            return None
    if as_tar:
        return cron._as_user_argv(user, "tar", "czf", "-",
                                  "-C", _pp.dirname(ap), "--", _pp.basename(ap))
    return cron._as_user_argv(user, "cat", "--", ap)


def _ssh_download_argv(server, shell):
    """The `ssh` argv for a Tailscale-CLI remote's download, or None when its login is refused.

    The login and host are stored data handed to ssh as an argument — see
    _core.ssh_destination. A refusal ends the download empty, as a refused path does.
    """
    # ConnectTimeout: without it a host that stops answering mid-dial held the download, and its
    # green thread, for the kernel's TCP connect timeout. (No -n: this ssh carries the path on
    # stdin — see _remote_read_command.)
    try:
        return ["ssh", "-T", "-o", "StrictHostKeyChecking=accept-new", "-o", "BatchMode=yes",
                "-o", "ConnectTimeout=%d" % _core._ssh_connect_timeout(), *_core.STREAM_ALIVE_OPTS,
                "-p", _core._ssh_port_arg(server), _core.SSH_DEST_SEP,
                _core.ssh_destination(server.username, _core._resolve_ts_host(server)),
                shell]
    except (TypeError, ValueError):
        _core._log.warning("download: refusing the host's stored ssh login or address")
        return None


def _hand_path_to_ssh(p, feed):
    """Write the path to the ssh reader's stdin and close it, so the remote `cat` sees EOF."""
    try:
        p.stdin.write(feed)
        p.stdin.close()
    except OSError:
        # ssh died before it could take the path — a dead host, a refused key. The read in
        # _stream_argv then sees EOF and the download ends empty, which is what every other
        # unreachable-host path in this module does.
        _core._log.debug("download: could not hand the path to ssh", exc_info=True)


def _stream_argv(argv, rel, chunk, ok=(0,)):
    """Yield the stdout of `argv` in `chunk`-sized blocks, handing the shell forms the path on stdin."""
    # stdin is a pipe only for the forms that run _download_body (over SSH, or here held to a folder),
    # which expects the path there. The other local forms take it in argv (helper) or already resolved
    # (the pre-helper fallback), and get DEVNULL -- never the panel's own stdin, which a helper verb
    # would read to EOF.
    feed = rel.encode() if argv[0] == "ssh" or "bash" in argv else None
    p = subprocess.Popen(argv, stdout=subprocess.PIPE,  # nosec B603  # nosemgrep - argv list, no shell; argv[0] is a literal
                         stdin=subprocess.PIPE if feed is not None else subprocess.DEVNULL)
    if feed is not None:
        _hand_path_to_ssh(p, feed)
    at_eof, rc = False, None
    try:
        while True:
            b = p.stdout.read(chunk)
            if not b:
                at_eof = True
                break
            yield b
    finally:
        rc = _core.reap_reader(p)
    # A reader that failed partway (the host dropped, the helper refused) used to end the stream
    # quietly, and the browser saved the truncated file under a 200. See _core.StreamFailed.
    if at_eof and rc not in ok:
        _core._log.warning("download: the reader exited %s — aborting the download", rc)
        raise _core.StreamFailed("download failed (exit %s)" % rc)


def _stream_paramiko(server, shell, rel, chunk, ok=(0,)):
    """Yield a paramiko remote's download — same fixed command, same path-on-stdin."""
    client = _core.get_connection(server)
    # An idle timeout, the channel closed however the stream ends, and the exit status checked at
    # EOF — see _core.stream_channel for what each of those cost when missing.
    # exec_bounded: the wait for the exec reply has a bound too, which exec_command lacks.
    _in, out, _err = _core.exec_bounded(client, shell, _core.STREAM_IDLE_TIMEOUT,
                                        _core.STREAM_IDLE_TIMEOUT)
    try:
        _in.write(rel)
        _in.flush()
        _in.channel.shutdown_write()   # the remote `cat` needs EOF before it will return
    except Exception:
        _core._log.debug("download: could not hand the path to the remote shell", exc_info=True)
    yield from _core.stream_channel(out, chunk, "download", ok=ok)


def _download_blocks(server, user, rel, ap, as_tar, chunk):
    """The raw download bytes, as a generator, over whichever transport this host uses.

    The command is built HERE, not at the generator's first block: that is read after the caller's
    confined_to block has ended, and the folder it holds a download to was then no longer known.
    """
    shell = _remote_read_command(user, as_tar)
    # The reader exit statuses that mean the download is whole: 0, and for an archive also 1 —
    # GNU tar exits 1 when a file changed while it was being read (a running server's live logs,
    # every time), and that archive is complete and valid.
    ok = (0, 1) if as_tar else (0,)
    if _core.is_local_server(server):
        argv = _local_download_argv(user, rel, ap, as_tar)
    elif getattr(server, "auth_method", "") == "tailscale":
        argv = _ssh_download_argv(server, shell)
    else:
        return _stream_paramiko(server, shell, rel, chunk, ok=ok)
    return iter(()) if argv is None else _stream_argv(argv, rel, chunk, ok=ok)


def stream_path(server, user, relpath, as_tar=False, limit=None, chunk=262144):
    """Yield the bytes of a file under the game user's home — or of a .tar.gz of a directory.

    Works for local, paramiko and Tailscale-CLI remotes, and reads AS THE GAME USER on every one
    of them: a symlink planted under that home can then only reach what that user could already
    read. Uses the (green, eventlet-patched) subprocess/paramiko IO so a multi-gigabyte download
    does not block the event hub.

    The caller stat_path's the path first — that is what decides `as_tar` and supplies the
    Content-Length — and stat_path is where the host-side symlink guard runs for this download.
    Every transport then re-checks containment in its own way: the SSH forms carry `_guarded`, and
    the helper redoes it after dropping credentials, which is the only place the answer accounts
    for a symlink. A shell stream that comes back carrying the guard's sentinel yields nothing at
    all, rather than handing the browser a small file whose contents are an error message.

    `limit` caps the bytes yielded, and the route passes the size stat_path measured. A game server
    writes to its console log CONSTANTLY, so "stat, then read" is a real race here rather than a
    theoretical one: without the cap a growing file yields more than the declared Content-Length,
    and a response longer than its own header desynchronises a keep-alive connection. Capped, the
    download is a snapshot of the file as it was measured. A file that SHRANK (log rotation) still
    ends short — the browser reports an incomplete download, which is the honest answer.
    """
    ap = _safe_abspath(user, relpath)
    if ap is None:
        return iter(())
    # The CANONICAL relative path, recomputed from the resolved absolute one. Two reasons it is not
    # the caller's string: "cfg/../server.cfg" is a legitimate request that _safe_abspath collapses
    # to "cfg/server.cfg", and the helper's validator refuses a ".." component outright — so
    # forwarding the raw string would turn a valid download into a VerbError mid-stream. And ".."
    # aside, it keeps what crosses the boundary in one shape.
    rel = _pp.relpath(ap, f"/home/{user}")
    if rel in (".", "", "/"):
        return iter(())   # the home directory itself: archiving a whole game install is not a download
    return _checked_blocks(_download_blocks(server, user, rel, ap, as_tar, chunk), limit)


def _checked_blocks(blocks, limit):
    """`blocks` for the browser: nothing at all when they are the guard's refusal, and at most `limit` bytes."""
    first, sent = True, 0
    for block in blocks:
        if first:
            first = False
            # The guard prints its sentinel and exits 9. On the shell paths that text IS the body,
            # so without this the browser would save a small file containing __OUTSIDE_HOME__ and
            # call it a download. Nothing was read either way — this only stops the pretence.
            if block.startswith(_OUTSIDE_HOME.encode()):
                return
        if limit is not None:
            if sent >= limit:
                return
            block = block[:limit - sent]
            sent += len(block)
        yield block


# The fixed texts write_failure_reason recognises. Built here, after every one is defined.
_WRITE_REASONS = frozenset({
    "Invalid path", "Invalid filename", "Invalid account or script name",
    _RAWLTS_REFUSED, _RAWLTS_UNCHECKED, UPLOAD_CHECK_FAILED, R14B_NOT_TEXT,
    LGSM_TIMESTAMPS_REFUSED, LGSM_CONFIG_UNREAD, LGSM_CONFIG_TOO_BIG, WRITE_CONSOLE, R31J_CONSOLE_UNREAD, R34B_WRITE_RESERVED,
    CMPC_DEFAULT_CFG_REFUSED, LOGIN_FILE_REFUSED, NOT_EXACT, MIXED_LINE_ENDS,
})
