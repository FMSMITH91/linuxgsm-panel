"""Part 346 of the unit suite: file and crontab operations that act on exactly what they checked.

1. A website's own code plants a link, or swaps a folder for one, while the panel's file manager works:
   save, upload, create, rename, delete, read, unpack and download stay inside the document root.
2. A save keeps its mode, leaves no staged copy, and clears the ones an earlier one was killed over.
3. The raw editors change only what was edited: a file that is not UTF-8 text is refused, and the line
   endings nobody touched are kept.
4. A crontab line that is not UTF-8 text survives a rewrite, and the upgrade pass leaves such a crontab.
5. Leaving tunnel mode removes the connector's unit and token, and says when it could not.

HOW IT RUNS. part12's app and database, through the routes; the panel's own shell text runs in real bash
with /home/ws<id> moved under a scratch folder. What the site's code would do is a shell function in
front of one named command, so each swap happens at the same moment every time. Nothing reaches a host.
"""
import io as _io346
import os as _os346
import shutil as _shutil346
import subprocess as _sp346  # nosec B404 - bash runs the panel's own shell text over a scratch home
import tarfile as _tar346
import tempfile as _tmp346
import time as _time346
from types import SimpleNamespace as _NS346

from flask import g as _g346

from unit.part01 import check, eq
from unit.part12 import _P9_TRIPPED, _p9, _p9_arm, _p9_client, _p9_json, _p9_patch, _p9_restore_all
from panel.db.models import (GameServer as _Game346, RemoteServer as _Remote346, User as _User346,
                             Website as _Site346, db as _db346)
from panel.ops.ssh_manager import _core as _core346
from panel.ops.ssh_manager import cron as _cron346
from panel.ops.ssh_manager import files as _files346
from panel.ops.ssh_manager import websites as _sw346
from panel.routes import server_files as _sf346
from panel.routes import websites as _w346
from panel.routes import websites_files as _wfr346
from panel.routes import websites_proxy as _wpr346

_TREE346 = _tmp346.mkdtemp(prefix="p346-")
_ROWS346 = []
# What runs in front of the panel's shell text: {"text": shell functions}, "" for none.
_HOOK346 = {"text": "", "path": ""}
_AFTER346 = []          # called with each command's text once it ran


def _shell346(user, sh, feed=None, timeout=60):
    text = sh.replace("/home/%s" % user, "%s/home/%s" % (_TREE346, user))
    # The websites' shell reads its home from the account database, which here is the developer's own.
    text = text.replace('HOME=$(getent passwd "$(id -un)" | cut -d: -f6); ', "")
    if "getent" in text:
        raise AssertionError("part346: refusing shell text that finds a real home by itself")
    env = dict(_os346.environ, HOME="%s/home/%s" % (_TREE346, user), LC_ALL="C.UTF-8")
    if _HOOK346["path"]:
        env["PATH"] = _HOOK346["path"] + ":" + env.get("PATH", "")
    # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit.dangerous-subprocess-use-audit
    return _sp346.run(["bash", "-c", "umask 022; " + _HOOK346["text"] + text], input=feed,  # nosec B603 B607
                      capture_output=True, timeout=timeout, check=False, env=env)


def _run346(_server, user, sh, timeout=30, selfname=None, scope=False, stdin_text=None):
    """shell_as_game_user's stand-in: the same text in real bash, the account's home in the scratch folder."""
    feed = None if stdin_text is None else b"".join(
        c if isinstance(c, bytes) else c.encode() for c in ([stdin_text] if isinstance(stdin_text, (str, bytes)) else stdin_text))
    r = _shell346(user, sh, feed, timeout)
    for after in _AFTER346:
        after(sh)
    return r.stdout.decode("utf-8", "replace").strip(), r.stderr.decode("utf-8", "replace"), r.returncode


class _Client346:
    """A test client that never reuses another request's signed-in user (see part300's)."""

    def __init__(self, uid):
        self.c = _p9_client(uid)

    def get(self, *a, **k):
        _g346.pop("_login_user", None)
        return self.c.get(*a, **k)

    def post(self, *a, **k):
        _g346.pop("_login_user", None)
        return self.c.post(*a, **k)


def _put346(path, data=b"", mode=None):
    _os346.makedirs(_os346.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data)
    if mode is not None:
        _os346.chmod(path, mode)
    return path


def _read346(path):
    with open(path, "rb") as fh:
        return fh.read()


def _state346():
    remote = _Remote346(name="p346", host="198.51.100.46", port=22, username="u", auth_method="key",
                        auth_credential="", is_local=False)
    su = _User346(username="p346-super", password_hash=_os346.urandom(8).hex(), is_superadmin=True, is_active=True)
    _db346.session.add_all([remote, su])
    _db346.session.flush()
    site = _Site346(remote_id=remote.id, name="p346site", kind="php", state="running", disk_mb=2048)
    game = _Game346(name="p346game", short_name="p346u", game_type="csgoserver", remote_id=remote.id,
                    port=27015, installed=True)
    _db346.session.add_all([site, game])
    _db346.session.flush()
    site.account, site.port = "ws%d" % site.id, 20000 + site.id % 900
    _db346.session.commit()
    _ROWS346.extend([(type(o), o.id) for o in (site, game, su, remote)])
    home = "%s/home/%s" % (_TREE346, site.account)
    return _NS346(remote=remote, su=su, site=site, game=game, home=home, root=home + "/site/html",
                  out=home + "/panel-websites", ghome="%s/home/p346u" % _TREE346, c=_Client346(su.id),
                  base="/websites/%d/files/" % site.id)


def _fresh346(st):
    """A document root with sub/a.txt, and beside it the folder the site's code must not reach."""
    _HOOK346.update(text="")
    _AFTER346.clear()
    _shutil346.rmtree(st.home, ignore_errors=True)
    _put346(st.root + "/sub/a.txt", b"one\n")
    _put346(st.out + "/a.txt", b"host file\n")
    _put346(st.out + "/keep/deep.txt", b"host deep\n")


def _swap346(st, command, folder="sub", when="before", count=1):
    """Shell functions: at the `count`th call of `command`, `folder` becomes a link to the folder outside."""
    f, q = "%s/%s" % (st.root, folder), "%s/swapped" % st.home
    do = '[ -e "%s" ] || { mv "%s" "%s"; ln -s "%s" "%s"; }' % (q, f, q, st.out, f)
    n = "%s/calls" % st.home
    do = 'echo x >> "%s"; [ "$(command wc -l < "%s")" -lt %d ] || { %s; }; ' % (n, n, count, do.replace("mv ", "command mv ", 1))
    call = 'builtin cd "$@"' if command == "cd" else 'command %s "$@"' % command
    body = do + call if when == "before" else call + "; r=$?; " + do + "return $r"
    return "%s() { %s; }; " % (command, body)


def _outside346(st):
    """Everything outside the document root, by path: {path: bytes}."""
    got = {}
    for dp, _ds, fs in _os346.walk(st.out):
        for n in fs:
            got[_os346.path.relpath(_os346.path.join(dp, n), st.out)] = _read346(_os346.path.join(dp, n))
    return got


_HOST346 = {"a.txt": b"host file\n", "keep/deep.txt": b"host deep\n"}


# ── 1. The document root ────────────────────────────────────────────────────────────────────────
def _s1_planted(st):
    _fresh346(st)
    target = st.out + "/planted.py"
    _os346.symlink(target, st.root + "/sub/a.txt.paneltmp")
    r = st.c.post(st.base + "save", json={"path": "sub/a.txt", "content": "two\n"})
    eq("site files: a link planted at a save's old staging name is not written through",
       (r.status_code, _os346.path.exists(target), _outside346(st), _read346(st.root + "/sub/a.txt")),
       (200, False, _HOST346, b"two\n"))
    # The staged copy's name is there to see: a link put in its place once it is made, before it has its
    # mode, and again as its text arrives.
    for command in ("chmod", "base64"):
        _fresh346(st)
        # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- 0o666: the mode to keep, in a temp dir
        _os346.chmod(st.root + "/sub/a.txt", 0o666)  # nosec B103 - the mode a save must keep
        _os346.chmod(st.out + "/a.txt", 0o600)
        _HOOK346["text"] = ('%s() { for f in ./.paneltmp-*; do command rm -f -- "$f"; ln -s "%s" "$f"; done; '
                            'command %s "$@"; }; ' % (command, st.out + "/a.txt", command))
        st.c.post(st.base + "save", json={"path": "sub/a.txt", "content": "two\n"})
        mode = _os346.stat(st.out + "/a.txt").st_mode & 0o777
        eq("site files: a link put in the staged copy's place before its %s is not written through, nor given a "
           "mode" % ("mode" if command == "chmod" else "text"),
           (_outside346(st), oct(mode), _os346.path.islink(st.root + "/sub/a.txt")), (_HOST346, "0o600", True))


def _write346(st, verb):
    if verb == "save":
        return st.c.post(st.base + "save", json={"path": "sub/a.txt", "content": "two\n"})
    return st.c.post(st.base + "upload", data={"path": "sub", "overwrite": "1",
                                               "file": (_io346.BytesIO(b"two\n"), "a.txt")},
                     content_type="multipart/form-data")


def _s1_write_swaps(st):
    for verb in ("save", "upload"):
        _fresh346(st)
        ok = _write346(st, verb)
        eq("site files: %s writes the file (control)" % verb, (ok.status_code, _read346(st.root + "/sub/a.txt")),
           (200, b"two\n"))
        for command in ("base64", "mv"):
            _fresh346(st)
            _HOOK346["text"] = _swap346(st, command)
            _write346(st, verb)
            eq("site files: %s stays in the folder it checked when that is swapped for a link before %s" % (verb, command),
               _outside346(st), _HOST346)
        _fresh346(st)
        # Before the write's own `cd` into the folder (the guards resolve the home and the root first).
        _HOOK346["text"] = 'cd() { case "$*" in *site/html/sub*) %s ;; esac; builtin cd "$@"; }; ' % (
            'command mv "%s/sub" "%s/swapped"; ln -s "%s" "%s/sub"' % (st.root, st.home, st.out, st.root))
        r = _write346(st, verb)
        eq("site files: %s is refused when the folder it enters turned into a link out of the document root" % verb,
           (_p9_json(r).get("success"), _outside346(st)), (False, _HOST346))
        _fresh346(st)
        # The shell remembers the name it changed to; the folder it is in has another by now.
        _HOOK346["text"] = 'cd() { builtin cd "$@"; r=$?; case "$*" in *site/html/sub*) %s ;; esac; return $r; }; ' % (
            'command mv "%s/sub" "%s/moved"; command mkdir "%s/sub"' % (st.root, st.out, st.root))
        r = _write346(st, verb)
        eq("site files: %s asks the kernel which folder it is in, not the shell's memory of the name" % verb,
           (_p9_json(r).get("success"), _read346(st.out + "/moved/a.txt")), (False, b"one\n"))


def _s1_new_folder(st):
    _fresh346(st)
    r = st.c.post(st.base + "save", json={"path": "new/deep/b.txt", "content": "b\n"})
    eq("site files: a save makes the folders missing on the way (control)",
       (r.status_code, _read346(st.root + "/new/deep/b.txt")), (200, b"b\n"))
    _fresh346(st)
    _HOOK346["text"] = 'mkdir() { command mkdir "$@"; r=$?; [ "$*" != "-- ./new" ] || { %s; }; return $r; }; ' % (
        'rmdir ./new; ln -s "%s" ./new' % st.out)
    r = st.c.post(st.base + "save", json={"path": "new/deep/b.txt", "content": "b\n"})
    eq("site files: a folder a save has just made, swapped for a link, gets nothing made in it",
       (_p9_json(r).get("success"), _os346.path.exists(st.out + "/deep")), (False, False))


def _s1_paths(st):
    ops = {
        "delete": ("rm", "delete", {"path": "sub/a.txt"}, lambda: not _os346.path.exists(st.root + "/sub/a.txt")),
        "rename": ("mv", "rename", {"path": "sub/a.txt", "new_name": "b.txt"},
                   lambda: _os346.path.exists(st.root + "/sub/b.txt")),
        "new folder": ("mkdir", "mkdir", {"path": "sub", "name": "made"}, lambda: _os346.path.isdir(st.root + "/sub/made")),
    }
    for name, op in ops.items():
        command, verb, body = op[:3]
        _fresh346(st)
        r = st.c.post(st.base + verb, json=body)
        eq("site files: %s does it (control)" % name, (r.status_code, op[3]()), (200, True))
        _fresh346(st)
        _HOOK346["text"] = _swap346(st, command)
        st.c.post(st.base + verb, json=body)
        eq("site files: %s acts in the folder it checked when that is swapped for a link" % name,
           (_outside346(st), sorted(_os346.listdir(st.out))), (_HOST346, ["a.txt", "keep"]))


def _s1_read(st):
    _fresh346(st)
    r = _p9_json(st.c.get(st.base + "read?path=sub/a.txt"))
    eq("site files: the editor opens a file (control)", r.get("content"), "one\n")
    for command in ("stat", "grep", "base64"):
        _fresh346(st)
        _HOOK346["text"] = _swap346(st, command)
        r = _p9_json(st.c.get(st.base + "read?path=sub/a.txt"))
        check("site files: the editor never shows a file outside when the folder is swapped before %s" % command,
              "host file" not in str(r), repr(r)[:200])
    _fresh346(st)
    _HOOK346["text"] = _swap346(st, "realpath", when="after")
    r = _p9_json(st.c.get(st.base + "read?path=sub/a.txt"))
    check("site files: the editor judges the file it opened, not the path it was asked for",
          "host file" not in str(r) and r.get("success") is False, repr(r)[:200])
    _fresh346(st)
    _HOOK346["text"] = _swap346(st, "find")
    r = _p9_json(st.c.get(st.base + "list?path=sub"))
    eq("site files: a listing is of the folder that was checked", [e["name"] for e in r.get("entries", [])], ["a.txt"])


def _zip346(entries):
    import zipfile
    buf = _io346.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in entries.items():
            z.writestr(name, data)
    buf.seek(0)
    return buf


def _unpack346(st, path=""):
    files = {"top.txt": "t", "x/a.txt": "new a", "x/y/b.txt": "new b", ".dot/c.txt": "c"}
    return st.c.post(st.base + "extract", data={"path": path, "archive": (_zip346(files), "s.zip")},
                     content_type="multipart/form-data")


def _s1_extract(st):
    _fresh346(st)
    _put346(st.root + "/x/a.txt", b"old a")
    _put346(st.root + "/x/own.txt", b"kept")
    _os346.symlink(st.out, st.root + "/x/y")
    r = _unpack346(st)
    eq("site files: an archive replaces files, keeps what else is in a folder, and replaces a link where it has a "
       "folder (control)",
       (r.status_code, _read346(st.root + "/top.txt"), _read346(st.root + "/x/a.txt"), _read346(st.root + "/x/own.txt"),
        _read346(st.root + "/x/y/b.txt"), _read346(st.root + "/.dot/c.txt"), _os346.path.islink(st.root + "/x/y"),
        _outside346(st)),
       (200, b"t", b"new a", b"kept", b"new b", b"c", False, _HOST346))
    _fresh346(st)
    _HOOK346["text"] = _swap346(st, "tar")
    _unpack346(st, "sub")
    eq("site files: an archive goes into the folder that was checked when that is swapped for a link", _outside346(st), _HOST346)


def _s1_download(st):
    def argv(user, *args):
        text = args[-1].replace("/home/%s" % user, "%s/home/%s" % (_TREE346, user)) if args[0] == "bash" else ""
        return ["bash", "-c", text] if text else [a.replace("/home/", _TREE346 + "/home/") for a in args]
    _p9_patch(_core346, "is_local_server", lambda server: True)
    _p9_patch(_core346, "helper_present", lambda *a, **k: False)
    _p9_patch(_cron346, "_as_user_argv", argv)
    _p9_patch(_files346, "subprocess", _sp346)      # the reader is bash over the scratch home
    secret = st.out + "/a.txt"

    def link(_sh):
        _os346.remove(st.root + "/sub/a.txt")
        _os346.symlink(secret, st.root + "/sub/a.txt")
    _fresh346(st)
    r = st.c.get(st.base + "download?path=sub/a.txt")
    eq("site files: a download is the file (control)", (r.status_code, r.data), (200, b"one\n"))
    _fresh346(st)
    _AFTER346.append(link)
    r = st.c.get(st.base + "download?path=sub/a.txt")
    check("site files: a download is held to the document root while it streams (the file swapped for a link after "
          "its size was read)", b"host" not in r.data, repr(r.data[:80]))
    _fresh346(st)
    r = st.c.get(st.base + "download?path=sub")
    with _tar346.open(fileobj=_io346.BytesIO(r.data)) as tf:
        names = sorted(tf.getnames())
    eq("site files: a folder downloads as an archive under its own name (control)", names, ["sub", "sub/a.txt"])
    seen = _files346._remote_read_command("ws1", False)
    with _files346.confined_to("site/html"):
        held = _files346._remote_read_command("ws1", False)
    check("site files: over SSH the download's command names the document root too",
          "/home/ws1/site/html" in held and "/home/ws1/site/html" not in seen, held[:200])


# ── 2. The staged copy ──────────────────────────────────────────────────────────────────────────
def _s2_staged(st):
    _fresh346(st)
    for name, mode in (("secret.txt", 0o600), ("run.sh", 0o755)):
        _put346(st.root + "/" + name, b"x", mode)
    old = _put346(st.root + "/.paneltmp-aaaaaaaaaa", b"left by a killed save")
    young = _put346(st.root + "/.paneltmp-bbbbbbbbbb", b"another save, running")
    past = _time346.time() - 2 * 86400
    _os346.utime(old, (past, past))
    for name in ("secret.txt", "run.sh", "new.txt"):
        st.c.post(st.base + "save", json={"path": name, "content": "y\n"})
    modes = {n: _os346.stat(st.root + "/" + n).st_mode & 0o777 for n in ("secret.txt", "run.sh", "new.txt")}
    eq("site files: a save keeps the file's mode, and a new file gets the account's default",
       modes, {"secret.txt": 0o600, "run.sh": 0o755, "new.txt": 0o644})
    eq("site files: a save clears staged copies more than a day old and leaves a running save's",
       (_os346.path.exists(old), _os346.path.exists(young)), (False, True))
    _os346.remove(young)
    _HOOK346["text"] = 'base64() { command base64 "$@" | head -c 2; }; '
    r = st.c.post(st.base + "save", json={"path": "run.sh", "content": "a longer text\n"})
    left = [n for n in _os346.listdir(st.root) if n.startswith(".paneltmp")]
    eq("site files: a save cut short leaves the file as it was and no staged copy",
       (_p9_json(r).get("success"), _read346(st.root + "/run.sh"), left), (False, b"y\n", []))


# ── 3. The raw editors ──────────────────────────────────────────────────────────────────────────
_CFG346 = "serverfiles/csgo/cfg/server.cfg"


def _edit346(st, data, change=None, raw=False):
    """`data` opened and saved as a browser does (its line endings LF), `change` applied: (answer, bytes after)."""
    rel = "lgsm/config-lgsm/%s/%s.cfg" % ((st.game.lgsm_name,) * 2) if raw else _CFG346
    path = _put346("%s/%s" % (st.ghome, rel), data)
    api = "/api/server/%d/" % st.game.id
    if raw:
        text = data.decode("utf-8", "replace")
    else:
        text = _p9_json(st.c.get(api + "file?path=" + rel)).get("content") or ""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = change(text) if change else text
    r = st.c.post(api + ("config" if raw else "file"), json={"raw": text} if raw else {"path": rel, "content": text})
    return _p9_json(r), _read346(path)


def _s3_utf8(st):
    latin = "name=Caf\xe9\nport=1\n".encode("latin-1")
    for raw in (False, True):
        where = "Raw config box" if raw else "file editor"
        got, after = _edit346(st, latin, lambda t: t.replace("port=1", "port=2"), raw=raw)
        eq("raw editor (%s): a file that is not UTF-8 text is not saved over, and the answer says so" % where,
           (got.get("success"), after, "not UTF-8" in str(got.get("message"))), (False, latin, True))
        got, after = _edit346(st, "name=Caf\xe9 \ufffd\n".encode(), lambda t: t + "port=2\n", raw=raw)
        eq("raw editor (%s): UTF-8 text saves, U+FFFD of its own included (control)" % where,
           (got.get("success"), after), (True, "name=Caf\xe9 \ufffd\nport=2\n".encode()))
    _fresh346(st)
    _put346(st.root + "/l.php", latin)
    r = _p9_json(st.c.post(st.base + "save", json={"path": "l.php", "content": "name=Caf\ufffd\nport=2\n"}))
    eq("raw editor (website): a file that is not UTF-8 text is not saved over",
       (r.get("success"), _read346(st.root + "/l.php")), (False, latin))


def _s3_line_ends(st):
    crlf = b"a=1\r\nb=2\r\n\r\nc=3\r\n"
    for raw in (False, True):
        got, after = _edit346(st, crlf, raw=raw)
        eq("raw editor (%s): a CRLF file saved without an edit is the same file" % ("raw" if raw else "file"),
           (got.get("success"), after), (True, crlf))
    cases = {
        "a changed line": (crlf, lambda t: t.replace("b=2", "b=9"), b"a=1\r\nb=9\r\n\r\nc=3\r\n"),
        "a line added at the end": (crlf, lambda t: t + "d=4\n", crlf + b"d=4\r\n"),
        "an added line after a last line with no ending": (b"a\r\nb", lambda t: t + "\nc", b"a\r\nb\r\nc"),
        "a line removed": (crlf, lambda t: t.replace("b=2\n", ""), b"a=1\r\n\r\nc=3\r\n"),
        "one place in a mixed file": (b"a\r\nb\nc\r\nd\n", lambda t: t.replace("b", "bb"), b"a\r\nbb\nc\r\nd\n"),
        "two places in a mixed file": (b"a\r\nb\nc\r\nd\ne\n", lambda t: t.replace("a", "A").replace("d", "D"),
                                       b"A\r\nb\nc\r\nD\ne\n"),
        "an LF file": (b"a\nb\n", lambda t: t + "c\n", b"a\nb\nc\n"),
        "the last line removed": (b"a\r\nb", lambda t: "a", b"a"),
        "everything cleared": (crlf, lambda t: "", b""),
    }
    for name, (data, change, want) in cases.items():
        got, after = _edit346(st, data, change)
        eq("raw editor: %s keeps every other line's ending" % name, (got.get("success"), after), (True, want))
    mixed = b"a\r\nb\nc\r\nd\ne\n"
    got, after = _edit346(st, mixed, lambda t: "new\n" + t.replace("d\n", "").replace("a", "A"))
    eq("raw editor: a mixed file whose lines moved is refused rather than guessed",
       (got.get("success"), after, "mixes" in str(got.get("message"))), (False, mixed, True))
    _fresh346(st)
    _put346(st.root + "/w.ini", crlf)
    st.c.post(st.base + "save", json={"path": "w.ini", "content": crlf.decode().replace("\r", "")})
    eq("raw editor (website): a CRLF file saved without an edit is the same file", _read346(st.root + "/w.ini"), crlf)


# ── 4. Crontabs ─────────────────────────────────────────────────────────────────────────────────
def _s4_crontab(st):
    bindir, tab = _TREE346 + "/bin", _TREE346 + "/crontab"
    _put346(bindir + "/crontab", ('#!/bin/sh\nif [ "$1" = -l ]; then cat "%s"; else cat "$1" > "%s"; fi\n' % (tab, tab)).encode(),
            0o755)
    mine = "# caf\xe9 backup\n".encode("latin-1") + b"5 4 * * * /opt/own.sh\n"
    _put346(tab, mine)
    _HOOK346.update(text="", path=bindir)
    try:
        ok = _core346.set_autostart(st.remote, "p346u", True, "csgoserver")[0]
        after = _read346(tab)
        check("crontab: turning Autostart on keeps an operator's line that is not UTF-8 text",
              ok and mine in after and after != mine, repr((ok, after)))
        _core346.set_autostart(st.remote, "p346u", False, "csgoserver")
        eq("crontab: ...and turning it off takes only the panel's own lines", _read346(tab), mine)
        ok = _core346._rewrite_crontab(st.remote, "p346u", "", [], drop_line="5 4 * * * /opt/own.sh")[0]
        eq("crontab: ...and deleting one job leaves it", (ok, _read346(tab)), (True, mine.split(b"\n")[0] + b"\n"))
        weekly = b"0 5 * * * /home/p346u/csgoserver update > /dev/null 2>&1\n"
        got = {}
        for name, data in (("not UTF-8", mine + weekly), ("UTF-8", weekly)):
            _put346(tab, data)
            _p9_patch(_core346, "run_privileged", lambda *a, **k: (_read346(tab).decode("utf-8", "replace"), "", 0))
            got[name] = (_cron346.upgrade_managed_cron_tracking(st.remote, "p346u", "csgoserver"), _read346(tab) == data)
        eq("crontab: the daily upgrade leaves a crontab it cannot read exactly, and upgrades one it can (control)",
           got, {"not UTF-8": (False, True), "UTF-8": (True, False)})
    finally:
        _HOOK346["path"] = ""


# ── 5. Leaving tunnel mode ──────────────────────────────────────────────────────────────────────
def _s5_tunnel(st):
    from panel.services import websites as ws
    home = "%s/home/%s" % (_TREE346, ws.TUNNEL_ACCOUNT)
    unit = "%s/%s/%s.container" % (home, ws.QUADLET_DIR, ws.TUNNEL_UNIT)
    token = home + "/tunnel/token"
    bindir = _TREE346 + "/sysbin"
    _put346(bindir + "/systemctl", b'#!/bin/sh\necho "$*" >> "$HOME/calls"\n'
            b'case "$*" in *"-p ActiveState"*) cat "$HOME/state";; esac\n', 0o755)
    said = {"account": "account=yes"}
    _p9_patch(_core346, "run_command", lambda *a, **k: (said["account"], "", 0))
    from panel.routes import _shared
    _p9_patch(_shared, "game_account_write_refusal", lambda *a, **k: None)
    applied = []
    _p9_patch(_w346, "reconcile_proxy", lambda remote: applied.append(1) or (True, "applied"))
    row = _NS346(exposure_mode="public", tunnel_provider="", tunnel_token_enc="", last_error="")  # nosec B106 - no token
    _HOOK346.update(text="", path=bindir)
    try:
        got = {}
        for state in ("inactive", "active"):
            _put346(unit, b"unit")
            _put346(token, b"tk")
            _put346(home + "/state", state.encode() + b"\n")
            got[state] = _wpr346._apply(st.remote, row) + (_os346.path.exists(unit), _os346.path.exists(token))
        eq("tunnel: leaving tunnel mode takes the connector's unit and token off the host, so a reboot does not start it",
           got["inactive"], (True, "applied", False, False))
        eq("tunnel: a connector that would not stop is said, its files are gone all the same, and the new mode is applied",
           (got["active"], len(applied)), ((False, _sw346.TUNNEL_NOT_REMOVED, False, False), 2))
        check("tunnel: the account's user manager is told its unit is gone",
              b"daemon-reload" in _read346(home + "/calls"), "")
        said["account"] = "account=no"
        _os346.remove(home + "/calls")
        eq("tunnel: a host that never had a connector is left alone (control)",
           (_sw346.tunnel_apply(st.remote, row), _os346.path.exists(home + "/calls")), ((True, _sw346.OK_TUNNEL), False))
    finally:
        _HOOK346["path"] = ""


# ── the run ─────────────────────────────────────────────────────────────────────────────────────
def _seams346():
    _p9_patch(_core346, "shell_as_game_user", _run346)
    # The kernel's hold off (part349 has the two together): what is asked here is the folder check itself.
    _p9_patch(_files346, "_held", lambda _user, sh: sh)
    _p9_patch(_wfr346, "game_account_write_refusal", lambda *a, **k: None)
    _p9_patch(_sf346, "game_account_write_refusal", lambda *a, **k: None)


def _cleanup346():
    _db346.session.rollback()
    for model, rid in _ROWS346:
        row = _db346.session.get(model, rid)
        if row is not None:
            _db346.session.delete(row)
    _db346.session.commit()
    _shutil346.rmtree(_TREE346, ignore_errors=True)


def _ran346(step, st):
    """Run one section; "" when it ran to its end, else its traceback."""
    import traceback
    _HOOK346.update(text="", path="")
    _AFTER346.clear()
    try:
        step(st)
        return ""
    except Exception:  # noqa: BLE001 - a section that raises is reported by name and the rest still run
        _db346.session.rollback()
        return traceback.format_exc()[-1500:]


_trips346 = len(_P9_TRIPPED)
with _p9.app_context():
    try:
        _p9_arm(who="part346")
        _seams346()
        _st346 = _state346()
        for _step346 in (_s1_planted, _s1_write_swaps, _s1_new_folder, _s1_paths, _s1_read, _s1_extract, _s1_download,
                         _s2_staged, _s3_utf8, _s3_line_ends, _s4_crontab, _s5_tunnel):
            _why346 = _ran346(_step346, _st346)
            check("part346: %s ran to the end" % _step346.__name__, not _why346, _why346)
        eq("part346: nothing reached a host (part12's tripwire)", _P9_TRIPPED[_trips346:], [])
    finally:
        _p9_restore_all()
        _cleanup346()
