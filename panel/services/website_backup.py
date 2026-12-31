"""A website's backups: a .tar.gz of its document root and its databases' dumps, in ~/site/backups.

Every command runs as the site's account (never root), so a backup can only read what the site
itself can, and a restore can only write where the site itself can. A backup holds `site/html` and,
when the site has databases, their dumps (`panel-db-dumps`, written by the Databases tab's own dump
verb just before). The newest `backup_keep` are kept.

A restore first takes a safety backup, then lists the archive and refuses it unless every entry is a
plain file or folder under site/html or panel-db-dumps with no "..", or a link that stays inside
site/html, or a second name of such a file or link (OWASP File Upload Cheat Sheet, "File Content
Validation" and "Filename Safety": the archive's names are never trusted). Such links are ordinary: npm links every package's commands in
node_modules/.bin, so a built Node.js site is full of them. What a link may be is link_inside and
archive_problem: relative, never above the document root, and never a folder another entry is written
through. A backup leaves out the links a restore would refuse, and says so when it is made. The listing is
read in pieces to its stated end, whatever its size, up to MAX_ENTRIES entries; a new backup is listed the same
way, so one a restore would refuse is said when it is made. The archive
is unpacked beside the site's files, with no owners or modes from it, and swapped in only when all of
it is there; until then nothing of the site has changed.
"""
import base64
import logging
import re
import time
import zlib

from panel.core import i18n
from panel.ops.ssh_manager import _core

_log = logging.getLogger("panel.website_backup")

NAME_RE = re.compile(r"backup-[0-9]{8}-[0-9]{6}(?:-[0-9]{1,3})?\.tar\.gz\Z")
_TOPS = ("site/html", "panel-db-dumps")
S_CREATED = "Backup made."
S_CREATED_WITHOUT = ("Backup made. It leaves out what a restore never writes (links that lead outside the website's files or "
                     "use an absolute path, and pipes): {names}.")
S_FAILED = "The backup could not be made on the host."
S_BAD_NAME = "No such backup."
S_REFUSED = "That backup holds {name}, which a restore never writes, so it can't be restored here."
S_TOO_MANY = "That backup holds more than the {n} files the panel can check, so it can't be restored here."
S_UNCHECKED = ("The panel could not read that backup's whole list of files (it is damaged, or the host stopped answering), "
               "so it can't be restored now.")
S_CREATED_NOT_RESTORABLE = "The backup was made, but: {why}"
S_RESTORED = "Backup restored."
S_RESTORE_FAILED = "The backup could not be unpacked; the website's files were put back as they were."
S_RESTORE_LOST = ("The host stopped answering during the restore, so the panel doesn't know whether the website's files are the "
                  "backup's or the ones from before. Look at the website, and restore the backup you want.")

# What one restore may ask the panel to keep in mind: about 100 bytes an entry, and the links' own targets.
MAX_ENTRIES = 1000000
_MAX_TARGETS = 32 * 1024 * 1024
_MAX_LINE = 256 * 1024            # a listing's line: two names of 4096 bytes, each byte written as four
_PAGE = 4 * 1024 * 1024           # bytes of the compressed listing one command sends (_core cuts an answer at 8 MiB)


def new_stem(now=None):
    """A backup's name for now (UTC), without its extension: backup-YYYYmmdd-HHMMSS."""
    return time.strftime("backup-%Y%m%d-%H%M%S", time.gmtime(now))


def _home(account):
    """The site account's home, quoted for the shell: named, never `~` (sudo may keep the caller's HOME)."""
    return _core._quote("/home/%s" % account)


def _as_site(remote, account, sh, timeout=600, stdin_text=None):
    """Run panel-built shell `sh` as the site's account: (out, err, rc)."""
    kw = {} if stdin_text is None else {"stdin_text": stdin_text}
    return _core.shell_as_game_user(remote, account, sh, timeout=timeout, **kw)


def link_inside(path, target):
    """Whether the symbolic link `path` (under site/html/) to `target` stays inside the document root.

    Relative, any ".." first and no more of them than the link has folders above it below site/html: the kernel then
    climbs real folders only (archive_problem refuses an entry under a link), and a ".." after a name, which could
    climb out of a folder that is itself a link, is refused.
    """
    if not target or target.startswith("/") or "\x00" in target or not path.startswith("site/html/"):
        return False
    names = [p for p in target.split("/") if p not in ("", ".")]
    up = 0
    while names and names[0] == "..":
        names.pop(0)
        up += 1
    return ".." not in names and up <= path.count("/") - 2


def _tidy_sh(account):
    """Bash clearing what a backup or restore that was cut off left behind; it leaves the shell in the account's home.

    A restore cut between its two moves left the site without site/html: the newest copy set aside is put back first.
    Only while the site is held for a backup, a restore or a move, so nothing removed here is still being written.
    """
    return (f"cd {_home(account)} || exit 3; "
            "if [ ! -e site/html ] && [ ! -L site/html ]; then "
            "was=$(find site -maxdepth 1 -type d -name 'html.before-*' -printf '%f\\n' | sort | tail -n 1); "
            '[ -z "$was" ] || mv -T -- "site/$was" site/html || exit 3; fi; '
            "rm -rf -- site/restore-[0-9]* site/html.before-[0-9]*; rm -f -- site/backups/*.part; ")


def tidy(remote, account):
    """Clear what a cut-off backup or restore left (_tidy_sh), so it is not counted against the site's disk."""
    _as_site(remote, account, _tidy_sh(account) + "true", timeout=120)


def _left_out(remote, account):
    """The paths under site/html a restore would refuse to write (bytes), or None when they could not be listed."""
    sh = (_tidy_sh(account) + "set -o pipefail; "
          "find site/html \\( -type l -o -type p \\) -printf '%y%p\\0%l\\0' | base64 -w0 && echo && echo __LISTED__")
    out, _err, rc = _as_site(remote, account, sh)
    words = (out or "").split()
    if rc != 0 or not words or words.pop() != "__LISTED__":
        return None
    parts = base64.b64decode("".join(words)).split(b"\x00")
    found = zip(parts[0::2], parts[1::2])
    return [p[1:] for p, to in found if p[:1] != b"l" or not link_inside(_text(p[1:]), _text(to))]


def _pattern(path):
    """`path` (bytes) as one line of tar's exclude list, matching that name.

    tar cuts white space off the end of a line and a line ends at a newline, so each such character is written as "?".
    """
    return re.sub(rb"\s", b"?", re.sub(rb"[\\*?\[]", rb"\\\g<0>", path)) + b"\n"


def _text(raw):
    return raw.decode("utf-8", "surrogateescape")


def _named(paths, most=5):
    """The first few of `paths` (bytes) for a sentence, relative to the document root."""
    shown = [repr(p.decode("utf-8", "replace")[len("site/html/"):][:80]) for p in paths[:most]]
    return ", ".join(shown) + (", ... (%d)" % len(paths) if len(paths) > most else "")


def _made(remote, account, name, left, check):
    """Say what create answers for the finished backup `name`: what it leaves out, or why a restore would refuse it."""
    why = check_archive(remote, account, name) if check else None
    if why:
        return i18n.Sentence(S_CREATED_NOT_RESTORABLE, why=i18n.tr(why))
    return i18n.Sentence(S_CREATED_WITHOUT, names=_named(left)) if left else S_CREATED


def create(remote, account, keep, stem=None, spare=""):
    """Make a backup now and keep the newest `keep`: (ok, sentence, file name).

    Two backups in one second (a restore's safety backup right after Back up now) never share a name:
    the host takes the first of backup-<time>.tar.gz, backup-<time>-1.tar.gz, ... that is free. `spare`
    names a backup this one never removes: the one a restore is about to unpack. What a restore would
    refuse to write is left out (its names on tar's stdin) and named in the sentence. The backup is then checked as a
    restore checks it; a safety backup (`spare`) is not, since the site waits stopped for it.
    tar's status 1 is a whole archive in which a file changed (a busy site's log) while it was read: it is kept.
    """
    q = _core._quote
    left = _left_out(remote, account)
    if left is None:
        return False, S_FAILED, ""
    stem = stem or new_stem()
    pattern = q("^backup-[0-9]{8}-[0-9]{6}(-[0-9]{1,3})?[.]tar[.]gz$")
    sh = (f'cd {_home(account)} || exit 3; mkdir -p site/backups && chmod 0700 site/backups || exit 3; '
          f'b={q(stem)}; n="$b.tar.gz"; i=1; '
          'while [ -e "site/backups/$n" ] || [ -L "site/backups/$n" ]; do n="$b-$i.tar.gz"; i=$((i+1)); '
          '[ "$i" -gt 999 ] && exit 5; done; '
          'set -- site/html; [ -d panel-db-dumps ] && set -- "$@" panel-db-dumps; '
          '{ base64 -d | tar -czf "site/backups/$n.part" --no-acls --no-xattrs --anchored --wildcards -X - -- "$@"; '
          '[ "$?" -le 1 ]; } '
          '&& mv -fT -- "site/backups/$n.part" "site/backups/$n" || { rm -f -- "site/backups/$n.part"; exit 4; }; '
          f'ls -1t site/backups | grep -E {pattern} | grep -vxF -- {q(spare or "-")} | tail -n +{int(keep) + 1} '
          '| while IFS= read -r old; do rm -f -- "site/backups/$old"; done; echo "__OK__ $n"')
    out, _err, rc = _as_site(remote, account, sh, stdin_text=base64.b64encode(b"".join(map(_pattern, left))).decode("ascii"))
    words = (out or "").split()
    name = words[words.index("__OK__") + 1] if "__OK__" in words[:-1] else ""
    if rc != 0 or not NAME_RE.match(name):
        return False, S_FAILED, ""
    return True, _made(remote, account, name, left, not spare), name


def listing(remote, account):
    """The site's backups, newest first: [{name, size, mtime}], or None when the host did not answer."""
    sh = (f'cd {_home(account)}/site/backups 2>/dev/null || exit 0; '
          "find . -maxdepth 1 -type f -name 'backup-*.tar.gz' -printf '%f\\t%s\\t%T@\\n'")
    out, _err, rc = _as_site(remote, account, sh, timeout=30)
    if rc != 0:
        return None
    rows = []
    for line in (out or "").splitlines():
        parts = line.split("\t")
        if len(parts) == 3 and NAME_RE.match(parts[0]) and parts[1].isdecimal():
            rows.append({"name": parts[0], "size": int(parts[1]), "mtime": int(float(parts[2] or 0))})
    return sorted(rows, key=lambda r: (r["mtime"], r["name"]), reverse=True)


def delete(remote, account, name):
    """Delete backup `name`: (ok, sentence)."""
    if not NAME_RE.match(name or ""):
        return False, S_BAD_NAME
    sh = "rm -f -- %s/site/backups/%s && echo __OK__" % (_home(account), _core._quote(name))
    out, _err, rc = _as_site(remote, account, sh, 30)
    return (rc == 0 and "__OK__" in (out or "")), "Backup deleted."


# A `tar -tvz --numeric-owner --quoting-style=c` line of an entry a restore may write: its kind, its name, a link's target.
_ENTRY_RE = re.compile(r'([-dlh])[^"]*"((?:[^"\\]|\\.)*)"(?: -> "((?:[^"\\]|\\.)*)"| link to "((?:[^"\\]|\\.)*)")?\Z')
_ESCAPES = {b"a": 7, b"b": 8, b"f": 12, b"n": 10, b"r": 13, b"t": 9, b"v": 11, b'"': 34, b"\\": 92, b"?": 63, b" ": 32}


def _unquote(text):
    """A name as tar's "c" quoting wrote it (backslash escapes, bytes outside ASCII in octal), read back."""
    def byte(m):
        got = m.group(1)
        return bytes([int(got, 8) & 0xFF if len(got) == 3 else _ESCAPES.get(got, 0)])
    return _text(re.sub(rb"\\([0-7]{3}|.)", byte, text.encode("utf-8", "surrogateescape")))


class _TooMany(Exception):
    """An archive with more entries, or longer links, than one check may keep in mind."""


class _Listing:
    """The entries of an archive seen so far, each checked against those before it.

    Paths are kept as their hash() (keyed per process, so an archive cannot aim for a clash): a million entries then
    take about 100 MB of the panel's memory whatever their names are. A chance clash refuses an archive.
    """

    def __init__(self):
        self.seen = {}               # hash of a path -> whether it is a plain file
        self.links = {}              # hash of a symbolic link's path -> its target
        self.targets = 0

    def problem(self, line):
        """The entry `line` names when a restore must refuse the archive for it, else None."""
        m = _ENTRY_RE.match(line)
        if m is None:
            return line[:120] or "(empty)"
        kind, name = m.group(1), _unquote(m.group(2))
        path = name.rstrip("/")
        if not self._path_ok(path) or not self._kind_ok(kind, path, m.group(3), m.group(4)):
            return name[:120]
        self.seen.setdefault(hash(path), kind == "-")
        if len(self.seen) > MAX_ENTRIES:
            raise _TooMany()
        return None

    def _path_ok(self, path):
        """Whether `path` is plainly under a folder a backup holds, and not under (or on) a link of this archive."""
        parts = path.split("/")
        if not any(path == t or path.startswith(t + "/") for t in _TOPS) or {"", ".", ".."} & set(parts) or "\x00" in path:
            return False
        return not self.links or not any(hash("/".join(parts[:i])) in self.links for i in range(1, len(parts) + 1))

    def _kind_ok(self, kind, path, soft, hard):
        """Whether the entry's kind may be written: a link only to what stays inside, and only where nothing is yet."""
        if kind == "l":
            return soft is not None and self._soft_ok(path, _unquote(soft))
        if kind == "h":
            return self._hard_ok(path, hard)
        return soft is None and hard is None

    def _soft_ok(self, path, target):
        """Whether the symbolic link `path` is new here and its `target` stays inside; it is remembered."""
        self.targets += len(target)
        if self.targets > _MAX_TARGETS:
            raise _TooMany()
        self.links[hash(path)] = target
        return hash(path) not in self.seen and link_inside(path, target)

    def _hard_ok(self, path, target):
        """Whether the hard link `path` is new here and names a file, or a symbolic link, earlier in this archive.

        A second name of a symbolic link is that link again, in another folder: it is judged as one.
        """
        key = hash(path)
        first = hash(_unquote(target)) if target is not None else None
        if first is None or key in self.seen:
            return False
        if first in self.links:
            return self._soft_ok(path, self.links[first])
        if self.seen.get(first) is not True:
            return False
        self.seen[key] = True
        return True


def archive_problem(lines):
    """The first entry of an archive's listing (its lines, in order) a restore must refuse, or None."""
    listing_so_far = _Listing()
    for n, line in enumerate(lines):
        if n % 2000 == 1999:
            time.sleep(0)               # a long listing never holds up the panel's other requests
        bad = listing_so_far.problem(line)
        if bad:
            return bad
    return None


def entry_problem(line):
    """The entry a listing's `line` names when a restore must refuse it on its own, else None."""
    return archive_problem([line])


class _Cut(Exception):
    """A listing that did not arrive whole."""


def _ask(remote, account, sh, timeout):
    """_as_site's (output, status); a connection lost at any point is an answer that never came: ("", -1)."""
    try:
        out, _err, rc = _as_site(remote, account, sh, timeout=timeout)
    except Exception:  # noqa: BLE001 - whichever way the transport failed
        _log.warning("a backup command for %s was not answered", account, exc_info=True)
        return "", -1
    return out or "", rc


def _page(remote, account, sh, timeout):
    """One command's piece of the compressed listing: (bytes, the whole's size). Raises _Cut when it is not whole."""
    out, rc = _ask(remote, account, sh, timeout)
    words = out.split()
    if rc != 0 or len(words) < 3 or words[0] != "__SIZE__" or not words[1].isdecimal() or words[-1] != "__END__":
        raise _Cut()
    return base64.b64decode("".join(words[2:-1])), int(words[1])


def _pages(remote, account, name, listed):
    """The compressed listing of backup `name`, piece by piece, from the file `listed` the first command writes it to.

    Each command sends _PAGE bytes of it: an answer longer than _core keeps would arrive cut.
    """
    top = _backups_sh(account)
    # In the C locale every byte outside ASCII comes as an octal escape, whatever the host's own locale is.
    make = f"LC_ALL=C tar -tvzf {_core._quote(name)} --numeric-owner --quoting-style=c | gzip -c > {listed} && "
    send = (f'echo "__SIZE__ $(stat -c %s -- {listed})" && {{ tail -c +FROM -- {listed} | head -c {_PAGE} | base64 -w0; '
            "true; } && echo && echo __END__")
    block, size = _page(remote, account, top + make + send.replace("FROM", "1"), 600)
    sent = len(block)
    yield block
    while sent < size:
        block, now = _page(remote, account, top + send.replace("FROM", str(sent + 1)), 120)
        if not block or now != size:
            raise _Cut()
        sent += len(block)
        yield block


def _backups_sh(account):
    """Bash entering the account's folder of backups; a pipe there fails when any part of it does."""
    return "set -o pipefail; cd %s/site/backups && " % _home(account)


def _unpacked(pages):
    """What the gzip stream in `pages` holds, at most 1 MiB at a time. Raises _Cut when it has no proper end."""
    unpack = zlib.decompressobj(31)
    for block in pages:
        while block:
            yield unpack.decompress(block, 1 << 20)
            block = unpack.unconsumed_tail
    while not unpack.eof:
        more = unpack.decompress(b"", 1 << 20)
        if not more:
            raise _Cut()
        yield more


def _lines(pages):
    """The text lines of the compressed listing in `pages`. Raises _Cut when it ends anywhere but at a line's end."""
    rest = b""
    for part in _unpacked(pages):
        lines = (rest + part).split(b"\n")
        rest = lines.pop()
        if len(rest) > _MAX_LINE:
            raise _Cut()
        yield from map(_text, lines)
    if rest:
        raise _Cut()


def check_archive(remote, account, name):
    """None when backup `name` may be restored, else the sentence saying why not."""
    if not NAME_RE.match(name or ""):
        return S_BAD_NAME
    out, rc = _ask(remote, account, _backups_sh(account) + "{ [ -f %s ] || echo __GONE__; }" % _core._quote(name), 30)
    if rc == 0 and "__GONE__" in out:
        return S_BAD_NAME
    listed = _core._quote("%s.list.part" % name)      # tidy removes one a check left behind
    try:
        bad = archive_problem(_lines(_pages(remote, account, name, listed)))
    except _TooMany:
        return i18n.Sentence(S_TOO_MANY, n=MAX_ENTRIES)
    except (_Cut, zlib.error, ValueError):
        return S_UNCHECKED
    finally:
        _ask(remote, account, _backups_sh(account) + "rm -f -- %s" % listed, 30)
    return i18n.Sentence(S_REFUSED, name=repr(bad)) if bad else None


def restore(remote, account, name):
    """Put backup `name` in place of the document root (it was checked by check_archive): (ok, sentence).

    All of it is unpacked beside the site's files first; an error there (a full disk, a damaged archive, a dump that
    would not unpack) changes nothing. An answer that never came is said as that: the files may be either.
    ~/panel-db-dumps then holds the backup's dumps only, or is gone when the backup has none: never the current data's
    own dumps, which a database restore would load and call restored.
    """
    q = _core._quote(name)
    stamp = str(int(time.time()))
    sh = (f'cd {_home(account)} || exit 3; s=site/restore-{stamp}; old=site/html.before-{stamp}; '
          'rm -rf -- "$s"; mkdir -m 0700 -- "$s" || exit 3; '
          f'tar -xzf site/backups/{q} --no-same-owner --no-same-permissions -C "$s" '
          '&& [ -d "$s/site/html" ] && [ ! -L "$s/site/html" ] || { rm -rf -- "$s"; exit 4; }; '
          'mv -T -- site/html "$old" || { rm -rf -- "$s"; exit 4; }; '
          'back() { rm -rf -- site/html; mv -T -- "$old" site/html || exit 6; rm -rf -- "$s"; exit 4; }; '
          'mv -T -- "$s/site/html" site/html || back; '
          'rm -rf -- panel-db-dumps || back; '
          '[ ! -d "$s/panel-db-dumps" ] || mv -T -- "$s/panel-db-dumps" panel-db-dumps || back; '
          'rm -rf -- "$old" "$s"; echo __OK__')
    out, rc = _ask(remote, account, sh, 600)
    if rc == 0 and "__OK__" in out:
        return True, S_RESTORED
    return False, S_RESTORE_FAILED if rc in (3, 4) else S_RESTORE_LOST
