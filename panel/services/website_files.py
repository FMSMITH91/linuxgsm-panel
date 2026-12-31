"""A website's files: its document root, the disk it may use, and archives unpacked into it.

The file manager of a site reuses the game servers' primitives (ssh_manager/files.py) as the site's own
account, held to the document root ~/site/html by files.confined_to: the same lexical check, the same
host-side check of where a path resolves (a symbolic link included), the same sign-in path refusals.

ARCHIVES (Upload archive and extract). OWASP File Upload Cheat Sheet ("Upload and Download Limits":
sizes checked after decompression with a safe way of computing them; "Filename Safety"; "User
Permissions"; "Filesystem Permissions") and Input Validation Cheat Sheet ("Parse Safely, Then
Validate": limits before parsing). The panel reads the zip or tar.gz itself and refuses the whole
archive when one entry is absolute, climbs with "..", is a symbolic or hard link, a device, a fifo or
anything but a plain file or folder, when it holds more than MAX_ENTRIES entries or folders deeper than
MAX_DEPTH, when one zip entry or the whole archive expands more than MAX_RATIO to one (a bomb), or when
what it unpacks to is more than the site's free disk or ABS_MAX_UNPACKED. A zip's table of contents is
bounded before it is parsed (_ZipHead), and only entries stored or deflated without a password are opened:
other methods have no bound on what one read gives back in every Python the panel runs on. Sizes are counted from the
bytes actually read, never from the archive's own header. What passes is written again as a new tar of
plain files and folders only (modes 0644 and 0755, no owners), and that is what the host unpacks, as
the site's account (never root), into the folder chosen: nothing the uploader shaped reaches tar.

WHAT IT MAY COST THE PANEL (OWASP Denial of Service Cheat Sheet, "Input validation"). One archive is
unpacked at a time (one_unpack), nothing larger than _SPOOL is held in memory (the rest is in a
temporary file, sent to the host in slices), and other requests are answered between blocks.
"""
import base64
import contextlib
import gzip
import posixpath
import stat
import tarfile
import tempfile
import threading
import time
import zipfile
import zlib

from panel.core import i18n
from panel.core.stdin_chunks import StdinChunks
from panel.ops.ssh_manager import _core
from panel.ops.ssh_manager import files as _files

DOCROOT = "site/html"
BACKUPS = "site/backups"
MIB = 1024 * 1024
# The most entries one archive may hold, the deepest folder it may make, the most one zip entry may
# (or the whole archive, past its first _SPOOL bytes) may expand per compressed byte, and the most any
# archive may unpack to whatever the site's disk allows.
MAX_ENTRIES = 20000
MAX_DEPTH = 32
MAX_RATIO = 200
ABS_MAX_UNPACKED = 2048 * MIB
_READ = 1024 * 1024
_SPOOL = 16 * MIB
_ONE_HEADER = 4 * MIB              # an entry's headers are kept in memory: longer ones are no real archive's
_ALL_HEADERS = MAX_ENTRIES * 3072  # 3 KiB an entry: a long name and its times take that much
_ZIP_CONTENTS = MAX_ENTRIES * 512  # a zip's whole table of contents: 46 bytes and the name for each entry
_B64_STEP = 48 * 1024              # a multiple of 3, so each slice's base64 joins the next with no padding
UNPACK_WAIT = 30                   # seconds a request waits for another's archive before it is told to try again

S_BAD_ENTRY = "The archive holds {name}, which is not a plain file or folder inside it. Nothing was unpacked."
S_TOO_MANY = "The archive holds more than {n} entries. Nothing was unpacked."
S_TOO_DEEP = "The archive has folders more than {n} levels deep. Nothing was unpacked."
S_BOMB = "The archive's entry {name} expands far more than real files do. Nothing was unpacked."
S_EXPANDS = "The archive expands far more than real files do. Nothing was unpacked."
S_LOCKED = "The archive is protected by a password. Make it again without one. Nothing was unpacked."
S_METHOD = ("The archive's entry {name} is compressed in a way the panel does not open. Make the zip again with the "
            "usual method (Deflate). Nothing was unpacked.")
S_UNPACKING = "Another archive is being unpacked right now. Try again in a moment."
S_TOO_BIG = "The archive unpacks to more than the {mb} MB this website has free. Nothing was unpacked."
S_NOT_ARCHIVE = "This is not a zip or .tar.gz archive the panel can read. Nothing was unpacked."
S_DISK_FULL = ("This website has used all of its {mb} MB of disk. Delete something first: its backups count too (delete "
               "an old one on the Backups tab), or an administrator can raise its disk limit on its Settings tab.")
S_DISK_UNREAD = "Couldn't measure how much disk this website uses, so nothing was written. Try again."


class ArchiveRefused(Exception):
    """An archive the panel will not unpack; `sentence` (the panel's own words) is what the page is told."""

    def __init__(self, sentence):
        """Keep `sentence`, the panel's own words, for the page."""
        super().__init__(sentence)
        self.sentence = sentence


def docroot_rel(path):
    """`path` (relative to the document root, as the page sends it) relative to the account's home, or None.

    None for anything that climbs out of the document root by its text ("../x", "a/../../x"): refused,
    never clamped to the root. Where it resolves on the host is files.confined_to's question.
    """
    if not isinstance(path, str) or "\x00" in path or len(path) > 4096:
        return None
    rel = posixpath.normpath(path.lstrip("/") or ".")
    if rel == ".." or rel.startswith("../"):
        return None
    return DOCROOT if rel == "." else posixpath.join(DOCROOT, rel)


def page_rel(rel):
    """A path relative to the account's home as the page shows it: relative to the document root."""
    rel = (rel or "").strip("/")
    return "" if rel == DOCROOT else rel[len(DOCROOT) + 1:] if rel.startswith(DOCROOT + "/") else rel


def _unsafe_text(name):
    """Whether an entry name is not text a path can be made of: empty, NUL, a backslash, absolute, a drive."""
    if not isinstance(name, str) or not name or "\x00" in name or "\\" in name:
        return True
    return name.startswith("/") or (len(name) > 1 and name[1] == ":")


def _entry_name(name):
    """An archive entry's name as a safe relative path ("a/b.txt"), or None when it may not be one."""
    if _unsafe_text(name):
        return None
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if not parts or ".." in parts or any(_files.name_problem(p) for p in parts):
        return None
    return "/".join(parts)


_UNPACKING = threading.BoundedSemaphore(1)


@contextlib.contextmanager
def one_unpack():
    """Hold the panel's one archive slot while the block runs; yields False when another kept it for UNPACK_WAIT.

    Taken before the site's free disk is measured, so two archives are never both counted against the same room.
    """
    got = _UNPACKING.acquire(timeout=UNPACK_WAIT)
    try:
        yield got
    finally:
        if got:
            _UNPACKING.release()


class _Budget:
    """Counts entries and unpacked bytes against the archive's limits (`size`: the archive's own bytes)."""

    def __init__(self, room, size):
        self.room = max(0, min(int(room), ABS_MAX_UNPACKED))
        self.most = size * MAX_RATIO + _SPOOL
        self.entries = 0
        self.total = 0

    def entry(self, clean):
        self.entries += 1
        if self.entries > MAX_ENTRIES:
            raise ArchiveRefused(i18n.tr(S_TOO_MANY, n=MAX_ENTRIES))
        if clean.count("/") + 1 > MAX_DEPTH:
            raise ArchiveRefused(i18n.tr(S_TOO_DEEP, n=MAX_DEPTH))

    def take(self, n):
        self.total += n
        if self.total > self.most:
            raise ArchiveRefused(i18n.tr(S_EXPANDS))
        if self.total > self.room:
            raise ArchiveRefused(i18n.tr(S_TOO_BIG, mb=self.room // MIB))


def _refuse(name):
    raise ArchiveRefused(i18n.tr(S_BAD_ENTRY, name=repr(str(name)[:120])))


def _copy(src, dst, budget, limit=None, name=""):
    """Copy `src` to `dst`, counting every byte read against `budget` (and `limit` for entry `name`)."""
    got = 0
    while True:
        block = src.read(_READ)
        if not block:
            return got
        time.sleep(0)              # other requests are answered between blocks
        got += len(block)
        budget.take(len(block))
        if limit is not None and got > limit:
            raise ArchiveRefused(i18n.tr(S_BOMB, name=repr(name[:120])))
        dst.write(block)


class _Paced:
    """A file tarfile copies from, that lets other requests be answered between blocks."""

    def __init__(self, fh):
        self._fh = fh

    def read(self, n=-1):
        time.sleep(0)
        return self._fh.read(n)


class _Bounded:
    """The tar inside an upload as tarfile reads it, never further than `most` bytes.

    The budget counts what the entries hold; this stops headers that claim gigabytes (tarfile keeps them in memory) and
    a stream of nothing but padding, before either is unpacked. `in_file` is set while an entry's own bytes are read;
    whatever is read otherwise is headers, at most _ONE_HEADER before an entry and _ALL_HEADERS in the archive.
    """

    def __init__(self, fh, most):
        self._fh, self._most = fh, most
        self.in_file, self._header, self._headers = False, 0, 0

    def read(self, n=-1):
        if n is None or n < 0 or self._fh.tell() + n > self._most + _ONE_HEADER:
            raise ArchiveRefused(i18n.tr(S_EXPANDS))
        if not self.in_file:
            self._header += n
            self._headers += n
        if self._header > _ONE_HEADER or self._headers > _ALL_HEADERS:
            raise ArchiveRefused(i18n.tr(S_EXPANDS))
        return self._fh.read(n)

    def next_entry(self):
        """Count the next entry's headers from nothing: this one was read whole."""
        self.in_file, self._header = False, 0

    def seek(self, pos, whence=0):
        if whence != 0 or pos > self._most + _ONE_HEADER:
            raise ArchiveRefused(i18n.tr(S_EXPANDS))
        return self._fh.seek(pos)

    def tell(self):
        return self._fh.tell()

    def seekable(self):
        return True


class _Repack:
    """The clean tar being written: plain files and folders, each parent folder before what is in it."""

    def __init__(self, out):
        self.tar = tarfile.open(fileobj=out, mode="w", format=tarfile.PAX_FORMAT)  # pylint: disable=consider-using-with
        self.tar.copybufsize = _READ
        self.dirs = set()

    def folder(self, path):
        parts = path.split("/")
        for i in range(1, len(parts) + 1):
            sub = "/".join(parts[:i])
            if sub not in self.dirs:
                self.dirs.add(sub)
                info = tarfile.TarInfo(sub)
                info.type, info.mode = tarfile.DIRTYPE, 0o755
                self.tar.addfile(info)

    def file(self, path, size, data):
        if posixpath.dirname(path):
            self.folder(posixpath.dirname(path))
        info = tarfile.TarInfo(path)     # _entry_name's answer: relative, no "..", plain names
        info.size, info.mode = size, 0o644
        self.tar.addfile(info, _Paced(data))  # NOSONAR - a checked name (_entry_name), written into a new archive

    def close(self):
        self.tar.close()


def _stage(src, budget, limit=None, name=""):
    """`src` copied to a spooled temporary file (counted); -> (file at 0, size)."""
    tmp = tempfile.SpooledTemporaryFile(max_size=_SPOOL)  # pylint: disable=consider-using-with
    try:
        size = _copy(src, tmp, budget, limit, name)
    except Exception:
        tmp.close()
        raise
    tmp.seek(0)
    return tmp, size


class _ZipHead:
    """An upload as zipfile opens it: its table of contents is refused before it is parsed when it is too long.

    zipfile reads that table in one piece and makes an object of every entry without a pause, so a limit asked entry
    by entry comes too late. The count is taken from the entries' own marks in what zipfile is given, not from the
    number the archive states. `opening` is turned off once the table was read.
    """

    _MARK = b"PK\x01\x02"

    def __init__(self, fh):
        self._fh, self.opening = fh, True

    def read(self, n=-1):
        if not self.opening:
            return self._fh.read(n)
        got = self._fh.read(_ZIP_CONTENTS + 1 if n is None or n < 0 else min(n, _ZIP_CONTENTS + 1))
        if len(got) > _ZIP_CONTENTS or got.count(self._MARK) > MAX_ENTRIES:
            raise ArchiveRefused(i18n.tr(S_TOO_MANY, n=MAX_ENTRIES))
        return got

    def seek(self, pos, whence=0):
        return self._fh.seek(pos, whence)

    def tell(self):
        return self._fh.tell()

    def seekable(self):
        return True


def _check_packing(info, clean):
    """Refuse a zip entry with a password, or one packed any other way than stored or deflated."""
    if info.flag_bits & 0x1:
        raise ArchiveRefused(i18n.tr(S_LOCKED))
    if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED) or info.flag_bits & 0x20:   # 0x20: a patch
        raise ArchiveRefused(i18n.tr(S_METHOD, name=repr(clean[:120])))


def _from_zip(fh, budget, pack):
    head = _ZipHead(fh)
    with zipfile.ZipFile(head) as zf:
        head.opening = False
        for info in zf.infolist():
            clean = _entry_name(info.filename)
            mode = (info.external_attr >> 16) & 0o170000
            if clean is None or (mode and mode not in (stat.S_IFREG, stat.S_IFDIR)):
                _refuse(info.filename)
            budget.entry(clean)
            if info.is_dir():
                pack.folder(clean)
                continue
            _check_packing(info, clean)
            limit = max(info.compress_size, 1) * MAX_RATIO
            with zf.open(info) as src:
                tmp, size = _stage(src, budget, limit, clean)
            with tmp:
                pack.file(clean, size, tmp)


def _from_tar(fh, budget, pack, gz):
    """Repack a tar (`gz`: gzipped); its headers and padding are allowed 3 KiB an entry past what its files may hold."""
    most = min(budget.most, ABS_MAX_UNPACKED) + _ALL_HEADERS
    if not gz:
        _tar_entries(_Bounded(fh, most), budget, pack)
        return
    with gzip.GzipFile(fileobj=fh, mode="rb") as src:
        _tar_entries(_Bounded(src, most), budget, pack)


def _tar_entries(src, budget, pack):
    with tarfile.open(fileobj=src, mode="r:") as tf:
        for member in tf:
            clean = _entry_name(member.name)
            if clean is None or not (member.isreg() or member.isdir()):
                _refuse(member.name)
            budget.entry(clean)
            src.next_entry()
            if member.isdir():
                pack.folder(clean)
                continue
            inside = tf.extractfile(member)
            if inside is None:
                _refuse(member.name)
            src.in_file = True
            with inside:
                tmp, size = _stage(inside, budget)
            src.next_entry()
            with tmp:
                pack.file(clean, size, tmp)


class _Seekable:
    """An upload's stream with seekable(), which zipfile reads to open an entry.

    Werkzeug keeps an upload in a SpooledTemporaryFile; before Python 3.11 that class had no seekable()
    (only seek and tell), so opening a zip's first entry raised AttributeError on Ubuntu 22.04's
    Python 3.10 and the extract route answered 500. Everything else is the stream's own.
    """

    def __init__(self, fh):
        self._fh = fh

    def seekable(self):
        return True

    def __getattr__(self, name):
        return getattr(self._fh, name)


def _size_of(fh):
    """How many bytes the upload's stream holds; it is left at its start."""
    fh.seek(0, 2)
    size = fh.tell()
    fh.seek(0)
    return size


def repack(fh, room):
    """The archive in file `fh` (zip, tar, tar.gz) checked and written again as a clean tar.

    -> (a file positioned at 0 holding the clean tar, its unpacked size in bytes). Raises
    ArchiveRefused naming the first entry or limit that refused it. `room` is the site's free disk
    in bytes.
    """
    budget = _Budget(room, _size_of(fh))
    fh = fh if hasattr(fh, "seekable") else _Seekable(fh)
    out = tempfile.SpooledTemporaryFile(max_size=_SPOOL)  # pylint: disable=consider-using-with
    pack = _Repack(out)
    try:
        head = fh.read(4)
        fh.seek(0)
        if head.startswith(b"PK"):
            _from_zip(fh, budget, pack)
        else:
            _from_tar(fh, budget, pack, head.startswith(b"\x1f\x8b"))
        pack.close()
    except ArchiveRefused:
        out.close()
        raise
    except (zipfile.BadZipFile, tarfile.TarError, zlib.error, EOFError, OSError, ValueError) as exc:
        out.close()
        raise ArchiveRefused(i18n.tr(S_NOT_ARCHIVE)) from exc
    out.seek(0)
    return out, budget.total


# ── disk ────────────────────────────────────────────────────────────────────────────────────────
def du_sh(quiet=""):
    """Bash defining m: `m FOLDER NAME` prints NAME=<bytes on the disk>, or fails when du could not measure it.

    du's own exit status decides, not the number it printed: one it ended early at an unreadable folder is no
    measurement. A file the running site deleted between du's listing and its reading is no such failure, so an error
    that says only that is left out; an exit of 1 with no error said is a failure.
    Allocated blocks are counted, not the files' lengths: that is what fills the disk.
    `quiet`: a command in front of du (a lower priority).
    """
    return ("m() { local o r n; o=$(set -o pipefail; LC_ALL=C timeout 100 " + quiet + "du -sx -B1 -- \"$1\" 2>&1 "
            "| tail -n 200); r=$?; [ $r -le 1 ] || return 1; "
            "[ $r = 0 ] || { [ $(printf '%s\\n' \"$o\" | wc -l) -lt 200 ] && printf '%s\\n' \"$o\" | grep -q '^du: ' "
            "&& ! printf '%s\\n' \"$o\" | grep '^du: ' "
            "| grep -qv ': No such file or directory$'; } || return 1; "
            "n=$(printf '%s\\n' \"$o\" | tail -n 1); n=${n%%[!0-9]*}; [ -n \"$n\" ] && echo \"$2=$n\"; }; ")


def used_bytes(remote, account, timeout=60):
    """How many bytes the site's own folder uses (~/site: its files, backups and config), or None when unread.

    Measured as the account, exactly as the disk limit's own watch does (du_sh, services/website_disk). The account's
    container images are not counted against the site's disk limit: they are the panel's (pinned, the same
    for every site of a kind, the old ones pruned), not the site's, and a WordPress site's are larger than
    the default limit on their own (docs/websites.md, "Disk").
    """
    site_dir = _core._quote("/home/%s/site" % account)
    out, _err, rc = _core.shell_as_game_user(remote, account, du_sh() + "m %s used" % site_dir, timeout=timeout)
    name, _eq, text = (out or "").strip().partition("=")
    return int(text) if rc == 0 and name == "used" and text.isdecimal() else None


def room_bytes(remote, site):
    """(bytes the site may still write, refusal sentence or None): its disk limit less what it uses."""
    used = used_bytes(remote, site.account)
    if used is None:
        return 0, i18n.tr(S_DISK_UNREAD)
    room = int(site.disk_mb) * MIB - used
    if room <= 0:
        return 0, i18n.tr(S_DISK_FULL, mb=int(site.disk_mb))
    return room, None


ROOM_KEPT = 60                     # seconds SFTP reuses a site's measured disk use ...
ROOM_AFTER_UPLOAD = 5              # ... and at most this long once an upload ended: a folder of small files is not
ROOM_TIMEOUT = 20                  # measured per file
_USED = {}                         # site id -> (measured at, good until, bytes or None when it could not be read)


def room_left(site):
    """Bytes an SFTP upload may still write under the site's disk limit, or None when its use could not be read."""
    got = _USED.get(site.id)
    if got is None or time.monotonic() >= got[1]:
        used = used_bytes(site.remote, site.account, timeout=ROOM_TIMEOUT)
        now = time.monotonic()
        got = _USED[site.id] = (now, now + ROOM_KEPT, used)
    return None if got[2] is None else max(0, int(site.disk_mb) * MIB - got[2])


def note_upload(site_id):
    """An SFTP upload to the site ended: its next one measures it again, ROOM_AFTER_UPLOAD after the last time."""
    got = _USED.get(site_id)
    if got is not None:
        _USED[site_id] = (got[0], min(got[1], got[0] + ROOM_AFTER_UPLOAD), got[2])


def _b64_of(fh):
    """File `fh` as base64 for a command's stdin, read slice by slice as it is sent: never held whole."""
    return StdinChunks(base64.b64encode(block) for block in iter(lambda: fh.read(_B64_STEP), b""))


def extract(remote, account, reldir, tar_file):
    """Unpack the clean tar in `tar_file` into the folder `reldir` (home-relative) as `account`.

    -> (ok, message). Run under files.confined_to(DOCROOT) by the caller; the folder is checked on
    the host as every write is (it must resolve inside the document root and not be a sign-in path),
    and tar takes no owners or modes from the archive. tar unpacks into the folder the shell has entered
    (files._in_folder_sh), not into a path looked up again.
    """
    ap = _files._safe_abspath(account, reldir)
    if ap is None:
        return False, "Invalid path"
    inner = ('[ -d "$p" ] || { echo __NOT_A_FOLDER__; exit 4; }; ' + _files._in_folder_sh(
        account, 'base64 -d | tar -x --no-same-owner --no-same-permissions --no-overwrite-dir -f - && echo __OK__'))
    out, _err, rc = _files._run_guarded(remote, account, _files._guarded_write(account, ap, inner),
                                        timeout=600, stdin_text=_b64_of(tar_file))
    text = out or ""
    if _files._r12b_outside_home(text) or "__NOT_A_FOLDER__" in text:
        return False, "Invalid path"
    if rc == 0 and "__OK__" in text:
        return True, "Unpacked."
    return False, "The host could not unpack the archive. Nothing may have been written; check the folder."
