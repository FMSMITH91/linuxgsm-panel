"""Part 355 of the unit suite: website archives, backups and file saves, folder downloads, and lost database answers.

1. Upload and unpack: a zip's table of contents is refused before it is parsed when it is too long, and an entry with
   a password or packed any other way than stored or deflated is refused with its own sentence.
2. A website's backup of any size is listed in pieces and restored; one a restore would refuse is said when it is
   made; a second name of a symbolic link; what a cut-off run left is cleared; a lost answer is said as lost.
3. A save keeps a file's Windows line endings on a host that prints a warning with every command; a file the running
   site deletes while its disk use is measured does not refuse an upload.
4. While a restore replaces a site's files, the file manager and SFTP refuse to change them.
5. SFTP: a website's folder name never moves on to another site.
6. A folder download names what it had to leave out, from the helper and from the shell.
7. Databases: a dump's download is audited; a creation or a password change that was not answered is asked again.
8. A host that did not answer is not said to have no Tailscale address.

HOW IT RUNS. Part12's app and its database; the hosts' commands run in real bash with /home/<account> moved under a
scratch folder, and the database verbs are answered by a stand-in server. Nothing reaches a host.
"""
import io as _io355
import os as _os355
import shutil as _shutil355
import stat as _stat355
import subprocess as _sp355  # nosec B404 - bash runs the panel's own shell text over a scratch home
import tarfile as _tar355
import tempfile as _tmp355
import threading as _th355
import traceback as _tb355
import zipfile as _zf355
from types import SimpleNamespace as _NS355

from flask import g as _g355

from unit.part01 import check, eq, skip
from unit.part05 import _helper as _h355
from unit.part12 import (P9_ADMIN, P9_HOST, _P9_TRIPPED, _p9, _p9_arm, _p9_audit, _p9_client, _p9_delete_server,
                         _p9_new_server, _p9_patch, _p9_patch_sm, _p9_restore_all)
from panel.core.config import decrypt_secret as _dec355, encrypt_secret as _enc355
from panel.db.models import (GameDatabase as _GD355, RemoteServer as _Remote355,
                             User as _User355, Website as _Site355, db as _db355)
from panel.ops.ssh_manager import _core as _core355, databases as _dbs355, files as _fi355, hosts as _hosts355
from panel.ops.ssh_manager import websites as _sw355
from panel.routes import _shared as _shared355, databases as _dbr355, databases_files as _df355
from panel.routes import databases_net as _net355, databases_sites_reset as _reset355
from panel.routes import websites_backups as _wbk355, websites_files as _wfr355
from panel.services import sftp_broker as _br355, website_backup as _wb355, website_claims as _claims355
from panel.services import website_files as _wf355, websites_access as _wa355

_TREE355 = _tmp355.mkdtemp(prefix="lgsm-unit-p355-")
_ROWS355 = []                 # (model, id) this part made
_SU355 = []                   # its superadmin's id


def _as_is355(_sh, answer):
    """Hand on the host's answer unchanged."""
    return answer


_HOW355 = {"edit": _as_is355, "warn": ""}      # what the host stand-in does to an answer, and prints on stderr
_CUT355 = 20000               # bytes of an answer the stand-in keeps (_core keeps 8 MiB)


def _home355(site):
    return "%s/home/%s" % (_TREE355, site.account)


def _html355(site, *parts):
    return _os355.path.join(_home355(site), "site", "html", *parts)


def _bash355(server, user, sh, timeout=30, selfname=None, scope=False, stdin_text=None):
    """shell_as_game_user in real bash; its output is cut, as the real transports cut a long one (_CUT355)."""
    feed = b""
    if stdin_text is not None:
        feed = stdin_text if isinstance(stdin_text, (bytes, str)) else b"".join(
            c if isinstance(c, bytes) else c.encode() for c in stdin_text)
        feed = feed.encode() if isinstance(feed, str) else feed
    if "/home/%s" % user not in sh:
        return "", "part355: refusing a command that does not name the scratch home", 99
    env = dict(_os355.environ, PATH=_TREE355 + "/bin:" + _os355.environ["PATH"])
    # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit.dangerous-subprocess-use-audit
    p = _sp355.run(["bash", "-c", sh.replace("/home/%s" % user, "%s/home/%s" % (_TREE355, user))],  # nosec B603 B607
                   input=feed, capture_output=True, timeout=timeout, check=False, env=env)
    out = p.stdout[:_CUT355].decode("utf-8", "surrogateescape")
    answer = (out, _HOW355["warn"] + p.stderr.decode("utf-8", "replace"), p.returncode)
    return _HOW355["edit"](sh, answer)


def _host355():
    r = _Remote355(name="p355-host", host="127.0.0.1", port=22, username="u", auth_method="key", auth_credential="",
                   is_local=True, public_ip="198.51.100.55")
    _db355.session.add(r)
    _db355.session.commit()
    _ROWS355.append((_Remote355, r.id))
    return r


def _site355(host, name):
    s = _Site355(remote_id=host.id, name=name, kind="static", state="running", disk_mb=200)
    _db355.session.add(s)
    _db355.session.flush()
    s.account, s.port = "ws%d" % s.id, 20000 + s.id % 900
    _db355.session.commit()
    _ROWS355.append((_Site355, s.id))
    _os355.makedirs(_html355(s))
    _os355.makedirs(_home355(s) + "/site/backups")
    return s


def _call355(method, path, **kw):
    """(status, JSON) of a request by this part's superadmin."""
    _g355.pop("_login_user", None)
    _g355.pop("_websites_access_cache", None)
    r = getattr(_p9_client(_SU355[0]), method)(path, **kw)
    return r.status_code, r.get_json(silent=True) or {}


def _said355(answer):
    return answer[1].get("message") or answer[1].get("error") or ""


def _form355(data):
    return {"content_type": "multipart/form-data", "data": data}


def _put355(path, data):
    with open(path, "wb") as fh:
        fh.write(data)


def _get355(path):
    if not _os355.path.exists(path):
        return None
    with open(path, "rb") as fh:
        return fh.read()


def _seams355():
    _shutil355.rmtree(_TREE355 + "/bin", ignore_errors=True)
    _os355.makedirs(_TREE355 + "/bin")
    _HOW355.update(edit=_as_is355, warn="")
    _p9_patch(_core355, "shell_as_game_user", _bash355)
    for mod in (_shared355, _wbk355, _wfr355, _df355):
        _p9_patch(mod, "game_account_write_refusal", lambda *a, **k: None)
    for name in ("start", "stop"):
        _p9_patch(_sw355, name, lambda *a, **k: (True, "ok"))


def _super355():
    su = _User355(username="p355-super", password_hash=_os355.urandom(8).hex(), is_superadmin=True, is_active=True)
    _db355.session.add(su)
    _db355.session.commit()
    _SU355.append(su.id)
    _ROWS355.append((_User355, su.id))


# ── 1. zip archives ─────────────────────────────────────────────────────────────────────────────
def _zip355(entries, method=_zf355.ZIP_DEFLATED, comment=b""):
    out = _io355.BytesIO()
    with _zf355.ZipFile(out, "w", method) as zf:
        for name, data in entries:
            info = _zf355.ZipInfo(name)
            info.compress_type, info.comment = method, comment
            zf.writestr(info, data)
    return out.getvalue()


def _with_flag355(data, bit):
    """The one-entry zip `data` with general-purpose flag `bit` set in both of its headers."""
    raw = bytearray(data)
    for mark, at in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        raw[raw.index(mark) + at] |= bit
    return bytes(raw)


def _s1_zip(host):
    site = _site355(host, "p355-zip")
    parsed = []

    class _Zip355(_zf355.ZipFile):
        """zipfile's own reader, noting how many entries it made objects of."""

        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            parsed.append(len(self.filelist))

    names = {n: getattr(_zf355, n) for n in ("BadZipFile", "ZIP_STORED", "ZIP_DEFLATED")}
    _p9_patch(_wf355, "zipfile", _NS355(ZipFile=_Zip355, **names))

    def unpack(data):
        del parsed[:]
        got = _call355("post", "/websites/%d/files/extract" % site.id,
                       **_form355({"path": "", "file": (_io355.BytesIO(data), "site.zip")}))
        return got[0], _said355(got), list(parsed), bool(_p9_audit("website_files_extract").success)

    many = unpack(_zip355([("d/f%05d" % i, b"") for i in range(25000)], _zf355.ZIP_STORED))
    long = unpack(_zip355([("f%03d" % i, b"") for i in range(200)], _zf355.ZIP_STORED, b"c" * 60000))
    text = "The archive holds more than 20000 entries. Nothing was unpacked."
    eq("archives: a zip of too many entries, or with a table of contents of 12 MB, is refused before that table is "
       "parsed", [many, long], [(422, text, [], False)] * 2)
    page = b"<p>hello</p>" * 50
    odd = [unpack(_zip355([("index.html", page)], m))[:2] for m in (_zf355.ZIP_BZIP2, _zf355.ZIP_LZMA)]
    odd.append(unpack(_with_flag355(_zip355([("index.html", page)]), 0x20))[:2])
    eq("archives: a zip entry packed with bzip2 or LZMA, or as a patch, is refused with what to do",
       odd, [(422, "The archive's entry 'index.html' is compressed in a way the panel does not open. Make the zip again "
                   "with the usual method (Deflate). Nothing was unpacked.")] * 3)
    eq("archives: a zip with a password is refused with that sentence, and audited",
       unpack(_with_flag355(_zip355([("index.html", page)]), 0x1)),
       (422, "The archive is protected by a password. Make it again without one. Nothing was unpacked.", [1], False))
    eq("archives: nothing of the refused ones reached the site", _os355.listdir(_html355(site)), [])
    fine = [unpack(_zip355([("%d/index.html" % m, page), ("%d/e/" % m, b"")], m))[0]
            for m in (_zf355.ZIP_STORED, _zf355.ZIP_DEFLATED)]
    eq("archives: stored and deflated zips still unpack (control)",
       (fine, [_get355(_html355(site, "%d/index.html" % m)) == page for m in (0, 8)]), ([200, 200], [True, True]))


# ── 2. backups ──────────────────────────────────────────────────────────────────────────────────
def _backup355(site):
    """Back up now: (status, sentence, the newest backup's name)."""
    got = _call355("post", "/websites/%d/backups/create" % site.id)
    names = sorted(_os355.listdir(_home355(site) + "/site/backups"), key=lambda n: (len(n), n))
    return got[0], _said355(got), names[-1] if names else ""


def _restore355(site, name):
    got = _call355("post", "/websites/%d/backups/restore" % site.id, json={"name": name})
    return got[0], _said355(got)


def _s2_large(host):
    site = _site355(host, "p355-large")
    check("website backup: one piece of a listing, as base64, is well under what a host's answer may hold",
          _wb355._PAGE * 4 // 3 + 4096 < _core355._MAX_OUTPUT_BYTES, repr(_wb355._PAGE))
    _p9_patch(_wb355, "_PAGE", 6000)
    for _n in range(1500):
        _put355(_html355(site, "%s.txt" % _os355.urandom(16).hex()), b"x")
    last = _html355(site, "last \u00e9\n.txt")
    _put355(last, b"kept")
    made = _backup355(site)
    listed = _os355.listdir(_home355(site) + "/site/backups")
    _os355.remove(last)
    _put355(_html355(site, "new.txt"), b"later")
    back = _restore355(site, made[2])
    eq("website backup (real tar): a site whose list of files is longer than one answer is backed up, checked and "
       "restored", (made[:2], listed, back, _get355(last), _get355(_html355(site, "new.txt"))),
       ((200, "Backup made."), [made[2]], (200, "Backup restored."), b"kept", None))
    _HOW355["edit"] = lambda sh, answer: (answer[0][:-30], "", 0) if "__SIZE__" in sh else answer
    refused = _restore355(site, made[2])
    _HOW355["edit"] = _as_is355
    eq("website backup: a list that arrived cut is never taken for the whole: the restore is refused",
       refused, (422, _wb355.S_UNCHECKED))
    eq("website backup: a name that is not there is said as that (control)",
       _restore355(site, "backup-20200101-000000.tar.gz"), (422, _wb355.S_BAD_NAME))
    _s2_over(site)


def _s2_over(site):
    _p9_patch(_wb355, "MAX_ENTRIES", 1000)
    over = _backup355(site)
    why = "That backup holds more than the 1000 files the panel can check, so it can't be restored here."
    eq("website backup: one with more files than can be checked is said when it is made, and refused by a restore",
       (over[:2], _restore355(site, over[2])), ((200, "The backup was made, but: " + why), (422, why)))


_LIST355 = '%srwxrwxrwx 0/0 0 2026-12-31 10:00 "site/html/%s"%s'


def _s2_links(host):
    site = _site355(host, "p355-links")
    for folder in ("one", "two"):
        _os355.makedirs(_html355(site, folder))
    _put355(_html355(site, "one", "real"), b"real")
    _os355.symlink("real", _html355(site, "one", "link"))
    for name in ("real", "link"):
        _os355.link(_html355(site, "one", name), _html355(site, "two", name), follow_symlinks=False)
    made = _backup355(site)
    _shutil355.rmtree(_html355(site, "two"))
    back = _restore355(site, made[2])
    links = [_html355(site, folder, "link") for folder in ("one", "two")]
    eq("website backup (real tar): two names of one symbolic link are backed up and restored",
       (made[:2], back[0], [_os355.path.islink(p) and _os355.readlink(p) for p in links], _get355(links[1])),
       ((200, "Backup made."), 200, ["real", "real"], b"real"))
    first, up = _LIST355 % ("l", "a/b/l", ' -> "../../x"'), ' link to "site/html/a/b/l"'
    same = _LIST355 % ("h", "a/c/l", up)
    eq("website backup: a second name of a link is judged where it stands: one it leads out of the site from is refused, "
       "and so is a second name of what is not in the archive, and anything written through one",
       [_wb355.archive_problem(lines) for lines in (
           [first, same], [first, _LIST355 % ("h", "l", up)], [same], [first, same, _LIST355 % ("-", "a/c/l/x", "")])],
       [None, "site/html/l", "site/html/a/c/l", "site/html/a/c/l/x"])


def _s2_leftovers(host):
    site = _site355(host, "p355-cut")
    top = _home355(site) + "/site"
    _put355(_html355(site, "index.html"), b"mine")
    _os355.rename(top + "/html", top + "/html.before-1700000002")
    _os355.makedirs(top + "/html.before-1700000001/old")
    _os355.makedirs(top + "/restore-1700000002/site/html")
    _put355(top + "/backups/backup-20260101-000000.tar.gz.part", b"half")
    made = _backup355(site)
    eq("website backup: what a cut-off restore and backup left is cleared, and the site's folder that was set aside is "
       "put back first", (made[0], sorted(_os355.listdir(top)), _os355.listdir(top + "/backups"),
                          _get355(_html355(site, "index.html"))), (200, ["backups", "html"], [made[2]], b"mine"))


def _s2_lost(host):
    site = _site355(host, "p355-lost")
    _put355(_html355(site, "index.html"), b"mine")
    name = _backup355(site)[2]

    def raises(sh, answer):
        if "s=site/restore-" in sh:
            raise OSError("the connection was lost")
        return answer
    said = []
    for edit in (raises, lambda sh, answer: ("", "timed out", -1) if "s=site/restore-" in sh else answer):
        _HOW355["edit"] = edit
        said.append(_restore355(site, name)[1])
    _HOW355["edit"] = lambda sh, answer: ("", "", 4) if "s=site/restore-" in sh else answer
    known = _restore355(site, name)[1]
    _HOW355["edit"] = _as_is355
    safety = [n for n in _os355.listdir(_home355(site) + "/site/backups") if n != name]
    eq("website restore: an answer that never came is said as that, with the safety backup's name; never that the files "
       "were put back", [("doesn't know" in text, "put back as they were" in text, any(n in text for n in safety))
                         for text in said], [(True, False, True)] * 2)
    eq("website restore: one the host says it undid is said as before (control)", known, _wb355.S_RESTORE_FAILED)


# ── 3. a save on a host that warns, and a site that deletes while it is measured ────────────────
def _s3_saves(host):
    site = _site355(host, "p355-save")
    _put355(_html355(site, "a.ini"), b"one=1\r\ntwo=2\r\n")
    said = []
    for warn in ("sudo: unable to resolve host web1: Name or service not known\n", ""):
        _HOW355["warn"] = warn
        got = _call355("post", "/websites/%d/files/save" % site.id,
                       json={"path": "a.ini", "content": "one=1\ntwo=%d\n" % len(warn)})
        said.append((got[0], _get355(_html355(site, "a.ini")) == b"one=1\r\ntwo=%d\r\n" % len(warn)))
    _HOW355["warn"] = ""
    eq("website files: a file with Windows line endings is saved, and keeps them, on a host that prints a warning with "
       "every command; and on a quiet one (control)", said, [(200, True), (200, True)])
    got, shim = [], _TREE355 + "/bin/du"
    for why in ("No such file or directory", "Permission denied"):
        _put355(shim, b"#!/bin/sh\necho \"du: cannot access './html/sess_1': %s\" >&2\nprintf '4096\\t.\\n'\nexit 1\n"
                % why.encode())
        _os355.chmod(shim, _stat355.S_IRWXU)
        got.append(_call355("post", "/websites/%d/files/upload" % site.id,
                            **_form355({"path": "", "file": (_io355.BytesIO(b"x"), "up%d.txt" % len(got))}))[0])
    _os355.remove(shim)
    eq("website files: an upload goes on when the site deleted a file while its disk use was measured; one whose files "
       "can't be read is still refused (control)", got, [200, 507])


# ── 4. a file saved while a restore runs ────────────────────────────────────────────────────────
def _changes355():
    """Each file change of the website file manager: (its route's last word, the request)."""
    return [("save", {"json": {"path": "f.txt", "content": "after"}}),
            ("upload", _form355({"path": "", "file": (_io355.BytesIO(b"x"), "up.txt")})),
            ("mkdir", {"json": {"path": "", "name": "made"}}),
            ("extract", _form355({"path": "", "file": (_io355.BytesIO(_zip355([("z.txt", b"z")])), "s.zip")})),
            ("rename", {"json": {"path": "f.txt", "new_name": "g.txt"}}),
            ("delete", {"json": {"path": "g.txt"}})]


def _while355(site, what):
    """The statuses of each file change and of a listing, SFTP's write and read, while another thread holds the site."""
    ready, done = _th355.Event(), _th355.Event()

    def hold():
        with _claims355.site_claim(site.id, what):
            ready.set()
            done.wait(60)
    t = _th355.Thread(target=hold)
    t.start()
    ready.wait(10)
    base = "/websites/%d/files/" % site.id
    try:
        user = _db355.session.get(_User355, _SU355[0])
        sftp = [_br355._site_authz(user, site.name, write, {}) or {} for write in (True, False)]
        return ({_call355("post", base + name, **kw)[0] for name, kw in _changes355()}, _call355("get", base + "list")[0],
                [a.get("ok") for a in sftp], sftp[0].get("reason", ""))
    finally:
        done.set()
        t.join(10)


def _s4_held(host):
    site = _site355(host, "p355-held")
    _put355(_html355(site, "f.txt"), b"before")
    eq("website files: while a restore replaces the site's files, every change in the file manager and over SFTP is "
       "refused, and reading goes on", _while355(site, "restore"), ({409}, 200, [False, True], _claims355.SAID["restore"]))
    eq("website files: ...and nothing of them was written",
       (_os355.listdir(_html355(site)), _get355(_html355(site, "f.txt"))), (["f.txt"], b"before"))
    eq("website files: while a backup runs they are saved as always (control)", _while355(site, "backup"),
       ({200}, 200, [True, True], ""))


# ── 5. SFTP folder names ────────────────────────────────────────────────────────────────────────
def _s5_names(_host):
    a, b, c = (_NS355(id=i, name=n) for i, n in ((3, "shop"), (5, "shop"), (9, "blog")))

    def folders(sites, taken=()):
        _p9_patch(_wa355, "visible_sites", lambda user, perm: _NS355(all=lambda: list(sites)))
        return {name: site.id for name, site in _br355.site_folders(None, taken).items()}
    eq("sftp: two websites of one name each carry their number, so the bare name never moves on to the other",
       (folders([a, b, c]), folders([a, c], {"shop": 1})),
       ({"shop (website 3)": 3, "shop (website 5)": 5, "blog": 9}, {"shop (website 3)": 3, "blog": 9}))
    eq("sftp: a website whose name is its own keeps it as its folder (control)", folders([b, c]), {"shop": 5, "blog": 9})


# ── 6. folder downloads ─────────────────────────────────────────────────────────────────────────
def _unpacked355(data):
    with _tar355.open(fileobj=_io355.BytesIO(data), mode="r:gz") as tf:
        return {m.name: tf.extractfile(m).read().decode() if m.isreg() else "" for m in tf.getmembers()}


def _by_helper355(top):
    out = _io355.BytesIO()
    _h355._emit_dir_tar(top + "/game", out)
    return _unpacked355(out.getvalue())


def _by_shell355(top):
    # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit.dangerous-subprocess-use-audit
    p = _sp355.run(["bash", "-c", 'cd "$1" && nm=game && ' + _fi355._TAR_FOLDER, "bash", top],  # nosec B603 B607
                   capture_output=True, timeout=60, check=False)
    return _unpacked355(p.stdout) if p.returncode == 0 else {"status": p.returncode}


def _s6_downloads(_host):
    check("folder download over SSH: the command the hosts run is the one checked here",
          _fi355._download_body("p355u", True).endswith(_fi355._TAR_FOLDER))
    top = _tmp355.mkdtemp(prefix="dl-", dir=_TREE355)
    _os355.makedirs(top + "/game/locked")
    for name in ("a.txt", "no*pe.txt", "locked/in.txt"):
        _put355(top + "/game/" + name, b"text")
    eq("folder download: a folder that reads whole holds its files and no note (control)",
       [sorted(how(top)) for how in (_by_helper355, _by_shell355)],
       [["game", "game/a.txt", "game/locked", "game/locked/in.txt", "game/no*pe.txt"]] * 2)
    name = "folder download: what the account may not read is named in the archive's note, on the panel's host and over SSH"
    if _os355.geteuid() == 0:
        skip(name, "root reads every file")
        return
    _os355.chmod(top + "/game/no*pe.txt", 0)
    _os355.chmod(top + "/game/locked", 0)
    try:
        got = [how(top) for how in (_by_helper355, _by_shell355)]
    finally:
        _os355.chmod(top + "/game/locked", _stat355.S_IRWXU)
    notes = [next((text for n, text in g.items() if n.endswith("PANEL-DOWNLOAD-NOTES.txt")), "") for g in got]
    eq(name, [(g.get("game/a.txt"), "  game/no*pe.txt\n" in text, "  game/locked\n" in text, "game/a.txt" in text)
              for g, text in zip(got, notes)], [("text", True, True, False)] * 2)


# ── 7. databases ────────────────────────────────────────────────────────────────────────────────
class _Server355:
    """A database server behind run_privileged: accounts and their passwords, and which answers are lost.

    `lose` maps a verb to how its next answers go missing: "done" (after it ran) or "not" (before), by the transports'
    status -1; "raise" is "done" with the exception a direct SSH connection raises.
    """

    def __init__(self):
        self.accounts, self.lose = {}, {}

    def __call__(self, server, verb, args, timeout=30, secrets=None, **_kw):
        how = self.lose[verb].pop(0) if self.lose.get(verb) else ""
        answer = ("", "", -1) if how == "not" else self._run(verb, args, secrets or {})
        if how == "raise":
            raise EOFError("the connection was lost")
        return ("", "timed out", -1) if how else answer

    def _run(self, verb, args, secrets):
        if verb == "db-sizes" and "admin" in secrets:
            user, pw = secrets["admin"]
            good = self.accounts.get(user) == pw
            return ("", "", 0) if good else ("", "ERROR 1045 (28000): Access denied for user '%s'@'localhost'" % user, 1)
        if verb == "db-create" and args[2] in self.accounts:
            return "panel-db: that database or account already exists", "", 3
        if verb in ("db-create", "db-password"):
            self.accounts[args[2]] = secrets["pw"]
        return "ok", "", 0


def _s7_answers(_host):
    server = _Server355()
    sid = _p9_new_server(P9_HOST, "p355db", "pmc", 25595, name="p355 db")
    hd = _NS355(id=0, remote_id=P9_HOST, flavor="mariadb", version="10.11", port=3306, native_ok=True, auth_mode="socket",
                admin_user="", admin_secret="", address="", warnings="[]")  # nosec B106 - no login: the socket's
    _p9_patch(_dbr355, "host_state", lambda remote, may_probe=False: ("ready", hd, {}))
    _p9_patch(_dbr355, "_host_row", lambda remote_id: hd)
    _p9_patch(_core355, "run_privileged", server)
    _dbs355._UNSETTLED.clear()
    try:
        _s7_create(server, sid)
        _s7_password(server, sid)
        _s7_site(server, hd)
    finally:
        _dbs355._UNSETTLED.clear()
        _GD355.query.filter_by(game_server_id=sid).delete()
        _db355.session.commit()
        _p9_delete_server(sid)


def _add355(sid, slug):
    """Add database `slug`: (status, sentence, the password the panel stores for it or None)."""
    got = _call355("post", "/api/server/%d/databases" % sid, json={"name": slug})
    row = _GD355.query.filter_by(game_server_id=sid, name="gs%d_%s" % (sid, slug)).first()
    return got[0], _said355(got), row and _dec355(row.secret)


def _s7_create(server, sid):
    name = ("gs%d_" % sid) + "%s"
    settled = []
    for slug, how in (("one", "done"), ("two", "raise")):
        server.lose = {"db-create": [how]}
        status, _said, stored = _add355(sid, slug)
        settled.append((status, stored is not None and stored == server.accounts.get(name % slug)))
    eq("databases: a creation whose answer was lost is asked again, and kept when its account signs in",
       settled, [(200, True)] * 2)
    server.lose = {"db-create": ["not"]}
    eq("databases: ...and one that did not happen is not kept, nor called refused",
       _add355(sid, "three"), (502, _dbs355.S_CREATE_LOST.format(name=name % "three"), None))
    server.lose = {"db-create": ["done"], "db-sizes": ["not"]}
    first = _add355(sid, "four")
    server.lose = {}
    second = _add355(sid, "four")
    eq("databases: ...one that can't be settled is said as unknown, and adding it again takes it over with a password "
       "that works", (first, second[0], second[2] is not None and second[2] == server.accounts.get(name % "four")),
       ((502, _dbs355.S_CREATE_UNKNOWN.format(name=name % "four"), None), 200, True))
    server.accounts[name % "five"] = "another's"
    eq("databases: a database the panel did not make is still never taken over (control)",
       (_add355(sid, "five"), server.accounts[name % "five"]),
       ((502, _dbs355.S_EXISTS.format(name=name % "five"), None), "another's"))


def _s7_password(server, sid):
    row = _GD355.query.filter_by(game_server_id=sid, name="gs%d_two" % sid).first()
    check("databases: the database the password checks use was added", row is not None)
    got = []
    for lost in (["done"], ["raise"], ["not", "not"]):
        server.lose = {"db-password": list(lost)}
        said = _call355("post", "/api/server/%d/databases/%d/reset-password" % (sid, row.id))
        _db355.session.expire_all()
        got.append((said[0], _dec355(row.secret) == server.accounts[row.name], "doesn't know" in _said355(said),
                    "still works" in _said355(said)))
    eq("databases: a password change whose answer was lost is asked once more, and what stays unknown is said as that, "
       "never as 'the old one still works'", got, [(200, True, False, False)] * 2 + [(502, True, True, False)])


def _s7_site(server, hd):
    """A site's reset whose database part is never answered: the app and the database both go back to the old password."""
    app, old = [], "o" * 32
    row = _NS355(name="ws355_app", secret=_enc355(old))
    server.accounts[row.name], server.lose = old, {"db-password": ["done", "not"]}
    _p9_patch(_reset355, "_to_app", lambda site, p, was, new: (app.append(new), (True, ""))[1])
    ok, said = _reset355._with_app(_NS355(remote=_NS355(id=355)), row, hd, {"kind": "php", "app": "wordpress"})
    eq("databases: a website app's reset the server never answered puts the old password back in both places",
       (ok, app[-1:] == [old], server.accounts[row.name] == old, "put back" in str(said)), (False, True, True, True))


def _s7_dump(_host):
    sid = _p9_new_server(P9_HOST, "p355dl", "pmc", 25596, name="p355 dump")
    row = _GD355(remote_id=P9_HOST, game_server_id=sid, name="p355dump", secret=_enc355("x" * 32))
    _db355.session.add(row)
    _db355.session.commit()
    _p9_patch_sm("stat_path", lambda server, user, rel: {"type": "f", "size": 3, "name": "d", "rel": rel})
    _p9_patch_sm("stream_path", lambda server, user, rel, **k: iter([b"abc"]))
    try:
        r = _p9_client(P9_ADMIN).get("/api/server/%d/databases/%d/dump/download" % (sid, row.id))
        last = _p9_audit("db_dump_download")
        eq("dump download: the download of a dump that is already there is audited, with its name and size",
           (r.get_data(), last.success, last.detail), (b"abc", True, "downloaded the dump of database p355dump (3 bytes)"))
    finally:
        _db355.session.delete(row)
        _db355.session.commit()
        _p9_delete_server(sid)


# ── 8. a host's Tailscale address ───────────────────────────────────────────────────────────────
def _s8_tailnet(host):
    answers = {"raises": None, "silent": {"unreachable": True, "tailscale_ip": ""}, "none": {"tailscale_ip": ""}}

    def ask(how):
        def check_tailscale(_remote):
            if answers[how] is None:
                raise OSError("no route to host")
            return answers[how]
        _p9_patch(_hosts355, "remote_check_tailscale", check_tailscale)
        _net355._TS_IPS.clear()
        got = _call355("post", "/api/remote/%d/databases/endpoint" % host.id,
                       json={"kind": "managed", "db_remote_id": P9_HOST})
        return got[0], "did not answer" in _said355(got), "has no Tailscale address" in _said355(got), host.id in _net355._TS_IPS
    try:
        eq("databases on another host: a host that did not answer is said as that, and the silence is not kept; one that "
           "answered without an address still reads as having none (control)", [ask(h) for h in answers],
           [(502, True, False, False)] * 2 + [(409, False, True, True)])
    finally:
        _net355._TS_IPS.clear()


def _cleanup355():
    _db355.session.rollback()
    for model, rid in reversed(_ROWS355):
        row = _db355.session.get(model, rid)
        if row is not None:
            _db355.session.delete(row)
            _db355.session.commit()
    _shutil355.rmtree(_TREE355, ignore_errors=True)


def _ran355(step, host):
    """The traceback of a section that raised (the rest still run), or ""."""
    try:
        step(host)
        return ""
    except Exception:  # noqa: BLE001 - reported by name below
        _db355.session.rollback()
        return _tb355.format_exc()[-1500:]


_trips355 = len(_P9_TRIPPED)
with _p9.app_context():
    try:
        _super355()
        _hostrow355 = _host355()
        for _step355 in (_s1_zip, _s2_large, _s2_links, _s2_leftovers, _s2_lost, _s3_saves, _s4_held, _s5_names,
                         _s6_downloads, _s7_answers, _s7_dump, _s8_tailnet):
            _p9_arm(who="part355")
            _seams355()
            _why355 = _ran355(_step355, _hostrow355)
            check("part355: %s ran to the end" % _step355.__name__, not _why355, _why355)
            _p9_restore_all()
        eq("part355: nothing reached a host (part12's tripwire)", _P9_TRIPPED[_trips355:], [])
    finally:
        _p9_restore_all()
        _cleanup355()
