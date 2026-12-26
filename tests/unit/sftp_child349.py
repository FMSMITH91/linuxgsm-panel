"""A website's SFTP session against this machine's own sftp-server, in a plain Python. Not a test part.

tests/unit/part349.py runs this file as a child process (a plain one, for sftp_child336.py's reason):
`python sftp_child349.py <scratch folder>`. The scratch folder is made an account's home, with the website's
folder in it (site/html) and the units beside it (outside). Every request goes through the service's own
connect() and file layer. `swap` in the site's folder is a link to `outside`: what the service's check finds
there is a plain folder (a stand-in: it is the check the site's code has just won against), so what is left is
what sftp-server itself is held to. Prints {operation: result} for a website and for a game account.
"""
import json
import os
import sys
import types

from paramiko import SFTPAttributes

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, _ROOT)

from panel.services import sftp_backend as bk  # noqa: E402 - the repository root goes on the path first
from panel.services import sftp_files as sf  # noqa: E402
from panel.services import sftp_server as srv  # noqa: E402


class _Vfs:
    """The part of sftp_server.VirtualSftp that sftp_files uses; its check of where a path resolves finds nothing."""

    def __init__(self, target, backend):
        """A session on `target`'s folder."""
        self.target, self.backend, self.open_count, self.audits = target, backend, 0, []
        self.service = types.SimpleNamespace(files=types.SimpleNamespace(cap=1024 * 1024))

    @staticmethod
    def split(path):
        """The folder and the rest of `path`."""
        parts = path.strip("/").split("/", 1)
        return parts[0], parts[1] if len(parts) > 1 else ""

    @staticmethod
    def room(_path):
        """No disk limit to keep to."""
        return None

    def resolve(self, path, write=False, follow=True):
        """(target, backend, real, rel) for `path`."""
        del write, follow
        rel = self.split(path)[1]
        return self.target, self.backend, os.path.join(self.target.home, rel) if rel else self.target.home, rel

    def ask_folder(self, _folder, _write):
        """The panel's "yes": the same target."""
        return self.target

    def audit(self, target, action, detail, success=True):
        """One audit row."""
        self.audits.append((target.sid, action, detail, bool(success)))


def _put(files, vfs, rel, data):
    try:
        h = files.open(vfs, "/F/" + rel, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, None)
        ok = h.write(0, data) == sf.SFTP_OK
        return ok & (h.close() is None)
    except (sf.Refused, bk.BackendError):
        return False


def _get(files, vfs, rel):
    try:
        h = files.open(vfs, "/F/" + rel, os.O_RDONLY, None)
        data = h.read(0, 100)
        h.close()
        return data.decode() if isinstance(data, bytes) else None
    except (sf.Refused, bk.BackendError):
        return None


def _change(files, vfs, *args):
    try:
        return files.change(vfs, *args) in ("ok", sf.SFTP_OK)
    except (sf.Refused, bk.BackendError):
        return False


def _session(service, home, prefix):
    """What one session could do through `swap` and in its own folder."""
    os.makedirs(os.path.join(home, "own"))
    outside = os.path.join(os.path.dirname(home), "outside-" + os.path.basename(home))
    os.makedirs(outside)
    for name in ("unit", "moved", "kept"):
        with open(os.path.join(outside, name), "w", encoding="ascii") as fh:
            fh.write("the account's own")
        os.chmod(os.path.join(outside, name), 0o600)
    os.symlink(outside, os.path.join(home, "swap"))
    target = srv.Target({"sid": "w1" if prefix else 1, "name": "F", "user": srv._me(), "home": home,
                         "transport": "local", "prefix": prefix})
    try:
        backend = service.connect(target)
    except srv.Refused as r:
        return {"refused": r.text}
    files = sf.Files({"cap_mb": 1})
    vfs = _Vfs(target, backend)
    try:
        attrs = SFTPAttributes()
        attrs._flags, attrs.st_mode = SFTPAttributes.FLAG_PERMISSIONS, 0o640
        inside = {"put": _put(files, vfs, "own/a.php", b"mine"), "over": _put(files, vfs, "own/a.php", b"mine2"),
                  "get": _get(files, vfs, "own/a.php"), "mkdir": _change(files, vfs, "mkdir", "/F/own/d"),
                  "rename": _change(files, vfs, "rename", "/F/own/a.php", "/F/own/b.php"),
                  "chmod": _change(files, vfs, "chattr", "/F/own/b.php", None, attrs),
                  "mode": oct(os.stat(os.path.join(home, "own", "b.php")).st_mode & 0o777)
                  if os.path.exists(os.path.join(home, "own", "b.php")) else None,
                  "remove": _change(files, vfs, "remove", "/F/own/b.php"), "rmdir": _change(files, vfs, "rmdir", "/F/own/d")}
        through = {"put": _put(files, vfs, "swap/new", b"x"), "over": _put(files, vfs, "swap/unit", b"x"),
                   "get": _get(files, vfs, "swap/kept"), "mkdir": _change(files, vfs, "mkdir", "/F/swap/d"),
                   "rename": _change(files, vfs, "rename", "/F/swap/moved", "/F/own/moved"),
                   "chmod": _change(files, vfs, "chattr", "/F/swap/kept", None, attrs),
                   "remove": _change(files, vfs, "remove", "/F/swap/unit")}
    finally:
        backend.close()
    left = {}
    for name in sorted(os.listdir(outside)):
        full = os.path.join(outside, name)
        if os.path.isdir(full):
            left[name] = "folder"
        else:
            with open(full, encoding="ascii") as fh:
                left[name] = "%s %o" % (fh.read(), os.stat(full).st_mode & 0o777)
    return {"inside": inside, "through": through, "outside": left}


def main():
    """Run both sessions and print what they did."""
    scratch = os.path.realpath(sys.argv[1])
    service = srv.Service.__new__(srv.Service)       # connect() to a local host needs none of its state
    out = {}
    for kind, prefix in (("site", "site/html"), ("game", "")):
        home = os.path.join(scratch, kind)
        os.makedirs(home)
        out[kind] = _session(service, home, prefix)
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()
    os._exit(0)


if __name__ == "__main__":
    main()
