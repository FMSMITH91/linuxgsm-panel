"""The SFTP file layer against this machine's own sftp-server, in a plain Python. Not a test part.

tests/unit/part336.py runs this file as a child process: `python sftp_child336.py <case> <scratch folder>`. It
prints one JSON object (the case's results) and ends. A child, not the suite's own process, because the unit suite
runs under eventlet's monkey patching, where a pipe write that blocks stops every green thread: a stall this file
is there to find would hang the whole suite instead of failing one check, and a plain process with real threads is
how the SFTP service itself runs (panel/services/sftp_server.py never imports eventlet's patching).

Cases:
  pipes      Backend.send against sftp-server's 64 KiB pipes: one session uploading one file while it reads
             another, with a window of writes and read-ahead in flight at once. -> {"done", "seconds"}
  handshake  bk.from_process for a child that starts and never answers the version, with HANDSHAKE_TIMEOUT 1 s;
             and a real sftp-server left idle past that timeout, then asked. -> {"error", "seconds", "idle_ok"}
  files      sftp_files.Files over a stand-in session whose backend is a real sftp-server: O_EXCL and O_CREAT,
             a long multibyte name, and a website's document root against a game home. -> {name: result}
"""
import json
import os
import sys
import threading
import time
import types

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, _ROOT)

from panel.services import sftp_backend as bk  # noqa: E402 - the repository root goes on the path first
from panel.services import sftp_files as sf  # noqa: E402

MIB = 1024 * 1024


def _server():
    path = bk.local_sftp_server()
    return bk.from_process([path, *bk.SFTP_SERVER_ARGS], "p336")


def _upload(backend, path, total, errors):
    try:
        h = backend.open(path, bk.P_WRITE | bk.P_CREAT | bk.P_TRUNC)
        w = bk.Writer(backend, h)
        chunk = b"w" * 32768
        for off in range(0, total, len(chunk)):
            w.write(off, chunk)
        w.flush()
        backend.close_handle(h)
    except Exception as exc:  # noqa: BLE001 - the error is the result
        errors.append("upload: %s" % type(exc).__name__)


def _download(backend, path, total, errors):
    try:
        h = backend.open(path, bk.P_READ)
        r = bk.Reader(backend, h)
        off = 0
        while off < total:
            data = r.read(off, bk.READ_AHEAD_MAX_CHUNK)
            if not data:
                break
            off += len(data)
        r.drop()
        backend.close_handle(h)
    except Exception as exc:  # noqa: BLE001 - the error is the result
        errors.append("download: %s" % type(exc).__name__)


def case_pipes(scratch):
    """Upload and download at once on one backend; whether both ended within 20 s."""
    total = 32 * MIB
    src = os.path.join(scratch, "big.bin")
    with open(src, "wb") as fh:
        fh.write(b"r" * total)
    backend = _server()
    errors = []
    start = time.monotonic()
    threads = [threading.Thread(target=_upload, args=(backend, os.path.join(scratch, "up.bin"), total, errors),
                                daemon=True),
               threading.Thread(target=_download, args=(backend, src, total, errors), daemon=True)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(max(0.1, start + 20 - time.monotonic()))
    done = not any(t.is_alive() for t in threads)
    return {"done": done, "errors": errors, "seconds": round(time.monotonic() - start, 1),
            "size": os.path.getsize(os.path.join(scratch, "up.bin")) if done else None}


def case_handshake(_scratch):
    """A child that never answers the version, then an idle real sftp-server past the handshake timeout."""
    bk.HANDSHAKE_TIMEOUT = 1
    start = time.monotonic()
    try:
        bk.from_process([sys.executable, "-c", "import time; time.sleep(40)"], "p336-silent")
        error = None
    except Exception as exc:  # noqa: BLE001 - the error is the result
        error = type(exc).__name__
    seconds = round(time.monotonic() - start, 1)
    backend = _server()
    time.sleep(2.5)
    try:
        idle_ok = backend.realpath("/") == "/"
    except Exception as exc:  # noqa: BLE001 - the error is the result
        idle_ok = type(exc).__name__
    backend.close()
    return {"error": error, "seconds": seconds, "idle_ok": idle_ok}


class _Vfs:
    """The part of sftp_server.VirtualSftp that sftp_files uses: "/F/<rel>" is `<home>/<rel>` of `target`."""

    def __init__(self, target, backend):
        """A session on `target`'s folder, its files reached through `backend`."""
        self.target, self.backend = target, backend
        self.open_count = 0
        self.audits = []
        self.service = types.SimpleNamespace(files=types.SimpleNamespace(cap=64 * MIB))

    @staticmethod
    def split(path):
        """The folder and the rest of `path`."""
        parts = path.strip("/").split("/", 1)
        return parts[0], parts[1] if len(parts) > 1 else ""

    def resolve(self, path, write=False, follow=True):
        """(target, backend, real, rel) for `path`."""
        rel = self.split(path)[1]
        return self.target, self.backend, os.path.join(self.target.home, rel) if rel else self.target.home, rel

    def ask_folder(self, _folder, _write):
        """The panel's "yes": the same target."""
        return self.target

    @staticmethod
    def room(_path):
        """What a website's disk limit leaves: not known."""

    def audit(self, target, action, detail, success=True):
        """One audit row."""
        self.audits.append((action, detail, bool(success)))


def _target(sid, home, prefix=""):
    me = os.environ.get("USER") or "p336"
    return types.SimpleNamespace(sid=sid, name="p336", user=me, selfname="p336server", home=home, prefix=prefix,
                                 transport="local", remote_id=None, key=(sid, home))


def _put(files, vfs, rel, flags, data):
    """Open `rel` with os `flags`, write `data`, close: "ok", or the refusal's text."""
    try:
        h = files.open(vfs, "/F/" + rel, flags, None)
    except sf.Refused as r:
        return "refused: %s" % r.text
    except bk.BackendError as exc:
        return "backend: %s" % exc
    return _finish(h, data)


def _finish(h, data):
    got = h.write(0, data)
    if got != sf.SFTP_OK:
        h.close()
        return "write: %r" % (got,)
    closed = h.close()
    return "ok" if closed is None else "close: %s" % closed[1]


def _read(path):
    try:
        with open(path, "rb") as fh:
            return fh.read().decode()
    except OSError:
        return None


def _excl_cases(files, vfs, home, out):
    wo, creat, excl, trunc = os.O_WRONLY, os.O_CREAT, os.O_EXCL, os.O_TRUNC
    with open(os.path.join(home, "taken.txt"), "w", encoding="ascii") as fh:
        fh.write("old")
    out["excl on an existing name"] = (_put(files, vfs, "taken.txt", wo | creat | excl, b"new"),
                                       _read(os.path.join(home, "taken.txt")))
    out["excl and trunc on an existing name"] = (_put(files, vfs, "taken.txt", wo | creat | excl | trunc, b"new"),
                                                 _read(os.path.join(home, "taken.txt")))
    out["no creat on a missing name"] = (_put(files, vfs, "missing.txt", wo, b"x"),
                                         os.path.exists(os.path.join(home, "missing.txt")))
    first = files.open(vfs, "/F/lock", wo | creat | excl, None)
    try:
        second = files.open(vfs, "/F/lock", wo | creat | excl, None)
    except sf.Refused as r:
        second = r.text
    if isinstance(second, str):
        out["two exclusive creates"] = (_finish(first, b"first"), second, _read(os.path.join(home, "lock")))
    else:
        out["two exclusive creates"] = (_finish(first, b"first"), _finish(second, b"second"),
                                        _read(os.path.join(home, "lock")))
    out["control: trunc replaces an existing file"] = (_put(files, vfs, "taken.txt", wo | creat | trunc, b"new"),
                                                       _read(os.path.join(home, "taken.txt")))
    out["control: creat makes a new file"] = (_put(files, vfs, "fresh.txt", wo | creat, b"fresh"),
                                              _read(os.path.join(home, "fresh.txt")))


def _site_cases(files, scratch, backend, out):
    """The same names in a website's document root and in a game home."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    for kind, sid, prefix in (("site", "w336", "site/html"), ("game", 336, "")):
        home = os.path.join(scratch, kind, prefix) if prefix else os.path.join(scratch, kind)
        os.makedirs(os.path.join(home, "old"), exist_ok=True)
        vfs = _Vfs(_target(sid, home, prefix), backend)
        got = {
            "mkdir lgsm": files.change(vfs, "mkdir", "/F/lgsm"),
            "write log": _put(files, vfs, "log", flags, b"x"),
            "write .bashrc": _put(files, vfs, ".bashrc", flags, b"x"),
            "rename old to serverfiles": files.change(vfs, "rename", "/F/old", "/F/serverfiles"),
            "a control character": files.change(vfs, "mkdir", "/F/bad\x07name"),
        }
        out[kind] = {k: "ok" if v in ("ok", sf.SFTP_OK) else "refused" for k, v in got.items()}


def case_files(scratch):
    """O_EXCL and O_CREAT, a long multibyte name, a website's document root."""
    backend = _server()
    files = sf.Files({"cap_mb": 64})
    home = os.path.join(scratch, "home")
    os.makedirs(home)
    vfs = _Vfs(_target(336, home), backend)
    out = {}
    try:
        _excl_cases(files, vfs, home, out)
        name = "語" * 85        # 255 bytes in UTF-8, the longest name the panel's rules allow
        out["a 255-byte multibyte name"] = (_put(files, vfs, name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, b"long"),
                                            _read(os.path.join(home, name)))
        _site_cases(files, scratch, backend, out)
    finally:
        backend.close()
    return out


def main():
    """Run the case named on the command line and print its results."""
    case, scratch = sys.argv[1], sys.argv[2]
    result = {"pipes": case_pipes, "handshake": case_handshake, "files": case_files}[case](scratch)
    sys.stdout.write(json.dumps(result) + "\n")
    sys.stdout.flush()
    os._exit(0)     # threads a stall left blocked in a pipe write must not hold the exit


if __name__ == "__main__":
    main()
