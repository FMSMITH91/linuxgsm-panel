"""Part 344 of the unit suite: the root helper's own boundary, and the host hardening steps.

1. The web proxy's binary is never run as root by the helper (status, the check of a new build, the check of a
   configuration), and its page cache build takes images from Caddy's official repository only, in the helper's
   table, the panel's and the catalog's check; every pin the catalog ships or a followed release gives passes.

HOW IT RUNS. tools/panel-helper is loaded by path (it runs nothing at import) with its folders under a scratch
tree and its subprocess a recording stand-in; the panel's side runs over stand-in hosts. Nothing reaches a host.
"""
import contextlib as _ctx344
import importlib.machinery as _mach344
import importlib.util as _ilu344
import io as _io344
import json as _json344
import os
import subprocess as _sp344
import tempfile as _tf344
from types import SimpleNamespace as _NS344

from unit.part01 import _root, check, eq
from panel.security import privileged as _priv344
from panel.security import privileged_websites as _pw344
from panel.services import upstream_sources as _src344
from panel.services import websites_catalog as _wc344


def _helper344():
    """A copy of the installed helper's module, this part's own: its folders and tools can be replaced freely."""
    path = os.path.join(_root, "tools", "panel-helper")
    spec = _ilu344.spec_from_loader("panel_helper_p344", _mach344.SourceFileLoader("panel_helper_p344", path))
    mod = _ilu344.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_H344 = _helper344()
_TREE344 = _tf344.mkdtemp(prefix="p344-")
_HEX344 = "c" * 64


@_ctx344.contextmanager
def _swap344(obj, **names):
    """`obj` with the attributes in `names` replaced, put back at the end."""
    saved = {n: getattr(obj, n) for n in names}
    try:
        for n, v in names.items():
            setattr(obj, n, v)
        yield obj
    finally:
        for n, v in saved.items():
            setattr(obj, n, v)


def _said344(fn):
    """(result or the exception's name, everything `fn` printed on either stream)."""
    out = _io344.StringIO()
    with _ctx344.redirect_stdout(out), _ctx344.redirect_stderr(out):
        try:
            rc = fn()
        except Exception as exc:   # noqa: BLE001 - a crash is this check's answer, named
            rc = type(exc).__name__
    return rc, out.getvalue()


def _refused344(call, verb, args):
    try:
        call(verb, args)
    except ValueError:
        return True
    return False


# ── 1. the web proxy's binary is never root's to run ─────────────────────────────────────────────
class _ProxySub344:
    """The helper's subprocess: records (program, first word, user) of every run; the proxy answers as Caddy does."""

    PIPE, STDOUT = _sp344.PIPE, _sp344.STDOUT
    TimeoutExpired, SubprocessError = _sp344.TimeoutExpired, _sp344.SubprocessError
    ANSWERS = {"version": b"v2.11.9 h1:abc\n", "list-modules": b"http.handlers.cache\n"}

    def __init__(self):
        self.runs = []

    def run(self, argv, **kw):
        self.runs.append((os.path.basename(argv[0]), argv[1], kw.get("user")))
        if argv[1] == "create":
            return _NS344(returncode=0, stdout=b"c0ffee\n", stderr=b"")
        if argv[1] == "cp":
            with open(argv[3], "wb") as fh:
                fh.write(b"built")
        return _NS344(returncode=0, stdout=self.ANSWERS.get(argv[1], b"inactive\n"), stderr=b"")

    def proxy(self):
        return [(word, user) for name, word, user in self.runs if name.startswith("caddy")]


def _plain_write344(path, data, *_a, **_k):
    with open(path, "wb") as fh:
        fh.write(data)


def _with_proxy344(verb, args, user=True):
    """`verb` run over a stand-in installed proxy: ((rc, printed), the _ProxySub344)."""
    sub, binary = _ProxySub344(), os.path.join(_TREE344, "caddy")
    _plain_write344(binary, b"plain")

    def getpwnam(name):
        if not user:
            raise KeyError(name)
        return _NS344(pw_uid=1500, pw_gid=1500, pw_dir="/")
    with _swap344(_H344, subprocess=sub, resolve=lambda name: "/usr/bin/" + name, WEB_PROXY_BIN=binary,
                  WEB_PROXY_STATE=_TREE344, WEB_PROXY_CONF=os.path.join(_TREE344, "Caddyfile"),
                  pwd=_NS344(getpwnam=getpwnam), _web_write=_plain_write344):
        return _said344(lambda: verb(args)), sub


def _s344_never_root():
    c = _wc344.pins("caddy_cache")
    (rc, said), sub = _with_proxy344(lambda a: _H344.do_website_proxy_status(a, ""), [])
    eq("website-proxy-status: the installed proxy binary is asked for its version and its modules as the proxy's own "
       "user (it was run as root, whatever it was built from), and the answers are as before",
       (rc, sub.proxy(), "version=v2.11.9\n" in said, "cache=yes\n" in said),
       (0, [("version", 1500), ("list-modules", 1500)], True, True))
    (rc, _said), sub = _with_proxy344(lambda a: _H344.do_website_proxy_install_cache(a, ""),
                                      [c["caddy"], c["builder"], c["base"], c["version"]])
    eq("website-proxy-install-cache: the new binary is run as the proxy's user only", (rc, sub.proxy()),
       (0, [("list-modules", 1500)]))
    (rc, _said), sub = _with_proxy344(lambda a: _H344._web_validated(a, _H344.pwd.getpwnam("x")), "example.org {}\n")
    eq("website-proxy-apply's check of a configuration runs the binary as the proxy's user only (control)",
       (rc, sub.proxy()), (True, [("validate", 1500)]))
    (rc, said), sub = _with_proxy344(lambda a: _H344.do_website_proxy_status(a, ""), [], user=False)
    eq("website-proxy-status: with the proxy's user gone the binary is not run at all and the state is still answered",
       (rc, sub.proxy(), "installed=yes\nversion=\n" in said or "version=\n" in said, "active=inactive" in said),
       (0, [], True, True))


def _s344_build_images():
    c, ver = _wc344.pins("caddy_cache"), "2.11.9"
    elsewhere = ["registry.example/library/caddy@sha256:" + _HEX344, "docker.io/someone/caddy@sha256:" + _HEX344,
                 "docker.io/library/caddy/x@sha256:" + _HEX344, "docker.io/library/caddy:2@sha256:" + _HEX344,
                 "docker.io/library/caddy@sha256:" + _HEX344 + "\n"]
    good = "docker.io/library/caddy@sha256:" + _HEX344

    def let_in(call):
        return [i for i in elsewhere for args in ([ver, i, good, "v0.17.0"], [ver, good, i, "v0.17.0"])
                if not _refused344(call, "website-proxy-install-cache", args)]
    eq("website-proxy-install-cache (the helper's table): a builder or base image from any other registry, account or "
       "repository than Caddy's official one is refused (any image with a digest was built from, as root)",
       let_in(_H344.validate), [])
    eq("website-proxy-install-cache (the panel's table): the same images are refused", let_in(_priv344.check_args), [])
    args = [c["caddy"], c["builder"], c["base"], c["version"]]
    eq("website-proxy-install-cache: the catalog's own pins pass both tables (control)",
       [_refused344(call, "website-proxy-install-cache", args) for call in (_H344.validate, _priv344.check_args)],
       [False, False])


def _s344_catalog_images():
    with open(os.path.join(_root, "panel", "addon_images", "catalog.json"), encoding="utf-8") as fh:
        floor = _json344.load(fh)
    bad = _json344.loads(_json344.dumps(floor["sites"]))
    bad["caddy_cache"]["builder"] = "docker.io/someone/caddy@sha256:" + _HEX344
    problems = [p for p in _wc344.sites_problems(bad) if p.startswith("caddy_cache")]
    eq("the catalog's check: a page cache builder outside Caddy's official repository is refused there, and the "
       "shipped catalog passes; the two sides hold one pattern",
       (len(problems), _wc344.sites_problems(floor["sites"]), _wc344.CACHE_IMAGE_RE == _pw344.CADDY_IMAGE_RE),
       (1, [], True))
    # A followed release changes a pin's digest only: what it resolves to passes the helper as the shipped pin does.
    path, tag = "sites/caddy_cache/builder", floor["upstream"]["images"]["sites/caddy_cache/builder"]
    moved = "sha256:" + "d" * 64
    with _swap344(_src344, image_digest=lambda _get, image, _tag, _tokens=None: "%s@%s" % (image, moved)):
        sets, failed = _src344.resolve({"sites": floor["sites"], "addons": floor["addons"]},
                                       {"images": {path: tag}, "releases": {}}, None, min_age_days=0, seen={})
    got = [v for p, v in sets if tuple(p) == tuple(path.split("/"))]
    eq("an upstream-resolved builder image stays in Caddy's official repository and passes the helper",
       (failed, got, [_refused344(_H344.validate, "website-proxy-install-cache", ["2.11.9", v, v, "v0.17.0"]) for v in got]),
       ([], ["docker.io/library/caddy@" + moved], [False]))


_STEPS344 = [_s344_never_root, _s344_build_images, _s344_catalog_images]
for _step344 in _STEPS344:
    try:
        _step344()
    except Exception as _exc344:   # noqa: BLE001 - one step's crash is its own FAIL, not the part's
        check("part344: %s ran (%s: %s)" % (_step344.__name__, type(_exc344).__name__, _exc344), False)
