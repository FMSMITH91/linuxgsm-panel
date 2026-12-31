"""Part 11 of the unit suite: host management, Tailscale and the remote-VPS routes.

Imported for its side effects.

Coverage-driven, but every check asserts what the code DID — the verb it sent, the value it
returned, the thing it refused — never only that it ran. The failure paths get the attention: a
read that did not happen must not come back reading as an empty or healthy host.

NOTHING HERE LEAVES THE PROCESS. Each section replaces the transport at its definition site
(panel.ops.ssh_manager._core — see that package's docstring for why the package itself is the wrong
place) and puts it back in a `finally`. A tripwire on the real exec primitives, armed for the whole
part and checked at the end, catches any path that slipped past a stub: a unit check that reached
paramiko, the ssh CLI or a local subprocess would be running against whatever machine the suite is
on. Transports differ in how they fail — paramiko RAISES, tailscale/local return ("", err, -1) — so
the failure branches below are driven both ways where the code treats them differently.
"""
from unit.part01 import (NS, SO, _r21d_urlopen_of, _sm_core, _sm_files, _sm_firewall, _sm_hosts, check, eq, os, re, sys, ufw_stored_answer)  # noqa: F401,E402

import json as _p8_json  # noqa: E402
import subprocess as _p8_subprocess  # noqa: E402
import time as _p8_time  # noqa: E402
from datetime import datetime as _p8_datetime, timedelta as _p8_timedelta  # noqa: E402
import shlex as _p8_shlex  # noqa: E402

from panel.ops import tailscale_integration as _tsi  # noqa: E402
from panel.security import privileged as _p8_priv  # noqa: E402

# ── the tripwire: the real exec primitives must not run during this part ────────────────────────
_p8_trips = []
_p8_real = {n: getattr(_sm_core, n) for n in
            ("get_connection", "_run_via_ssh_cli", "_run_local", "_exec_local_shell", "_exec_local_argv")}


def _p8_tripwire(name):
    def _t(*a, **k):
        _p8_trips.append(name)
        raise ConnectionError("unit tripwire: %s reached a real transport" % name)
    return _t


for _n in _p8_real:
    setattr(_sm_core, _n, _p8_tripwire(_n))

# ...and the exec paths that do not go through those four: ssh_test_connection builds its own
# paramiko.SSHClient, files.stream_path and the cron reader start `ssh` with their own Popen, and
# tailscale_integration runs `tailscale`/`ping` with subprocess.run. Installed BEFORE the sections
# below save their originals, so a section's restore puts the tripwire back, not the real module.
from unit.part10 import _Over as _p8_Over  # noqa: E402
from panel.ops import terminal_session as _p8_term  # noqa: E402
from panel.ops.ssh_manager import cron as _p8_cron  # noqa: E402
# The same set as part12's _p9_arm, which runs after this part and so cannot be imported here
# (review 1012d: system_ops' runners, its own subprocess and the terminal's stayed live, and
# _exec_local_shell, under "no check reached a real transport").
_p8_mods = {(_sm_hosts, "paramiko"): _sm_hosts.paramiko, (_sm_files, "subprocess"): _sm_files.subprocess,
            (_p8_cron, "subprocess"): _p8_cron.subprocess, (_tsi, "subprocess"): _tsi.subprocess,
            (SO, "subprocess"): SO.subprocess, (_p8_term, "subprocess"): _p8_term.subprocess}
_p8_so_real = {n: getattr(SO, n) for n in ("_run", "_run_verb", "_git")}
for _n in _p8_so_real:
    setattr(SO, _n, _p8_tripwire("system_ops." + _n))
_sm_hosts.paramiko = _p8_Over(_sm_hosts.paramiko, SSHClient=_p8_tripwire("hosts.paramiko.SSHClient"))
for (_p8_m, _p8_a), _p8_real_mod in list(_p8_mods.items())[1:]:
    setattr(_p8_m, _p8_a, _p8_Over(_p8_real_mod,
                                   Popen=_p8_tripwire("%s.subprocess.Popen" % _p8_m.__name__),
                                   run=_p8_tripwire("%s.subprocess.run" % _p8_m.__name__)))


# ════════════════════════════════════════════════════════════════════════════════════════════════
# tailscale_integration — the panel host's own Tailscale
# ════════════════════════════════════════════════════════════════════════════════════════════════
_ts_saved = {k: getattr(_tsi, k) for k in (
    "subprocess", "socket", "_run_ts", "_run_ts_json", "_get_tailscale_info", "get_tailscale_info",
    "release_operator", "allow_tailscale_ufw", "_current_os_user")}
_ts_so_saved = {"_run_verb": _tsi._so._run_verb, "ufw_allow_tailscale": SO.ufw_allow_tailscale}
_ts_cache_saved = dict(_tsi._cache)
_ts_real_run_ts = _tsi._run_ts


class _TsProc:
    def __init__(self, out="", err="", rc=0):
        self.stdout, self.stderr, self.returncode = out, err, rc


def _ts_fake_subprocess(behaviour, calls):
    """A stand-in for the `subprocess` module as tailscale_integration sees it."""
    def _run(argv, **kw):
        calls.append(list(argv))
        r = behaviour(argv)
        if isinstance(r, BaseException):
            raise r
        return r
    return NS(run=_run, TimeoutExpired=_p8_subprocess.TimeoutExpired)


try:
    # ── _run_ts: every failure is (…, -1), and an exception's TEXT never reaches the caller ─────
    _ts_calls = []
    _tsi.subprocess = _ts_fake_subprocess(lambda a: _TsProc(" 1.80.2\n  tailscale commit\n", " w ", 0),
                                          _ts_calls)
    eq("tailscale _run_ts: stdout/stderr come back stripped with the exit code",
       _ts_real_run_ts(["version"]), ("1.80.2\n  tailscale commit", "w", 0))
    eq("tailscale _run_ts: the argv is the literal binary plus the arguments, nothing else",
       _ts_calls[-1], ["tailscale", "version"])
    _tsi.subprocess = _ts_fake_subprocess(lambda a: FileNotFoundError("tailscale"), [])
    eq("tailscale _run_ts: a missing binary is ('', 'tailscale binary not found', -1)",
       _ts_real_run_ts(["status"]), ("", "tailscale binary not found", -1))
    # Both classes: under eventlet the panel's run() raises the ORIGINAL module's TimeoutExpired,
    # which only the second entry of system_ops._SOPS_TIMEOUTS catches.
    for _ts_tl, _ts_te in (("green", _p8_subprocess.TimeoutExpired),
                           ("original module's", __import__(
                               "eventlet.patcher", fromlist=["original"]).original(
                                   "subprocess").TimeoutExpired)):
        _tsi.subprocess = _ts_fake_subprocess(lambda a, _te=_ts_te: _te(a, 5), [])
        eq("tailscale _run_ts: a hung CLI is ('', 'tailscale command timed out', -1), not a raise "
           "(the %s TimeoutExpired)" % _ts_tl,
           _ts_real_run_ts(["status"]), ("", "tailscale command timed out", -1))
    _tsi.subprocess = _ts_fake_subprocess(
        lambda a: PermissionError("/root/.secret-socket-path denied"), [])
    _ts_generic = _ts_real_run_ts(["status"])
    check("tailscale _run_ts: any other error is a GENERIC message — the exception text (a "
          "stack-trace-exposure sink via /api/tailscale) is not in it",
          _ts_generic == ("", "tailscale command failed", -1) and "secret" not in repr(_ts_generic),
          repr(_ts_generic))

    # ── _run_ts_json: only a zero exit with parseable output is a reading ───────────────────────
    _ts_json_calls = []

    def _ts_json_run(resp):
        def _r(args, timeout=5):
            _ts_json_calls.append(list(args))
            return resp
        return _r
    _tsi._run_ts = _ts_json_run(('{"BackendState": "Running"}', "", 0))
    eq("tailscale _run_ts_json: a zero exit with JSON parses", _tsi._run_ts_json(["status"]),
       {"BackendState": "Running"})
    eq("tailscale _run_ts_json: ...and --json is appended to the caller's arguments",
       _ts_json_calls[-1], ["status", "--json"])
    _tsi._run_ts = _ts_json_run(('{"BackendState": "Running"}', "", 1))
    check("tailscale _run_ts_json: a NON-zero exit is None even when stdout looks like JSON",
          _tsi._run_ts_json(["status"]) is None)
    _tsi._run_ts = _ts_json_run(("", "", 0))
    check("tailscale _run_ts_json: an empty answer is None", _tsi._run_ts_json(["status"]) is None)
    _tsi._run_ts = _ts_json_run(("{not json", "", 0))
    check("tailscale _run_ts_json: unparseable output is None, not a raise",
          _tsi._run_ts_json(["status"]) is None)

    # ── _read_route_all: a pref that is not a bool is not an answer ─────────────────────────────
    _tsi._run_ts = _ts_json_run(('{"RouteAll": "yes"}', "", 0))
    check("tailscale accept-routes: a non-boolean RouteAll is unknown (None), not truthy",
          _tsi._read_route_all() is None)
    _tsi._run_ts = _ts_json_run(('["RouteAll"]', "", 0))
    check("tailscale accept-routes: prefs that are not an object are unknown, not a raise",
          _tsi._read_route_all() is None)
    _tsi._run_ts = _ts_json_run(("{broken", "", 0))
    check("tailscale accept-routes: unparseable prefs are unknown", _tsi._read_route_all() is None)

    # ── _current_os_user: pwd first, getpass when pwd cannot answer ────────────────────────────
    import pwd as _ts_pwd  # noqa: E402
    eq("tailscale: the panel's OS user is the one this process runs as",
       _tsi._current_os_user(), _ts_pwd.getpwuid(os.getuid()).pw_name)
    _ts_real_pwd = sys.modules["pwd"]
    import getpass as _ts_getpass  # noqa: E402
    _ts_real_getuser = _ts_getpass.getuser
    try:
        sys.modules["pwd"] = NS(getpwuid=lambda uid: (_ for _ in ()).throw(KeyError(uid)))
        _ts_getpass.getuser = lambda: "from-getpass"
        eq("tailscale: ...and getpass's answer when the passwd entry cannot be read",
           _tsi._current_os_user(), "from-getpass")
    finally:
        sys.modules["pwd"] = _ts_real_pwd
        _ts_getpass.getuser = _ts_real_getuser

    # ── the verb recorder (release_operator's own checks are part91's) ──────────────────────────
    _ts_verbs = []

    def _ts_verb_rec(resp=("", "", 0)):
        def _v(verb, args=(), timeout=30, merge_stderr=True):
            _ts_verbs.append((verb, list(args)))
            if isinstance(resp, BaseException):
                raise resp
            return resp(verb, args) if callable(resp) else resp
        return _v
    _tsi._so._run_verb = _ts_verb_rec()

    # ── allow_tailscale_ufw: best-effort, and an exception becomes (False, text) ───────────────
    SO.ufw_allow_tailscale = lambda *a, **k: (True, "tailscale0 allowed")
    eq("tailscale ufw: the panel host's ufw_allow_tailscale answer is passed through",
       _tsi.allow_tailscale_ufw(), (True, "tailscale0 allowed"))
    SO.ufw_allow_tailscale = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("ufw exploded"))
    eq("tailscale ufw: ...and a raise is reported as a failure, not propagated",
       _tsi.allow_tailscale_ufw(), (False, "ufw exploded"))
    SO.ufw_allow_tailscale = _ts_so_saved["ufw_allow_tailscale"]

    # ── _get_tailscale_info ────────────────────────────────────────────────────────────────────
    def _ts_cli(table, calls=None):
        """_run_ts answering by argv prefix; unknown commands exit 1."""
        def _r(args, timeout=5):
            if calls is not None:
                calls.append(list(args))
            for prefix, resp in table:
                if args[:len(prefix)] == prefix:
                    return resp
            return ("", "unknown", 1)
        return _r

    _ts_c = []
    _tsi._run_ts = _ts_cli([], _ts_c)
    _ts_ni = _tsi._get_tailscale_info()
    check("tailscale info: no binary -> installed False, and nothing beyond the version probe runs",
          _ts_ni.installed is False and all(c[0] in ("version", "--version") for c in _ts_c),
          "calls=%r" % _ts_c)

    _ts_status = {
        "BackendState": "Running", "TailscaleIPs": ["100.64.0.7", "fd7a:115c:a1e0::7"],
        "Self": {"HostName": "panelbox", "DNSName": "panelbox.tail1234.ts.net."},
        "Peer": {
            "nodekey:a": {"HostName": "gamebox", "DNSName": "gamebox.tail1234.ts.net.",
                          "TailscaleIPs": ["100.64.0.9"], "OS": "linux", "Online": True,
                          "LastSeen": "2026-09-26T10:00:00Z", "Relay": "fra"},
            "nodekey:b": {"HostName": "phone", "DNSName": "", "TailscaleIPs": ["100.64.0.10"],
                          "OS": "iOS", "Online": False},
            "nodekey:c": {"HostName": "livebox", "DNSName": "livebox.tail1234.ts.net.",
                          "TailscaleIPs": ["100.64.0.11"], "OS": "linux", "Online": True,
                          "LastSeen": "0001-01-01T00:00:00Z"},
        }}
    _tsi._run_ts = _ts_cli([(["version"], ("1.80.2\ncommit", "", 0)),
                            (["status", "--json"], (_p8_json.dumps(_ts_status), "", 0)),
                            (["debug", "prefs"], ('{"RouteAll": false}', "", 0)),
                            (["serve", "status"], ("No serve config", "", 0))])
    _tsi._run_ts_json = _ts_saved["_run_ts_json"]
    _ts_ri = _tsi._get_tailscale_info()
    eq("tailscale info: version is the first line of `tailscale version`", _ts_ri.version, "1.80.2")
    check("tailscale info: a Running node reads as running with its MagicDNS name (trailing dot "
          "stripped) and both addresses",
          _ts_ri.running and _ts_ri.dns_name == "panelbox.tail1234.ts.net"
          and _ts_ri.hostname == "panelbox" and _ts_ri.magic_dns_enabled
          and _ts_ri.tailscale_ips == ["100.64.0.7", "fd7a:115c:a1e0::7"], repr(_ts_ri))
    _ts_peers = {p["hostname"]: p for p in _ts_ri.peers}
    check("tailscale info: a connected peer's Go zero-time LastSeen is no time (it showed as "
          "'12/31/1' beside Online); a real LastSeen is kept",
          _ts_peers.get("livebox", {}).get("last_seen") == ""
          and _ts_peers.get("gamebox", {}).get("last_seen") == "2026-09-26T10:00:00Z",
          repr({k: v.get("last_seen") for k, v in _ts_peers.items()}))
    check("tailscale info: peers carry Tailscale's own Online flag and a dot-stripped DNS name",
          _ts_peers.get("gamebox", {}).get("online") is True
          and _ts_peers["gamebox"]["dns_name"] == "gamebox.tail1234.ts.net"
          and _ts_peers["gamebox"]["relay"] == "fra"
          and _ts_peers.get("phone", {}).get("online") is False
          and _ts_peers["phone"]["dns_name"] == "", repr(_ts_ri.peers))
    check("tailscale info: 'No serve config' at rc 0 is read as nothing published, not unreadable",
          _ts_ri.serve_unreadable is False and _ts_ri.serve_config.get("services") == []
          and _ts_ri.funnel_enabled is False, repr(_ts_ri.serve_config))

    # The plain-text fallback, when status --json does not answer.
    _ts_gai = []
    _tsi.socket = NS(AF_INET=2, getaddrinfo=lambda h, p, fam: (_ts_gai.append(h), [])[1])
    _tsi._run_ts = _ts_cli([(["version"], ("1.40.0", "", 0)),
                            (["status"], ("100.64.0.3   oldbox.tail1234.ts.net   me@   linux   -",
                                          "", 0))])
    _ts_fb = _tsi._get_tailscale_info()
    check("tailscale info: without --json, a status listing with this node's 100.x line reads as "
          "Running and takes the host name from it",
          _ts_fb.running and _ts_fb.backend_state == "Running" and _ts_fb.hostname == "oldbox",
          repr(_ts_fb))
    check("tailscale info: ...and with no DNS name, MagicDNS is detected by resolving the node's name under "
          "the tailnet's own suffix (it asked <host>.tailscale.net, a name no tailnet uses)",
          _ts_fb.magic_dns_enabled is True and _ts_gai == ["oldbox.tail1234.ts.net"],
          "magic=%r lookups=%r" % (_ts_fb.magic_dns_enabled, _ts_gai))
    _tsi.socket = NS(AF_INET=2, getaddrinfo=lambda *a: (_ for _ in ()).throw(OSError("nxdomain")))
    check("tailscale info: ...a name that does not resolve leaves MagicDNS off",
          _tsi._get_tailscale_info().magic_dns_enabled is False)
    _tsi.socket = _ts_saved["socket"]
    _tsi._run_ts = _ts_cli([(["version"], ("1.40.0", "", 0)),
                            (["status"], ("Tailscale is stopped.", "", 1))])
    _ts_st = _tsi._get_tailscale_info()
    check("tailscale info: a stopped daemon reads as Stopped, not Running",
          _ts_st.installed and not _ts_st.running and _ts_st.backend_state == "Stopped",
          repr(_ts_st))
    # rc 0 is not enough on its own: a CLI that exits 0 while SAYING it is stopped is stopped.
    # The check above cannot see that rule — its rc of 1 already answers "not running".
    _tsi._run_ts = _ts_cli([(["version"], ("1.40.0", "", 0)),
                            (["status"], ("Tailscale is stopped.", "", 0))])
    _ts_st0 = _tsi._get_tailscale_info()
    check("tailscale info: ...and so does one whose status exits 0 but says it is stopped",
          _ts_st0.installed and not _ts_st0.running and _ts_st0.backend_state == "Stopped",
          repr(_ts_st0))
    # `--version` alone (an old CLI without the `version` subcommand) still counts as installed.
    _tsi._run_ts = _ts_cli([(["--version"], ("1.20.0", "", 0))])
    check("tailscale info: an old CLI that only answers --version is still installed",
          _tsi._get_tailscale_info().installed is True)

    # ── get_tailscale_info: cached for its TTL; force_refresh re-reads ─────────────────────────
    _ts_n = {"n": 0}

    def _ts_count_info():
        _ts_n["n"] += 1
        return _tsi.TailscaleInfo(installed=True, version=str(_ts_n["n"]))
    _tsi._get_tailscale_info = _ts_count_info
    _tsi._cache.update(info=None, ts=0)
    _ts_a, _ts_b = _tsi.get_tailscale_info(), _tsi.get_tailscale_info()
    check("tailscale info cache: two reads inside the TTL cost one CLI pass",
          _ts_n["n"] == 1 and _ts_a is _ts_b, "computed %d times" % _ts_n["n"])
    _ts_c2 = _tsi.get_tailscale_info(force_refresh=True)
    check("tailscale info cache: force_refresh reads again", _ts_n["n"] == 2 and _ts_c2.version == "2",
          "computed %d times" % _ts_n["n"])
    _tsi._cache["ts"] = _p8_time.time() - 3600
    _tsi.get_tailscale_info()
    eq("tailscale info cache: an expired entry is re-read", _ts_n["n"], 3)
    _tsi._get_tailscale_info = _ts_saved["_get_tailscale_info"]

    # ── get_magic_url / get_tailscale_ip ───────────────────────────────────────────────────────
    _ts_info = {"v": None}
    _tsi.get_tailscale_info = lambda force_refresh=False: _ts_info["v"]
    _ts_info["v"] = _tsi.TailscaleInfo(dns_name="panelbox.tail1234.ts.net",
                                       tailscale_ips=["fd7a:115c:a1e0::7", "100.64.0.7"])
    eq("tailscale magic URL: the MagicDNS name, no port for the default", _tsi.get_magic_url(),
       "https://panelbox.tail1234.ts.net")
    eq("tailscale magic URL: a non-default port is appended", _tsi.get_magic_url(8443),
       "https://panelbox.tail1234.ts.net:8443")
    eq("tailscale magic URL: ...but 443 and 80 are not", _tsi.get_magic_url(443, "https"),
       "https://panelbox.tail1234.ts.net")
    eq("tailscale IP: v4 is picked out of a list that starts with v6", _tsi.get_tailscale_ip(4),
       "100.64.0.7")
    eq("tailscale IP: v6 on request", _tsi.get_tailscale_ip(6), "fd7a:115c:a1e0::7")
    _ts_info["v"] = _tsi.TailscaleInfo(tailscale_ips=["fd7a:115c:a1e0::7"])
    eq("tailscale IP: no v4 -> the first address rather than nothing",
       _tsi.get_tailscale_ip(4), "fd7a:115c:a1e0::7")
    _ts_info["v"] = _tsi.TailscaleInfo()
    check("tailscale: no MagicDNS name and no address -> None for both",
          _tsi.get_magic_url() is None and _tsi.get_tailscale_ip() is None)

    # ── check_peer_reachability: an option-shaped host never reaches ping ──────────────────────
    _ts_ping = []
    _tsi.subprocess = _ts_fake_subprocess(
        lambda a: _TsProc("64 bytes from 100.64.0.9: icmp_seq=1 ttl=64 time=12.5 ms", "", 0), _ts_ping)
    eq("tailscale ping: an option-shaped host is refused before ping runs",
       (_tsi.check_peer_reachability("-oProxyCommand=id"), _ts_ping),
       ({"reachable": False, "latency_ms": 0}, []))
    eq("tailscale ping: a reachable peer reports ping's own latency",
       _tsi.check_peer_reachability(" 100.64.0.9 "), {"reachable": True, "latency_ms": 12.5})
    eq("tailscale ping: ...with the host stripped and as the LAST argument",
       _ts_ping[-1], ["ping", "-c", "1", "-W", "3", "100.64.0.9"])
    _tsi.subprocess = _ts_fake_subprocess(lambda a: _TsProc("", "", 1), [])
    eq("tailscale ping: a non-zero ping is unreachable",
       _tsi.check_peer_reachability("gamebox"), {"reachable": False, "latency_ms": 0})
    _tsi.subprocess = _ts_fake_subprocess(lambda a: OSError("no ping binary"), [])
    eq("tailscale ping: ping missing altogether is unreachable, not a raise",
       _tsi.check_peer_reachability("gamebox"), {"reachable": False, "latency_ms": 0})
    _tsi.subprocess = _ts_saved["subprocess"]

    # ── setup_tailscale_serve ──────────────────────────────────────────────────────────────────
    _ts_steps = []
    _tsi.allow_tailscale_ufw = lambda: (_ts_steps.append("ufw"), (True, ""))[1]
    _ts_cli_calls = []
    _tsi._run_ts = _ts_cli([], _ts_cli_calls)      # an unprivileged write would exit 1 (none is made)
    del _ts_verbs[:]
    _tsi._so._run_verb = _ts_verb_rec()
    eq("tailscale serve: an option-shaped mount is refused with a message, before anything runs",
       (_tsi.setup_tailscale_serve(5000, mount="--bg"), _ts_steps, _ts_cli_calls, _ts_verbs),
       ((False, "That isn't a usable mount point. Use \"/\" or a short path like \"/lgsm\"."),
        [], [], []))
    _tsi._cache["info"] = "stale"
    _ts_ok = _tsi.setup_tailscale_serve(5000, mount="/lgsm", funnel=True)
    check("tailscale serve: the write is the helper's root verb (never the panel's own account) and "
          "its success is reported (with Funnel)",
          _ts_ok == (True, "Tailscale Serve enabled (with Funnel)")
          and _ts_verbs == [("tailscale-serve", ["funnel", "modern", "/lgsm", "http", "5000"])],
          "result=%r verbs=%r" % (_ts_ok, _ts_verbs))
    check("tailscale serve: ...after allowing tailscale0, and with no Serve write as the panel's account",
          _ts_steps == ["ufw"] and not [c for c in _ts_cli_calls if c[:1] in (["serve"], ["funnel"])
                                        and c[1:2] != ["status"]], repr((_ts_steps, _ts_cli_calls)))
    check("tailscale serve: ...and the cached info is dropped so the page re-reads Serve",
          _tsi._cache["info"] is None, repr(_tsi._cache["info"]))
    del _ts_verbs[:]
    _tsi._run_ts = _ts_cli([(["serve"], ("", "", 0))])
    eq("tailscale serve: a Tailscale that would take the write from the panel's account still gets it "
       "through the verb (the account is not the operator, so must not be relied on)",
       (_tsi.setup_tailscale_serve(5000), _ts_verbs),
       ((True, "Tailscale Serve enabled"), [("tailscale-serve", ["serve", "modern", "/", "http", "5000"])]))
    _tsi._run_ts = _ts_cli([(["serve"], ("", "flag provided but not defined", 2))])
    _tsi._so._run_verb = _ts_verb_rec(("", "Access denied: serve config denied", 1))
    del _ts_verbs[:]
    _ts_bad = _tsi.setup_tailscale_serve(5000)
    check("tailscale serve: when both grammars fail both ways, the answer is a failure carrying the "
          "last error — and both grammars were tried",
          _ts_bad[0] is False and "Access denied" in _ts_bad[1]
          and [v[1][1] for v in _ts_verbs] == ["modern", "legacy"],
          "result=%r verbs=%r" % (_ts_bad, _ts_verbs))

    # ── install_tailscale_local ────────────────────────────────────────────────────────────────
    _tsi._so._run_verb = _ts_verb_rec(("x" * 2000, "tail-of-err", 0))
    _tsi._cache["info"] = "stale"
    _ts_inst = _tsi.install_tailscale_local()
    check("tailscale install: rc 0 is success, the log is the LAST 1500 chars, and the cache drops",
          _ts_inst[0] is True and len(_ts_inst[1]) == 1500 and _ts_inst[1].endswith("tail-of-err")
          and _tsi._cache["info"] is None, "ok=%r len=%d" % (_ts_inst[0], len(_ts_inst[1])))
    _tsi._so._run_verb = _ts_verb_rec(("", "curl: (6) could not resolve", 1))
    eq("tailscale install: a non-zero verb is a failure with its own output",
       _tsi.install_tailscale_local(), (False, "curl: (6) could not resolve"))
    _tsi._so._run_verb = _ts_verb_rec(RuntimeError("/root/internal/path"))
    _ts_ie = _tsi.install_tailscale_local()
    check("tailscale install: a raise answers a generic message — the exception text is not echoed "
          "to /api/tailscale/install",
          _ts_ie[0] is False and "/root/internal" not in _ts_ie[1] and "panel logs" in _ts_ie[1],
          repr(_ts_ie))

    # ── tailscale_up_local ─────────────────────────────────────────────────────────────────────
    _ts_url = "https://login.tailscale.com/a/1b2c3d4e5f"
    del _ts_verbs[:]
    _tsi._so._run_verb = _ts_verb_rec(("starting...\n" + _ts_url, "", 0))
    eq("tailscale up: the login URL on the last line is returned", _tsi.tailscale_up_local(),
       (True, _ts_url))
    eq("tailscale up: ...through the tailscale-up-login verb, SSH on by default",
       _ts_verbs[-1], ("tailscale-up-login", ["yes", "-"]))
    _tsi.tailscale_up_local(enable_ssh=False)
    eq("tailscale up: ...and off when asked", _ts_verbs[-1], ("tailscale-up-login", ["no", "-"]))
    _ts_info["v"] = _tsi.TailscaleInfo(installed=True, running=False)
    _tsi._so._run_verb = _ts_verb_rec((_ts_url + '"><script>alert(1)</script>', "", 0))
    _ts_inj = _tsi.tailscale_up_local()
    check("tailscale up: a URL with anything after the login path is not accepted as the login "
          "link (it is rendered into an href) — fullmatch, not a prefix test",
          _ts_inj[0] is False, repr(_ts_inj))
    del _ts_steps[:]
    _tsi._so._run_verb = _ts_verb_rec(("ALREADY_CONNECTED", "", 0))
    # That no step makes it the Tailscale operator is part91's (no such verb or call exists); this
    # stub records only the ufw step, so the name says only what it shows (review 1016b).
    eq("tailscale up: an already-joined node answers ALREADY_CONNECTED and gets the ufw rule",
       (_tsi.tailscale_up_local(), _ts_steps), ((True, "ALREADY_CONNECTED"), ["ufw"]))
    _tsi._so._run_verb = _ts_verb_rec(("", "", -1))
    _ts_info["v"] = _tsi.TailscaleInfo(installed=True, running=True)
    eq("tailscale up: no URL but a Running node is also already connected",
       _tsi.tailscale_up_local(), (True, "ALREADY_CONNECTED"))
    _ts_info["v"] = _tsi.TailscaleInfo(installed=False, running=False)
    check("tailscale up: nothing at all is a failure with a message, not a blank success",
          _tsi.tailscale_up_local() == (False, "Could not get a login link — is Tailscale installed "
                                               "on this host?"))

    # ── _parse_serve_status: several listeners, each with its own routes and Funnel flag ────────
    _ts_multi = _tsi._parse_serve_status(
        "https://panelbox.tail1234.ts.net (Funnel on)\n|-- / proxy http://127.0.0.1:3000\n\n"
        "https://panelbox.tail1234.ts.net:8443 (tailnet only)\n|-- /lgsm proxy http://127.0.0.1:5000\n"
        "|-- /funnel-docs proxy http://127.0.0.1:9000\n"
        "https://empty.tail1234.ts.net (tailnet only)\n")
    eq("tailscale serve status: every listener with routes is kept, in order, with its OWN funnel "
       "flag — and one with no routes is dropped",
       [(s["url"], s["funnel"], [r["mount"] for r in s["routes"]]) for s in _ts_multi["services"]],
       [("https://panelbox.tail1234.ts.net", True, ["/"]),
        ("https://panelbox.tail1234.ts.net:8443", False, ["/lgsm", "/funnel-docs"])])

    # ── route_targets_port / _serve_port_flag / serve_off_args ──────────────────────────────────
    for _ts_t, _ts_want in (("http://127.0.0.1:5000", True), ("https+insecure://localhost:5000/", True),
                            ("http://[::1]:5000", True), ("http://10.0.0.4:5000", False),
                            ("http://127.0.0.1:5001", False), ("127.0.0.1", False),
                            ("http://localhost:abc", False), ("", False)):
        eq("tailscale route target: %r on 5000 -> %s" % (_ts_t, _ts_want),
           _tsi.route_targets_port(_ts_t, 5000), _ts_want)
    eq("tailscale serve off: https with no port is the 443 listener, with the mount always named",
       _tsi.serve_off_args("https://panelbox.tail1234.ts.net", "/"),
       ["serve", "--https=443", "--set-path=/", "off"])
    eq("tailscale serve off: an explicit http port is used as given",
       _tsi.serve_off_args("http://panelbox.tail1234.ts.net:8080/", "/lgsm"),
       ["serve", "--http=8080", "--set-path=/lgsm", "off"])
    check("tailscale serve off: an out-of-range or unreadable listener is None, not a guess",
          _tsi.serve_off_args("https://h.ts.net:70000", "/") is None
          and _tsi.serve_off_args("tcp://h.ts.net:22", "/") is None)

    # ── disable_tailscale_serve ────────────────────────────────────────────────────────────────
    _ts_ours = {"services": [
        {"url": "https://panelbox.tail1234.ts.net", "funnel": True, "routes": [
            {"mount": "/", "target": "http://127.0.0.1:3000"},
            {"mount": "/lgsm", "target": "http://127.0.0.1:5000"}]}]}
    _ts_off_calls = []

    def _ts_off_verb(resp, calls=None):
        """_run_verb recording what each verb runs as root (its tool argv, less the binary)."""
        def _v(verb, args=(), timeout=30, merge_stderr=True):
            if calls is not None:
                calls.append(_tsi._priv.tool_argv(verb, list(args))[1:])
            return resp
        return _v
    _tsi._run_ts = _ts_cli([(["serve"], ("", "", 0))])
    _tsi._so._run_verb = _ts_off_verb(("", "", 0), _ts_off_calls)
    del _ts_steps[:]
    eq("tailscale disable: an option-shaped mount is refused",
       (_tsi.disable_tailscale_serve("-x", 5000), _ts_off_calls),
       ((False, "That isn't a usable mount point."), []))
    _ts_info["v"] = _tsi.TailscaleInfo(serve_unreadable=True)
    check("tailscale disable: an UNREAD Serve config removes nothing and says so",
          _tsi.disable_tailscale_serve("/", 5000)[0] is False and _ts_off_calls == [])
    _ts_info["v"] = _tsi.TailscaleInfo(installed=True, serve_config=_ts_ours)
    _ts_other = _tsi.disable_tailscale_serve("/", 5000)
    check("tailscale disable: another app's mapping at the mount is never touched — the panel is "
          "at /lgsm, and the answer says so",
          _ts_other[0] is False and "/lgsm" in _ts_other[1] and _ts_off_calls == [],
          "result=%r calls=%r" % (_ts_other, _ts_off_calls))
    _ts_info["v"] = _tsi.TailscaleInfo(serve_config={"services": []})
    eq("tailscale disable: nothing proxies the panel -> done, nothing to remove",
       _tsi.disable_tailscale_serve("/", 5000),
       (True, "Tailscale Serve wasn't publishing the panel, so there was nothing to remove."))
    _ts_info["v"] = _tsi.TailscaleInfo(installed=True, serve_config=_ts_ours)
    _tsi._cache["info"] = "stale"
    _ts_rm = _tsi.disable_tailscale_serve("/lgsm", 5000)
    check("tailscale disable: the panel's own mapping is removed with the listener's off-grammar",
          _ts_rm[0] is True and _ts_rm[1].startswith("Tailscale Serve mapping removed")
          and _ts_off_calls == [["serve", "--https=443", "--set-path=/lgsm", "off"]]
          and _ts_steps == [] and _tsi._cache["info"] is None,
          "result=%r calls=%r steps=%r" % (_ts_rm, _ts_off_calls, _ts_steps))
    _tsi._so._run_verb = _ts_off_verb(("", "serve config denied", 1))
    eq("tailscale disable: a refused removal is a failure carrying the CLI's error",
       _tsi.disable_tailscale_serve("/lgsm", 5000), (False, "Failed to remove: serve config denied"))
    _ts_info["v"] = _tsi.TailscaleInfo(serve_config={"services": [
        {"url": "gopher://weird", "routes": [{"mount": "/", "target": "http://127.0.0.1:5000"}]}]})
    check("tailscale disable: a mapping whose listener cannot be read is left alone",
          _tsi.disable_tailscale_serve("/", 5000)[0] is False)

    # ── is_tailscale_ip: anchored and parsed ───────────────────────────────────────────────────
    for _ts_h, _ts_want in (("panelbox.tail1234.ts.net", True), ("PANELBOX.TAIL1234.TS.NET", True),
                            ("evil.tailed-hosting.example", False),
                            ("100.telemetry.example.com", False), ("100.0.0.1", False),
                            ("100.64.0.1", True), ("100.127.255.254", True), ("100.128.0.1", False),
                            ("fd7a:115c:a1e0::5", True), ("fd7a:115c:a1e1::5", False),
                            ("ts.net.evil.example", False), ("", False), (None, False)):
        eq("tailscale address test: %r -> %s" % (_ts_h, _ts_want), _tsi.is_tailscale_ip(_ts_h),
           _ts_want)

    # ── suggest_best_bind: Tailscale absent altogether ─────────────────────────────────────────
    _ts_info["v"] = _tsi.TailscaleInfo()
    _ts_sb = _tsi.suggest_best_bind(8443, scheme="https")
    check("tailscale bind: no Tailscale -> bind all interfaces, on the panel's scheme and port",
          _ts_sb["method"] == "direct" and _ts_sb["bind_host"] == "0.0.0.0"
          and _ts_sb["url"] == "https://<your-server-ip>:8443"
          and "No Tailscale" in _ts_sb["description"], repr(_ts_sb))
finally:
    for _k, _v in _ts_saved.items():
        setattr(_tsi, _k, _v)
    _tsi._so._run_verb = _ts_so_saved["_run_verb"]
    SO.ufw_allow_tailscale = _ts_so_saved["ufw_allow_tailscale"]
    _tsi._cache.clear()
    _tsi._cache.update(_ts_cache_saved)
    _tsi._cache["info"] = None


# ════════════════════════════════════════════════════════════════════════════════════════════════
# ssh_manager.hosts — remote hosts, over a recorded fake transport
# ════════════════════════════════════════════════════════════════════════════════════════════════
class _Wire:
    """The transport as hosts.py sees it, recording every call and answering from a table.

    Every privileged verb, shell command and root write is RECORDED. An answer may be a tuple, a
    callable (given the args or the command), an exception (raised — the paramiko shape), or a
    list consumed in order (the last one repeats). Unlisted verbs answer ("", "", 0), but
    ufw-stored-rules a host with IPv6 off in ufw (ufw_stored_answer); unlisted commands answer
    `cmd_default`.
    """

    def __init__(self, verbs=None, cmds=None, cmd_default=("", "", 0), writes=None):
        self.verbs = dict(verbs or {})
        self.cmds = list(cmds or [])
        self.cmd_default = cmd_default
        self.writes = dict(writes or {})
        self.calls = []

    @staticmethod
    def _answer(r, arg):
        if isinstance(r, list):
            r = r.pop(0) if len(r) > 1 else r[0]
        if isinstance(r, BaseException):
            raise r
        if callable(r):
            r = r(arg)
        return r

    def run_privileged(self, server, verb, args=(), timeout=30, merge_stderr=True, sudo=True):
        self.calls.append(("verb", verb, list(args)))
        default = ufw_stored_answer() if verb == "ufw-stored-rules" else ("", "", 0)
        return self._answer(self.verbs.get(verb, default), list(args))

    def run_command(self, server, command, timeout=30, sudo=None, stdin_text=None):
        self.calls.append(("cmd", command, sudo))
        for sub, r in self.cmds:
            if sub in command:
                return self._answer(r, command)
        return self._answer(self.cmd_default, command)

    def write_root_file(self, server, target, content, timeout=15):
        self.calls.append(("write", target, content))
        return self._answer(self.writes.get(target, ("", "", 0)), content)

    def verbs_called(self, name=None):
        return [(c[1], c[2]) for c in self.calls if c[0] == "verb" and (name is None or c[1] == name)]

    def names(self):
        return [c[1] for c in self.calls if c[0] in ("verb", "write")]


_p8_ids = iter(range(880001, 889999))


def _p8_srv(**kw):
    """A remote row. auth_method defaults to tailscale: the transport that does NOT raise."""
    d = dict(id=next(_p8_ids), name="vps", host="203.0.113.10", port=22, username="root",
             auth_method="tailscale", auth_credential="", host_key="", is_local=False,
             sudo_enabled=True)
    d.update(kw)
    return NS(**d)


_H = _sm_hosts
_h_core_saved = {n: getattr(_sm_core, n) for n in (
    "run_privileged", "run_command", "write_root_file", "close_connection", "create_game_user")}
_h_saved = {n: getattr(_H, n) for n in (
    "time", "paramiko", "decrypt_secret", "ssh_test_connection", "_wait_for_reboot",
    "_tcp_reachable", "remote_ufw_delete_rule", "remote_check_tailscale", "host_os_slug",
    "deps_for_game", "_load_deps_csv", "_tailscale_conn_state", "remote_public_ssh_status",
    "remote_fail2ban_overview", "remote_ufw_blocked_ips", "socket", "_bootstrap_node",
    "_F2B_JAIL_SETTLE_S")}
_h_fw_saved = {"remote_ufw_status": _sm_firewall.remote_ufw_status}


def _wire(**kw):
    w = _Wire(**kw)
    _sm_core.run_privileged = w.run_privileged
    _sm_core.run_command = w.run_command
    _sm_core.write_root_file = w.write_root_file
    return w


try:
    # ── gamedig install + its weekly cron ──────────────────────────────────────────────────────
    _w = _wire()
    eq("gamedig: the panel's own host is install.sh's job — nothing is sent",
       (_H.install_gamedig(_p8_srv(is_local=True)), _w.calls),
       (("gamedig on the panel's own host is installed by install.sh", 0), []))
    _w = _wire(verbs={"gamedig-install": ("added 42 packages", "", 0)})
    eq("gamedig: a remote runs the gamedig-install verb and reports its output and rc",
       (_H.install_gamedig(_p8_srv()), _w.verbs_called()),
       (("added 42 packages", 0), [("gamedig-install", [])]))
    _wire(verbs={"gamedig-install": ConnectionError("Command failed: socket closed")})
    eq("gamedig: a transport that RAISES (paramiko) is (message, -1), never an exception",
       _H.install_gamedig(_p8_srv(auth_method="key")),
       ("gamedig install could not be run: ConnectionError", -1))

    _w = _wire()
    check("gamedig cron: written through the node-tools-cron target with the pinned body",
          _H._write_node_tools_cron(_p8_srv()) is True
          and _w.calls == [("write", "node-tools-cron", _H._NODE_TOOLS_CRON)], repr(_w.calls))
    _wire(writes={"node-tools-cron": ("", "sudo: a password is required", 1)})
    check("gamedig cron: a refused write is False, not success",
          _H._write_node_tools_cron(_p8_srv()) is False)
    _wire(writes={"node-tools-cron": ConnectionError("down")})
    check("gamedig cron: a raising transport is False, not a raise",
          _H._write_node_tools_cron(_p8_srv(auth_method="key")) is False)
    _w = _wire(verbs={"gamedig-install": ("npm ERR! 404", "", 1)})
    _ok = _H.ensure_node_tools_cron(_p8_srv())
    check("gamedig daily pass: a remote installs FIRST and writes the cron after — even when the "
          "install failed, the cron (which only repairs) still goes in",
          _ok is True and _w.names() == ["gamedig-install", "node-tools-cron"], repr(_w.names()))
    _w = _wire()
    check("gamedig daily pass: the panel host gets only the cron",
          _H.ensure_node_tools_cron(_p8_srv(is_local=True)) is True
          and _w.names() == ["node-tools-cron"], repr(_w.names()))

    # ── Ubuntu Pro ─────────────────────────────────────────────────────────────────────────────
    _wire(verbs={"pro-status": ("", "bash: pro: command not found", 127)})
    eq("pro: rc 127 is a READING — not installed, and not flagged unreadable",
       _H._compute_pro_status(_p8_srv()), {"installed": False, "attached": False, "services": []})
    _wire(verbs={"pro-status": ("", "SSH command timed out", -1)})
    check("pro: a timed-out read (tailscale/local shape) is unreadable, not 'not installed'",
          _H._compute_pro_status(_p8_srv()).get("unreadable") is True)
    _wire(verbs={"pro-status": ('{"attached": true, "services": [', "", 0)})
    _p = _H._compute_pro_status(_p8_srv())
    check("pro: JSON cut off mid-object is unreadable too — not 'installed, not attached'",
          _p.get("unreadable") is True and _p["installed"] is False, repr(_p))
    _pro_json = _p8_json.dumps({
        "attached": True, "expires": "9999-12-31T00:00:00+00:00",
        "account": {"name": "ops@example"}, "contract": {"name": "Ubuntu Pro - free personal"},
        "services": [{"name": "fips", "status": "disabled"},
                     {"name": "livepatch", "status": "enabled", "entitled": "yes",
                      "description": "Canonical Livepatch service", "available": "yes"},
                     {"name": "esm-infra", "status": "enabled", "entitled": "yes"}]})
    _wire(verbs={"pro-status": (_pro_json, "", 0)})
    _p = _H._compute_pro_status(_p8_srv())
    check("pro: an attached host reads its account, contract and ONLY the featured services, in "
          "featured order, with the perpetual 9999 expiry blanked",
          _p["installed"] and _p["attached"] and _p["account"] == "ops@example"
          and _p["contract"] == "Ubuntu Pro - free personal" and _p["expires"] == ""
          and [s["name"] for s in _p["services"]] == ["esm-infra", "livepatch"]
          and _p["services"][1]["status"] == "enabled", repr(_p))
    _wire(verbs={"pro-status": ('{"attached": false, "account": "x", "contract": [], '
                                '"expires": "2027-01-01"}', "", 0)})
    _p = _H._compute_pro_status(_p8_srv())
    check("pro: account/contract that are not objects read as blank, a real expiry is kept",
          _p["account"] == "" and _p["contract"] == "" and _p["expires"] == "2027-01-01"
          and _p["attached"] is False, repr(_p))

    _ps = _p8_srv()
    _w = _wire(verbs={"pro-status": (_pro_json, "", 0)})
    _H.pro_status(_ps)
    _H.pro_status(_ps)
    eq("pro cache: a good reading is memoised (two page loads, one `pro status`)",
       len(_w.verbs_called("pro-status")), 1)
    _H.pro_status(_ps, force=True)
    eq("pro cache: force=True asks again", len(_w.verbs_called("pro-status")), 2)
    _ps2 = _p8_srv()
    _w = _wire(verbs={"pro-status": ("", "SSH command timed out", -1)})
    _H.pro_status(_ps2)
    _H.pro_status(_ps2)
    eq("pro cache: an UNREADABLE result is not memoised — the next load asks again",
       len(_w.verbs_called("pro-status")), 2)

    _w = _wire()
    eq("pro attach: an empty token is refused before anything is sent",
       (_H.pro_attach(_p8_srv(), "  "), _w.calls), ((False, "No token provided"), []))
    _pa = _p8_srv()
    _H._pro_status_cache[_H._pro_key(_pa)] = (_p8_time.time() + 999, {"attached": False})
    _w = _wire(verbs={"pro-status": ("", "", 127),
                      "pro-attach": ("", "Invalid token C1secretToken999 for this contract", 1)})
    # 16+ letters and digits, the shape the verb takes: a shorter one is refused before any call.
    _pa_r = _H.pro_attach(_pa, "C1secretToken999")
    check("pro attach: a failure message NEVER carries the token", _pa_r[0] is False
          and "C1secretToken999" not in _pa_r[1] and "<token>" in _pa_r[1], repr(_pa_r))
    eq("pro attach: pro missing (rc 127) is installed first, then attach",
       [v for v, _ in _w.verbs_called()], ["pro-status", "apt-update", "apt-install", "pro-attach"])
    check("pro attach: ...and the cached status is dropped before anything changes",
          _H._pro_key(_pa) not in _H._pro_status_cache)
    _w = _wire(verbs={"pro-status": (_pro_json, "", 0),
                      "pro-attach": ("This machine is already attached to 'x'", "", 1)})
    eq("pro attach: 'already attached' is success even on a non-zero exit, and pro present means "
       "no install", (_H.pro_attach(_p8_srv(), "tok" + "0" * 13), [v for v, _ in _w.verbs_called()]),
       ((True, "Attached to Ubuntu Pro."), ["pro-status", "pro-attach"]))

    _w = _wire()
    eq("pro service: a service outside the allowlist is refused unsent",
       (_H.pro_service(_p8_srv(), "rm -rf", "enable"), _w.calls), ((False, "Unknown service"), []))
    eq("pro service: ...and so is an action other than enable/disable",
       (_H.pro_service(_p8_srv(), "livepatch", "purge"), _w.calls), ((False, "Unknown action"), []))
    _wire(verbs={"pro-service": ("One moment, checking your subscription first\n"
                                 "Livepatch is already enabled.", "", 1)})
    check("pro service: 'already enabled' is success, reported in one trimmed line",
          _H.pro_service(_p8_srv(), "livepatch", "enable")
          == (True, "One moment, checking your subscription first Livepatch is already enabled."))
    _w = _wire(verbs={"pro-service": ("", "", 0)})
    eq("pro service: rc 0 with no output gets a sentence, via the pro-service verb",
       (_H.pro_service(_p8_srv(), "esm-apps", "disable"), _w.verbs_called()),
       ((True, "esm-apps disabled"), [("pro-service", ["disable", "esm-apps"])]))
    _wire(verbs={"pro-service": ("", "", 1)})
    eq("pro service: a silent failure says what failed",
       _H.pro_service(_p8_srv(), "esm-apps", "enable"), (False, "Could not enable esm-apps"))
    _wire(verbs={"pro-detach": ("panel-helper: pro-detach timed out", "", -1)})
    check("pro detach: a message that merely NAMES the verb is not a detach",
          _H.pro_detach(_p8_srv())[0] is False)
    _wire(verbs={"pro-detach": ("Detach will disable the following services\n"
                                "This machine is now detached.", "", 1)})
    eq("pro detach: pro's own sentence is success", _H.pro_detach(_p8_srv()),
       (True, "Detached from Ubuntu Pro."))

    # ── UFW writes: validation happens BEFORE anything reaches the host ────────────────────────
    _w = _wire()
    for _bad in ("22; rm -rf /", "0", "70000", None):
        eq("ufw open: port %r is refused unsent" % (_bad,),
           (_H.remote_ufw_open_port(_p8_srv(), _bad), _w.calls), ((False, "Invalid port"), []))
    eq("ufw open: an unknown protocol is refused unsent",
       (_H.remote_ufw_open_port(_p8_srv(), 27015, "icmp"), _w.calls),
       ((False, "Invalid protocol"), []))
    eq("ufw open: one protocol uses the proto verb, the comment stripped to its safe charset",
       (_H.remote_ufw_open_port(_p8_srv(), "27015", "UDP", "cs2 <server>; #1"), _w.verbs_called()),
       ((True, "Port 27015/udp opened on remote"),
        [("ufw-allow-proto-port", ["udp", "27015", "cs2 server 1"])]))
    _w = _wire(verbs={"ufw-allow-port": ("", "ERROR: problem running ufw-init", 1)})
    eq("ufw open: 'both' is ONE bare rule, and a refusal returns ufw's own error",
       (_H.remote_ufw_open_port(_p8_srv(), 27015, "both"), _w.verbs_called()),
       ((False, "ERROR: problem running ufw-init"), [("ufw-allow-port", ["27015", ""])]))

    _w = _wire()
    for _args, _want in (((" ", 22), "Source address required"),
                         (("10.0.0.0/24", 22, "both"), "A source rule needs a single protocol (tcp or udp)"),
                         (("10.0.0.0/24", ""), "Port required"),
                         (("home.example.net", 22), "Source must be an IP address or network (e.g. 10.0.0.0/24)"),
                         (("10.0.0.0/24", "22; id"), "Port must be a number or a range like 27015:27020")):
        eq("ufw allow-from: %r refused unsent" % (_args,),
           (_H.remote_ufw_allow_from(_p8_srv(), *_args), _w.calls), ((False, _want), []))
    eq("ufw allow-from: a range from a network, via the allow-from verb",
       (_H.remote_ufw_allow_from(_p8_srv(), "10.0.0.0/24", "27015:27020", "udp", "lan!"),
        _w.verbs_called()),
       ((True, "Port 27015:27020/udp open from 10.0.0.0/24"),
        [("ufw-allow-from-port", ["10.0.0.0/24", "27015:27020", "udp", "lan"])]))
    # A by-spec delete reads the firewall first (the lockout guard, review 1011e): an active ufw
    # with no rules protects nothing, so the delete goes ahead.
    _NO_RULES = ("Status: active\n\n     To                         Action      From\n"
                 "     --                         ------      ----\n", "", 0)
    # ufw exits 0 deleting a rule that is not there, and says so in words (measured on the test
    # VPS, review 1015d): this stand-in modelled it as rc 1, which is why no check caught a
    # "removed" built on the exit code.
    _w = _wire(verbs={"ufw-delete-allow-from-port": ("Could not delete non-existent rule", "", 0),
                      "ufw-status": _NO_RULES})
    eq("ufw allow-from: allow=False removes the rule with the delete verb, and a rule that was not "
       "there is not reported removed",
       (_H.remote_ufw_allow_from(_p8_srv(), "203.0.113.9", 22, allow=False),
        _w.verbs_called("ufw-delete-allow-from-port")),
       ((False, "There is no rule for 22/tcp from 203.0.113.9, so nothing was removed."),
        [("ufw-delete-allow-from-port", ["203.0.113.9", "22", "tcp"])]))
    _wire(verbs={"ufw-delete-allow-from-port": ("", "ERROR: Could not acquire lock", 1),
                 "ufw-status": _NO_RULES})
    eq("ufw allow-from: ...and a failed delete says why",
       _H.remote_ufw_allow_from(_p8_srv(), "203.0.113.9", 22, allow=False),
       (False, "ERROR: Could not acquire lock"))
    _wire(verbs={"ufw-status": _NO_RULES, "ufw-delete-allow-from-port": ("Rule deleted", "", 0)})
    eq("ufw allow-from: a removed rule is reported as removed",
       _H.remote_ufw_allow_from(_p8_srv(), "203.0.113.9", 22, allow=False),
       (True, "Rule for 22/tcp from 203.0.113.9 removed"))

    # ── ufw rate limiting: the read-back decides, not the exit codes ────────────────────────────
    _UFW_HDR = ("Status: active\n\n     To                         Action      From\n"
                "     --                         ------      ----\n")
    _BEFORE = _UFW_HDR + (
        "[ 1] 27015                      ALLOW IN    Anywhere                   # cs2server\n"
        "[ 2] 22/tcp                     LIMIT IN    Anywhere\n"
        "[ 3] 27015 on eth1              ALLOW IN    Anywhere\n"
        "[ 4] 27015                      ALLOW IN    10.0.0.0/8\n"
        "[ 5] 27015 (v6)                 ALLOW IN    Anywhere (v6)              # cs2server\n")
    _AFTER = _UFW_HDR + (
        "[ 1] 22/tcp                     LIMIT IN    Anywhere\n"
        "[ 2] 27015/tcp                  LIMIT IN    Anywhere\n"
        "[ 3] 27015/udp                  ALLOW IN    Anywhere                   # cs2server\n"
        # The (v6) twins ufw writes with IPv6 on: each family is read on its own (review 1015c).
        "[ 4] 27015/tcp (v6)             LIMIT IN    Anywhere (v6)\n"
        "[ 5] 27015/udp (v6)             ALLOW IN    Anywhere (v6)              # cs2server\n")
    eq("ufw public rules: interface, source-restricted and v6 rules are not what the public meets",
       [(r["to"], r["action"]) for r in _H._ufw_public_rules(_BEFORE)],
       [("27015", "ALLOW"), ("22/tcp", "LIMIT")])
    _fr = _H._ufw_first_public_rule(_UFW_HDR + "[ 1] 27000:27030/udp   ALLOW IN   Anywhere\n",
                                     27015, "udp")
    check("ufw first rule: a udp RANGE covering the port is the first rule for udp...",
          _fr is not None and _fr["to"] == "27000:27030/udp", repr(_fr))
    check("ufw first rule: ...and not for tcp",
          _H._ufw_first_public_rule(_UFW_HDR + "[ 1] 27000:27030/udp   ALLOW IN   Anywhere\n",
                                    27015, "tcp") is None)

    _w = _wire()
    eq("ufw limit: a bad port is refused unsent",
       (_H.remote_ufw_limit_port(_p8_srv(), "x"), _w.calls), ((False, "Invalid port"), []))
    eq("ufw limit: 'both' is refused — a limit is one rule for one protocol",
       (_H.remote_ufw_limit_port(_p8_srv(), 22, "both"), _w.calls),
       ((False, "Rate limiting needs a single protocol (tcp or udp)"), []))
    _w = _wire(verbs={"ufw-status": [(_BEFORE, "", 0), (_AFTER, "", 0)]})
    _lr = _H.remote_ufw_limit_port(_p8_srv(), 27015, "tcp")
    check("ufw limit: a BARE allow ahead of the limit is split — the other protocol re-opened "
          "with its comment BEFORE the bare rule is removed — and the read-back confirms it",
          _lr == (True, "27015/tcp is now rate limited (6 connections per 30s per address)")
          and [v for v in _w.verbs_called() if v[0] != "ufw-status"]
          == [("ufw-limit-port", ["27015/tcp"]), ("ufw-allow-port", ["27015/udp", "cs2server"]),
              ("ufw-delete-allow-port", ["27015"])], "result=%r verbs=%r" % (_lr, _w.verbs_called()))
    _w = _wire(verbs={"ufw-status": [(_BEFORE, "", 0), (_BEFORE, "", 0)],
                      "ufw-allow-port": ("", "Command timed out", -1)})
    _lr = _H.remote_ufw_limit_port(_p8_srv(), 27015, "tcp")
    check("ufw limit: when re-opening the other protocol FAILS, the bare rule stays and the answer "
          "says the limit is never reached, and why it was not split",
          _lr[0] is False and "still matched first" in _lr[1] and "could not split" in _lr[1]
          and not _w.verbs_called("ufw-delete-allow-port"), "result=%r" % (_lr,))
    _wire(verbs={"ufw-status": [(_BEFORE, "", 0), ("", "SSH command timed out", -1)]})
    check("ufw limit: a read-back that did not happen is not reported as limited",
          _H.remote_ufw_limit_port(_p8_srv(), 27015, "tcp")[1].endswith(
              "could not be read back to confirm it is the rule connections meet first."))
    _wire(verbs={"ufw-status": [(_BEFORE, "", 0), ("Status: inactive\n", "", 0)]})
    check("ufw limit: an inactive firewall stores the limit but limits nothing — said so",
          "UFW is not active" in _H.remote_ufw_limit_port(_p8_srv(), 27015, "tcp")[1])
    _wire(verbs={"ufw-status": [(_BEFORE, "", 0), (_UFW_HDR + "[ 1] 27015/tcp  LIMIT IN  Anywhere\n",
                                                   "", 0)]})
    _lr = _H.remote_ufw_limit_port(_p8_srv(), 27015, "tcp")
    check("ufw limit: a split that left the OTHER protocol closed is a failure naming it",
          _lr[0] is False and "27015/udp is no longer open" in _lr[1], repr(_lr))
    _wire(verbs={"ufw-limit-port": ("", "ERROR: Could not update running firewall", 1),
                 "ufw-status": (_UFW_HDR + "[ 1] 22/tcp  ALLOW IN  Anywhere\n"
                                "[ 2] 22/tcp (v6)  ALLOW IN  Anywhere (v6)\n", "", 0)})
    eq("ufw limit: a refused limit returns ufw's error", _H.remote_ufw_limit_port(_p8_srv(), 22),
       (False, "ERROR: Could not update running firewall"))
    # Lifting a limit.
    _w = _wire(verbs={"ufw-status": ("", "SSH command timed out", -1)})
    check("ufw unlimit: an unread firewall changes nothing",
          _H.remote_ufw_limit_port(_p8_srv(), 22, limit=False)[0] is False
          and not _w.verbs_called("ufw-allow-port"))
    _w = _wire(verbs={"ufw-status": ("Status: inactive\n", "", 0)})
    check("ufw unlimit: an inactive firewall's stored rules cannot be read — nothing changed",
          "UFW is not active" in _H.remote_ufw_limit_port(_p8_srv(), 22, limit=False)[1]
          and not _w.verbs_called("ufw-allow-port"))
    _w = _wire(verbs={"ufw-status": (_BEFORE, "", 0)})
    eq("ufw unlimit: no LIMIT on that port -> nothing to remove, and nothing opened",
       (_H.remote_ufw_limit_port(_p8_srv(), 27015, limit=False), _w.verbs_called("ufw-allow-port")),
       ((False, "27015/tcp has no rate limit to remove."), []))
    _w = _wire(verbs={"ufw-status": (_BEFORE, "", 0)})
    eq("ufw unlimit: a LIMIT is rewritten to an allow in place (the port stays open)",
       (_H.remote_ufw_limit_port(_p8_srv(), 22, limit=False), _w.verbs_called("ufw-allow-port")),
       ((True, "Rate limit removed from 22/tcp (it stays open)"),
        [("ufw-allow-port", ["22/tcp", ""])]))
    _wire(verbs={"ufw-status": (_BEFORE, "", 0), "ufw-allow-port": ("", "locked", 1)})
    eq("ufw unlimit: ...and a refused rewrite says why",
       _H.remote_ufw_limit_port(_p8_srv(), 22, limit=False), (False, "locked"))

    # ── closing ports ──────────────────────────────────────────────────────────────────────────
    _w = _wire()
    eq("ufw close: an unknown protocol is refused unsent",
       (_H.remote_ufw_close_port(_p8_srv(), 22, "sctp"), _w.calls), ((False, "Invalid protocol"), []))
    eq("ufw close: invalid port refused", _H.remote_ufw_close_port(_p8_srv(), "22 && id"),
       (False, "Invalid port"))
    _w = _wire(verbs={"ufw-status": _NO_RULES})
    eq("ufw close: one protocol deletes the proto rule",
       (_H.remote_ufw_close_port(_p8_srv(), 22, "tcp"), _w.verbs_called("ufw-delete-allow-proto-port")),
       ((True, "Port 22/tcp closed on remote"), [("ufw-delete-allow-proto-port", ["tcp", "22"])]))
    _wire(verbs={"ufw-delete-allow-port": ("", "ERROR: Could not acquire lock", 1),
                 "ufw-status": _NO_RULES})
    eq("ufw close: a failed bare delete is reported", _H.remote_ufw_close_port(_p8_srv(), 27015),
       (False, "ERROR: Could not acquire lock"))
    # On an active firewall (the close reads it first: an inactive UFW filters nothing). Read
    # again afterwards: success is port 22 off, never the deletes' exit codes (review 1015d).
    _active11 = ("Status: active\n\nTo  Action  From\n--  ------  ----\n22/tcp  ALLOW  Anywhere\n", "", 0)
    # sshd's own ports answered (`sshd -T`): the close acts on what sshd serves (review 1017c).
    _sshd22_11 = ("port 22\n", "", 0)
    _wire(verbs={"ufw-delete-allow-port": ("", "", 0), "ufw-status": [_active11, _NO_RULES],
                 "sshd-effective-config": _sshd22_11})
    eq("ufw close port 22: removes the 22/tcp allow", _H.remote_ufw_close_port_22(_p8_srv()),
       (True, "Public SSH rules removed from UFW (port 22)"))
    _wire(verbs={"ufw-delete-allow-port": ("", "", 1), "ufw-status": _active11,
                 "sshd-effective-config": _sshd22_11})
    eq("ufw close port 22: a failure still says it failed, naming the rule left",
       _H.remote_ufw_close_port_22(_p8_srv()),
       (False, "Port 22 is still open to the public: connections meet `22/tcp  ALLOW  Anywhere` first — "
               "remove or narrow that rule."))
    # ── a game server's firewall cleanup takes only ITS rules (Aikido 745379215) ──────────────
    # remote_ufw_close_game_port deleted by SPEC — `ufw delete allow <port>` and the same for
    # proto tcp and udp — with no comment, and ufw removes a rule matching all but its comment when
    # the delete carries none. So uninstall (and install's port adoption) took every ALLOW on the
    # port: another server's, an operator's, an operator's own SSH allow — none of it through
    # remote_ufw_delete_rule's lockout guard. _FakeUfw keeps a rule table and answers the verbs with
    # ufw 0.36's own matching (backend_iptables.set_rule), so these read what really happens.
    class _FakeUfw:
        """A ufw rule table behind the verbs: an allow differing from a rule only in comment or
        action REPLACES it; a delete by spec (no comment) removes every ALLOW matching all but its
        comment, never a LIMIT or DENY; a delete by number removes that position."""

        def __init__(self, *rules):
            self.rules = [dict(zip(("to", "action", "comment"), r)) for r in rules]

        def status(self, _a):
            rows = ["[%2d] %-26s %-5s IN    Anywhere%s" % (
                i, r["to"], r["action"], ("                   # " + r["comment"]) if r["comment"]
                else "") for i, r in enumerate(self.rules, 1)]
            return (_UFW_HDR + "\n".join(rows) + "\n", "", 0)

        def delete_num(self, a):
            n = int(a[0])
            if not 1 <= n <= len(self.rules):
                return ("ERROR: Could not find rule '%d'" % n, "", 1)
            del self.rules[n - 1]
            return ("Rule deleted", "", 0)

        def delete_num_if(self, a):
            """ufw-delete-num-if, as the helper does it: rule n's text, re-read, must match."""
            rows = self.status(None)[0].splitlines()
            got = [" ".join(r.split("]", 1)[1].split()) for r in rows
                   if r.startswith("[") and int(r[1:r.index("]")]) == int(a[0])]
            if got != [a[1]]:
                return ("ufw-delete-num-if: rule %s is no longer the rule that was checked"
                        % a[0], "", 3)
            return self.delete_num(a[:1])

        def spec_delete(self, to):
            left = [r for r in self.rules if not (r["to"] == to and r["action"] == "ALLOW")]
            gone, self.rules = len(self.rules) - len(left), left
            return ("Rule deleted", "", 0) if gone else ("Could not delete non-existent rule", "", 0)

        def allow(self, a):
            to, comment = a[0], (a[1] if len(a) > 1 else "")
            for r in self.rules:
                if r["to"] == to:
                    if (r["action"], r["comment"]) == ("ALLOW", comment):
                        return ("Skipping adding existing rule", "", 0)
                    r.update(action="ALLOW", comment=comment)
                    return ("Rule updated", "", 0)
            self.rules.append({"to": to, "action": "ALLOW", "comment": comment})
            return ("Rule added", "", 0)

        def left(self):
            return [(r["to"], r["action"], r["comment"]) for r in self.rules]

        def verbs(self):
            return {"ufw-status": self.status, "ufw-delete-num": self.delete_num,
                    "ufw-delete-num-if": self.delete_num_if,
                    "ufw-allow-port": self.allow,
                    "ufw-delete-allow-port": lambda a: self.spec_delete(a[0]),
                    "ufw-delete-allow-proto-port": lambda a: self.spec_delete("%s/%s" % (a[1], a[0]))}

    def _cgp(*a, **k):
        """remote_ufw_close_game_port, with a signature the pre-fix code lacked read as a result."""
        try:
            return _H.remote_ufw_close_game_port(*a, **k)
        except TypeError as e:
            return ("no such signature", str(e))

    _CGP_RULES = (("22/tcp", "LIMIT", ""), ("2222/tcp", "ALLOW", "operator"),
                  ("27015", "ALLOW", "gamea"), ("27015/udp", "ALLOW", "voicebridge"),
                  ("27015/tcp", "ALLOW", ""), ("27016", "ALLOW", "gameb"),
                  ("27020/tcp", "LIMIT", ""), ("22", "ALLOW", ""))
    _SPEC_DELETES = ("ufw-delete-allow-port", "ufw-delete-allow-proto-port")
    _fu = _FakeUfw(*_CGP_RULES)
    _w = _wire(verbs=_fu.verbs())
    _r = _cgp(_p8_srv(port=2222), 27015)
    check("ufw close game port: with no name to own a rule by, nothing on the port is deleted — "
          "no delete by spec at all",
          _fu.left() == [tuple(r) for r in _CGP_RULES]
          and not [v for v in _w.verbs_called() if v[0] in _SPEC_DELETES],
          "result=%r left=%r verbs=%r" % (_r, _fu.left(), _w.verbs_called()))
    _fu = _FakeUfw(*_CGP_RULES)
    _w = _wire(verbs=_fu.verbs())
    _r = _cgp(_p8_srv(port=2222), 27015, "gamea", legacy=True)
    check("ufw close game port: this server's tagged rule and an UNTAGGED legacy allow go — "
          "another tag on the same port stays",
          _r == (2, "Port 27015: 2 rule(s) removed", [])
          and ("27015/udp", "ALLOW", "voicebridge") in _fu.left()
          and not any(t in ("27015", "27015/tcp") for t, _a, _c in _fu.left()),
          "result=%r left=%r" % (_r, _fu.left()))
    check("ufw close game port: ...each by NUMBER, against a fresh read, never by spec",
          [v for v, _a in _w.verbs_called() if v.startswith("ufw-delete")]
          == ["ufw-delete-num-if"] * 2,
          repr(_w.verbs_called()))
    _fu = _FakeUfw(*_CGP_RULES)
    _w = _wire(verbs=_fu.verbs())
    _r = _cgp(_p8_srv(port=2222), 22, "gamea", legacy=True)
    check("ufw close game port: an untagged ALLOW on an SSH port is never taken as the server's — "
          "the operator's `allow 22` stays",
          ("22", "ALLOW", "") in _fu.left() and not _w.verbs_called("ufw-delete-num")
          and not _w.verbs_called("ufw-delete-num-if")
          and not [v for v in _w.verbs_called() if v[0] in _SPEC_DELETES],
          "result=%r left=%r" % (_r, _fu.left()))
    _fu = _FakeUfw(*_CGP_RULES)
    _w = _wire(verbs=_fu.verbs())
    _r = _cgp(_p8_srv(port=2222), 27020, "gamea", legacy=True)
    check("ufw close game port: ...and an untagged LIMIT is not an allow the panel left",
          ("27020/tcp", "LIMIT", "") in _fu.left() and not _w.verbs_called("ufw-delete-num")
          and not _w.verbs_called("ufw-delete-num-if"),
          "result=%r left=%r" % (_r, _fu.left()))
    _w = _wire(verbs={"ufw-status": ("", "SSH command timed out", -1)})
    _r = _cgp(_p8_srv(), 27015, "gamea", legacy=True)
    check("ufw close game port: an unreadable firewall deletes nothing, and says its rules may "
          "still be open rather than reporting a clean 0",
          _r == (0, "Port 27015: 0 rule(s) removed. " + _H.UFW_UNREAD_NOTE, [_H.UFW_UNREAD_NOTE])
          and [v for v, _a in _w.verbs_called()] == ["sshd-effective-config", "ufw-status"],
          "result=%r verbs=%r" % (_r, _w.verbs_called()))

    # ── the ports a server's own tagged rules already open ────────────────────────────────────
    _fu = _FakeUfw(("27015", "ALLOW", "gamea"), ("27016", "DENY", "gamea"),
                   ("27017", "ALLOW", "gameb"), ("27018/udp", "ALLOW", "gamea"),
                   ("27019", "ALLOW", "gamea2"))
    _wire(verbs=_fu.verbs())
    eq("tagged ports: only ALLOWs carrying exactly this server's name",
       getattr(_H, "remote_ufw_tagged_ports", lambda s, n: None)(_p8_srv(), "gamea"), {27015, 27018})
    _wire(verbs={"ufw-status": ("", "SSH command timed out", -1)})
    eq("tagged ports: an unreadable firewall excuses nothing",
       getattr(_H, "remote_ufw_tagged_ports", lambda s, n: None)(_p8_srv(), "gamea"), set())

    # ── which ports no game server may take ───────────────────────────────────────────────────
    _wire(verbs={"sshd-effective-config": ("port 2200\nport 443\npermitrootlogin no\n", "", 0)})
    _php = getattr(_H, "protected_host_ports", lambda s: set())
    eq("protected ports: 22, the port the panel connects on, and every port sshd names",
       _php(_p8_srv(port=2222)), {22, 2222, 2200, 443})
    _wire(verbs={"sshd-effective-config": ("", "SSH command timed out", -1)})
    eq("protected ports: an unread sshd config narrows the set, never empties it",
       _php(_p8_srv(port=2222)), {22, 2222})
    _wire(verbs={"sshd-effective-config": ConnectionError("dropped")})
    eq("protected ports: ...and a raising transport is the same answer",
       _php(_p8_srv(port=2222, auth_method="key")), {22, 2222})
    _wire()
    check("protected ports: on the panel's own host, its web port too",
          5000 in _php(_p8_srv(is_local=True)), repr(_php(_p8_srv(is_local=True))))

    # ── opening a game server's ports never takes over another rule (Aikido 745379031) ─────────
    # `ufw allow <port> comment <name>` REPLACES a rule that differs only in comment or action.
    _fu = _FakeUfw(("27016", "ALLOW", "gameb"), ("3306", "DENY", "operator-db"),
                   ("27015", "ALLOW", "gamea"), ("27018", "ALLOW", ""))
    _w = _wire(verbs=_fu.verbs())
    _op = _H.remote_ufw_allow_game_ports(_p8_srv(), [27015, 27016, 3306, 27017, 27018], "gamea")
    check("game ports: another server's rule on a reported port keeps its owner — it is not "
          "re-tagged as this server's (whose uninstall would then delete it)",
          ("27016", "ALLOW", "gameb") in _fu.left() and ("27018", "ALLOW", "") in _fu.left(),
          "left=%r" % (_fu.left(),))
    check("game ports: ...an operator's DENY is not turned into an allow",
          ("3306", "DENY", "operator-db") in _fu.left(), "left=%r" % (_fu.left(),))
    check("game ports: ...a free port is still opened, and this server's own rule is left as it "
          "is (positive control)",
          ("27017", "ALLOW", "gamea") in _fu.left() and ("27015", "ALLOW", "gamea") in _fu.left()
          and [a[0] for _v, a in _w.verbs_called("ufw-allow-port")] == ["27017"],
          repr(_w.verbs_called("ufw-allow-port")))
    # The single-port route (/api/remote/<id>/game-port/<port>/open) ran its own bare
    # `ufw allow <port> comment <name>`, which REPLACES a rule differing only in comment or action.
    _fu1 = _FakeUfw(("27016", "ALLOW", "gameb"), ("3306", "DENY", "operator-db"))
    _wire(verbs=_fu1.verbs())
    _gp_b = _H.remote_ufw_allow_game_port(_p8_srv(), 27016, "gamea")
    _gp_d = _H.remote_ufw_allow_game_port(_p8_srv(), 3306, "gamea")
    check("game port (one): another server's rule on the port keeps its owner",
          ("27016", "ALLOW", "gameb") in _fu1.left()
          and not any(r[0] == "27016" and r[2] == "gamea" for r in _fu1.left()),
          "left=%r %r" % (_fu1.left(), _gp_b))
    check("game port (one): ...an operator's DENY stays, and the port is not reported opened",
          ("3306", "DENY", "operator-db") in _fu1.left() and _gp_d[0] == 0,
          "left=%r %r" % (_fu1.left(), _gp_d))
    check("game ports: ...and what is open is reported: a port another ALLOW holds is open, one a "
          "DENY holds is not",
          _op[0] == [27015, 27016, 27017, 27018] and "3306" in _op[1], repr(_op))
    _w = _wire(verbs={"ufw-status": ("", "SSH command timed out", -1)})
    _op = _H.remote_ufw_allow_game_ports(_p8_srv(), [27015, 27016], "gamea")
    check("game ports: a firewall that cannot be read is opened as before — a busy host must not "
          "leave a new server closed",
          _op[0] == [27015, 27016] and len(_w.verbs_called("ufw-allow-port")) == 2, repr(_op))

    # ── delete by number: an unverifiable firewall refuses ────────────────────────────────────
    _w = _wire()
    for _bad in ("x", None, 0, -3):
        check("ufw delete: rule number %r refused unsent" % (_bad,),
              _H.remote_ufw_delete_rule(_p8_srv(), _bad) == (False, "Invalid rule number")
              and _w.calls == [])
    eq("ufw delete: a non-string rule identity is refused",
       _H.remote_ufw_delete_rule(_p8_srv(), 3, expect_key=["x"]), (False, "Invalid rule identity"))
    _sm_firewall.remote_ufw_status = lambda s: (_ for _ in ()).throw(ConnectionError("down"))
    _dr = _H.remote_ufw_delete_rule(_p8_srv(auth_method="key"), 3)
    check("ufw delete: a status read that RAISES refuses — 'could not check' is not 'safe'",
          _dr[0] is False and "Couldn't read the firewall" in _dr[1] and _w.calls == [], repr(_dr))
    _sm_firewall.remote_ufw_status = lambda s: {"installed": False, "groups": [], "unreachable": True}
    check("ufw delete: an unreachable status refuses too",
          "Couldn't read the firewall" in _H.remote_ufw_delete_rule(_p8_srv(), 3)[1])
    _sm_firewall.remote_ufw_status = lambda s: {"installed": False, "groups": []}
    eq("ufw delete: ufw genuinely absent is said as itself",
       _H.remote_ufw_delete_rule(_p8_srv(), 3),
       (False, "UFW isn't installed on this host, so there's no rule 3 to delete."))
    _sm_firewall.remote_ufw_status = lambda s: {"installed": True, "groups": [
        {"key": "k-ssh", "nums": [1, 4], "protected": True, "protect_reason": "last SSH rule"},
        {"key": "k-game", "nums": [3], "protected": False}]}
    check("ufw delete: a key that no longer sits at that number removes nothing",
          "no longer the rule" in _H.remote_ufw_delete_rule(_p8_srv(), 3, expect_key="k-ssh")[1]
          and _w.calls == [])
    eq("ufw delete: a protected rule is refused with its reason",
       (_H.remote_ufw_delete_rule(_p8_srv(), 4), _w.calls), ((False, "last SSH rule"), []))
    eq("ufw delete: an unprotected rule that still matches its key is deleted by number",
       (_H.remote_ufw_delete_rule(_p8_srv(), 3, expect_key="k-game"), _w.verbs_called()),
       ((True, "Rule 3 deleted"), [("ufw-delete-num", [3])]))
    _n_status = {"n": 0}

    def _count_status(s):
        _n_status["n"] += 1
        return {"installed": True, "groups": []}
    _sm_firewall.remote_ufw_status = _count_status
    _wire(verbs={"ufw-delete-num": ("", "ERROR: Could not find rule '9'", 1)})
    eq("ufw delete: force=True without a key skips the read entirely and reports ufw's refusal",
       (_H.remote_ufw_delete_rule(_p8_srv(), 9, force=True), _n_status["n"]),
       ((False, "ERROR: Could not find rule '9'"), 0))

    # ── game ports ─────────────────────────────────────────────────────────────────────────────
    _w = _wire()
    eq("game port: an out-of-range port is (0, Invalid port), unsent",
       (_H.remote_ufw_allow_game_port(_p8_srv(), 70000), _w.calls), ((0, "Invalid port"), []))
    _gp1 = _H.remote_ufw_allow_game_port(_p8_srv(), "27015", "cs2`id`server")
    eq("game port: one bare rule tagged with the server's safe name",
       (_gp1[0], [c for c in _w.verbs_called() if c[0].startswith("ufw-allow")]),
       (1, [("ufw-allow-port", ["27015", "cs2idserver"])]))
    check("game port: ...and the answer says it is open", "27015" in _gp1[1] and "opened" in _gp1[1],
          repr(_gp1))
    _w = _wire()
    _H.remote_ufw_allow_game_port(_p8_srv(), 27015, "$()")
    eq("game port: a name with nothing safe in it is tagged 'Game'",
       [c for c in _w.verbs_called() if c[0].startswith("ufw-allow")][-1][1][1], "Game")
    _wire(verbs={"ufw-allow-port": lambda a: ("", "", 1) if a[0] == "27016" else ("", "", 0)})
    eq("game ports: the list is de-duplicated and sorted, and only what OPENED is reported",
       _H.remote_ufw_allow_game_ports(_p8_srv(), [27016, "27015", 27015, None, 0], "cs2"),
       ([27015], "opened 1 port(s): 27015"))
    _wire(verbs={"ufw-allow-port": ("", "", 1)})
    eq("game ports: nothing opened says 'none'", _H.remote_ufw_allow_game_ports(_p8_srv(), [1]),
       ([], "opened 0 port(s): none"))

    # ── close_by_name: re-read before every delete, retry a rule that MOVED ────────────────────
    def _cbn3(*a, **k):
        """remote_ufw_close_by_name, its result padded to three values (the pre-fix one had two)."""
        return tuple(_H.remote_ufw_close_by_name(*a, **k)) + (None,) * 3

    def _cgp3(*a, **k):
        """remote_ufw_close_game_port, likewise."""
        return tuple(_H.remote_ufw_close_game_port(*a, **k)) + (None,) * 3

    eq("close by name: a name with nothing safe in it deletes nothing",
       _H.remote_ufw_close_by_name(_p8_srv(), "$();|&"), (0, "no name", []))

    def _cbn_group(key, port, nums, comment="cs2server"):
        """A group as remote_ufw_status builds it for a bare public allow."""
        return {"comment": comment, "key": key, "nums": nums, "action": "ALLOW", "direction": "IN",
                "scope": "Any address", "proto_label": "BOTH", "port_num": port,
                "port_label": port, "is_iface": False}
    _cbn_rules = [_cbn_group("k1", "27015", [2, 6]), _cbn_group("k2", "27016", [4]),
                  _cbn_group("k3", "27017", [5], "other")]
    _sm_firewall.remote_ufw_status = lambda s: {"installed": True, "enabled": True,
                                                "groups": [dict(g, nums=list(g["nums"]))
                                                           for g in _cbn_rules if g["nums"]]}
    _cbn_del = []

    def _cbn_delete(server, n, force=False, expect_key=None):
        _cbn_del.append((n, expect_key))
        if expect_key == "k2":
            return False, "protected"
        for g in _cbn_rules:
            if n in g["nums"]:
                g["nums"].remove(n)
        return True, "deleted"
    _H.remote_ufw_delete_rule = _cbn_delete
    _wire()
    _cbn = _H.remote_ufw_close_by_name(_p8_srv(), "cs2server")
    check("close by name: only the tagged rules go, highest number first, each named by its key; "
          "a refused one is tried three times, each against a fresh read, then NAMED as still open",
          _cbn == (2, "2 rule(s) removed for cs2server. Still open, as it could not be removed: "
                      "27016 — remove it from the firewall rules on the host's Network tab.",
                   ["Still open, as it could not be removed: 27016 — remove it from the firewall "
                    "rules on the host's Network tab."])
          and _cbn_del == [(6, "k1"), (4, "k2"), (4, "k2"), (4, "k2"), (2, "k1")],
          "result=%r deletes=%r" % (_cbn, _cbn_del))
    _sm_firewall.remote_ufw_status = lambda s: {"installed": False, "groups": [], "unreachable": True}
    eq("close by name: an unreachable firewall deletes nothing, and says the rules may still be open",
       _H.remote_ufw_close_by_name(_p8_srv(), "cs2server"),
       (0, "0 rule(s) removed for cs2server. " + _H.UFW_UNREAD_NOTE, [_H.UFW_UNREAD_NOTE]))
    _sm_firewall.remote_ufw_status = lambda s: {"installed": True, "enabled": False, "groups": []}
    _cbn = _cbn3(_p8_srv(), "cs2server")
    check("close by name: an INACTIVE ufw lists no rules, stored ones included — that is said, not "
          "read as 'nothing to remove'",
          _cbn[0] == 0 and len(_cbn[2] or ()) == 1 and "UFW is not active" in _cbn[2][0], repr(_cbn))
    _H.remote_ufw_delete_rule = _h_saved["remote_ufw_delete_rule"]
    _sm_firewall.remote_ufw_status = _h_fw_saved["remote_ufw_status"]

    # ── the cleanup and "Open all ports" against ufw 0.36.2's own listing ─────────────────────
    # _Ufw36 prints `ufw status numbered` the way the test VPS (ufw 0.36.2) printed it
    # on 2026-09-29: a rule from anywhere is listed TWICE, its IPv4 row in the first block and its
    # (v6) twin in the second, numbered as one list — so one inserted row moves every number after
    # it. A rule from one IPv4 source has no twin. `allow` appends to the end of each block
    # (updating a rule that differs only in comment or action), `add(top=True)` is `prepend`, and
    # a delete by number removes that one row. The first check below proves the fixture prints
    # exactly what the VPS printed.
    class _Ufw36:
        HDR = ("Status: active\n\n     To                         Action      From\n"
               "     --                         ------      ----\n")

        def __init__(self, *rules):
            self.v4, self.v6, self.reads, self.hook = [], [], 0, None
            for r in rules:
                self.add(*r)

        def add(self, to, action="ALLOW", frm="Anywhere", comment="", top=False):
            for fam, fam_ok in ((self.v4, True), (self.v6, frm == "Anywhere")):
                if fam_ok:
                    fam.insert(0 if top else len(fam), [to, action, frm, comment])

        @staticmethod
        def _row(r, v6):
            to, action, frm, comment = r
            if v6:
                to = to.replace(" on ", " (v6) on ") if " on " in to else to + " (v6)"
                frm += " (v6)"
            return ("%-26s %-11s %-26s" % (to, action + " IN", frm)
                    + (" # " + comment if comment else ""))

        def rows(self):
            return [self._row(r, False) for r in self.v4] + [self._row(r, True) for r in self.v6]

        def status(self, _a):
            self.reads += 1
            if self.hook:
                self.hook(self, self.reads)
            return (self.HDR + "".join("[%2d] %s\n" % (i, r) for i, r in enumerate(self.rows(), 1)),
                    "", 0)

        def delete_num(self, a):
            n = int(a[0])
            if not 1 <= n <= len(self.v4) + len(self.v6):
                return ("ERROR: Could not find rule '%d'" % n, "", 1)
            if n <= len(self.v4):
                del self.v4[n - 1]
                return ("Rule deleted", "", 0)
            del self.v6[n - 1 - len(self.v4)]
            return ("Rule deleted (v6)", "", 0)

        def delete_num_if(self, a):
            """ufw-delete-num-if: rule n's text must still be the text the panel sent."""
            rows, n = self.rows(), int(a[0])
            if not (1 <= n <= len(rows) and " ".join(rows[n - 1].split()) == a[1]):
                return ("ufw-delete-num-if: rule %d is no longer the rule that was checked" % n,
                        "", 3)
            return self.delete_num(a[:1])

        def allow(self, a):
            to, comment = a[0], (a[1] if len(a) > 1 else "")
            same = [r for r in self.v4 + self.v6 if r[0] == to and r[2] == "Anywhere"]
            if not same:
                self.add(to, "ALLOW", "Anywhere", comment)
                return ("Rule added\nRule added (v6)", "", 0)
            if all(r[1:] == ["ALLOW", "Anywhere", comment] for r in same):
                return ("Skipping adding existing rule\nSkipping adding existing rule (v6)", "", 0)
            for r in same:
                r[1], r[3] = "ALLOW", comment
            return ("Rule updated\nRule updated (v6)", "", 0)

        def left(self):
            return [re.sub(r"\s+", " ", r).strip() for r in self.rows()]

        def verbs(self):
            return {"ufw-status": self.status, "ufw-delete-num": self.delete_num,
                    "ufw-delete-num-if": self.delete_num_if, "ufw-allow-port": self.allow}

    # The VPS's baseline rules, then the two probeH allows it tagged for scenario h.
    _VPS_BASE = (("Anywhere on tailscale0", "ALLOW", "Anywhere", ""),
                 ("28960", "ALLOW", "Anywhere", "codserver"),
                 ("27015", "ALLOW", "Anywhere", "gmodserver"),
                 ("22/tcp", "ALLOW", "Anywhere", "SSH panel"))
    _VPS_H = _VPS_BASE + (("47826", "ALLOW", "Anywhere", "probeH"),
                          ("47827", "ALLOW", "Anywhere", "probeH"))
    _u = _Ufw36(*_VPS_H)
    eq("ufw 0.36.2 fixture: prints scenario h's table exactly as the VPS printed it",
       _u.status(None)[0].splitlines(), [
           "Status: active", "",
           "     To                         Action      From",
           "     --                         ------      ----",
           "[ 1] Anywhere on tailscale0     ALLOW IN    Anywhere                  ",
           "[ 2] 28960                      ALLOW IN    Anywhere                   # codserver",
           "[ 3] 27015                      ALLOW IN    Anywhere                   # gmodserver",
           "[ 4] 22/tcp                     ALLOW IN    Anywhere                   # SSH panel",
           "[ 5] 47826                      ALLOW IN    Anywhere                   # probeH",
           "[ 6] 47827                      ALLOW IN    Anywhere                   # probeH",
           "[ 7] Anywhere (v6) on tailscale0 ALLOW IN    Anywhere (v6)             ",
           "[ 8] 28960 (v6)                 ALLOW IN    Anywhere (v6)              # codserver",
           "[ 9] 27015 (v6)                 ALLOW IN    Anywhere (v6)              # gmodserver",
           "[10] 22/tcp (v6)                ALLOW IN    Anywhere (v6)              # SSH panel",
           "[11] 47826 (v6)                 ALLOW IN    Anywhere (v6)              # probeH",
           "[12] 47827 (v6)                 ALLOW IN    Anywhere (v6)              # probeH"])
    _VPS_AFTER_BASE = ["Anywhere on tailscale0 ALLOW IN Anywhere",
                       "28960 ALLOW IN Anywhere # codserver", "27015 ALLOW IN Anywhere # gmodserver",
                       "22/tcp ALLOW IN Anywhere # SSH panel"]
    _VPS_AFTER_V6 = ["Anywhere (v6) on tailscale0 ALLOW IN Anywhere (v6)",
                     "28960 (v6) ALLOW IN Anywhere (v6) # codserver",
                     "27015 (v6) ALLOW IN Anywhere (v6) # gmodserver",
                     "22/tcp (v6) ALLOW IN Anywhere (v6) # SSH panel"]

    # Defect: the VPS's scenario h. A rule prepended between the cleanup's read and the delete's
    # fresh read (what the auto-block does) moved rule 12 — 47827's v6 twin — onto `22/tcp (v6)`.
    # expect_key refused that delete, as it should, and the cleanup then gave 47827 up for good:
    # it stayed open, v4 and v6, under "2 rule(s) removed for probeH".
    _u = _Ufw36(*_VPS_H)
    _u.hook = lambda u, n: n == 2 and u.add("47829", comment="intruder", top=True)
    _wire(verbs=_u.verbs())
    _r = _cbn3(_p8_srv(), "probeH")
    check("close by name: a rule whose number MOVED between the read and the delete is read again "
          "and removed — the server's port does not stay open, v4 or v6",
          not any("probeH" in r for r in _u.left()) and _r[:3] == (4, "4 rule(s) removed for probeH",
                                                                    []),
          "result=%r left=%r" % (_r, _u.left()))
    check("close by name: ...and nothing else went — the rule the stale number named, the inserted "
          "rule and the other servers' rules all stay",
          _u.left() == (["47829 ALLOW IN Anywhere # intruder"] + _VPS_AFTER_BASE
                        + ["47829 (v6) ALLOW IN Anywhere (v6) # intruder"] + _VPS_AFTER_V6),
          "left=%r" % (_u.left(),))

    # The firewall changing under EVERY delete (an auto-block deny prepended each time): each rule
    # gets three tries, then the cleanup stops and names what is still open instead of reporting a
    # clean result.
    _u = _Ufw36(*_VPS_H)
    _denied = []
    _u.hook = lambda u, n: n % 2 == 0 and (_denied.append(n), u.add(
        "Anywhere", "DENY", "203.0.113.%d" % n, "panel-autoblock", top=True))
    _w = _wire(verbs=_u.verbs())
    _r = _cbn3(_p8_srv(), "probeH")
    check("close by name: a rule that keeps moving is tried three times against a fresh read, not "
          "forever — then the cleanup stops",
          _u.reads == 13 and not _w.verbs_called("ufw-delete-num")
          and not _w.verbs_called("ufw-delete-num-if"),
          "reads=%d deletes=%r" % (_u.reads, _w.verbs_called("ufw-delete-num")))
    check("close by name: ...and what stayed open is NAMED in the result, not counted as removed",
          _r[0] == 0 and _r[2] == ["Still open, as it could not be removed: 47826, 47827 — remove "
                                   "them from the firewall rules on the host's Network tab."]
          and _r[1].endswith(_r[2][0]), "result=%r" % (_r,))
    check("close by name: ...while every auto-block deny it raced stays (nothing about the "
          "auto-block changes)",
          _denied and sorted(r for r in _u.left() if "panel-autoblock" in r)
          == sorted("Anywhere DENY IN 203.0.113.%d # panel-autoblock" % n for n in _denied),
          "inserted=%r left=%r" % (_denied, _u.left()))

    # The same race on remote_ufw_close_game_port, which had the same give-up-at-once loop: 47827's
    # rules are ONE group (v4 + v6), so one moved number used to give up both rows.
    _u = _Ufw36(*_VPS_H)
    _u.hook = lambda u, n: n == 2 and u.add("47829", comment="intruder", top=True)
    _wire(verbs=_u.verbs())
    _r = _cgp3(_p8_srv(), 47827, "probeH")
    check("close game port: a rule whose number moved is read again and removed, v4 and v6",
          _r[:3] == (2, "Port 47827: 2 rule(s) removed", [])
          and not any("47827" in r for r in _u.left()) and len(_u.left()) == 12,
          "result=%r left=%r" % (_r, _u.left()))
    _u = _Ufw36(*_VPS_H)
    _u.hook = lambda u, n: n % 2 == 0 and u.add("Anywhere", "DENY", "203.0.113.%d" % n,
                                                "panel-autoblock", top=True)
    _wire(verbs=_u.verbs())
    _r = _cgp3(_p8_srv(), 47827, "probeH")
    check("close game port: ...and one that keeps moving is tried three times, then named as still "
          "open",
          _u.reads == 7 and _r[0] == 0
          and _r[2] == ["Still open, as it could not be removed: 47827 — remove it from the firewall "
                        "rules on the host's Network tab."], "reads=%d result=%r" % (_u.reads, _r))

    # Defect: the VPS's scenario i. The uninstall's name cleanup took every rule carrying the name —
    # an operator's DENY, a LIMIT, an allow from one network: 7 rules — although the panel makes
    # none of those. And it had no protected-port check, so a `22` allow tagged with the server
    # (what the old "Open all ports" takeover could leave) was guarded only by the last-way-in check.
    _VPS_I = _VPS_BASE + (("47826", "ALLOW", "Anywhere", "probeA"),
                          ("47828", "DENY", "Anywhere", "probeA"),
                          ("47829/tcp", "LIMIT", "Anywhere", "probeA"),
                          ("47810/tcp", "ALLOW", "10.0.0.0/8", "probeA"),
                          ("47830/udp", "ALLOW", "Anywhere", "probeA"),
                          ("22", "ALLOW", "Anywhere", "probeA"),
                          ("2222/tcp", "ALLOW", "Anywhere", "probeA"))
    _u = _Ufw36(*_VPS_I)
    _w = _wire(verbs=dict(_u.verbs(), **{"sshd-effective-config": ("port 22\n", "", 0)}))
    _r = _cbn3(_p8_srv(port=2222), "probeA")
    check("close by name: the server's own public allows go, v4 and v6 — bare and /udp (positive "
          "control)",
          _r[0] == 4 and not any(("47826" in r or "47830" in r) for r in _u.left()),
          "result=%r left=%r" % (_r, _u.left()))
    check("close by name: a DENY, a LIMIT and an allow from one network carrying the name are left "
          "— the panel makes none of those",
          all(any(r.startswith(p) for r in _u.left()) for p in (
              "47828 DENY", "47828 (v6) DENY", "47829/tcp LIMIT", "47829/tcp (v6) LIMIT",
              "47810/tcp ALLOW IN 10.0.0.0/8")), "left=%r" % (_u.left(),))
    check("close by name: an allow tagged with the server on SSH's port, or on the port the panel "
          "connects on, is never deleted",
          all(any(r.startswith(p) for r in _u.left()) for p in (
              "22 ALLOW IN Anywhere # probeA", "22 (v6) ALLOW", "2222/tcp ALLOW", "2222/tcp (v6)"))
          and _w.verbs_called("sshd-effective-config"), "left=%r" % (_u.left(),))
    check("close by name: ...and every rule it left is NAMED in the result",
          _r[2] == [("Left in place, as the panel does not make rules like these: 47828 DENY, "
                     "47829/tcp LIMIT, 47810/tcp from 10.0.0.0/8."),
                    "Left in place on SSH's or the panel's own port: 22, 2222/tcp."]
          and _r[1] == "4 rule(s) removed for probeA. " + " ".join(_r[2]), "result=%r" % (_r,))

    # ── what is left on the uninstalled server's own ports, with NO name on it, is named ──────
    # Defect, from the VPS: the Firewall page's rate limit (remote_ufw_limit_port) writes an
    # UNTAGGED `N/tcp LIMIT` (the ufw-limit-port verb takes no comment), splitting the server's
    # tagged bare allow into that LIMIT and a tagged `N/udp` allow. Uninstall removed the udp half
    # and reported a clean result, and the port stayed open, rate limited, with nobody told.
    # _Ufw36L adds the two verbs the limit uses, as ufw 0.36's set_rule does them, and outbound
    # rows as the VPS printed them; the first check proves it prints the VPS's own table.
    class _Ufw36L(_Ufw36):
        @staticmethod
        def _row(r, v6):
            to, action, frm, comment = r
            if not action.endswith(" OUT"):
                return _Ufw36._row(r, v6)
            if v6:
                to, frm = to + " (v6)", frm + " (v6)"
            return "%-26s %-11s %-26s (out)" % (to, action, frm)

        def limit(self, a):
            """`ufw limit <spec>`: a rule differing only in action or comment is REPLACED in place,
            by one with no comment; otherwise the limit is appended."""
            same = [r for r in self.v4 + self.v6 if r[0] == a[0] and r[2] == "Anywhere"
                    and not r[1].endswith(" OUT")]
            if not same:
                self.add(a[0], "LIMIT")
                return ("Rule added\nRule added (v6)", "", 0)
            for r in same:
                r[1], r[3] = "LIMIT", ""
            return ("Rule updated\nRule updated (v6)", "", 0)

        def delete_allow(self, a):
            """`ufw delete allow <spec>` with no comment: every public inbound ALLOW on the spec."""
            n = len(self.v4) + len(self.v6)
            for fam in (self.v4, self.v6):
                fam[:] = [r for r in fam if not (r[0] == a[0] and r[1:3] == ["ALLOW", "Anywhere"])]
            if n == len(self.v4) + len(self.v6):
                return ("Could not delete non-existent rule\nCould not delete non-existent rule (v6)", "", 0)
            return ("Rule deleted\nRule deleted (v6)", "", 0)

        def verbs(self):
            return dict(super().verbs(), **{"ufw-limit-port": self.limit,
                                            "ufw-delete-allow-port": self.delete_allow})

    def _own_ports_cbn(*a, **k):
        """remote_ufw_close_by_name with `ports`; a signature that lacks it reads as a result."""
        try:
            return tuple(_H.remote_ufw_close_by_name(*a, **k))
        except TypeError as e:
            return ("no such signature", str(e), None)

    def _own_ports_cgp(*a, **k):
        """remote_ufw_close_game_port with `ports`, likewise."""
        try:
            return tuple(_H.remote_ufw_close_game_port(*a, **k))
        except TypeError as e:
            return ("no such signature", str(e), None)

    # The VPS's scenario L: probeL's port opened as an install opens it, its tcp rate limited from
    # the Firewall page, an untagged limit on another port, and an OUTBOUND rule on the number.
    _u = _Ufw36L(*_VPS_BASE)
    _wire(verbs=_u.verbs())
    _H.remote_ufw_allow_game_ports(_p8_srv(), [47856], "probeL")
    _lim = _H.remote_ufw_limit_port(_p8_srv(), 47856, "tcp")
    _u.add("47858/tcp", "LIMIT")
    _u.add("47856/tcp", "ALLOW OUT")
    eq("ufw 0.36.2 fixture: an install's allow, the Firewall page's limit and an outbound rule "
       "print exactly as the VPS printed them",
       (_lim[0], _u.status(None)[0].splitlines()[4:]), (True, [
           "[ 1] Anywhere on tailscale0     ALLOW IN    Anywhere                  ",
           "[ 2] 28960                      ALLOW IN    Anywhere                   # codserver",
           "[ 3] 27015                      ALLOW IN    Anywhere                   # gmodserver",
           "[ 4] 22/tcp                     ALLOW IN    Anywhere                   # SSH panel",
           "[ 5] 47856/tcp                  LIMIT IN    Anywhere                  ",
           "[ 6] 47856/udp                  ALLOW IN    Anywhere                   # probeL",
           "[ 7] 47858/tcp                  LIMIT IN    Anywhere                  ",
           "[ 8] 47856/tcp                  ALLOW OUT   Anywhere                   (out)",
           "[ 9] Anywhere (v6) on tailscale0 ALLOW IN    Anywhere (v6)             ",
           "[10] 28960 (v6)                 ALLOW IN    Anywhere (v6)              # codserver",
           "[11] 27015 (v6)                 ALLOW IN    Anywhere (v6)              # gmodserver",
           "[12] 22/tcp (v6)                ALLOW IN    Anywhere (v6)              # SSH panel",
           "[13] 47856/tcp (v6)             LIMIT IN    Anywhere (v6)             ",
           "[14] 47856/udp (v6)             ALLOW IN    Anywhere (v6)              # probeL",
           "[15] 47858/tcp (v6)             LIMIT IN    Anywhere (v6)             ",
           "[16] 47856/tcp (v6)             ALLOW OUT   Anywhere (v6)              (out)"]))
    _r = _own_ports_cbn(_p8_srv(), "probeL", ports=[47856])
    check("own ports: an untagged LIMIT left on the server's own port is NAMED in what is left — "
          "and not deleted",
          _r == (2, "2 rule(s) removed for probeL. Left in place on its port: 47856/tcp LIMIT.",
                 ["Left in place on its port: 47856/tcp LIMIT."])
          and "47856/tcp LIMIT IN Anywhere" in _u.left()
          and "47856/tcp (v6) LIMIT IN Anywhere (v6)" in _u.left(),
          "result=%r left=%r" % (_r, _u.left()))
    check("own ports: ...while a rule on another port, and an outbound rule on the same number, "
          "are not named",
          "47858" not in str(_r) and "OUT" not in str(_r), repr(_r))
    _u = _Ufw36L(*_VPS_BASE + (("47857", "ALLOW", "Anywhere", "probeM"),
                               ("47858/tcp", "LIMIT", "Anywhere", "")))
    _wire(verbs=_u.verbs())
    eq("own ports: a clean cleanup names nothing (control)",
       _own_ports_cbn(_p8_srv(), "probeM", ports=[47857]), (2, "2 rule(s) removed for probeM", []))
    # Which rules on the block are named: none with a name on it (another server's or service's —
    # whoever named it still needs it), none on SSH's port, and every other one that still admits
    # or refuses traffic to it — a range covering it, a rule from one network.
    _u = _Ufw36L(*_VPS_BASE + (("47856", "ALLOW", "Anywhere", "probeN"),
                               ("47856/udp", "ALLOW", "Anywhere", "voicebridge"),
                               ("47850:47860/udp", "DENY", "Anywhere", ""),
                               ("47855,47857/tcp", "DENY", "Anywhere", ""),
                               ("47857/tcp", "ALLOW", "10.0.0.0/8", ""),
                               ("22", "ALLOW", "Anywhere", "")))
    _wire(verbs=_u.verbs())
    _r = _own_ports_cbn(_p8_srv(), "probeN", ports=[22, 47856, 47857])
    check("own ports: a range or a list covering the block and a rule from one network are named; "
          "another name's rule and SSH's port are not",
          _r[2] == ["Left in place on its ports: 47850:47860/udp DENY, 47855,47857/tcp DENY, "
                    "47857/tcp from some addresses."]
          and _r[0] == 2, "result=%r" % (_r,))
    eq("own ports: ...and a caller that passes no ports is answered as before",
       _own_ports_cbn(_p8_srv(), "probeN"), (0, "0 rule(s) removed for probeN", []))
    # A block that starts on SSH's port (a server imported onto 22, as smoke's fwsshsrv is): the
    # sweep is refused there, but the rest of the block is still read and named, and 22 never is.
    _u = _Ufw36L(*_VPS_BASE + (("22", "ALLOW", "Anywhere", ""),
                               ("23/tcp", "LIMIT", "Anywhere", "")))
    _wire(verbs=_u.verbs())
    eq("own ports (legacy sweep): on SSH's port nothing is taken, and the block's other port is "
       "still named",
       _own_ports_cgp(_p8_srv(), 22, legacy=True, ports=[22, 23]),
       (0, "Port 22: 0 rule(s) removed. Left in place on its port: 23/tcp LIMIT.",
        ["Left in place on its port: 23/tcp LIMIT."]))
    eq("own ports: ...and a tagged cleanup given ports does not name SSH's port either",
       _own_ports_cgp(_p8_srv(), 23, "probeX", ports=[22, 23]),
       (0, "Port 23: 0 rule(s) removed. Left in place on its port: 23/tcp LIMIT.",
        ["Left in place on its port: 23/tcp LIMIT."]))
    # The legacy sweep runs LAST when it runs, and names the block from its own last read: the
    # untagged allow it takes is gone, so it is not named as left, and one that would not go is
    # named once — as still open — not a second time as left in place.
    _u = _Ufw36L(*_VPS_BASE + (("47856", "ALLOW", "Anywhere", ""),))
    _wire(verbs=_u.verbs())
    _H.remote_ufw_limit_port(_p8_srv(), 47856, "tcp")
    _r = _own_ports_cgp(_p8_srv(), 47856, legacy=True, ports=[47856])
    check("own ports (legacy sweep): the untagged allow it takes goes, and only the LIMIT is named",
          _r == (2, "Port 47856: 2 rule(s) removed. Left in place on its port: 47856/tcp LIMIT.",
                 ["Left in place on its port: 47856/tcp LIMIT."])
          and not any("47856/udp" in r for r in _u.left()), "result=%r left=%r" % (_r, _u.left()))
    _u = _Ufw36L(*_VPS_BASE + (("47856/udp", "ALLOW", "Anywhere", ""),
                               ("47856/tcp", "LIMIT", "Anywhere", "")))
    _u.hook = lambda u, n: n % 2 == 0 and u.add("Anywhere", "DENY", "203.0.113.%d" % n,
                                                "panel-autoblock", top=True)
    _wire(verbs=_u.verbs())
    _r = _own_ports_cgp(_p8_srv(), 47856, legacy=True, ports=[47856])
    check("own ports (legacy sweep): a rule it could not remove is named once, as still open",
          _r[0] == 0 and _r[2] == [
              ("Still open, as it could not be removed: 47856/udp — remove it from the firewall "
               "rules on the host's Network tab."), "Left in place on its port: 47856/tcp LIMIT."], "result=%r" % (_r,))
    # A port the server's own tagged allow was on is its own too, inside its game's span or not:
    # the install tags the ports LinuxGSM reports, and Rust's Query port (28017 by LinuxGSM's
    # default) sits outside the 2-port span the panel reserves. A limit there was the item's defect
    # again: neither removed nor named. Unless another server holds the port — then it is theirs.
    _OWN_Q = _VPS_BASE + (("47840", "ALLOW", "Anywhere", "probeR"),
                          ("47842/udp", "ALLOW", "Anywhere", "probeR"),
                          ("47842/tcp", "LIMIT", "Anywhere", ""),
                          ("47844/tcp", "LIMIT", "Anywhere", ""))
    _u = _Ufw36L(*_OWN_Q)
    _wire(verbs=_u.verbs())
    _own_seen = set()
    _r = _own_ports_cbn(_p8_srv(), "probeR", ports=[47840, 47841], tagged=_own_seen)
    check("own ports: a port its own tagged allow was on, outside its game's span, is its own too "
          "— the untagged LIMIT there is named",
          _r == (4, "4 rule(s) removed for probeR. Left in place on its ports: 47842/tcp LIMIT.",
                 ["Left in place on its ports: 47842/tcp LIMIT."])
          and "47842/tcp LIMIT IN Anywhere" in _u.left(), "result=%r left=%r" % (_r, _u.left()))
    check("own ports: ...and the ports its tagged allows were on are handed back, for a sweep that "
          "names what is left instead", _own_seen == {47840, 47842}, repr(_own_seen))
    _u = _Ufw36L(*_OWN_Q)
    _wire(verbs=_u.verbs())
    eq("own ports: ...unless another server holds that port: its LIMIT there is that server's",
       _own_ports_cbn(_p8_srv(), "probeR", ports=[47840, 47841], held={47842}),
       (4, "4 rule(s) removed for probeR", []))
    # Which rules the answer names, and how. A rule on one interface and one to one of the host's
    # addresses (ufw prints the destination before the port) keep the port open as surely. And the
    # answer goes to whoever may uninstall the server, while reading the host's rules takes Manage
    # Remotes: an operator's allow from a home address, or an interface's name, is not theirs.
    _u = _Ufw36L(*_VPS_BASE + (("47856", "ALLOW", "Anywhere", "probeS"),
                               ("47857 on eth1", "ALLOW", "Anywhere", ""),
                               ("47857/tcp", "ALLOW", "198.51.100.7", "")))
    _u.v4.append(["203.0.113.10 47856/tcp", "LIMIT", "Anywhere", ""])
    _wire(verbs=_u.verbs())
    _r = _own_ports_cbn(_p8_srv(), "probeS", ports=[47856, 47857])
    check("own ports: a rule on one interface, one from one address and one to one of the host's "
          "addresses are named too",
          _r[0] == 2 and _r[2] == ["Left in place on its ports: 47857 on one interface, 47857/tcp "
                                   "from some addresses, 47856/tcp LIMIT to one address."],
          "result=%r" % (_r,))
    check("own ports: ...naming no interface, source or destination — those are the host's, which "
          "only Manage Remotes reads",
          not any(s in str(_r) for s in ("eth1", "198.51.100.7", "203.0.113.10")), repr(_r))

    # ── "Open all ports" never reports a port open that an existing rule still blocks ─────────
    # Defect: the VPS's scenario c4. With `deny 47824/tcp` in place the bare allow went in after it
    # and 47824 was reported opened: only BARE rules were looked at, and TCP still met the DENY.
    def _first(u, port, proto):
        f = _H._ufw_first_public_rule(u.status(None)[0], port, proto)
        return re.sub(r"\s+", " ", f["detail"]).strip() if f else None
    _u = _Ufw36(*_VPS_BASE + (("47824/tcp", "DENY", "Anywhere", ""),))
    _w = _wire(verbs=_u.verbs())
    _op = _H.remote_ufw_allow_game_ports(_p8_srv(), [47824], "probeB")
    check("game ports: a port a per-protocol DENY still blocks is NOT reported opened",
          _op[0] == [] and "47824/tcp DENY" in _op[1], repr(_op))
    check("game ports: ...the DENY is still what TCP meets, and only UDP — which no rule named — "
          "gets this server's allow",
          _first(_u, 47824, "tcp") == "47824/tcp DENY IN Anywhere"
          and _first(_u, 47824, "udp") == "47824/udp ALLOW IN Anywhere # probeB"
          and [a for _v, a in _w.verbs_called("ufw-allow-port")] == [["47824/udp", "probeB"]],
          "tcp=%r udp=%r allows=%r" % (_first(_u, 47824, "tcp"), _first(_u, 47824, "udp"),
                                       _w.verbs_called("ufw-allow-port")))
    # Scenario c2: `limit 47817/tcp` plus the bare allow was "opened 1". TCP meets the LIMIT (let
    # in, rate limited) and UDP the allow, so the port IS open on both — the claim is honest; what
    # it did not say is that TCP is somebody's LIMIT. It says so now.
    _u = _Ufw36(*_VPS_BASE + (("47817/tcp", "LIMIT", "Anywhere", ""),))
    _wire(verbs=_u.verbs())
    _op = _H.remote_ufw_allow_game_ports(_p8_srv(), [47817], "probeB")
    check("game ports: a port a LIMIT holds for TCP is open, and the LIMIT is named as what TCP is "
          "left to",
          _op == ([47817], "opened 1 port(s): 47817; left to an existing rule: 47817/tcp LIMIT")
          and _first(_u, 47817, "tcp") == "47817/tcp LIMIT IN Anywhere"
          and _first(_u, 47817, "udp") == "47817/udp ALLOW IN Anywhere # probeB", repr(_op))
    # Scenario c1 and c3: a bare DENY / LIMIT decides both protocols, and nothing is added.
    for _act, _open in (("DENY", []), ("LIMIT", [47819])):
        _u = _Ufw36(*_VPS_BASE + (("47819", _act, "Anywhere", ""),))
        _w = _wire(verbs=_u.verbs())
        _op = _H.remote_ufw_allow_game_ports(_p8_srv(), [47819], "probeB")
        check("game ports: a bare %s decides both protocols — nothing added, reported %s, and "
              "named" % (_act, "open" if _open else "not open"),
              _op[0] == _open and ("47819 %s" % _act) in _op[1]
              and not _w.verbs_called("ufw-allow-port"), repr((_op, _w.verbs_called())))
    _u = _Ufw36(*_VPS_BASE + (("47811:47813/udp", "DENY", "Anywhere", "operator"),))
    _wire(verbs=_u.verbs())
    _op = _H.remote_ufw_allow_game_ports(_p8_srv(), [47812], "probeB")
    check("game ports: a DENY RANGE covering the port blocks its protocol too",
          _op[0] == [] and "47811:47813/udp DENY" in _op[1]
          and _first(_u, 47812, "udp") == "47811:47813/udp DENY IN Anywhere # operator",
          repr(_op))
    _u = _Ufw36(*_VPS_BASE)
    _wire(verbs=_u.verbs())
    _op = _H.remote_ufw_allow_game_ports(_p8_srv(), [47826], "probeB")
    check("game ports: a port no rule names still gets one bare allow, v4 and v6, and is reported "
          "opened (positive control)",
          _op == ([47826], "opened 1 port(s): 47826")
          and _u.left()[4] == "47826 ALLOW IN Anywhere # probeB"
          and _u.left()[-1] == "47826 (v6) ALLOW IN Anywhere (v6) # probeB", repr((_op, _u.left())))

    # ── dependency lists ───────────────────────────────────────────────────────────────────────
    eq("apt names: duplicates, blanks and anything that is not a package name are dropped",
       _H._apt_pkgs(["curl", "curl", "libstdc++5:i386", "$(id)", "", None, "a;b", "jq"]),
       ["curl", "libstdc++5:i386", "jq"])
    _osrv = _p8_srv()
    _w = _wire(cmds=[("os-release", ("ubuntu-24.04", "", 0))])
    eq("os slug: read from os-release and cached (two asks, one read)",
       (_H.host_os_slug(_osrv), _H.host_os_slug(_osrv), len(_w.calls)), ("ubuntu-24.04", "ubuntu-24.04", 1))
    _osrv = _p8_srv()
    _w = _wire(cmds=[("os-release", ("", "SSH command timed out", -1))])
    check("os slug: an unread os-release is None and NOT remembered (the next ask retries)",
          _H.host_os_slug(_osrv) is None and _H.host_os_slug(_osrv) is None and len(_w.calls) == 2)
    _wire(cmds=[("os-release", ("x" * 40, "", 0))])
    check("os slug: an implausible answer is not a slug", _H.host_os_slug(_p8_srv()) is None)
    _wire(cmds=[("os-release", ConnectionError("down"))])
    check("os slug: a raising transport is None", _H.host_os_slug(_p8_srv(auth_method="key")) is None)
    _H._load_deps_csv = lambda slug=None: {"all": ["curl", "steamcmd", ""], "steamcmd": ["lib32gcc-s1"],
                                           "cs2": ["curl", "libfoo1"], "_slug": [slug]}
    eq("deps for game: all + steamcmd + the game's own, de-duplicated, steamcmd itself set apart",
       _H.deps_for_game("cs2", "ubuntu-22.04"), (["curl", "lib32gcc-s1", "libfoo1"], True))
    _H._load_deps_csv = lambda slug=None: {"all": ["curl"]}
    eq("deps for game: a game with no steamcmd need says so", _H.deps_for_game("mc"), (["curl"], False))
    _H._load_deps_csv = _h_saved["_load_deps_csv"]

    _H.host_os_slug = lambda s: "ubuntu-24.04"
    _H.deps_for_game = lambda g, slug=None: (["curl", "libfoo1", "$(touch /tmp/x)"], False)
    _w = _wire()
    _gd = _H.install_game_dependencies(_p8_srv(), "cs2", extra="steamcmd jq")
    check("game deps: i386 + universe + multiverse + update first, steamcmd because the retry "
          "named it, then ONE batch of validated names (the injected one dropped)",
          _gd[0] is True and _w.verbs_called() == [
              ("dpkg-add-arch", ["i386"]), ("apt-add-repo", ["universe"]),
              ("apt-add-repo", ["multiverse"]), ("apt-update", []), ("steamcmd-install", []),
              ("apt-install-minimal", ["curl", "libfoo1", "jq"])],
          "result=%r verbs=%r" % (_gd, _w.verbs_called()))
    _w = _wire(verbs={"apt-install-minimal": lambda a: ("", "E: Unable to locate package libfoo1", 100)
                      if len(a) > 1 or a == ["libfoo1"] else ("ok", "", 0)})
    _gd = _H.install_game_dependencies(_p8_srv(), "cs2")
    check("game deps: a failed batch falls back to one package at a time, and the batch's failure "
          "is what gets reported",
          _gd[0] is False and "Unable to locate" in _gd[1]
          and _w.verbs_called("apt-install-minimal")[1:]
          == [("apt-install-minimal", ["curl"]), ("apt-install-minimal", ["libfoo1"])],
          "result=%r verbs=%r" % (_gd, _w.verbs_called("apt-install-minimal")))
    _H.deps_for_game = lambda g, slug=None: (["p%02d" % i for i in range(60)], False)
    _w = _wire()
    eq("game deps: a long list goes in chunks the verb table accepts (48 + 12)",
       [len(a) for _, a in _w.verbs_called("apt-install-minimal")] if _H.install_game_dependencies(
           _p8_srv(), "big")[0] else None, [48, 12])
    _w = _wire(verbs={"steamcmd-install": ("", "E: debconf locked", 1)})
    _gd = _H.install_game_dependencies(_p8_srv())
    check("game deps: no game type -> the common set AND steamcmd; a failed steamcmd fails the step",
          _gd[0] is False and _w.verbs_called("steamcmd-install")
          and "tmux" in _w.verbs_called("apt-install-minimal")[0][1], repr(_gd))
    _H.deps_for_game = lambda g, slug=None: (["$(bad)"], False)
    _w = _wire()
    eq("game deps: nothing valid to install is said, and no install is sent",
       (_H.install_game_dependencies(_p8_srv(), "x"), _w.verbs_called("apt-install-minimal")),
       ((True, "no dependencies to install"), []))
    _H.host_os_slug = _h_saved["host_os_slug"]
    _H.deps_for_game = _h_saved["deps_for_game"]

    # ── root apt installs what LinuxGSM's list names, not what the game account prints (745379155)
    # A retry installs what LinuxGSM printed as missing — output of a script run AS THE GAME
    # ACCOUNT over a config it can write — and those names went to root's apt-get checked for
    # syntax alone. Real LinuxGSM lines (lgsm/data/ubuntu-24.04.csv) and its real warning format,
    # through the real parsers: lgsm_data.deps and parse_missing_deps.
    from panel.services import lgsm_data as _p8_ld  # noqa: E402
    _p8_ld_text = _p8_ld._text
    _P8_CSV = (
        "all,bc,binutils,bsdmainutils,bzip2,ca-certificates,cpio,curl,distro-info,file,gzip,hostname,"
        "jq,lib32gcc-s1,lib32stdc++6,netcat-openbsd,pigz,python3,tar,tmux,unzip,util-linux,"
        "uuid-runtime,wget,xz-utils\n"
        "steamcmd,lib32gcc-s1,lib32stdc++6,libsdl2-2.0-0:i386,steamcmd\n"
        "cod,libstdc++5:i386\nmc,openjdk-25-jre\nrust,lib32z1\n")
    _P8_MISSING = ("\x1b[1;33mWarning!\x1b[0m Missing dependencies: \x1b[31mlibstdc++5:i386 "
                   "postfix openssh-server- openjdk-25-jre steamcmd\x1b[0m\n"
                   "\x1b[1;36mInformation!\x1b[0m Run: 'sudo apt install ...'\n")
    _p8_ld_fetch = _p8_ld._fetch
    try:
        _p8_ld._mem.clear()
        _p8_ld._attempted.clear()
        _p8_ld._fetch = lambda name: None      # a refusal now refreshes master: no network here
        _p8_ld._text = lambda name, allow_fetch=True: _P8_CSV if name == "ubuntu-24.04.csv" else None
        _H.host_os_slug = lambda s: "ubuntu-24.04"
        _p8_missing = _H.parse_missing_deps(_P8_MISSING)
        _w = _wire()
        _gd = _H.install_game_dependencies(_p8_srv(), "cod", extra=" ".join(_p8_missing))
        _p8_apt = [p for _v, a in _w.verbs_called("apt-install-minimal") for p in a]
        check("game deps: the fixture really does carry the names LinuxGSM printed",
              _p8_missing == ["libstdc++5:i386", "postfix", "openssh-server-", "openjdk-25-jre",
                              "steamcmd"], repr(_p8_missing))
        check("game deps: a name LinuxGSM's list for this game does not have reaches no root apt "
              "call — an MTA, a trailing-dash REMOVE, another game's package",
              not {"postfix", "openssh-server-", "openjdk-25-jre"} & set(_p8_apt), repr(_p8_apt))
        check("game deps: ...while the listed names still install (positive control)",
              "libstdc++5:i386" in _p8_apt and "libsdl2-2.0-0:i386" in _p8_apt
              and _w.verbs_called("steamcmd-install"), repr(_w.verbs_called()))
        check("game deps: ...and the refusal is said in the result, which fails the step",
              _gd[0] is False and "postfix" in _gd[1] and "openssh-server-" in _gd[1], repr(_gd))
        _p8_ld._mem.clear()
        _p8_ld._text = lambda name, allow_fetch=True: None
        _w = _wire()
        _H.install_game_dependencies(_p8_srv(), "cod", extra="libstdc++5:i386 postfix")
        _p8_apt = [p for _v, a in _w.verbs_called("apt-install-minimal") for p in a]
        check("game deps: with LinuxGSM's list unavailable, only the common set passes — never "
              "the printed names unfiltered",
              "libstdc++5:i386" in _p8_apt and "postfix" not in _p8_apt, repr(_p8_apt))
    finally:
        _p8_ld._text = _p8_ld_text
        _p8_ld._fetch = _p8_ld_fetch
        _p8_ld._mem.clear()
        _p8_ld._attempted.clear()
        _H.host_os_slug = _h_saved["host_os_slug"]

    # ── ...and at the release the game account runs, or on master now: never the account's copy ──
    # The panel's copy is master's, refreshed weekly; the account's LinuxGSM asks from the list AT
    # ITS OWN RELEASE (core_dl.sh fetches data files from the `version=` tag). On the test host
    # mcserver and fctrserver run v26.1.0, whose list names openjdk-21-jre and dotnet-runtime-8.0
    # where master names -25- and 10.0, and a retry was refused the package LinuxGSM needed. The
    # account's own ~/lgsm/data copy is game-writable, so it is never read; the account chooses
    # only WHICH upstream release, through a tag that must be exactly vN.N.N. Every fetch stubbed.
    import tempfile as _p8_tempfile  # noqa: E402
    _p8_ld_saved = {n: getattr(_p8_ld, n)
                    for n in ("_text", "_fetch", "_fetch_release", "_CACHE_DIR")}
    _p8_urlopen_saved = _r21d_urlopen_of(_p8_ld).urlopen
    _p8_urls = []
    # The real rows: v26.1.0's lgsm/data/ubuntu-24.04.csv against master's (v26.2.0) for pmc and vints.
    _P8_MASTER = _P8_CSV + "pmc,openjdk-25-jre\nvints,dotnet-runtime-10.0\n"
    _P8_V2610 = _P8_CSV + "pmc,openjdk-21-jre\nvints,dotnet-runtime-8.0\n"
    _p8_rel_calls, _p8_master_calls = [], []
    _p8_rel_lists = {"v26.1.0": _P8_V2610}
    _p8_master_now = [None]

    def _p8_reset():
        _p8_ld._mem.clear()
        _p8_ld._releases.clear()
        _p8_ld._attempted.clear()
        _p8_rel_calls[:] = []
        _p8_master_calls[:] = []

    def _p8_raise(exc):
        raise exc

    class _FakeResp8:
        """urlopen's answer: a 200 with `body`."""

        def __init__(self, body):
            self._b, self.status = body.encode(), 200

        def read(self, n=-1):
            out, self._b = (self._b, b"") if n is None or n < 0 else (self._b[:n], self._b[n:])
            return out

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def _p8_install(game, extra, version=None, **kw):
        """Run install_game_dependencies for `game`; the account's script answers `version`."""
        _w8 = _wire(cmds=[("version=", version if version is not None else ("", "", 0))])
        _r8 = _H.install_game_dependencies(_p8_srv(), game, extra=extra, **kw)
        return _r8, [p for _v, a in _w8.verbs_called("apt-install-minimal") for p in a], _w8

    try:
        _p8_ld._CACHE_DIR = __import__("pathlib").Path(_p8_tempfile.mkdtemp(prefix="unit-p8-lgsm-"))
        _p8_ld._text = lambda name, allow_fetch=True: _P8_MASTER if name == "ubuntu-24.04.csv" else None
        _p8_ld._fetch_release = lambda tag, name: (_p8_rel_calls.append((tag, name)),
                                                   _p8_rel_lists.get(tag))[1]
        _p8_ld._fetch = lambda name: (_p8_master_calls.append(name), _p8_master_now[0])[1]
        # Nothing below may reach the network: a request that gets past the stubs is recorded.
        _r21d_urlopen_of(_p8_ld).urlopen = lambda req, timeout=None: (_p8_urls.append(req.full_url),
                                                                   _p8_raise(OSError("no network")))
        _H.host_os_slug = lambda s: "ubuntu-24.04"
        _P8_ACCT = dict(account="vintsserver", selfname="vintsserver")
        _P8_V = ('version="v26.1.0"', "", 0)

        _p8_reset()
        _gd, _p8_apt, _w = _p8_install("vints", "dotnet-runtime-8.0", _P8_V, **_P8_ACCT)
        check("game deps: a name only the list at the account's OWN release names (v26.1.0's "
              "dotnet-runtime-8.0; master has 10.0) is installed once that release's list is loaded",
              _gd[0] is True and "dotnet-runtime-8.0" in _p8_apt
              and _p8_rel_calls == [("v26.1.0", "ubuntu-24.04.csv")],
              repr((_gd, _p8_apt, _p8_rel_calls)))
        _p8_acct_cmds = [c[1] for c in _w.calls if c[0] == "cmd"]
        check("game deps: ...the release is read from the account's own script, as the account — "
              "its own package list is never read",
              len(_p8_acct_cmds) == 1 and _p8_acct_cmds[0].startswith("sudo -u vintsserver ")
              and "/home/vintsserver/vintsserver" in _p8_acct_cmds[0]
              and "lgsm/data" not in _p8_acct_cmds[0] and ".csv" not in _p8_acct_cmds[0],
              repr(_p8_acct_cmds))
        check("game deps: ...and master is not re-fetched when that release's list answered",
              _p8_master_calls == [], repr(_p8_master_calls))
        _gd, _p8_apt, _w = _p8_install("pmc", "openjdk-21-jre", _P8_V,
                                       account="pmcserver", selfname="pmcserver")
        check("game deps: another game on the same release reuses that release's list, fetched "
              "once (openjdk-21-jre for pmc)", _gd[0] is True and "openjdk-21-jre" in _p8_apt
              and _p8_rel_calls == [("v26.1.0", "ubuntu-24.04.csv")], repr((_gd, _p8_rel_calls)))

        _p8_reset()
        _gd, _p8_apt, _w = _p8_install("vints", "dotnet-runtime-8.0", ('version="v26.0.9"', "", 0),
                                       **_P8_ACCT)
        check("game deps: ...but it is REFUSED when that release's list cannot be fetched",
              _gd[0] is False and "dotnet-runtime-8.0" not in _p8_apt
              and "dotnet-runtime-8.0" in _gd[1] and _p8_rel_calls == [("v26.0.9", "ubuntu-24.04.csv")],
              repr((_gd, _p8_apt, _p8_rel_calls)))
        _p8_install("vints", "dotnet-runtime-8.0", ('version="v26.0.9"', "", 0), **_P8_ACCT)
        check("game deps: ...and a release that failed is not asked again within the hour",
              _p8_rel_calls == [("v26.0.9", "ubuntu-24.04.csv")], repr(_p8_rel_calls))
        _p8_reset()
        _gd, _p8_apt, _w = _p8_install("vints", "dotnet-runtime-8.0", **_P8_ACCT)
        check("game deps: a script whose version cannot be read (an empty answer) looks nothing up "
              "at any release", _gd[0] is False and _p8_rel_calls == [], repr((_gd, _p8_rel_calls)))

        # The tag is the account's to write, and it becomes a URL path segment.
        _p8_bad_tags = ('version="master"', 'version="v26.1.0/../../../../x"', 'version="v26.1"',
                        'version="26.1.0"', 'version="v26.1.0;id"', "version=$(id)",
                        'version="v\uff12\uff16.1.0"', 'version="v\u0662\u0666.1.0"',
                        'version="v26.1.0-rc1"', 'version="V26.1.0"', 'version=" v26.1.0"',
                        'version="v26.1.0 "', 'version="v26.1.0?x=1"', 'version="v1234567.1.0"')
        _p8_bad_seen = {}
        for _bt in _p8_bad_tags:
            _p8_reset()
            _gd, _p8_apt, _w = _p8_install("vints", "dotnet-runtime-8.0", (_bt, "", 0), **_P8_ACCT)
            _p8_bad_seen[_bt] = (_gd[0], list(_p8_rel_calls), "dotnet-runtime-8.0" in _p8_apt)
        check("game deps: a version that is not exactly vN.N.N (a branch, a path, fullwidth or "
              "Arabic-Indic digits, a suffix, a space) is ignored and fetches nothing",
              all(v == (False, [], False) for v in _p8_bad_seen.values()),
              repr({k: v for k, v in _p8_bad_seen.items() if v != (False, [], False)}))
        check("release tag: only a plain vN.N.N passes, with no trailing newline",
              [_p8_ld.release_tag(t) for t in ("v26.1.0", "v0.0.1", "v26.1.0\n", "", None, 26)]
              == ["v26.1.0", "v0.0.1", None, None, None, None])
        _p8_reset()
        _p8_ld._fetch_release = _p8_ld_saved["_fetch_release"]     # the real one, network stubbed
        _p8_bad_direct = [_p8_ld.deps_at_release("ubuntu-24.04", t)
                          for t in ("v26.1.0\n", "../v26.1.0", "v26.1.0/..", "master")]
        check("release lists: deps_at_release sends NO request for a tag that is not one",
              _p8_bad_direct == [{}] * 4 and _p8_urls == [], repr((_p8_bad_direct, _p8_urls)))
        _P8_V2610_FULL = _P8_V2610 + "".join("g%02d,libg%02d\n" % (i, i) for i in range(25))
        _r21d_urlopen_of(_p8_ld).urlopen = lambda req, timeout=None: (
            _p8_urls.append(req.full_url), _FakeResp8(_P8_V2610_FULL))[1]
        _p8_real_rel = _p8_ld.deps_at_release("ubuntu-24.04", "v26.1.0")
        check("release lists: fetched from LinuxGSM's own repository at exactly that tag",
              _p8_urls == ["https://raw.githubusercontent.com/GameServerManagers/LinuxGSM/v26.1.0/"
                           "lgsm/data/ubuntu-24.04.csv"]
              and _p8_real_rel.get("vints") == ["dotnet-runtime-8.0"],
              repr((_p8_urls, _p8_real_rel.get("vints"))))
        _r21d_urlopen_of(_p8_ld).urlopen = lambda req, timeout=None: (_p8_urls.append(req.full_url),
                                                                   _p8_raise(OSError("no network")))
        _p8_ld._fetch_release = lambda tag, name: (_p8_rel_calls.append((tag, name)),
                                                   _p8_rel_lists.get(tag))[1]

        # evilpkg: in no list LinuxGSM publishes, at the account's release or on master now.
        _p8_reset()
        _p8_master_now[0] = _P8_MASTER
        _gd, _p8_apt, _w = _p8_install("vints", "evilpkg dotnet-runtime-8.0", _P8_V, **_P8_ACCT)
        check("game deps: a name in NO upstream list (evilpkg) is still refused, after both "
              "lookups, while the release's own name still installs (positive control)",
              _gd[0] is False and "evilpkg" not in _p8_apt and "evilpkg" in _gd[1]
              and "dotnet-runtime-8.0" in _p8_apt and len(_p8_rel_calls) == 1
              and _p8_master_calls == ["ubuntu-24.04.csv"],
              repr((_gd, _p8_apt, _p8_rel_calls, _p8_master_calls)))
        # The refresh on refusal is rate-limited: a name that is simply not LinuxGSM's must not
        # turn every retry of every install into a request to GitHub.
        for _ in range(3):
            _p8_install("vints", "evilpkg", _P8_V, **_P8_ACCT)
        check("game deps: the refresh on refusal is rate-limited — three more refusals within the "
              "hour fetch master no more", _p8_master_calls == ["ubuntu-24.04.csv"],
              repr(_p8_master_calls))
        for _k8 in list(_p8_ld._attempted):
            _p8_ld._attempted[_k8] -= _p8_ld._RETRY_SECONDS + 1
        _p8_install("vints", "evilpkg", _P8_V, **_P8_ACCT)
        check("game deps: ...and asks again once the hour is up",
              _p8_master_calls == ["ubuntu-24.04.csv"] * 2, repr(_p8_master_calls))

        # The other direction: LinuxGSM listed a package after the panel's weekly copy was taken.
        _p8_reset()
        _p8_master_now[0] = _P8_MASTER.replace("vints,dotnet-runtime-10.0",
                                               "vints,dotnet-runtime-10.0,libnewer1")
        _gd, _p8_apt, _w = _p8_install("vints", "libnewer1")
        check("game deps: a name master lists NOW but the weekly copy does not is installed after "
              "one refresh — with no account to read a release from",
              _gd[0] is True and "libnewer1" in _p8_apt and _p8_master_calls == ["ubuntu-24.04.csv"],
              repr((_gd, _p8_apt, _p8_master_calls)))
        # A missing file is a failed check, not a crash: a run that stops here reports nothing.
        _p8_cache_file = _p8_ld._CACHE_DIR / "ubuntu-24.04.csv"
        _p8_cached = _p8_cache_file.read_text(encoding="utf-8") if _p8_cache_file.exists() else ""
        check("game deps: ...and the refreshed list replaces the panel's cached copy",
              "libnewer1" in _p8_cached, _p8_cached[-80:])
        check("game deps: none of the above reached the network", _p8_urls == [
            "https://raw.githubusercontent.com/GameServerManagers/LinuxGSM/v26.1.0/lgsm/data/"
            "ubuntu-24.04.csv"], repr(_p8_urls))
    finally:
        # Only this block's own temp dir: if mkdtemp raised, _CACHE_DIR is still the saved one —
        # part04's seeded fixture cache, which every later part reads.
        if _p8_ld._CACHE_DIR != _p8_ld_saved["_CACHE_DIR"]:
            __import__("shutil").rmtree(str(_p8_ld._CACHE_DIR), ignore_errors=True)
        for _k8, _v8 in _p8_ld_saved.items():
            setattr(_p8_ld, _k8, _v8)
        _r21d_urlopen_of(_p8_ld).urlopen = _p8_urlopen_saved
        _p8_ld._mem.clear()
        _p8_ld._releases.clear()
        _p8_ld._attempted.clear()
        _H.host_os_slug = _h_saved["host_os_slug"]

    # ── OS updates ─────────────────────────────────────────────────────────────────────────────
    _w = _wire(cmds=[("apt list --upgradable",
                      ("Listing...\ncurl/noble-updates 8.5.0-2ubuntu10.6 amd64 [upgradable from: "
                       "8.5.0-2ubuntu10.5]\nN: notice line\nopenssl/noble-security 3.0.13-0ubuntu3.5 "
                       "amd64 [upgradable from: 3.0.13-0ubuntu3.4]", "", 0))])
    _cu = _H.remote_os_check_updates(_p8_srv())
    check("os check: apt update first, then the upgradable list parsed (notices skipped)",
          _cu["ok"] is True and _cu["count"] == 2
          and [p["name"] for p in _cu["packages"]] == ["curl", "openssl"]
          and _w.calls[0] == ("verb", "apt-update", []), repr(_cu))
    _wire(cmds=[("apt list --upgradable", ("", "SSH command timed out", -1))])
    eq("os check: a list that was not read is ok=False — NOT a clean host",
       _H.remote_os_check_updates(_p8_srv()),
       {"ok": False, "count": 0, "packages": [], "updates_available": False,
        "deferred": [], "deferred_known": False})
    # The one-shot route starts the detached job too (review 1016f): a blocking full-upgrade over
    # SSH was killed mid-dpkg by its 600 s timeout or a dropped connection.
    _w = _wire(verbs={"apt-upgrade-running": ("", "", 1),
                      "os-update-run": ("launching\n" + _p8_priv.OS_UPDATE_STARTED, "", 0)})
    eq("os run: the one-shot starts the detached os-update-run job, never a blocking apt-full-upgrade",
       (_H.remote_os_run_updates(_p8_srv()), _w.verbs_called("apt-full-upgrade")),
       ((True, "Update started."), []))
    _wire(verbs={"apt-upgrade-running": ("", "", 1), "os-update-run": ("", "E: Could not get lock", 1)})
    eq("os run: a job that did not start is a failure", _H.remote_os_run_updates(_p8_srv()),
       (False, "Couldn't start the update."))
    _w = _wire(verbs={"apt-upgrade-running": ("", "", 0), "os-update-own-running": ("", "", 0)})
    eq("os update start: one already running is watched, not started again",
       (_H.remote_os_update_start(_p8_srv()), _w.verbs_called("os-update-run")),
       ((True, "An update is already running — watching it."), []))
    _wire(verbs={"apt-upgrade-running": ("", "", 1),
                 "os-update-run": ("launching\n" + _p8_priv.OS_UPDATE_STARTED, "", 0)})
    eq("os update start: the job's own STARTED marker is success",
       _H.remote_os_update_start(_p8_srv()), (True, "Update started."))
    _wire(verbs={"apt-upgrade-running": ("", "", 1), "os-update-run": ("", "", 0)})
    eq("os update start: rc 0 without the marker is NOT a start",
       _H.remote_os_update_start(_p8_srv()), (False, "Couldn't start the update."))

    # ── reboot probes (the reboot command itself: host_reboot.send_reboot, checked in part41) ────
    _wire(cmds=[("reboot-required.pkgs", ConnectionError("dropped")), ("reboot-required", ("YES", "", 0))])
    eq("reboot required: YES with a package list that could not be read is still required",
       _H.remote_reboot_required(_p8_srv(auth_method="key")),
       {"required": True, "packages": [], "known": True})
    _wire(cmds=[("reboot-required.pkgs", ("linux-image-6.8\nlibc6\n\nlibc6\n", "", 0)),
                ("reboot-required", ("YES", "", 0))])
    eq("reboot required: the packages are de-duplicated and sorted",
       _H.remote_reboot_required(_p8_srv())["packages"], ["libc6", "linux-image-6.8"])

    # ── remote_uptime ──────────────────────────────────────────────────────────────────────────
    _up_out = ("UPTIME up 3 days, 2 hours\n\nLOAD 0.10 0.20 0.30\nDISK 5G/40G\nMEM 1.2Gi/3.8Gi\n"
               "MEMPCT 31.6\nKERNEL 6.8.0-45-generic\nCORES 0\n"
               "cpu  100 0 100 800 0 0 0 0\ncpu  160 0 160 880 0 0 0 0\n")
    _usrv = _p8_srv()
    _w = _wire(cmds=[("UPTIME", (_up_out, "", 0))])
    _u = _H.remote_uptime(_usrv)
    check("uptime: every tagged line parsed, CPU% from the /proc/stat delta",
          _u["uptime"] == "3 days, 2 hours" and _u["load"] == "0.10 0.20 0.30"
          and _u["disk"] == "5G/40G" and _u["memory"] == "1.2Gi/3.8Gi" and _u["kernel"].startswith("6.8")
          and _u["cpu_percent"] == "60.0" and _u["read_ok"] is True, repr(_u))
    eq("uptime: zero cores does not divide by zero — per-core stays blank", _u["cpu_per_core"], "")
    _H.remote_uptime(_usrv)
    eq("uptime: a good read is cached (a second viewer costs nothing)", len(_w.calls), 1)
    _H.remote_uptime(_usrv, force=True)
    eq("uptime: force re-reads", len(_w.calls), 2)

    # ── waiting out a reboot ───────────────────────────────────────────────────────────────────
    _clk = {"t": 1000.0}
    _H.time = NS(time=lambda: _clk["t"], sleep=lambda s: _clk.__setitem__("t", _clk["t"] + s))
    _H.decrypt_secret = lambda s: "decrypted:" + (s or "")
    _seen_creds = []

    def _updown(pattern):
        seq = list(pattern)

        def _t(host, port, user, method, cred, host_key=""):
            _seen_creds.append((host, port, method, cred, host_key))
            return (seq.pop(0) if len(seq) > 1 else seq[0]), "x"
        return _t
    _waits = []
    _H.ssh_test_connection = _updown([True, True, False, False, True])
    _rb_srv = _p8_srv(auth_method="key", auth_credential="enc", host_key="ssh-ed25519 AAAA", port=2222)
    check("reboot wait: up, up, DOWN, down, UP -> came back",
          _H._wait_for_reboot(_rb_srv, on_wait=_waits.append) is True)
    check("reboot wait: ...probing with the stored (decrypted) credential AND the pinned host key",
          _seen_creds[0] == ("203.0.113.10", 2222, "key", "decrypted:enc", "ssh-ed25519 AAAA"),
          repr(_seen_creds[:1]))
    check("reboot wait: ...and narrating both phases",
          "Waiting for server to go down for reboot…" in _waits
          and "Rebooting — waiting for server to come back online…" in _waits, repr(_waits))
    _H.ssh_test_connection = lambda *a, **k: (_ for _ in ()).throw(OSError("refused"))
    check("reboot wait: a host that never answers again is False after the timeout — a probe that "
          "raises counts as down",
          _H._wait_for_reboot(_rb_srv, down_timeout=20, up_timeout=30) is False)
    _H.ssh_test_connection = _updown([True])
    # It used to say True here: phase 2's first look found the host up, so a reboot that never
    # happened was "back online" and the bootstrap reported complete with the update still pending.
    eq("reboot wait: a host that never went down is NOT 'back' — it says the reboot did not happen",
       _H._wait_for_reboot(_rb_srv, down_timeout=20, up_timeout=30), _H._RBWAIT_NEVER_DOWN)
    # The pin is handed over AS IS: `host_key or ""` turned an unreadable pin into first contact,
    # and the wait loop then offered the stored credential to whatever answered on that address.
    from panel.db.models import UnreadableSecret as _rb_Unreadable  # noqa: E402
    _seen_creds.clear()
    _H._wait_for_reboot(_p8_srv(auth_method="password", auth_credential="enc",
                                host_key=_rb_Unreadable()), down_timeout=20, up_timeout=30)
    check("reboot wait: an UNREADABLE pin reaches the probe as one, not as \"\" (first contact)",
          _seen_creds and all(isinstance(s[4], _rb_Unreadable) for s in _seen_creds),
          repr([type(s[4]).__name__ for s in _seen_creds][:3]))
    _H.time = _h_saved["time"]
    _H.ssh_test_connection = _h_saved["ssh_test_connection"]
    _H.decrypt_secret = _h_saved["decrypt_secret"]

    for _t, _want in (("v22.3.0", 22), ("  v18.19.1\n", 18), ("20.1.0", 20), ("", None),
                      ("node: not found", None)):
        eq("node major: %r -> %r" % (_t, _want), _H._node_major(_t), _want)
    _w = _wire(cmds=[("node -v", ("v12.22.9", "", 0))],
               verbs={"nodesource-setup": ("repo ok", "", 0),
                      "apt-install": ("E: nodejs held", "", 100)})
    _bn = _H._bootstrap_node(_p8_srv())
    check("bootstrap node: an old Node gets NodeSource, and a failed nodejs install stops before npm",
          _bn[-1].startswith("Node.js install failed") and not any(
              c for c in _w.calls if c[0] == "cmd" and "npm" in c[1]), repr(_bn))

    # ── the full VPS bootstrap ─────────────────────────────────────────────────────────────────
    # Its UFW step reads the firewall and asks the enable guard first (part337 drives those decisions): here a host
    # whose SSH is already open to everyone on each port these runs use, and whose enable guard passes.
    _bs_fw = (_H.firewall._fwa_checked_settings, _H.firewall._fwa_rule_groups, _H.firewall._fwa_policy_refusal)
    _H.firewall._fwa_checked_settings = lambda s: ({"read_ok": True, "installed": True, "enabled": False,
                                                    "ipv6": False, "incoming": "deny"}, None)
    _H.firewall._fwa_rule_groups = lambda s, st=None: _H.firewall._group_ufw_rules(
        [{"num": str(i + 1), "detail": "%d/tcp  ALLOW IN  Anywhere" % p} for i, p in enumerate((22, 2200, 2222))])
    _H.firewall._fwa_policy_refusal = lambda *a, **k: None
    _bs_users, _bs_closed, _bs_waits = [], [], []
    # Any reboot this section does not ask for is caught here instead of polling a real host.
    _H._wait_for_reboot = lambda server, on_wait=None, **k: (_bs_waits.append(server.id), False)[1]
    _sm_core.create_game_user = lambda server, user, timeout=30: (_bs_users.append(user), ("", "", 0))[1]
    _sm_core.close_connection = lambda server: _bs_closed.append(server.id)
    _SSHD_T_OK = ("port 22\nport 2222\nclientaliveinterval 300\nclientalivecountmax 2\n"
                  "permitrootlogin without-password\npasswordauthentication no\n")

    def _bs_wire(verbs=None, cmds=None):
        v = {"dpkg-lock-held": ("", "", 1), "apt-full-upgrade": ("l1\nl2\nUpgrade done", "", 0),
             # A stock host until the hardening is written: a value already in place is not written again.
             "sshd-effective-config": lambda _a: (_SSHD_T_OK if w.verbs_called("sshd-set-directive")
                                                  else "port 22\nport 2222\npermitrootlogin yes\n"
                                                       "passwordauthentication yes\n", "", 0),
             "gamedig-install": ("gamedig ok", "", 0)}
        v.update(verbs or {})
        c = list(cmds or []) + [("node -v", ("v22.1.0", "", 0)), ("command -v npm", ("/usr/bin/npm", "", 0)),
                                ("swapon", ("0", "", 0)), ("echo 'EXISTS'", ("NOTEXISTS", "", 0)),
                                ("reboot-required", ("NO", "", 0)), ("pgrep -x 'tmux: server", ("NO", "", 0))]
        w = _wire(verbs=v, cmds=c)
        return w

    def _bs_idx(w, verb, args=None):
        for i, c in enumerate(w.calls):
            if c[0] in ("verb", "write") and c[1] == verb and (args is None or c[2] == args):
                return i
        return -1

    _prog = []
    del _bs_users[:]
    _w = _bs_wire()
    _bs = _H.remote_bootstrap_vps(_p8_srv(), username="lgsm", progress=lambda *a: _prog.append(a))
    check("bootstrap: a clean run on a remote completes every step it counted",
          _bs[0] is True and _bs[1] == "VPS bootstrap complete (16/16 steps)."
          and _prog[-1] == (16, 16, "Bootstrap complete", "done"), "result=%r last=%r" % (_bs[:2], _prog[-1:]))
    check("bootstrap: EVERY port sshd listens on is rate-limited BEFORE the shadowing allows go and "
          "before UFW is switched on",
          -1 < _bs_idx(_w, "ufw-limit-port", ["22/tcp"]) < _bs_idx(_w, "ufw-limit-port", ["2222/tcp"])
          < _bs_idx(_w, "ufw-delete-allow-app", ["OpenSSH"]) < _bs_idx(_w, "ufw-enable"),
          repr(_w.names()))
    check("bootstrap: fail2ban's jail is written for the ports sshd really uses",
          any(c[0] == "write" and c[1] == "fail2ban-jail-local" and "port = 22,2222\n" in c[2]
              for c in _w.calls), repr([c for c in _w.calls if c[0] == "write"]))
    check("bootstrap: a key/tailscale remote gets root-password and password login switched off",
          ("sshd-set-directive", ["PermitRootLogin", "prohibit-password"]) in _w.verbs_called()
          and ("sshd-set-directive", ["PasswordAuthentication", "no"]) in _w.verbs_called()
          and _w.verbs_called("service-restart")[0] == ("service-restart", ["ssh"]))
    check("bootstrap: no swap -> one is created; the account is created and its password locked; "
          "the timezone set; the LinuxGSM deps included in the essentials",
          _w.verbs_called("create-swapfile") and _bs_users == ["lgsm"]
          and ("user-lock-password", ["lgsm"]) in _w.verbs_called()
          and ("set-timezone", ["UTC"]) in _w.verbs_called()
          and "lib32gcc-s1" in _w.verbs_called("apt-install")[0][1]
          and "2G swap file created" in _bs[2], repr(_bs_users))
    check("bootstrap: no reboot needed -> no reboot sent", _bs_idx(_w, "reboot-delayed") == -1
          and "No reboot needed" in _bs[2])

    _w = _bs_wire(verbs={"ufw-limit-port": lambda a: ("", "ERROR: problem running iptables", 1)
                         if a == ["2222/tcp"] else ("", "", 0)})
    _bs = _H.remote_bootstrap_vps(_p8_srv())
    check("bootstrap: when one SSH port's limit FAILS, nothing that lets SSH in is removed and UFW "
          "is NOT switched on — and the result is not 'complete'",
          _bs[0] is False and "firewall was NOT enabled" in _bs[1] and "2222/tcp" in _bs[1]
          and _bs_idx(_w, "ufw-enable") == -1 and _bs_idx(_w, "ufw-default") == -1
          and _bs_idx(_w, "ufw-delete-allow-app") == -1, "result=%r" % (_bs[1],))

    _bs_wire(verbs={"sshd-effective-config": ("port 22\npermitrootlogin yes\n"
                                              "passwordauthentication yes\n", "", 0)})
    _bs = _H.remote_bootstrap_vps(_p8_srv())
    check("bootstrap: sshd still reporting password login after the edit FAILS the bootstrap and "
          "names what is still on",
          _bs[0] is False and "PasswordAuthentication yes" in _bs[1] and "PermitRootLogin yes" in _bs[1]
          and "Password SSH login is still ENABLED" in _bs[2], "result=%r" % (_bs[1],))
    _w = _bs_wire(verbs={"sshd-effective-config": ("", "SSH command timed out", -1)})
    _bs = _H.remote_bootstrap_vps(_p8_srv(port=2200), set_timezone="")
    check("bootstrap: an unreadable `sshd -T` is 'could not be verified', never a bare 'complete', "
          "and UFW falls back to the port the panel connects on",
          _bs[0] is True and "could not be verified" in _bs[1]
          and _w.verbs_called("ufw-limit-port") == [("ufw-limit-port", ["2200/tcp"])]
          and not _w.verbs_called("set-timezone"), "result=%r" % (_bs[1],))

    _prog_raise = []

    def _bad_progress(*a):
        _prog_raise.append(a)
        raise RuntimeError("socket closed under the progress stream")
    _w = _bs_wire(cmds=[("swapon", ("", "SSH command timed out", -1)),
                        ("echo 'EXISTS'", ("uid=1001(lgsm) EXISTS", "", 0))])
    _w.writes["node-tools-cron"] = ("", "", 1)
    del _bs_users[:]
    _bs = _H.remote_bootstrap_vps(_p8_srv(auth_method="password"), username="lgsm",
                                  enable_ufw=False, install_fail2ban=False, install_lgsm_deps=False,
                                  progress=_bad_progress)
    check("bootstrap: a password remote keeps password login (never locked out), and a progress "
          "stream that raises does not stop the job",
          _bs[0] is True and ("sshd-set-directive", ["PasswordAuthentication", "no"]) not in _w.verbs_called()
          and "left ENABLED" in _bs[2] and not _w.verbs_called("service-restart")
          and len(_prog_raise) > 10, "result=%r" % (_bs[1],))
    check("bootstrap: an unread swap probe creates nothing; an existing account is not re-created; "
          "a failed cron write is said",
          not _w.verbs_called("create-swapfile") and _bs_users == []
          and "Could not check for swap" in _bs[2] and "User lgsm already exists" in _bs[2]
          and "could not be scheduled" in _bs[2], _bs[2][-400:])
    _w = _bs_wire()
    _bs = _H.remote_bootstrap_vps(_p8_srv(), username="bad;name")
    check("bootstrap: an invalid account name is refused, never reaching useradd",
          "isn't a valid username" in _bs[2] and not _w.verbs_called("user-lock-password"))

    # The reboot decision: unknown never reboots.
    _w = _bs_wire(cmds=[("reboot-required", ("YES", "", 0)), ("pgrep -x 'tmux: server", ("", "timed out", -1))])
    _bs = _H.remote_bootstrap_vps(_p8_srv())
    check("bootstrap: reboot needed but the running-servers probe did not answer -> NOT rebooted, "
          "and the log says why", _bs_idx(_w, "reboot-delayed") == -1
          and "did not answer the check for running game servers" in _bs[2])
    _w = _bs_wire(cmds=[("reboot-required", ("", "timed out", -1))])
    _bs = _H.remote_bootstrap_vps(_p8_srv())
    check("bootstrap: an unanswered reboot-required probe leaves the host alone",
          _bs_idx(_w, "reboot-delayed") == -1 and "Could not check whether a reboot is needed" in _bs[2])
    _w = _bs_wire(cmds=[("reboot-required", ("YES", "", 0)), ("pgrep -x 'tmux: server", ("YES", "", 0))])
    _bs = _H.remote_bootstrap_vps(_p8_srv())
    check("bootstrap: reboot needed with game servers running -> skipped to protect players",
          _bs_idx(_w, "reboot-delayed") == -1 and "stopped cleanly first" in _bs[2])
    _H._wait_for_reboot = lambda server, on_wait=None, **k: (on_wait and on_wait("waiting"), True)[1]
    del _bs_closed[:]
    _rs = _p8_srv()
    _w = _bs_wire(cmds=[("reboot-required", ("YES", "", 0))])
    _bs = _H.remote_bootstrap_vps(_rs)
    check("bootstrap: reboot needed and the host empty -> delayed reboot, the pooled connection "
          "dropped, and the job waits for it to come back",
          _bs[0] is True and _bs_idx(_w, "reboot-delayed") > -1 and _bs_closed == [_rs.id]
          and "Server is back online." in _bs[2], "result=%r" % (_bs[1],))
    _H._wait_for_reboot = lambda server, on_wait=None, **k: (_bs_waits.append(server.id), True)[1]
    _w = _bs_wire(cmds=[("reboot-required", ("YES", "", 0))])
    _bs = _H.remote_bootstrap_vps(_p8_srv(), do_reboot=False)
    check("bootstrap: no session found, but told not to reboot (what the panel passes when a server "
          "it manages there was last seen online) -> NOT rebooted, and the log says to reboot from "
          "the Power card",
          _bs_idx(_w, "reboot-delayed") == -1 and "stopped cleanly first" in _bs[2], _bs[2][-300:])
    _H._wait_for_reboot = lambda server, on_wait=None, **k: False
    _bs_wire(cmds=[("reboot-required", ("YES", "", 0))])
    eq("bootstrap: a host that does not come back is a failure",
       _H.remote_bootstrap_vps(_p8_srv())[:2],
       (False, "Server was rebooted but did not come back online within the timeout."))
    # A reboot that was refused, or never brought the host down, is not "complete".
    _bs_wire(cmds=[("reboot-required", ("YES", "", 0))],
             verbs={"reboot-delayed": ("", "sudo: a password is required", 1)})
    del _bs_waits[:], _bs_closed[:]
    _bs = _H.remote_bootstrap_vps(_p8_srv())
    check("bootstrap: a reboot whose command FAILED is reported pending, not waited on or 'complete'",
          _bs[0] is False and "reboot" in _bs[1] and "was not sent" in _bs[1]
          and "password is required" in _bs[1] and _bs_waits == [] and _bs_closed == []
          and "Server is back online." not in _bs[2], "result=%r waits=%r" % (_bs[1], _bs_waits))
    _H._wait_for_reboot = lambda server, on_wait=None, **k: _H._RBWAIT_NEVER_DOWN
    _bs_wire(cmds=[("reboot-required", ("YES", "", 0))])
    _bs = _H.remote_bootstrap_vps(_p8_srv())
    check("bootstrap: a host that never went down for its reboot is reported pending, not 'back online'",
          _bs[0] is False and "never went down" in _bs[1] and "Server is back online." not in _bs[2],
          "result=%r" % (_bs[1],))

    # The account step: a probe answering neither token is unknown, and a create that failed is not
    # followed by a password lock of whatever account has that name.
    del _bs_users[:]
    _w = _bs_wire(cmds=[("echo 'EXISTS'", ("", "SSH command timed out", -1))])
    _bs = _H.remote_bootstrap_vps(_p8_srv(), username="lgsm")
    check("bootstrap: an unanswered account probe creates nothing and locks nothing, and says so",
          _bs[0] is False and _bs_users == [] and not _w.verbs_called("user-lock-password")
          and "did not answer whether it already exists" in _bs[1], "result=%r" % (_bs[1],))
    _sm_core.create_game_user = lambda server, user, timeout=30: ("", "useradd: user 'lgsm' already exists", 9)
    _w = _bs_wire()
    _bs = _H.remote_bootstrap_vps(_p8_srv(), username="lgsm")
    check("bootstrap: a FAILED account creation locks no password and is not reported as created",
          _bs[0] is False and not _w.verbs_called("user-lock-password")
          and "created (login password locked)" not in _bs[2] and "already exists" in _bs[1],
          "result=%r" % (_bs[1],))
    _sm_core.create_game_user = lambda server, user, timeout=30: (_bs_users.append(user), ("", "", 0))[1]
    _bs_wire(verbs={"user-lock-password": ("", "passwd: Authentication token manipulation error", 1)})
    _bs = _H.remote_bootstrap_vps(_p8_srv(), username="lgsm")
    check("bootstrap: a password lock that failed is said, not 'login password locked'",
          _bs[0] is False and "could not be locked" in _bs[1]
          and "created (login password locked)" not in _bs[2], "result=%r" % (_bs[1],))

    # Values the verbs would refuse are refused BEFORE anything runs, not at their step after the
    # upgrades (which left UFW, SSH hardening and fail2ban undone on a fresh host).
    for _bsv_kw, _bsv_what in (({"set_timezone": "America/New York"}, "timezone"),
                               ({"set_timezone": "UTC+5:30"}, "timezone"),
                               ({"set_timezone": 5}, "timezone"),
                               ({"username": "a" * 33}, "username"),
                               ({"username": "root"}, "username")):
        _w = _bs_wire()
        _bs = _H.remote_bootstrap_vps(_p8_srv(), **_bsv_kw)
        check("bootstrap: %r is refused before ANY step runs" % (_bsv_kw,),
              _bs[0] is False and _bsv_what in _bs[1] and "before any change" in _bs[1]
              and _w.calls == [], "result=%r calls=%r" % (_bs[1], _w.names()[:3]))
    _w = _bs_wire()
    _bs = _H.remote_bootstrap_vps(_p8_srv(), set_timezone="America/Argentina/Buenos_Aires",
                                  username="a" * 32)
    check("bootstrap: a real three-part zone and a 32-character name still run (positive control)",
          ("set-timezone", ["America/Argentina/Buenos_Aires"]) in _w.verbs_called()
          and _bs_users[-1:] == ["a" * 32], "result=%r" % (_bs[1],))

    _H._wait_for_reboot = lambda server, on_wait=None, **k: (_bs_waits.append(server.id), False)[1]
    _w = _bs_wire()
    _bs = _H.remote_bootstrap_vps(_p8_srv(is_local=True))
    check("bootstrap: the panel's own host is never reboot-checked (and has one step fewer)",
          _bs[1] == "VPS bootstrap complete (14/14 steps)." and "Reboot check skipped" in _bs[2]
          and not any(c for c in _w.calls if c[0] == "cmd" and "reboot-required" in c[1]), _bs[1])
    _H.firewall._fwa_checked_settings, _H.firewall._fwa_rule_groups, _H.firewall._fwa_policy_refusal = _bs_fw

    # ── remote Tailscale ───────────────────────────────────────────────────────────────────────
    # A join names the panel's control server (tailscale_integration.control_url), which reads the
    # panel host's Tailscale state: here a host that has not joined, so Tailscale's own (part240
    # drives a self-hosted one). Restored after the join checks.
    _ts_gti_saved = _tsi.get_tailscale_info
    _tsi.get_tailscale_info = lambda force_refresh=False: _tsi.TailscaleInfo()
    _TS_RUN = _p8_json.dumps({"BackendState": "Running", "Self": {
        "DNSName": "vps.tail1234.ts.net.", "TailscaleIPs": ["100.64.0.5", "fd7a:115c:a1e0::5"]}})
    _wire(cmds=[("which tailscale", ("/usr/bin/tailscale\nINSTALLED", "", 0)),
                ("tailscale status --json", (_TS_RUN, "", 0))])
    eq("remote tailscale: a running node reads its MagicDNS name and every address",
       _H.remote_check_tailscale(_p8_srv()),
       {"installed": True, "running": True, "tailscale_ip": "100.64.0.5, fd7a:115c:a1e0::5",
        "dns_name": "vps.tail1234.ts.net"})
    _wire(cmds=[("which tailscale", ("INSTALLED", "", 0)), ("tailscale status --json", ("{}", "", 0))])
    eq("remote tailscale: an ANSWERED failed status ('{}') is installed-not-running, not unreachable",
       _H.remote_check_tailscale(_p8_srv()),
       {"installed": True, "running": False, "tailscale_ip": "", "dns_name": ""})
    _wire(cmds=[("which tailscale", ("INSTALLED", "", 0)), ("tailscale status --json", ("", "", -1))])
    check("remote tailscale: a status probe that returned nothing is unreachable",
          _H.remote_check_tailscale(_p8_srv()).get("unreachable") is True)
    _wire(cmds=[("which tailscale", ("INSTALLED", "", 0)), ("tailscale status --json", ("<html>", "", 0))])
    check("remote tailscale: unparseable status is not running (and not a raise)",
          _H.remote_check_tailscale(_p8_srv())["running"] is False)
    _wire(cmds=[("which tailscale", ("NOTINSTALLED", "", 0))])
    eq("remote tailscale: NOTINSTALLED is a reading — not installed, not unreachable",
       _H.remote_check_tailscale(_p8_srv()),
       {"installed": False, "running": False, "tailscale_ip": "", "dns_name": ""})
    _wire(cmds=[("which tailscale", ("", "SSH command timed out", -1))])
    _rc = _H.remote_check_tailscale(_p8_srv())
    check("remote tailscale: an EMPTY probe is not 'installed' (NOTINSTALLED is not in '') and is "
          "flagged unreachable", _rc["installed"] is False and _rc.get("unreachable") is True, repr(_rc))

    _w = _wire(cmds=[("os-release", ("NAME=Ubuntu", "", 0)), ("install.sh", ("Installation complete!", "", 0)),
                     ("tailscale version 2>&1", ("/usr/bin/tailscale\n1.80.2", "", 0))])
    _it = _H.remote_install_tailscale(_p8_srv())
    check("remote tailscale install: curl, the install script AS ROOT, then a verify",
          _it[:2] == (True, "Tailscale installed successfully") and ("apt-install", ["curl"]) in _w.verbs_called()
          and any(c[0] == "cmd" and "install.sh" in c[1] and c[2] is True for c in _w.calls)
          and "Installed: /usr/bin/tailscale" in _it[2], repr(_it))
    # The script is piped straight into a root shell with nothing to check it against, and -L
    # follows redirects, so curl must refuse any hop that is not HTTPS. Measured: with
    # --proto '=https' an https->http redirect ends in "Protocol "http" is disabled (in redirect)",
    # rc 1; without it curl follows it and hands over whatever the plain-http host served.
    _ts_curl = [c[1] for c in _w.calls if c[0] == "cmd" and "install.sh" in c[1]]
    _ts_argv = _p8_shlex.split(_ts_curl[0].split("|", 1)[0]) if _ts_curl else []
    check("remote tailscale install: the installer is fetched over HTTPS only, redirects included",
          _ts_argv[:1] == ["curl"] and "--proto" in _ts_argv
          and _ts_argv[_ts_argv.index("--proto") + 1:][:1] == ["=https"]
          and "https://tailscale.com/install.sh" in _ts_argv, repr(_ts_curl))
    _w = _wire(cmds=[("install.sh", ("curl: (22) 404", "", 22))])
    _it = _H.remote_install_tailscale(_p8_srv())
    check("remote tailscale install: a failed script stops there",
          _it[:2] == (False, "Tailscale install script failed")
          and not any(c[0] == "cmd" and "tailscale version" in c[1] for c in _w.calls), repr(_it[:2]))
    _wire(cmds=[("tailscale version 2>&1", ("", "", 1))])
    eq("remote tailscale install: no binary afterwards is a failure",
       _H.remote_install_tailscale(_p8_srv())[:2], (False, "Tailscale binary not found after install"))

    _ts_st = {"v": {"running": False}}
    _H.remote_check_tailscale = lambda s: dict(_ts_st["v"])
    _w = _wire(verbs={"tailscale-up-login": ("waiting\n" + _ts_url, "", 0)})
    _tu = _H.remote_tailscale_up_url(_p8_srv(), enable_ssh=False, advertise_routes="10.0.0.0/24")
    check("remote tailscale up: routes turn on forwarding first, then the login URL comes back",
          _tu == (True, _ts_url) and _w.names() == ["sysctl-tailscale", "sysctl-reload", "tailscale-up-login"]
          and _w.verbs_called("tailscale-up-login") == [("tailscale-up-login", ["no", "10.0.0.0/24"])],
          "result=%r calls=%r" % (_tu, _w.names()))
    _wire(verbs={"tailscale-up-login": (_ts_url + "/../evil", "", 0)})
    eq("remote tailscale up: a URL the remote padded is refused (fullmatch), falling to status, and the "
       "host's text is not handed back (a fixed sentence)",
       _H.remote_tailscale_up_url(_p8_srv()),
       (False, "Could not get a Tailscale login link — is Tailscale installed on the remote?"))
    _wire(verbs={"tailscale-up-login": ("", "", -1)})
    eq("remote tailscale up: nothing at all -> a message, not a blank success",
       _H.remote_tailscale_up_url(_p8_srv()),
       (False, "Could not get a Tailscale login link — is Tailscale installed on the remote?"))
    _ts_st["v"] = {"running": True}
    eq("remote tailscale up: a node that is already Running is already connected",
       _H.remote_tailscale_up_url(_p8_srv()), (True, "ALREADY_CONNECTED"))

    _w = _wire()
    eq("remote tailscale bootstrap: no auth key is refused, nothing sent",
       (_H.remote_bootstrap_tailscale(_p8_srv(), auth_key=""), _w.calls),
       ((False, "Auth key is required. Generate one at https://login.tailscale.com/admin/keys", ""), []))
    _ts_st["v"] = {"running": True, "tailscale_ip": "100.64.0.5", "dns_name": "vps.ts.net"}
    _w = _wire(verbs={"ufw-status": ("", "SSH command timed out", -1)})
    _bt = _H.remote_bootstrap_tailscale(_p8_srv(), auth_key="tskey-auth-k1", advertise_routes="10.0.0.0/24",
                                        tags="tag:server")
    check("remote tailscale bootstrap: forwarding, then up with the key + flags, then tailscale0 is "
          "allowed even though UFW could not be read (a no-op if it is off)",
          _bt[:2] == (True, "Tailscale connected! IP: 100.64.0.5 DNS: vps.ts.net")
          and _w.verbs_called("tailscale-up-key") == [
              ("tailscale-up-key", ["tskey-auth-k1", "yes", "10.0.0.0/24", "tag:server"])]
          and _w.verbs_called("ufw-allow-iface") == [("ufw-allow-iface", ["tailscale0"])]
          and "could not be read" in _bt[2], repr(_bt))
    _wire(verbs={"tailscale-up-key": ("", "invalid key: unable to validate", 1)})
    eq("remote tailscale bootstrap: a rejected key is a failure with tailscale's reason",
       # A key of a shape the verb takes (10+ characters): one it refuses never reaches the host.
       _H.remote_bootstrap_tailscale(_p8_srv(), auth_key="tskey-bad-k1")[:2],
       (False, "Tailscale auth failed: invalid key: unable to validate"))
    _ts_st["v"] = {"running": False, "tailscale_ip": "", "dns_name": ""}
    _w = _wire(verbs={"ufw-status": ("Status: inactive\n", "", 0)})
    _bt = _H.remote_bootstrap_tailscale(_p8_srv(), auth_key="tskey-auth-k1")
    check("remote tailscale bootstrap: an inactive UFW gets no rule, and not-running after auth fails",
          _bt[:2] == (False, "Tailscale installed but not running after auth")
          and not _w.verbs_called("ufw-allow-iface"), repr(_bt[:2]))
    _tsi.get_tailscale_info = _ts_gti_saved

    _ts_st["v"] = {"running": False}
    eq("migrate: not running -> nothing changes",
       _H.remote_migrate_to_tailscale(_p8_srv()), (None, "Tailscale is not running on the remote"))
    _ts_st["v"] = {"running": True, "dns_name": "", "tailscale_ip": "100.64.0.5, fd7a:115c:a1e0::5"}
    _H._tailscale_conn_state = lambda s: (True, True)
    _mig_probe = []
    _H.ssh_test_connection = lambda host, port=22, username="root", auth_method="key", **k: (
        _mig_probe.append((host, port, username, auth_method)), (True, "ok"))[1]
    _w = _wire(verbs={"ufw-delete-allow-port": ConnectionError("dropped")})
    _mg = _H.remote_migrate_to_tailscale(_p8_srv(username="admin", auth_method="key"))
    check("migrate: no MagicDNS name -> the FIRST Tailscale address; the login is proven over "
          "Tailscale SSH, and closing port 22 is left to the caller",
          _mg[0] == "100.64.0.5" and _mig_probe == [("100.64.0.5", 22, "admin", "tailscale")]
          and not _w.verbs_called("ufw-delete-allow-port"),
          "result=%r probe=%r" % (_mg, _mig_probe))
    _H.ssh_test_connection = lambda *a, **k: (False, "Tailscale SSH denied")
    _w = _wire()
    _mg = _H.remote_migrate_to_tailscale(_p8_srv())
    check("migrate: a failed Tailscale SSH login stops BEFORE port 22 is touched",
          _mg[0] is None and "Tailscale SSH denied" in _mg[1] and not _w.calls, repr(_mg))
    _H._tailscale_conn_state = lambda s: (True, False)
    _mg = _H.remote_migrate_to_tailscale(_p8_srv())
    check("migrate: Tailscale up but its SSH server off -> refused", _mg[0] is None
          and "SSH server is not enabled" in _mg[1] and not _w.calls, repr(_mg))
    for _n in ("remote_check_tailscale", "_tailscale_conn_state", "ssh_test_connection"):
        setattr(_H, _n, _h_saved[_n])

    # ── sshd helpers ───────────────────────────────────────────────────────────────────────────
    for _k, _want, _got, _res in (("PermitRootLogin", "prohibit-password", "no", True),
                                  ("PermitRootLogin", "prohibit-password", "without-password", True),
                                  ("PermitRootLogin", "prohibit-password", "yes", False),
                                  ("PermitRootLogin", "no", "prohibit-password", False),
                                  ("PasswordAuthentication", "no", "no", True),
                                  ("PasswordAuthentication", "no", "yes", False),
                                  ("PasswordAuthentication", "no", "", False)):
        eq("sshd value: %s want %s, sshd says %r -> applied=%s" % (_k, _want, _got, _res),
           _H._sshd_value_applied(_k, _want, _got), _res)
    _wire(verbs={"sshd-effective-config": ("port 22\npasswordauthentication yes\nx\n", "", 0)})
    eq("sshd unapplied: what sshd will NOT use, as (key, wanted, effective), and readable",
       _H._sshd_unapplied_directives(_p8_srv(), [("PasswordAuthentication", "no"),
                                                 ("ClientAliveInterval", "300")]),
       ([("PasswordAuthentication", "no", "yes"), ("ClientAliveInterval", "300", "")], True))
    _wire(verbs={"sshd-effective-config": ("port 22\n", "sudo: a password is required", 1)})
    eq("sshd unapplied: a failed read is ([], unreadable) — never 'everything applied'",
       _H._sshd_unapplied_directives(_p8_srv(), [("PasswordAuthentication", "no")]), ([], False))
    _wire(verbs={"sshd-effective-config": ("Port 2222\nport 22\nport abc\n", "", 0)})
    eq("bootstrap ssh ports: sshd's own ports, plus the stored one, no duplicates, no junk",
       _H._bootstrap_ssh_ports(_p8_srv(port=2200)), ["2222", "22", "2200"])
    _wire(verbs={"sshd-effective-config": ("", "", -1)})
    eq("bootstrap ssh ports: an unread sshd -T still leaves the port the panel connects on",
       _H._bootstrap_ssh_ports(_p8_srv(port=None)), ["22"])
    for _ss, _p, _want in (("LISTEN 0 128 0.0.0.0:2222 0.0.0.0:*\n", 2222, True),
                           ("LISTEN 0 128 0.0.0.0:22222 0.0.0.0:*\n", 2222, False),
                           ("LISTEN 0 128 [::]:22 [::]:*\n", 22, True), ("", 22, False)):
        eq("listener: port %d in %r -> %s" % (_p, _ss.strip(), _want), _H._port_has_listener(_ss, _p), _want)
    eq("ssh.socket drop-in: the list is RESET first, then both families per port",
       _H._socket_listen_lines(["2222", "22"], ""),
       "[Socket]\nListenStream=\nListenStream=0.0.0.0:2222\nListenStream=[::]:2222\n"
       "ListenStream=0.0.0.0:22\nListenStream=[::]:22\n")
    eq("ssh.socket drop-in: a bound IPv6 address is bracketed",
       _H._socket_listen_lines(["2222"], "fd00::5"), "[Socket]\nListenStream=\nListenStream=[fd00::5]:2222\n")
    _w = _wire()
    _H._restart_ssh_listener(_p8_srv(), True)
    eq("ssh restart: socket activation restarts ssh.socket, then the service",
       _w.verbs_called("service-restart"), [("service-restart", ["ssh.socket"]), ("service-restart", ["ssh"])])
    _w = _wire(verbs={"service-restart": lambda a: ("", "Unit ssh.service not found.", 5)
                      if a == ["ssh"] else ("", "", 0)})
    eq("ssh restart: without it, `ssh` then `sshd` (non-Debian unit name)",
       (_H._restart_ssh_listener(_p8_srv(), False)[2], _w.verbs_called("service-restart")),
       (0, [("service-restart", ["ssh"]), ("service-restart", ["sshd"])]))

    _tcp = []

    class _TcpConn:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False
    _H.socket = NS(create_connection=lambda addr, timeout=None: (_tcp.append((addr, timeout)), _TcpConn())[1])
    check("tcp reachable: a connection that opens is True, to (host, int(port)) with the timeout",
          _H._tcp_reachable("203.0.113.10", "2222", timeout=3) is True
          and _tcp == [(("203.0.113.10", 2222), 3)], repr(_tcp))
    _H.socket = NS(create_connection=lambda addr, timeout=None: (_ for _ in ()).throw(
        ConnectionRefusedError(111, "refused")))
    check("tcp reachable: refused is False", _H._tcp_reachable("203.0.113.10", 2222) is False)
    _H.socket = _h_saved["socket"]

    # ── change_ssh_port: every failure after step 1 puts the host back ──────────────────────────
    _SS_22 = "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n"
    _SS_BOTH = _SS_22 + "LISTEN 0 128 0.0.0.0:2222 0.0.0.0:*\n"

    def _csp_wire(**v):
        # An active ufw that opens 22 only: the new port is one step 1 ADDS, so it is also the one
        # the revert closes (change_ssh_port closes only a rule it added). The listing follows the
        # allows and deletes made, as ufw's does: step 1 re-reads it to confirm its open.
        _rules = ["22/tcp"]

        def _status(_a):
            return ("Status: active\n\n     To     Action     From\n"
                    + "".join("[%2d] %-27sALLOW IN    Anywhere\n" % (i + 1, r) for i, r in enumerate(_rules)), "", 0)

        def _allow(a):
            _rules.append("%s/%s" % (a[1], a[0]))
            return "Rule added", "", 0

        def _delete(a):
            if "%s/%s" % (a[1], a[0]) in _rules:
                _rules.remove("%s/%s" % (a[1], a[0]))
            return "Rule deleted", "", 0
        base = {"ufw-status": _status, "ufw-allow-proto-port": _allow, "ufw-delete-allow-proto-port": _delete,
                "sshd-socket-active": ("inactive", "", 3), "sshd-effective-config": ("port 22\n", "", 0),
                "listening-sockets": [(_SS_22, "", 0), (_SS_BOTH, "", 0)]}
        base.update(v)
        return _wire(verbs=base)
    _w = _csp_wire()
    eq("ssh port: the port sshd is already on is refused, nothing written",
       (_H.change_ssh_port(_p8_srv(), 22), [c for c in _w.calls if c[0] == "write"]),
       ((False, "SSH is already on port 22."), []))
    # sshd -t rejects the new drop-in and accepts the restored one: the undo restarts only onto a config
    # sshd -t accepts (review 1022b), so it asks again after the restore.
    _w = _csp_wire(**{"sshd-validate": [("", "/etc/ssh/sshd_config.d/panel.conf: Bad port", 255), ("", "", 0)]})
    _cp = _H.change_ssh_port(_p8_srv(), 2222)
    check("ssh port: a config sshd rejects is reverted — snapshot restored, the opened port CLOSED "
          "again, sshd restarted onto the config sshd -t accepts again — and nothing else is touched",
          _cp[0] is False and _cp[1].startswith("sshd rejected the new config — nothing changed.")
          and ("write", "sshd-port-dropin") in [(c[0], c[1]) for c in _w.calls]
          # (the close reads the firewall back, review 1015d: that read is not a change)
          and [n for n in _w.names() if n != "ufw-status"][-4:]
          == ["sshd-restore-dropin", "ufw-delete-allow-proto-port", "sshd-validate", "service-restart"]
          and not _w.verbs_called("f2b-set-sshd-ports"), "result=%r names=%r" % (_cp, _w.names()))
    check("ssh port: ...and the drop-in it tried kept the old port beside the new one",
          any(c[0] == "write" and c[2].endswith("Port 2222\nPort 22\n") for c in _w.calls))
    _w = _csp_wire(**{"sshd-socket-active": ("active", "", 0), "sshd-validate": [("", "bad", 1), ("", "", 0)]})
    _cp = _H.change_ssh_port(_p8_srv(port=2200), 2222)
    _drop = [c[2] for c in _w.calls if c[0] == "write"]
    check("ssh port (socket-activated): the ssh.socket drop-in carries the new port, sshd_config's "
          "port AND the port the panel is connected on — and a revert reloads systemd again",
          _cp[0] is False and _drop and "ListenStream=0.0.0.0:2222\n" in _drop[0]
          and "ListenStream=0.0.0.0:2200\n" in _drop[0] and "ListenStream=0.0.0.0:22\n" in _drop[0]
          and len(_w.verbs_called("systemd-daemon-reload")) == 2
          and ("service-restart", ["ssh.socket"]) in _w.verbs_called(), "drop=%r names=%r" % (_drop, _w.names()))
    _w = _csp_wire(**{"listening-sockets": [(_SS_22, "", 0), (_SS_22, "", 0)]})
    _cp = _H.change_ssh_port(_p8_srv(), 2222)
    check("ssh port: sshd not listening on the new port afterwards is reverted",
          _cp == (False, "sshd didn't come up on port 2222 — reverted. Your existing SSH still works.")
          and "sshd-restore-dropin" in _w.names() and "sshd-discard-backup" not in _w.names(), repr(_cp))
    _H._tcp_reachable = lambda host, port, timeout=8: False
    _w = _csp_wire()
    # A key-auth row: the dial after a bind is for a host the panel reaches through sshd (review
    # 1016c: a Tailscale-SSH row takes the listening-address check instead, part98).
    _cp = _H.change_ssh_port(_p8_srv(auth_method="key"), 2222, bind_addr="198.51.100.4")
    check("ssh port: a bind the panel cannot reach afterwards is reverted, naming the address",
          _cp[0] is False and "couldn't reach it on 203.0.113.10:2222" in _cp[1]
          and any(c[0] == "write" and "ListenAddress 198.51.100.4:2222\n" in c[2] for c in _w.calls),
          repr(_cp))
    _H._tcp_reachable = _h_saved["_tcp_reachable"]
    _w = _csp_wire()
    _cp = _H.change_ssh_port(_p8_srv(), 2222)
    check("ssh port: a clean move ends with the snapshot discarded and fail2ban repointed at both",
          _cp[0] is True and _cp[1].startswith("SSH now listens on port 2222")
          and _w.names()[-1] == "sshd-discard-backup"
          and ("f2b-set-sshd-ports", ["2222,22"]) in _w.verbs_called(), repr(_cp))

    # ── ...and the thing now listening on the new port has to BE sshd ──────────────────────────
    # Both listening checks are process-blind (`ss -lnt`, a TCP connect). A local game account that
    # binds the new port after the free-port check — it only needs a port >= 1024 and the seconds
    # the move takes — was reported as "SSH now listens on port 2222", sshd logged a failed bind
    # and stayed on 22, and the route pointed the panel at the squatter. `ss -lnte` names what the
    # account cannot change: its uid, and the systemd unit the socket was created in.
    _OWN_22 = "LISTEN 0 128 0.0.0.0:22 0.0.0.0:* ino:4100 sk:1 cgroup:/system.slice/ssh.service <->\n"

    def _own(line2222):
        return {"listening-sockets-owner": (_OWN_22 + line2222, "", 0)}
    _SQUAT = ("LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* uid:1001 ino:4200 sk:2 "
              "cgroup:/user.slice/user-1001.slice/session-4.scope <->\n")
    _w = _csp_wire(**_own(_SQUAT))
    _cp = _H.change_ssh_port(_p8_srv(), 2222)
    check("ssh port: a new port held by an UNPRIVILEGED account (the squatter) is reverted",
          _cp[0] is False and "not held by sshd" in _cp[1] and "uid 1001" in _cp[1]
          and "sshd-restore-dropin" in _w.names() and "sshd-discard-backup" not in _w.names()
          and "ufw-delete-allow-proto-port" in _w.names(), "result=%r names=%r" % (_cp, _w.names()))
    check("ssh port: ...and fail2ban is not repointed at the squatter's port",
          not _w.verbs_called("f2b-set-sshd-ports") and "fail2ban-panel-sshd" not in _w.names(),
          repr(_w.names()))
    _csp_wire(**_own("LISTEN 0 4096 0.0.0.0:2222 0.0.0.0:* ino:4300 sk:3 "
                     "cgroup:/system.slice/docker.service <->\n"))
    _cp = _H.change_ssh_port(_p8_srv(), 2222)
    check("ssh port: ...as is one held by another root SERVICE (docker-proxy took it first)",
          _cp[0] is False and "docker.service" in _cp[1], repr(_cp))
    _w = _csp_wire(**_own("LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* ino:4400 sk:4 "
                          "cgroup:/system.slice/ssh.service <->\n"
                          "LISTEN 0 128 [::]:2222 [::]:* ino:4401 sk:5 cgroup:/system.slice/ssh.service v6only:1 <->\n"))
    _cp = _H.change_ssh_port(_p8_srv(), 2222)
    check("ssh port: sshd holding the new port (both families) passes, with no caveat",
          _cp[0] is True and "could not confirm" not in _cp[1] and _w.names()[-1] == "sshd-discard-backup",
          repr(_cp))
    # Socket activation: systemd (pid 1, init.scope) holds sshd's socket — right there, wrong elsewhere.
    _INIT = "LISTEN 0 4096 0.0.0.0:2222 0.0.0.0:* ino:4500 sk:6 cgroup:/init.scope <->\n"
    _csp_wire(**dict(_own(_INIT), **{"sshd-socket-active": ("active", "", 0)}))
    _cp_sock = _H.change_ssh_port(_p8_srv(), 2222)
    _csp_wire(**_own(_INIT))
    _cp_nosock = _H.change_ssh_port(_p8_srv(), 2222)
    check("ssh port: a socket held by systemd passes only on a socket-activated host",
          _cp_sock[0] is True and _cp_nosock[0] is False and "init.scope" in _cp_nosock[1],
          repr((_cp_sock, _cp_nosock)))
    # With BPF firewalling (Ubuntu 24.04) systemd creates the socket inside ssh.socket's OWN cgroup.
    _SOCKU = "LISTEN 0 4096 0.0.0.0:2222 0.0.0.0:* ino:4501 sk:9 cgroup:/system.slice/ssh.socket <->\n"
    _csp_wire(**dict(_own(_SOCKU), **{"sshd-socket-active": ("active", "", 0)}))
    _cp_socku = _H.change_ssh_port(_p8_srv(), 2222)
    _csp_wire(**_own(_SOCKU))
    _cp_socku_no = _H.change_ssh_port(_p8_srv(), 2222)
    check("ssh port: ...including in ssh.socket's own cgroup, again only when socket-activated",
          _cp_socku[0] is True and "could not confirm" not in _cp_socku[1]
          and _cp_socku_no[0] is False and "ssh.socket" in _cp_socku_no[1],
          repr((_cp_socku, _cp_socku_no)))
    # An installed helper older than the verb refuses it (exit 2): the port-only check already
    # passed, so the move stands — and says what it could not confirm.
    _w = _csp_wire(**{"listening-sockets-owner": ("", "panel-helper: unknown verb 'listening-sockets-owner'", 2)})
    _cp = _H.change_ssh_port(_p8_srv(), 2222)
    check("ssh port: an owner list the host cannot give keeps the move, and says it is unconfirmed",
          _cp[0] is True and "could not confirm that sshd itself holds port 2222" in _cp[1]
          and "sshd-discard-backup" in _w.names(), repr(_cp))
    # The bind-address branch on a REMOTE verified by a TCP connect alone — equally process-blind.
    _H._tcp_reachable = lambda host, port, timeout=8: True
    _w = _csp_wire(**_own("LISTEN 0 128 198.51.100.4:2222 0.0.0.0:* uid:1001 ino:4600 sk:7 <->\n"))
    _cp_bind_squat = _H.change_ssh_port(_p8_srv(auth_method="key"), 2222, bind_addr="198.51.100.4")
    _bind_squat_names = _w.names()
    _csp_wire(**_own("LISTEN 0 128 [fd00::5]:2222 [::]:* ino:4700 sk:8 "
                     "cgroup:/system.slice/ssh.service <->\n"))
    _cp_bind_ok = _H.change_ssh_port(_p8_srv(auth_method="key"), 2222, bind_addr="fd00:0:0::5")
    _H._tcp_reachable = _h_saved["_tcp_reachable"]
    check("ssh port (bind): a reachable address held by a non-root account is reverted too",
          _cp_bind_squat[0] is False and "uid 1001" in _cp_bind_squat[1]
          and "sshd-restore-dropin" in _bind_squat_names, repr(_cp_bind_squat))
    check("ssh port (bind): ...while sshd on it passes, however the IPv6 address was typed",
          _cp_bind_ok[0] is True and "could not confirm" not in _cp_bind_ok[1], repr(_cp_bind_ok))
    eq("ss rows: parsed by COLUMN, so `ino:2222` in the extended fields is not a listener on 2222",
       [(a, p) for a, p, _f in _H._ss_listeners(
           "State Recv-Q Send-Q Local Address:Port Peer Address:Port\n"
           "LISTEN 0 128 0.0.0.0:22 0.0.0.0:* uid:2222 ino:2222 sk:2222 <->\n"
           "LISTEN 0 128 [::]:22 [::]:* ino:9 sk:9 v6only:1 <->\n")],
       [("0.0.0.0", 22), ("[::]", 22)])

    # ── fail2ban has to cover the port sshd now serves ──────────────────────────────────────────
    # The old step edited jail.local's [sshd] port line and restarted fail2ban, ignoring both
    # answers. A stock install has no jail.local (only Prepare & Secure writes one), so the edit did
    # nothing, the jail kept banning on 22, and the message said "fail2ban updated". The panel now
    # writes its own jail.d drop-in (read after jail.local) and says "updated" only when the write,
    # the reload and the sshd jail all answer.
    _H._F2B_JAIL_SETTLE_S = 0
    _w = _csp_wire()
    _cp = _H.change_ssh_port(_p8_srv(), 2222)
    _f2b_writes = [c[2] for c in _w.calls if c[0] == "write" and c[1] == "fail2ban-panel-sshd"]
    check("ssh port: a verified move writes the panel's sshd jail drop-in with both ports",
          _cp[0] is True and len(_f2b_writes) == 1 and _f2b_writes[0].endswith("[sshd]\nport = 2222,22\n")
          and "fail2ban updated" in _cp[1] and ("f2b-status-jail", ["sshd"]) in _w.verbs_called(),
          "result=%r writes=%r" % (_cp, _f2b_writes))
    _w = _csp_wire(**{"f2b-status": ("", "bash: fail2ban-client: command not found", 127)})
    _cp = _H.change_ssh_port(_p8_srv(), 2222)
    check("ssh port: with fail2ban not installed, nothing is written and the message says so",
          _cp[0] is True and "fail2ban updated" not in _cp[1] and "not installed" in _cp[1]
          and "fail2ban-panel-sshd" not in _w.names(), repr(_cp))
    for _label, _over in (
            ("an older helper refuses the drop-in", {"writes": {"fail2ban-panel-sshd": (
                "", "panel-helper: bad argument", 2)}}),
            ("fail2ban will not reload", {"verbs": {"f2b-reload": ("", "", 1), "service-reload": ("", "", 1),
                                                    "service-restart": lambda a: ("", "", 1) if a == ["fail2ban"] else ("", "", 0)}}),
            ("the sshd jail is not running", {"verbs": {"f2b-status-jail": ("", "Sorry but the jail 'sshd' does not exist", 255)}}),
            ("the write raises (paramiko)", {"writes": {"fail2ban-panel-sshd": ConnectionError("socket closed")}})):
        _v = {"sshd-socket-active": ("inactive", "", 3), "sshd-effective-config": ("port 22\n", "", 0),
              "listening-sockets": [(_SS_22, "", 0), (_SS_BOTH, "", 0)]}
        _v.update(_over.get("verbs", {}))
        _w = _wire(verbs=_v, writes=_over.get("writes"))
        _cp = _H.change_ssh_port(_p8_srv(), 2222)
        check("ssh port: when %s, the move stands but fail2ban is NOT claimed updated" % _label,
              _cp[0] is True and "fail2ban updated" not in _cp[1] and "fail2ban was NOT" in _cp[1]
              and "close the old one" not in _cp[1] and _w.names()[-1] == "sshd-discard-backup",
              repr(_cp))
    _H._F2B_JAIL_SETTLE_S = _h_saved["_F2B_JAIL_SETTLE_S"]
    # A move that is REVERTED never touches fail2ban (it used to be repointed before the restart,
    # so a revert left it banning on a port nothing serves).
    _w = _csp_wire(**{"listening-sockets": [(_SS_22, "", 0), (_SS_22, "", 0)]})
    _cp = _H.change_ssh_port(_p8_srv(), 2222)
    check("ssh port: a reverted move leaves fail2ban alone",
          _cp[0] is False and not _w.verbs_called("f2b-set-sshd-ports")
          and "fail2ban-panel-sshd" not in _w.names() and not _w.verbs_called("f2b-reload"),
          repr(_w.names()))

    # ── fail2ban on a remote ───────────────────────────────────────────────────────────────────
    _wire(verbs={"f2b-status": ("Status\n|- Number of jail: 2\n`- Jail list:\tsshd, recidive, bad jail!", "", 0),
                 "f2b-status-jail": lambda a: (
                     "|- Currently failed: 1\n|  |- Total failed: 9\n`- Actions\n   |- Currently banned: 2\n"
                     "   |- Total banned: 5\n   `- Banned IP list: 198.51.100.7 203.0.113.99", "", 0)
                 if a == ["sshd"] else ("", "Sorry but the jail 'recidive' does not exist", 255)})
    eq("f2b overview: each jail's counts and bans; a jail whose status failed is left out, not zeroed",
       _H.remote_fail2ban_overview(_p8_srv()),
       {"installed": True, "jails": [{"jail": "sshd", "currently_banned": 2, "total_banned": 5,
                                      "total_failed": 9, "banned_ips": ["198.51.100.7", "203.0.113.99"]}]})
    _wire(verbs={"ufw-status": ("", "SSH command timed out", -1)})
    check("f2b/ufw blocked: an unread firewall is None, not 'nothing blocked'",
          _H.remote_ufw_blocked_ips(_p8_srv()) is None)
    _wire(verbs={"ufw-status": ("Status: inactive\n", "", 0)})
    check("f2b/ufw blocked: an INACTIVE firewall is None too (its rules drop nothing)",
          _H.remote_ufw_blocked_ips(_p8_srv()) is None)

    _F2B_LOG = ("2026-09-25 10:00:01,000 fail2ban.filter [1]: INFO [sshd] Found 198.51.100.7 - x\n"
                "2026-09-25 10:00:02,000 fail2ban.filter [1]: INFO [sshd] Found 198.51.100.7 - x\n"
                "2026-09-25 10:00:03,000 fail2ban.actions [1]: NOTICE [sshd] Ban 198.51.100.7\n"
                "2026-09-25 10:00:04,000 fail2ban.filter [1]: INFO [recidive] Found 203.0.113.99 - x\n")
    _w = _wire(verbs={"f2b-log-lines": (_F2B_LOG, "", 0)})
    _H.remote_fail2ban_overview = lambda s: (_ for _ in ()).throw(ConnectionError("down"))
    _H.remote_ufw_blocked_ips = lambda s, shadowed=None: (_ for _ in ()).throw(ConnectionError("down"))
    # The cutoff is 7 CALENDAR days on the panel's clock (datetime.now() - timedelta(days=7)), read
    # just before and after the call so a run across midnight still matches. It was compared with
    # localtime(time() - 7*86400), 7*24 real hours: across a DST change the two name different
    # dates for an hour each night (America/Chicago, the hour after 23:00, for a week after Nov 1).
    _cut_before = (_p8_datetime.now() - _p8_timedelta(days=7)).strftime("%Y-%m-%d")
    _top = _H.remote_fail2ban_top_ips(_p8_srv(), limit="lots", days="a week")
    _cut_after = (_p8_datetime.now() - _p8_timedelta(days=7)).strftime("%Y-%m-%d")
    check("f2b top: nonsense limit/days fall back to 20/7; the tally stands even when the ban and "
          "block annotations could not be read",
          [(r["ip"], r["attempts"], r["bans"], r["banned_now"], r["blocked"], r["jails"]) for r in _top]
          == [("198.51.100.7", 2, 1, False, False, ["sshd"]),
              ("203.0.113.99", 1, 0, False, False, ["recidive"])]
          and _w.verbs_called("f2b-log-lines")[0][1] in ([_cut_before], [_cut_after]),
          repr((_top, _w.verbs_called("f2b-log-lines")[:1], _cut_before)))
    _H.remote_fail2ban_overview = lambda s: {"jails": [{"jail": "sshd", "banned_ips": ["198.51.100.7"]}]}
    _H.remote_ufw_blocked_ips = lambda s, shadowed=None: {"203.0.113.99": "panel-autoblock"}
    _top = _H.remote_fail2ban_top_ips(_p8_srv(), limit=1)
    eq("f2b top: the limit cuts the ranked list; banned/blocked annotate each row",
       [(r["ip"], r["banned_now"], r["blocked"]) for r in _top], [("198.51.100.7", True, False)])
    _wire(verbs={"f2b-log-lines": ("", "SSH command timed out", -1)})
    check("f2b top: a failed read is None — not 'no offenders'",
          _H.remote_fail2ban_top_ips(_p8_srv()) is None)

    _w = _wire()
    eq("f2b unban: a jail name that is not one is refused unsent",
       (_H.remote_fail2ban_unban(_p8_srv(), "sshd; rm -rf /", "1.2.3.4"), _w.calls),
       ((False, "Invalid jail name."), []))
    eq("f2b unban: a well-formed jail the host does not have is refused",
       _H.remote_fail2ban_unban(_p8_srv(), "nginx", "1.2.3.4"), (False, "Unknown jail on that host."))
    eq("f2b unban: an address that is not one is refused",
       _H.remote_fail2ban_unban(_p8_srv(), "sshd", "1.2.3"), (False, "Invalid IP address."))
    _w = _wire()
    eq("f2b unban: the address is CANONICALISED — fail2ban stores the short form",
       (_H.remote_fail2ban_unban(_p8_srv(), " sshd ", "2001:0DB8::0001"), _w.verbs_called()),
       ((True, "Unbanned 2001:db8::1 from sshd."), [("f2b-unban", ["sshd", "2001:db8::1"])]))
    _wire(verbs={"f2b-unban": ("ERROR  NOK: ('198.51.100.7 is not banned',)\n", "", 255)})
    eq("f2b unban: fail2ban's refusal comes back on one line",
       _H.remote_fail2ban_unban(_p8_srv(), "sshd", "198.51.100.7"),
       (False, "ERROR  NOK: ('198.51.100.7 is not banned',) "))
    _H.remote_fail2ban_overview = _h_saved["remote_fail2ban_overview"]
    _H.remote_ufw_blocked_ips = _h_saved["remote_ufw_blocked_ips"]

    _w = _wire(verbs={"f2b-status": ("", "fail2ban-client: command not found", 127)})
    eq("f2b ignoreip: no fail2ban -> refused, and nothing written",
       (_H.remote_set_fail2ban_ignoreip(_p8_srv(), ["203.0.113.5"]), _w.calls[1:]),
       ((False, "fail2ban not installed on this host"), []))
    _w = _wire(verbs={"f2b-status": ("`- Jail list:\tsshd, recidive, bad jail!", "", 0)})
    _ig = _H.remote_set_fail2ban_ignoreip(_p8_srv(name="vps7"), ["203.0.113.5", "not-an-ip"],
                                          unban_ip="203.0.113.5")
    check("f2b ignoreip: the whitelist drop-in is written from the shared builder, fail2ban "
          "reloaded, and the IP unbanned in each REAL jail",
          _ig == (True, "ignoreip applied on vps7")
          and ("write", "fail2ban-panel-whitelist", SO.f2b_whitelist_dropin_body(["203.0.113.5", "not-an-ip"]))
          in _w.calls and ("f2b-reload", []) in _w.verbs_called()
          and _w.verbs_called("f2b-unban") == [("f2b-unban", ["sshd", "203.0.113.5"]),
                                               ("f2b-unban", ["recidive", "203.0.113.5"])],
          "result=%r verbs=%r" % (_ig, _w.verbs_called()))
    _w = _wire(verbs={"f2b-status": ("`- Jail list:\tsshd", "", 0)})
    _H.remote_set_fail2ban_ignoreip(_p8_srv(), [], unban_ip="999.1.1.1")
    eq("f2b ignoreip: an invalid unban address unbans nothing", _w.verbs_called("f2b-unban"), [])

    _wire(verbs={"log-tail": ("x [sshd] Ban 1.2.3.4\ny [recidive] Ban 5.6.7.8\nz [sshd] Found 1.2.3.4", "", 0)})
    eq("security log: a jail narrows the fail2ban activity to that jail's lines",
       _H.remote_security_log(_p8_srv(), "fail2ban", lines=50, jail="sshd"),
       "x [sshd] Ban 1.2.3.4\nz [sshd] Found 1.2.3.4")
    _w = _wire()
    eq("security log: a log name outside the fixed set reads nothing",
       (_H.remote_security_log(_p8_srv(), "/etc/shadow"), _w.calls), ("", []))

    # ── tailnet state probes fail SAFE ─────────────────────────────────────────────────────────
    _wire(cmds=[("tailscale status --json", ConnectionError("down"))])
    eq("tailnet state: a status probe that raises is (not running, no SSH)",
       _H._tailscale_conn_state(_p8_srv(auth_method="key")), (False, False))
    _wire(cmds=[("tailscale status --json", ('{"BackendState": "Running"}', "", 0)),
                ("tailscale debug prefs", ConnectionError("down"))])
    eq("tailnet state: running, but prefs that raise -> SSH NOT assumed on",
       _H._tailscale_conn_state(_p8_srv(auth_method="key")), (True, False))
    _H._tailscale_conn_state = lambda s: (True, False)
    _wire(verbs={"ufw-status": ConnectionError("down")})
    eq("tailnet ssh state: a ufw read that raises -> the tailscale0 rule is NOT assumed present",
       _H._tailnet_ssh_state(_p8_srv(auth_method="key")), (True, False, False))
    _H._tailscale_conn_state = _h_saved["_tailscale_conn_state"]
    _w = _wire()
    eq("public ssh: an unknown mode is refused unsent",
       (_H.remote_set_public_ssh(_p8_srv(), "open-sesame"), _w.calls), ((False, "Invalid mode"), []))

    # ── ssh_test_connection ────────────────────────────────────────────────────────────────────
    _cli_seen = []

    def _cli(resp):
        def _c(server, command, timeout=30, sudo=None, stdin_text=None):
            _cli_seen.append((server.host, server.port, server.username, server.auth_method, sudo))
            return resp
        return _c
    _sm_core._run_via_ssh_cli = _cli(("ok\nroot", "", 0))
    eq("ssh test (tailscale): the system ssh client answers, unprivileged",
       (_H.ssh_test_connection("vps.ts.net", 22, "root", auth_method="tailscale"), _cli_seen),
       ((True, "Tailscale SSH connection successful"), [("vps.ts.net", 22, "root", "tailscale", False)]))
    for _err, _want in (("tailscale: Permission denied (tailnet policy)",
                         "Tailscale SSH denied — check the tailnet ACL allows SSH to this node/user."),
                        ("ssh: connect to host vps.ts.net port 22: Connection timed out",
                         "Timed out reaching vps.ts.net over Tailscale. Is the node online?"),
                        ("kex_exchange_identification: read: Connection reset",
                         "Tailscale SSH failed: kex_exchange_identification: read: Connection reset")):
        _sm_core._run_via_ssh_cli = _cli(("", _err, 255))
        eq("ssh test (tailscale): %r is explained" % _err[:30],
           _H.ssh_test_connection("vps.ts.net", auth_method="tailscale"), (False, _want))
    _sm_core._run_via_ssh_cli = _p8_tripwire("_run_via_ssh_cli")

    import paramiko as _p8_paramiko  # noqa: E402
    import socket as _p8_socket  # noqa: E402

    class _FakeSSH:
        raise_on_connect = None
        last = None
        presents = None          # (type, base64): the host key the fake server shows, if any

        def __init__(self):
            self.policy, self.kw, self.closed = None, None, False
            _FakeSSH.last = self

        def set_missing_host_key_policy(self, p):
            self.policy = p

        def connect(self, host, **kw):
            self.kw = dict(kw, host=host)
            if _FakeSSH.presents is not None:
                _kt, _kb = _FakeSSH.presents
                self.policy.missing_host_key(self, host, NS(get_name=lambda: _kt,
                                                            get_base64=lambda: _kb))
            if _FakeSSH.raise_on_connect is not None:
                raise _FakeSSH.raise_on_connect

        def close(self):
            self.closed = True
    _H.paramiko = NS(SSHClient=_FakeSSH, AuthenticationException=_p8_paramiko.AuthenticationException)
    _FakeSSH.last = None
    _st = _H.ssh_test_connection("203.0.113.10", 22, "root", auth_method="password", credential="")
    check("ssh test (password): no usable stored password FAILS — it never falls through to the "
          "panel user's own key", _st[0] is False and "No usable SSH password" in _st[1]
          and _FakeSSH.last.kw is None, repr(_st))
    _st = _H.ssh_test_connection("203.0.113.10", 2222, "admin", auth_method="password",
                                 credential="hunter2", host_key="ssh-ed25519 AAAApin")
    _k = _FakeSSH.last.kw
    check("ssh test (password): password only — no agent, no key files — against the PINNED key",
          _st == (True, "Connection successful") and _k["password"] == "hunter2"
          and _k["allow_agent"] is False and _k["look_for_keys"] is False and _k["port"] == 2222
          and _FakeSSH.last.policy.expected == "ssh-ed25519 AAAApin"
          and _FakeSSH.last.policy.reject_on_change is True and _FakeSSH.last.closed, repr(_k))
    _H.ssh_test_connection("203.0.113.10", auth_method="key", credential="/home/panel/.ssh/vps_key")
    check("ssh test (key): the stored key path is used, and first contact captures without a pin",
          _FakeSSH.last.kw["key_filename"] == "/home/panel/.ssh/vps_key"
          and _FakeSSH.last.policy.reject_on_change is False)
    _H.ssh_test_connection("203.0.113.10", auth_method="key")
    eq("ssh test (key): no stored path -> the panel user's default key",
       _FakeSSH.last.kw["key_filename"], os.path.expanduser("~/.ssh/id_rsa"))
    for _exc, _want in ((_p8_paramiko.AuthenticationException("bad"),
                         "SSH authentication failed. Check your credentials."),
                        (_p8_socket.timeout("t"), "Connection to 203.0.113.10:22 timed out. Is the host reachable?"),
                        (_p8_socket.gaierror("g"), "Cannot resolve hostname: 203.0.113.10"),
                        (ValueError("/home/panel/.ssh/id_rsa is not a valid key"),
                         "Connection failed. Check the host, port, credentials, and that SSH is reachable.")):
        _FakeSSH.raise_on_connect = _exc
        eq("ssh test: %s is answered, with no exception text leaking" % type(_exc).__name__,
           _H.ssh_test_connection("203.0.113.10", auth_method="key"), (False, _want))
        # The client was closed on the SUCCESS path alone, so every refused test login left
        # paramiko's Transport thread and socket open.
        check("ssh test: ...and the client that failed with %s is closed" % type(_exc).__name__,
              _FakeSSH.last.closed is True, repr(_FakeSSH.last.closed))
    _FakeSSH.raise_on_connect = None
    _FakeSSH.presents = ("ssh-ed25519", "AAAAsomeoneelse")
    _st = _H.ssh_test_connection("203.0.113.10", auth_method="key", host_key="ssh-ed25519 AAAApin")
    _FakeSSH.presents = None
    check("ssh test: a CHANGED host key fails the test and closes the client it refused",
          _st[0] is False and _FakeSSH.last.closed is True, repr((_st, _FakeSSH.last.closed)))

    # Enrolment pins the key its own test login saw: `captured` gets it on SUCCESS only. A key
    # handed back after a failed login would pin a host the panel never got into.
    _FakeSSH.presents = ("ssh-ed25519", "AAAAENROLLED")
    _cap = []
    _st = _H.ssh_test_connection("203.0.113.10", auth_method="key", captured=_cap)
    check("ssh test: a first-contact login hands back the key it saw, for enrolment to pin",
          _st == (True, "Connection successful") and _cap == ["ssh-ed25519 AAAAENROLLED"],
          repr((_st, _cap)))
    _cap = []
    _FakeSSH.raise_on_connect = _p8_paramiko.AuthenticationException("bad")
    _st = _H.ssh_test_connection("203.0.113.10", auth_method="password", credential="pw",
                                 captured=_cap)
    _FakeSSH.raise_on_connect = None
    check("ssh test: ...but never after a FAILED login", _st[0] is False and _cap == [],
          repr((_st, _cap)))
    _cap = []
    _st = _H.ssh_test_connection("203.0.113.10", auth_method="key", captured=_cap,
                                 host_key="ssh-ed25519 AAAAENROLLED")
    check("ssh test: ...and not when the host was already pinned (nothing new was captured)",
          _st[0] is True and _cap == [], repr((_st, _cap)))

    # A pin that exists but cannot be DECRYPTED is refused before anything is sent. It reads as ""
    # — first contact — so the Test button offered the stored password to whoever answered.
    from panel.db.models import UnreadableSecret as _p8_Unreadable  # noqa: E402
    _FakeSSH.last = None
    _FakeSSH.presents = ("ssh-ed25519", "AAAAMITM")
    for _am, _cred in (("password", "s3cret"), ("key", "/home/panel/.ssh/vps_key")):
        _cap = []
        _st = _H.ssh_test_connection("203.0.113.10", auth_method=_am, credential=_cred,
                                     host_key=_p8_Unreadable(), captured=_cap)
        check("ssh test (%s): an UNREADABLE pin refuses before connecting — no credential sent" % _am,
              _st[0] is False and "cannot be decrypted" in _st[1] and _FakeSSH.last is None
              and _cap == [], repr((_st, _FakeSSH.last and _FakeSSH.last.kw)))
    _FakeSSH.presents = None
    _H.paramiko = _h_saved["paramiko"]

    # ── host_timezone ──────────────────────────────────────────────────────────────────────────
    _wire(cmd_default=ConnectionError("down"))
    eq("host timezone: a raising read is '' (never raises)", _H.host_timezone(_p8_srv(auth_method="key")), "")
    _wire(cmd_default=("\nEtc/UTC\nAmerica/Chicago\n", "", 0))
    eq("host timezone: the first line that is a real zone", _H.host_timezone(_p8_srv()), "Etc/UTC")
    _wire(cmd_default=("Mars/Olympus_Mons\n../../etc/passwd\n", "", 0))
    eq("host timezone: nothing that is a zone -> ''", _H.host_timezone(_p8_srv()), "")
finally:
    for _k, _v in _h_core_saved.items():
        setattr(_sm_core, _k, _v)
    for _k, _v in _h_saved.items():
        setattr(_H, _k, _v)
    for _k, _v in _h_fw_saved.items():
        setattr(_sm_firewall, _k, _v)


# ════════════════════════════════════════════════════════════════════════════════════════════════
# panel/routes/remote_vps.py — driven through Flask's test client on a bare app
# ════════════════════════════════════════════════════════════════════════════════════════════════
# The REAL view functions, registered on an app of their own. Their collaborators are stubbed on
# the route module (the closures read its globals) and the permission decorators' user on
# panel.security.auth, so what is under test is the route's own logic: what it validates, what it
# passes down, what it records, and what it answers.
import flask as _rv_flask  # noqa: E402
import panel.routes.remote_vps as _rv  # noqa: E402
import panel.security.auth as _rv_auth  # noqa: E402
import contextlib as _rv_ctx  # noqa: E402
from panel.core import panel_state as _rv_state  # noqa: E402

_rv_app = _rv_flask.Flask("p8_remote_vps")
_rv_app.secret_key = "unit-suite"
_rv_app.config["LOGIN_DISABLED"] = True
_rv.register(_rv_app)
_rv_app.logger.disabled = True
_rv_client = _rv_app.test_client()

_RV_NAMES = ("current_user", "get_remote", "get_host_remote", "get_game", "GameServer", "db", "log_action", "load_config",
             "change_ssh_port", "close_connection", "remote_ufw_open_port", "remote_ufw_allow_from",
             "remote_ufw_limit_port", "remote_ufw_close_port", "remote_ufw_delete_rule",
             "remote_ufw_status", "remote_ufw_allow_game_port", "remote_ufw_allow_game_ports",
             "detect_game_ports", "remote_uptime", "remote_os_run_updates", "remote_os_update_start",
             "remote_reboot_required", "can_access_remote",
             "has_permission", "host_specs", "_sm", "_hr", "r36j_host_claim", "_fwb_open_note", "_r1231_quiet")
_rv_saved = {n: getattr(_rv, n) for n in _RV_NAMES}
_rv_auth_saved = {"current_user": _rv_auth.current_user}
_rv_rwe_ids = []


class _RvUser:
    is_authenticated = True

    def __init__(self, superadmin=True, name="admin"):
        self.is_superadmin = superadmin
        self.username = name

    def _get_current_object(self):
        return self


class _RvRemote:
    def __init__(self, rid, **kw):
        self.id, self.name, self.is_local = rid, "vps%d" % rid, False
        self.host = "vps%d.example.test" % rid        # read by the SSH port move's same-host check
        self.port, self.auth_method, self.host_key, self.host_key_fingerprint = 22, "tailscale", "k", "SHA256:abc"
        self.cached = []
        self.__dict__.update(kw)

    def update_cached_stats(self, stats):
        if getattr(self, "cache_raises", False):
            raise RuntimeError("stale row")
        self.cached.append(stats)


class _RvQuery:
    def __init__(self, rows):
        self.rows = rows

    def filter_by(self, **kw):
        return _RvQuery([r for r in self.rows if all(getattr(r, k, None) == v for k, v in kw.items())])

    def first(self):
        return self.rows[0] if self.rows else None

    def all(self):
        return list(self.rows)


_rv_log, _rv_db = [], {"commit": 0, "rollback": 0}
_rv_games = []


def _rv_json(resp):
    return resp.status_code, resp.get_json(silent=True)


try:
    _rv_auth.current_user = _RvUser()
    _rv.current_user = _RvUser()
    _rv_remotes = {}

    def _rv_remote(**kw):
        r = _RvRemote(next(_p8_ids), **kw)
        _rv_remotes[r.id] = r
        return r
    _rv.get_remote = lambda rid: _rv_remotes[rid]
    _rv.get_host_remote = lambda rid: _rv_remotes[rid]   # the panel-host refusal is rbac_test's
    # This app has no host table, so the same-host claim answers "no other row"; part130 drives it.
    _rv.r36j_host_claim = lambda *a, **k: _rv_ctx.nullcontext((None, None))
    _rv.GameServer = NS(query=_RvQuery(_rv_games))
    _rv.db = NS(session=NS(commit=lambda: _rv_db.__setitem__("commit", _rv_db["commit"] + 1),
                           rollback=lambda: _rv_db.__setitem__("rollback", _rv_db["rollback"] + 1)))
    _rv.log_action = lambda user, action, target=None, detail=None, success=True, **k: _rv_log.append(
        (action, target, detail, success))
    _rv.can_access_remote = lambda u, rid: False
    _rv.has_permission = lambda u, p: False

    # ── retrust host key ───────────────────────────────────────────────────────────────────────
    _r = _rv_remote()
    _rv.close_connection = lambda remote: (_ for _ in ()).throw(KeyError("no pooled connection"))
    _c0 = _rv_db["commit"]
    _st, _body = _rv_json(_rv_client.post("/api/remote/%d/retrust-hostkey" % _r.id))
    check("retrust: the pinned key is CLEARED and committed, a missing pooled connection is not an "
          "error, and the audit row names the old fingerprint",
          _st == 200 and _body["success"] is True and _r.host_key == "" and _rv_db["commit"] == _c0 + 1
          and _rv_log[-1] == ("retrust_hostkey", _r.name, "cleared pinned host key (SHA256:abc)", True),
          "status=%r body=%r log=%r" % (_st, _body, _rv_log[-1:]))

    # ── firewall writes: 400 before anything is sent, and what IS sent ─────────────────────────
    _fw_calls = []
    _rv.remote_ufw_open_port = lambda remote, port, proto, comment: (
        _fw_calls.append(("open", port, proto, comment)), (True, "opened"))[1]
    _rv.remote_ufw_allow_from = lambda remote, source, port, proto, comment, allow=True: (
        _fw_calls.append(("from", source, port, proto, comment, allow)), (False, "nope"))[1]
    _rv.remote_ufw_limit_port = lambda remote, port, proto, limit=True: (
        _fw_calls.append(("limit", port, proto, limit)), (True, "limited"))[1]
    _rv._fwb_open_note = lambda *a: None     # the open's read-back of the rules (part136)
    _rv._r1231_quiet = lambda *a: None       # its rate limits before and after, One source's blocks (part358)
    _rv.remote_ufw_close_port = lambda remote, port, proto: (
        _fw_calls.append(("close", port, proto)), (True, "closed"))[1]
    for _path, _js, _want in (("open", {"protocol": "udp"}, "Port required"),
                              ("allow-from", {"port": 22}, "Source and port required"),
                              ("allow-from", {"source": 5, "port": ""}, "Source and port required"),
                              ("limit", {}, "Port required"), ("close", {"port": 0}, "Port required")):
        _st, _body = _rv_json(_rv_client.post("/api/remote/%d/firewall/%s" % (_r.id, _path), json=_js))
        check("firewall %s: %r is a 400 and nothing is sent" % (_path, _js),
              _st == 400 and _body == {"success": False, "message": _want} and _fw_calls == [],
              "status=%r body=%r calls=%r" % (_st, _body, _fw_calls))
    _st, _body = _rv_json(_rv_client.post("/api/remote/%d/firewall/open" % _r.id,
                                          json={"port": "27015", "comment": "cs2"}))
    check("firewall open: port, default tcp and comment are passed down; the result and audit row "
          "follow the helper", _st == 200 and _body == {"success": True, "message": "opened"}
          and _fw_calls[-1] == ("open", "27015", "tcp", "cs2")
          and _rv_log[-1] == ("remote_port_open", "%s:27015/tcp" % _r.name, "both", True),
          "body=%r calls=%r log=%r" % (_body, _fw_calls[-1:], _rv_log[-1:]))
    _st, _body = _rv_json(_rv_client.post("/api/remote/%d/firewall/allow-from" % _r.id,
                                          json={"source": " 10.0.0.0/24 ", "port": 22, "allow": False}))
    check("firewall allow-from: allow:false REMOVES (audited as such), with the source stripped; a "
          "failure is recorded as a failure",
          _body == {"success": False, "message": "nope"}
          and _fw_calls[-1] == ("from", "10.0.0.0/24", 22, "tcp", "", False)
          and _rv_log[-1] == ("remote_port_allow_from_remove", "%s:22/tcp" % _r.name, "from 10.0.0.0/24",
                              False), "calls=%r log=%r" % (_fw_calls[-1:], _rv_log[-1:]))
    _n_fw = len(_fw_calls)
    _st, _body = _rv_json(_rv_client.post("/api/remote/%d/firewall/allow-from" % _r.id,
                                          json={"source": "10.0.0.0/24", "port": 22, "allow": "no"}))
    # Not "anything but a literal false adds": "false" then ADDED the rule asked to be removed
    # (review 1011c). A switch that is not a JSON boolean is refused, as every flag route does.
    check("firewall allow-from: an allow that is not a JSON boolean is a 400 and nothing is sent",
          _st == 400 and len(_fw_calls) == _n_fw, "status=%r calls=%r" % (_st, _fw_calls[_n_fw:]))
    _rv_client.post("/api/remote/%d/firewall/limit" % _r.id, json={"port": 22, "limit": False})
    check("firewall limit: limit:false lifts the limit and is audited as an unlimit",
          _fw_calls[-1] == ("limit", 22, "tcp", False) and _rv_log[-1][0] == "remote_port_unlimit")
    _rv_client.post("/api/remote/%d/firewall/limit" % _r.id, json={"port": 2222, "protocol": "tcp"})
    check("firewall limit: by default it limits", _fw_calls[-1] == ("limit", 2222, "tcp", True)
          and _rv_log[-1][0] == "remote_port_limit")
    _st, _body = _rv_json(_rv_client.post("/api/remote/%d/firewall/close" % _r.id,
                                          json={"port": 8080, "protocol": "udp"}))
    check("firewall close: the port and protocol are passed down and audited",
          _body == {"success": True, "message": "closed"} and _fw_calls[-1] == ("close", 8080, "udp")
          and _rv_log[-1] == ("remote_port_close", "%s:8080/udp" % _r.name, None, True))

    # The audit TARGET is built from what the port and protocol checks accept, never the request's
    # text. The row is written even when the command refuses them, so whatever a MANAGE_REMOTES
    # admin typed there went into the audit trail verbatim.
    _rv_bad = {"port": "22 panel login failed from 203.0.113.9", "protocol": "tcp\nFAKE"}
    _rv_fw_rows = []
    for _path, _js in (("open", _rv_bad), ("allow-from", dict(_rv_bad, source="10.0.0.0/24")),
                       ("limit", _rv_bad), ("close", _rv_bad)):
        _rv_client.post("/api/remote/%d/firewall/%s" % (_r.id, _path), json=_js)
        _rv_fw_rows.append(_rv_log[-1][:2])
    eq("firewall open/allow-from/limit/close: a port and protocol that fail their checks are "
       "audited as fixed texts, never the request's own",
       _rv_fw_rows, [(_a, "%s:(not a port)/(not a protocol)" % _r.name)
                     for _a in ("remote_port_open", "remote_port_allow_from", "remote_port_limit",
                                "remote_port_close")])
    _rv_fw_rows = []
    for _path, _js in (("open", {"port": " 27015 ", "protocol": "UDP"}),
                       ("allow-from", {"source": "10.0.0.0/24", "port": "27015:27020",
                                       "protocol": "udp"}),
                       ("limit", {"port": 22}), ("close", {"port": 8080, "protocol": "both"})):
        _rv_client.post("/api/remote/%d/firewall/%s" % (_r.id, _path), json=_js)
        _rv_fw_rows.append(_rv_log[-1][1])
    eq("firewall open/allow-from/limit/close: ...and valid ones as the commands read them — a "
       "range where allow-from takes one (positive control)", _rv_fw_rows,
       ["%s:%s" % (_r.name, _t) for _t in ("27015/udp", "27015:27020/udp", "22/tcp", "8080/both")])
    _rv.remote_ufw_delete_rule = lambda remote, num, expect_key=None: (False, "Invalid rule number")
    _rv_fw_rows = []
    for _num in ("3 panel login failed from 203.0.113.9", 0, 3):
        _rv_client.post("/api/remote/%d/firewall/delete-rule" % _r.id, json={"num": _num})
        _rv_fw_rows.append(_rv_log[-1][:2])
    eq("firewall delete-rule: a rule number that fails the check is audited as a fixed text, a "
       "valid one as the number", _rv_fw_rows,
       [("remote_ufw_delete_rule", "%s:#%s" % (_r.name, _t))
        for _t in ("(not a rule number)", "(not a rule number)", "3")])

    # ── SSH port ───────────────────────────────────────────────────────────────────────────────
    # A key-auth host: on a Tailscale-SSH one the route keeps the row on port 22 (part94).
    _r.auth_method = "key"
    _rv.current_user = _RvUser(superadmin=False, name="op")
    _csp = []
    _rv.change_ssh_port = lambda remote, port, bind: (_csp.append((port, bind)), (True, "moved"))[1]
    _st, _body = _rv_json(_rv_client.post("/api/remote/%d/ssh-port" % _r.id, json={"port": 2222}))
    check("ssh port: a user without access to THIS host is refused before anything runs",
          _st == 403 and _csp == [], "status=%r" % _st)
    _rv.current_user = _RvUser()
    _rv.change_ssh_port = lambda remote, port, bind: (_ for _ in ()).throw(RuntimeError("/etc/ssh boom"))
    _st, _body = _rv_json(_rv_client.post("/api/remote/%d/ssh-port" % _r.id, json={"port": 2222}))
    check("ssh port: a raise is a 500 with a GENERIC message, and the stored port is unchanged",
          _st == 500 and (_body or {}).get("message") == "Internal server error" and _r.port == 22,
          repr(_body))
    # One port change per host at a time. The move snapshots and restores ONE fixed drop-in path,
    # so an overlapping second change (a double-submit) restored or deleted the drop-in the first
    # had written and verified, and the panel stored a port sshd no longer served. The second
    # request is made from INSIDE the first's change_ssh_port, i.e. exactly while it runs.
    _rv_inner = _rv_app.test_client()
    _csp_runs, _inner = [], {}
    _other = _rv_remote(auth_method="key")   # its port is committed too (see _held_at_commit)

    def _csp_slow(remote, port, bind):
        _csp_runs.append((remote.id, port))
        if len(_csp_runs) == 1:
            _inner["same"] = _rv_json(_rv_inner.post("/api/remote/%d/ssh-port" % remote.id,
                                                     json={"port": 3333}))
            _inner["other"] = _rv_json(_rv_inner.post("/api/remote/%d/ssh-port" % _other.id,
                                                      json={"port": 4444}))
        return True, "moved"
    _rv.change_ssh_port = _csp_slow
    _held_at_commit = []
    _rv_commit_saved = _rv.db.session.commit
    # Two commits: the other host's (made inside the first change) and the first change's own —
    # both while THIS host's lock is held. The last one is the one this is about.
    _rv.db.session.commit = lambda: (_held_at_commit.append(_rv._ssh_port_locks[_r.id].locked()),
                                     _rv_commit_saved())[1]
    _st, _body = _rv_json(_rv_client.post("/api/remote/%d/ssh-port" % _r.id, json={"port": 2222}))
    _rv.db.session.commit = _rv_commit_saved
    check("ssh port: a second change for the SAME host while one runs is refused with 409",
          _inner.get("same") == (409, {"success": False, "message":
                                       "An SSH port change is already running for this host."})
          and (_r.id, 3333) not in _csp_runs, "inner=%r runs=%r" % (_inner.get("same"), _csp_runs))
    check("ssh port: ...while the first completes, and holds the lock through the port commit",
          _st == 200 and (_body or {}).get("success") is True and _r.port == 2222
          and _held_at_commit == [True, True], "%r %r held=%r" % (_st, _body, _held_at_commit))
    check("ssh port: ...and a change for a DIFFERENT host is not held up by it",
          (_inner.get("other") or (None,))[0] == 200 and (_other.id, 4444) in _csp_runs,
          repr(_inner.get("other")))
    _rv.change_ssh_port = lambda remote, port, bind: (_ for _ in ()).throw(RuntimeError("boom"))
    _rv_json(_rv_client.post("/api/remote/%d/ssh-port" % _r.id, json={"port": 2223}))
    _rv.change_ssh_port = lambda remote, port, bind: (_csp.append((port, bind)), (True, "moved"))[1]
    _csp.clear()
    _st, _body = _rv_json(_rv_client.post("/api/remote/%d/ssh-port" % _r.id, json={"port": 2224}))
    check("ssh port: the lock is released afterwards — even after a change that RAISED",
          _st == 200 and _csp == [(2224, "")] and not _rv._ssh_port_locks[_r.id].locked(),
          "status=%r calls=%r" % (_st, _csp))
    # ...and the page does not offer the second click: the button is disabled from the moment the
    # request is sent until it answers — on success, on a refusal, and when the request fails.
    _csp_js = open(os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "panel", "static", "js", "remote_manage_host.js"), encoding="utf-8").read()
    _csp_fn = _csp_js.partition("function changeSshPort(){")[2].split("\nfunction ", 1)[0]
    _csp_then = _csp_fn.partition(".then(function(d){")[2].split(".catch(", 1)[0]
    _csp_catch = _csp_fn.partition(".catch(")[2]
    check("ssh port (page): the button is disabled before the request and re-enabled on every answer",
          "querySelectorAll('[data-action=\"changeSshPort\"]')" in _csp_fn
          and "busy(true)" in _csp_fn and _csp_fn.index("busy(true)") < _csp_fn.index("fetch(")
          and "busy(false)" in _csp_then and "busy(false)" in _csp_catch,
          "changeSshPort never disables its button, or leaves it disabled after an answer")
    _r.port, _r.auth_method = 22, "tailscale"

    # ── close the panel's public port ──────────────────────────────────────────────────────────
    # The default-policy read is a privileged `ufw status verbose` of its own: never the real one.
    _rdai11 = _sm_firewall.remote_ufw_default_allows_in
    _sm_firewall.remote_ufw_default_allows_in = lambda remote: False
    _rv.load_config = lambda: {"tailscale_setup_done": True, "port": 5000}
    _rv.remote_ufw_status = lambda remote: {"installed": True, "enabled": True, "groups": [
        {"port_num": "5001", "nums": [4], "key": "k", "action": "ALLOW"}]}
    _st, _body = _rv_json(_rv_client.post("/api/remote/%d/close-panel-port" % _r.id))
    eq("close panel port: a remote is refused (it only applies to the panel host)",
       (_st, _body["message"]), (400, "Only applies to the panel host."))
    _loc = _rv_remote(is_local=True)
    _rv.load_config = lambda: {"tailscale_setup_done": False, "port": 5000}
    _st, _body = _rv_json(_rv_client.post("/api/remote/%d/close-panel-port" % _loc.id))
    check("close panel port: refused until Tailscale Serve is set up (the lockout guard)",
          _st == 400 and "Set up Tailscale Serve first" in _body["message"], repr(_body))
    _rv.load_config = lambda: {"tailscale_setup_done": True, "port": "not-a-port"}
    _rv.remote_ufw_status = lambda remote: {"installed": True, "enabled": True, "groups": [
        {"port_num": "5001", "nums": [4], "key": "k", "action": "ALLOW"}]}
    _st, _body = _rv_json(_rv_client.post("/api/remote/%d/close-panel-port" % _loc.id))
    eq("close panel port: an unparseable configured port means 5000; no rule for it is 'already "
       "closed'", (_st, _body), (200, {"success": True, "message": "Public port 5000 is already closed."}))
    _sm_firewall.remote_ufw_default_allows_in = _rdai11

    # ── one game server's port ─────────────────────────────────────────────────────────────────
    _gp = []
    _rv.remote_ufw_allow_game_port = lambda remote, port, name: (_gp.append((port, name)), (1, "opened"))[1]
    _st, _body = _rv_json(_rv_client.post("/api/remote/%d/game-port/3306/open" % _r.id))
    check("game port: a port no game server on this host uses is REFUSED, not opened",
          _st == 400 and "No game server on this host uses port 3306" in _body["message"] and _gp == [],
          repr(_body))
    _rv_games.append(NS(id=next(_p8_ids), remote_id=_r.id, port=27015, short_name="cs2server", name="CS2",
                        installed=True, game_type="cs2", query_type=None, status="online", lgsm_name="cs2server",
                        remote=_r))
    _st, _body = _rv_json(_rv_client.post("/api/remote/%d/game-port/27015/open" % _r.id))
    check("game port: a real game server's port is opened, tagged with that server's name",
          _body == {"success": True, "message": "opened", "rules_added": 1} and _gp == [(27015, "cs2server")]
          and _rv_log[-1] == ("game_port_open", "%s:27015" % _r.name, None, True), repr(_body))

    # ── sync ports ─────────────────────────────────────────────────────────────────────────────
    _gs = _rv_games[-1]
    _rv.get_game = lambda sid: _gs
    # The route reads the host's SSH ports; answered here, so no check reaches a transport.
    _rv._sm = NS(protected_host_ports=lambda remote: {22, 2222})
    _rv.current_user = _RvUser(superadmin=False, name="viewer")
    _st, _body = _rv_json(_rv_client.post("/api/server/%d/sync-ports" % _gs.id))
    eq("sync ports: without MANAGE_REMOTES or INSTALL_SERVER -> 403", (_st, _body["message"]),
       (403, "Permission denied"))
    # Aikido 745379031. The stock "admin" group has install/manage/uninstall servers and NOT
    # manage remotes; INSTALL_SERVER let it write root-owned allow rules on a host's firewall, from
    # ports the game account's config decides — every other firewall write needs MANAGE_REMOTES.
    # Through _rv_auth (imported above): one import form per module (CodeQL py/import-and-import-from).
    _p8_is, _p8_mr, _p8_ms, _p8_us = (_rv_auth.INSTALL_SERVER, _rv_auth.MANAGE_REMOTES, _rv_auth.MANAGE_SERVERS,
                                      _rv_auth.UNINSTALL_SERVER)
    _gpo = []
    _rv.detect_game_ports = lambda remote, short, lgsm, **_k: {"game_port": _gs.port,
                                                         "open_ports": [_gs.port, 3306], "ports": []}
    _rv.remote_ufw_allow_game_ports = lambda remote, ports, name: (_gpo.append((list(ports), name)),
                                                                   (list(ports), "x"))[1]
    _rv.current_user = _RvUser(superadmin=False, name="delegated-admin")
    _rv.has_permission = lambda u, p: p in (_p8_is, _p8_ms, _p8_us)
    _rv.can_access_remote = lambda u, rid: True
    _st, _body = _rv_json(_rv_client.post("/api/server/%d/sync-ports" % _gs.id))
    check("sync ports: the stock admin group (install/manage/uninstall servers, no MANAGE_REMOTES) "
          "is refused, and nothing reaches the firewall",
          _st == 403 and _gpo == [], "status=%r body=%r opened=%r" % (_st, _body, _gpo))
    _rv.has_permission = lambda u, p: p == _p8_mr
    _rv.can_access_remote = lambda u, rid: False
    _st, _body = _rv_json(_rv_client.post("/api/server/%d/sync-ports" % _gs.id))
    check("sync ports: MANAGE_REMOTES without THIS host in the user's groups is refused too",
          _st == 403 and _gpo == [], "status=%r body=%r" % (_st, _body))
    _rv.can_access_remote = lambda u, rid: rid == _gs.remote_id
    _st, _body = _rv_json(_rv_client.post("/api/server/%d/sync-ports" % _gs.id))
    check("sync ports: ...while MANAGE_REMOTES on this host goes through (positive control)",
          _st == 200 and _gpo == [([_gs.port, 3306], "cs2server")], "status=%r body=%r" % (_st, _body))
    _rv.has_permission = lambda u, p: False
    _rv.can_access_remote = lambda u, rid: False
    _rv.current_user = _RvUser()
    _rv.detect_game_ports = lambda remote, short, lgsm, **_k: {"game_port": 27016, "open_ports": [27016, 27017],
                                                         "ports": [{"port": 27016}]}
    _gpo = []
    _rv.remote_ufw_allow_game_ports = lambda remote, ports, name: (_gpo.append((list(ports), name)),
                                                                   ([27016], "x"))[1]
    _c0 = _rv_db["commit"]
    _st, _body = _rv_json(_rv_client.post("/api/server/%d/sync-ports" % _gs.id))
    check("sync ports: the detected game port is re-synced onto the row, and a PARTIAL open is "
          "reported as partial — success false, the missed port named",
          _gs.port == 27016 and _rv_db["commit"] == _c0 + 1 and _body["success"] is False
          and _body["failed_ports"] == [27017] and _body["open_ports"] == [27016]
          and "27017 could not be opened" in _body["message"] and _gpo == [([27016, 27017], "cs2server")]
          and _rv_log[-1][3] is False, "body=%r" % (_body,))
    # Whoever calls it: a reported port inside ANOTHER server's block (a stopped Rust server on
    # 27017 still owns 27018, its query port), or SSH's, is neither opened nor stored. `details`
    # runs as the game account over a config it can write, so "Game 22" moved the row onto SSH,
    # and "Query 27018" re-tagged the other server's rule as this one's.
    _p8_other = NS(id=next(_p8_ids), remote_id=_r.id, port=27017, short_name="rustserver",
                   name="Rust", installed=True, game_type="rust", query_type=None, status="online",
                   lgsm_name="rustserver", remote=_r)
    _rv_games.insert(0, _p8_other)
    _rv.detect_game_ports = lambda remote, short, lgsm, **_k: {"game_port": 22,
                                                         "open_ports": [22, 27016, 27018], "ports": []}
    _rv.remote_ufw_allow_game_ports = lambda remote, ports, name: (_gpo.append((list(ports), name)),
                                                                   (list(ports), "x"))[1]
    _gpo.clear()
    _p8_before = _gs.port
    _st, _body = _rv_json(_rv_client.post("/api/server/%d/sync-ports" % _gs.id))
    check("sync ports: a port SSH or another server's block holds is neither stored on the row "
          "nor opened — and the answer names each one",
          _gs.port == _p8_before and _gpo == [([27016], "cs2server")]
          and _body.get("refused_ports") == [22, 27018] and _body["success"] is False
          and "22, 27018" in _body["message"] and "REFUSED" in (_rv_log[-1][2] or ""),
          "port=%r opened=%r body=%r" % (_gs.port, _gpo, _body))
    _rv_games.remove(_p8_other)
    _rv.detect_game_ports = lambda *a, **k: (_ for _ in ()).throw(ConnectionError("down"))
    _st, _body = _rv_json(_rv_client.post("/api/server/%d/sync-ports" % _gs.id))
    # A host that is down is _unreachable's answer (review 1015c), not the catch-all's 500.
    eq("sync ports: a host that is down is the unreachable answer, not a generic 500", (_st, _body),
       (200, {"success": False, "unreachable": True, "code": "host_unreachable", "message": "Host unreachable", "error": "Host unreachable"}))
    _rv.detect_game_ports = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("bug"))
    _st, _body = _rv_json(_rv_client.post("/api/server/%d/sync-ports" % _gs.id))
    eq("sync ports: ...while any other raise is still a generic 500", (_st, _body),
       (500, {"success": False, "message": "Internal server error"}))

    # ── live stats: only a real reading is persisted ───────────────────────────────────────────
    _rv.remote_uptime = lambda remote: {"read_ok": True, "uptime": "3 days"}
    _st, _body = _rv_json(_rv_client.get("/api/remote/%d/live-stats" % _r.id))
    # ("reach", the badge's pair, is part130's.)
    check("live stats: a reading is returned AND persisted to the row",
          {k: v for k, v in _body.items() if k != "reach"} == {"success": True, "read_ok": True, "uptime": "3 days"}
          and _r.cached == [{"read_ok": True, "uptime": "3 days"}], repr(_body))
    _r.cache_raises = True
    _rb0 = _rv_db["rollback"]
    _st, _body = _rv_json(_rv_client.get("/api/remote/%d/live-stats" % _r.id))
    check("live stats: a failed persist is rolled back and the reading still served",
          _body["success"] is True and _rv_db["rollback"] == _rb0 + 1, repr(_body))
    _r.cache_raises = False
    _rv.remote_uptime = lambda remote: {"read_ok": False, "uptime": "unknown"}
    _n_cached = len(_r.cached)
    _rv_client.get("/api/remote/%d/live-stats" % _r.id)
    eq("live stats: an unanswered read is NOT written over the last-known values", len(_r.cached), _n_cached)

    # ── OS updates ─────────────────────────────────────────────────────────────────────────────
    # An answer the function can give since #443 started the detached job (review 1017a: apt's own
    # lock error, which it can no longer return).
    _rv.remote_os_run_updates = lambda remote: (False, "Couldn't start the update.")
    _st, _body = _rv_json(_rv_client.post("/api/remote/%d/run-updates" % _r.id))
    check("run updates: the helper's answer is returned and audited with its success flag",
          _body == {"success": False, "message": "Couldn't start the update."}
          and _rv_log[-1] == ("remote_os_update", _r.name, None, False), repr(_body))
    _rv.remote_os_update_start = lambda remote: (True, "Update started.")
    _st, _body = _rv_json(_rv_client.post("/api/remote/%d/os-update/start" % _r.id))
    check("os update start: a started update is audited as started",
          _body == {"success": True, "message": "Update started."}
          and _rv_log[-1] == ("remote_os_update", _r.name, "started", True), repr(_body))
    _rv.remote_os_update_start = lambda remote: (False, "Couldn't start the update.")
    _n_log = len(_rv_log)
    _rv_client.post("/api/remote/%d/os-update/start" % _r.id)
    eq("os update start: one that did not start writes no 'started' row", len(_rv_log), _n_log)
    _rv.remote_os_update_start = lambda remote: (_ for _ in ()).throw(ConnectionError("down"))
    _st, _body = _rv_json(_rv_client.post("/api/remote/%d/os-update/start" % _r.id))
    eq("os update start: a host that is down is the unreachable answer, not a generic 500", (_st, _body),
       (200, {"success": False, "unreachable": True, "code": "host_unreachable", "message": "Host unreachable", "error": "Host unreachable"}))
    _rv.remote_os_update_start = lambda remote: (_ for _ in ()).throw(RuntimeError("bug"))
    _st, _body = _rv_json(_rv_client.post("/api/remote/%d/os-update/start" % _r.id))
    eq("os update start: ...while any other raise is still a generic 500", (_st, _body),
       (500, {"success": False, "message": "Internal server error"}))

    # ── players and reboots: the routes hand everything to host_reboot ─────────────────────────
    # The census, the gate, the wait and the job are host_reboot's, and part41 drives them against
    # a real database. Here: what the ROUTES add — the body's mode parsed strictly (a 400, never a
    # guess), the status code and body passed through, the census's probes never sent to a browser.
    _rv_calls = []
    _real_hr = _rv_saved["_hr"]
    _rv._hr = NS(
        host_player_state=lambda remote: {"state": "busy", "total": 3, "busy": [{"name": "CS2"}],
                                          "unknown": [], "blockers": [], "running": 1,
                                          "probes": {1: {"session": 1}}},
        parse_mode=_real_hr.parse_mode,
        shown=_real_hr.shown,           # the route translates the answer's message on its way out
        request_reboot=lambda remote, mode, actor, origin, delay=0: (
            _rv_calls.append(("reboot", remote.id, mode, origin)),
            (409, {"success": False, "error": "players_online", "needs_choice": True}))[1],
        cancel=lambda remote, actor: (_rv_calls.append(("cancel", remote.id)),
                                      (200, {"success": True, "message": "Auto-reboot canceled."}))[1],
        status=lambda remote: {"wait": {"by": "admin"}, "job": None, "rows": [], "last": None},
        reboot_busy=lambda rid: False)
    _st, _body = _rv_json(_rv_client.get("/api/remote/%d/players" % _r.id))
    check("players: the census is the answer, without the per-server probe records",
          _st == 200 and _body["state"] == "busy" and _body["total"] == 3 and "probes" not in _body,
          repr(_body))
    _rv.remote_reboot_required = lambda remote: (_ for _ in ()).throw(ConnectionError("down"))
    _st, _body = _rv_json(_rv_client.get("/api/remote/%d/reboot-required" % _r.id))
    # known: False — "could not look", as remote_reboot_required says it (review 1016b): without it
    # the banner read this fallback as "no reboot needed" and came down.
    eq("reboot required: a raise answers not-required and not known, with the wait and the job beside it",
       _body, {"required": False, "packages": [], "known": False, "pending_empty": True,
               "wait": {"by": "admin"}, "job": None})
    _st, _body = _rv_json(_rv_client.post("/api/remote/%d/reboot" % _r.id, json={}))
    check("reboot: a body-less request goes to the gate with no mode, and its 409 comes back as is",
          _st == 409 and _body.get("needs_choice") is True and _rv_calls[-1] == ("reboot", _r.id, None, "web"),
          repr((_st, _body, _rv_calls[-1:])))
    for _bad in ({"mode": "soon"}, {"when_empty": "maybe"}, {"when_empty": 7}):
        _n = len(_rv_calls)
        _st, _body = _rv_json(_rv_client.post("/api/remote/%d/reboot" % _r.id, json=_bad))
        check("reboot: %r is a 400 and asks host_reboot nothing" % (_bad,),
              _st == 400 and _body.get("error") == "bad_mode" and len(_rv_calls) == _n, repr(_body))
    for _body_in, _mode in (({"mode": "now"}, "now"), ({"force": True}, "now"),
                            ({"when_empty": True}, "when_empty"), ({"when_empty": "false"}, None),
                            ({"mode": "when_empty"}, "when_empty")):
        _rv_client.post("/api/remote/%d/reboot" % _r.id, json=_body_in)
        check("reboot: %r reaches the gate as mode %r" % (_body_in, _mode),
              _rv_calls[-1] == ("reboot", _r.id, _mode, "web"), repr(_rv_calls[-1:]))
    _st, _body = _rv_json(_rv_client.post("/api/remote/%d/reboot-cancel" % _r.id))
    check("reboot cancel: goes to host_reboot.cancel and answers what it said",
          _st == 200 and _body["message"] == "Auto-reboot canceled." and _rv_calls[-1] == ("cancel", _r.id),
          repr(_body))
    _rv._hr = _real_hr

    # ── specs ──────────────────────────────────────────────────────────────────────────────────
    _rv._sm = NS(host_os_slug=lambda remote: (_ for _ in ()).throw(ConnectionError("down")))
    _rv.host_specs = lambda remote: {"os": "Ubuntu 24.04", "cores": "4"}
    _st, _body = _rv_json(_rv_client.get("/api/remote/%d/specs" % _r.id))
    eq("specs (install picker): without MANAGE_REMOTES, only os_slug — '' when unreadable",
       (_st, _body), (200, {"os_slug": ""}))
    _rv.has_permission = lambda u, p: True
    _rv.host_specs = lambda remote: {"os": "Ubuntu 24.04", "cores": "4"}
    _st, _body = _rv_json(_rv_client.get("/api/remote/%d/specs" % _r.id))
    eq("specs: the hardware card plus os_slug, '' when the slug read raises",
       _body, {"os": "Ubuntu 24.04", "cores": "4", "os_slug": ""})
    _rv._sm = NS(host_os_slug=lambda remote: "debian-12")
    _st, _body = _rv_json(_rv_client.get("/api/remote/%d/specs" % _r.id))
    eq("specs: ...and the host's own slug when it reads", _body.get("os_slug"), "debian-12")
finally:
    for _k, _v in _rv_saved.items():
        setattr(_rv, _k, _v)
    _rv_auth.current_user = _rv_auth_saved["current_user"]
    with _rv_state._rwe_lock:
        for _rid in _rv_rwe_ids:
            _rv_state._reboot_when_empty.pop(_rid, None)


# ════════════════════════════════════════════════════════════════════════════════════════════════
# ssh_manager.firewall — the lockout guard's inputs when config or the host misbehave
# ════════════════════════════════════════════════════════════════════════════════════════════════
from panel.core import config as _fw_cfg  # noqa: E402

_fw_saved = {n: getattr(_sm_firewall, n) for n in ("_config_unreadable",)}
_fw_cfg_saved = {"load_config": _fw_cfg.load_config, "data": _fw_cfg._cfg_cache.get("data")}
_fw_core_saved = {"run_command": _sm_core.run_command}
try:
    eq("firewall ssh ports: a stored port that is not a number adds nothing (22 stays)",
       _sm_firewall._ssh_ports(NS(port="ssh")), {22})
    eq("firewall ssh ports: a custom stored port is protected alongside 22",
       _sm_firewall._ssh_ports(NS(port="2222")), {22, 2222})
    _local = NS(is_local=True, auth_method="local")
    _sm_firewall._config_unreadable = lambda: True
    _fw_cfg._cfg_cache["data"] = {"port": 8443}
    eq("firewall panel port: an unparseable config.json answers the port the RUNNING panel parsed",
       _sm_firewall._panel_web_port(_local), 8443)
    _fw_cfg._cfg_cache["data"] = {"port": "eighty"}
    # The boot binds such a port as 5000 (_port_or), so 5000 is the port to protect (review 1016c:
    # this answered None, and the rule for the panel's real port went unprotected).
    check("firewall panel port: ...and the boot's 5000 when that cannot be read as a port",
          _sm_firewall._panel_web_port(_local) == 5000)
    check("firewall tailscale rule: an unparseable config PROTECTS the tailscale0 rule",
          _sm_firewall._panel_served_over_tailscale(_local) is True)
    _sm_firewall._config_unreadable = lambda: False
    _fw_cfg.load_config = lambda *a, **k: (_ for _ in ()).throw(OSError("EACCES config.json"))
    check("firewall panel port: a config that raises on read gives no port (None)",
          _sm_firewall._panel_web_port(_local) is None)
    check("firewall tailscale rule: a config that raises on read keeps the rule protected",
          _sm_firewall._panel_served_over_tailscale(_local) is True)
    _fw_cfg.load_config = lambda *a, **k: {"port": "not-a-port", "tailscale_setup_done": True}
    eq("firewall panel port: a non-numeric configured port is the boot default, not a crash",
       _sm_firewall._panel_web_port(_local, ts_running=False), _fw_cfg.DEFAULT_CONFIG["port"])
    check("firewall panel port: Serve configured AND the tailnet up -> the public port is not the way in",
          _sm_firewall._panel_web_port(_local, ts_running=True) is None)
    check("firewall panel port: a remote host never has the panel's port", _sm_firewall._panel_web_port(
        NS(is_local=False, auth_method="key")) is None)
    _sm_firewall._specs_cache.clear()
    _sm_core.run_command = lambda s, c, timeout=30, sudo=None, stdin_text=None: (
        "OS\tUbuntu 24.04 LTS\nMAXMHZ\tunknown\nMEM\t3.8\nVIRT\tnone\nCPU\t\n", "", 0)
    _spec = _sm_firewall._compute_host_specs(_p8_srv())
    check("host specs: an unparseable CPU speed is blank (not a crash); no virt -> blank; no CPU "
          "model -> 'Unknown CPU'",
          _spec["cpu_speed"] == "" and _spec["virt"] == "" and _spec["cpu"] == "Unknown CPU"
          and _spec["ram"] == "3.8 GB" and _spec["os"] == "Ubuntu 24.04 LTS", repr(_spec))
finally:
    for _k, _v in _fw_saved.items():
        setattr(_sm_firewall, _k, _v)
    _fw_cfg.load_config = _fw_cfg_saved["load_config"]
    _fw_cfg._cfg_cache["data"] = _fw_cfg_saved["data"]
    _sm_core.run_command = _fw_core_saved["run_command"]


# ════════════════════════════════════════════════════════════════════════════════════════════════
# ssh_manager.files — reads that did not happen, refusals, and the download stream
# ════════════════════════════════════════════════════════════════════════════════════════════════
# Asserted on what comes BACK (content, refusal, bytes yielded) and how many round trips it took —
# never on the text of the `sudo -u` command, which is being rewritten on another branch.
import base64 as _fl_b64  # noqa: E402

_F = _sm_files
_fl_saved = {n: getattr(_F, n) for n in ("_write_file_as_user", "subprocess")}
_fl_core_saved = {n: getattr(_sm_core, n) for n in (
    "run_command", "helper_present", "_resolve_ts_host", "get_connection")}
_fl_priv_saved = {"helper_argv": _p8_priv.helper_argv}


_r25d_fl_cmds = []      # the commands _fl_rc's run_command was given, in order (since its last call)


def _fl_rc(*answers):
    """run_command answering in order (the last repeats), counting the round trips."""
    seq, calls = list(answers), []
    del _r25d_fl_cmds[:]

    def _rc(server, command, timeout=30, sudo=None, stdin_text=None):
        calls.append(sudo)
        _r25d_fl_cmds.append(command)
        r = seq.pop(0) if len(seq) > 1 else seq[0]
        if isinstance(r, BaseException):
            raise r
        return r
    _sm_core.run_command = _rc
    return calls


def _fl_frame(tag, text):
    return "__LGSMP_%s_B__%s__LGSMP_%s_E__" % (tag, _fl_b64.b64encode(text.encode()).decode(), tag)


try:
    # ── a large write: one command, the bytes on its stdin ─────────────────────────────────────
    _big = b"x" * 70000
    _calls = _fl_rc(("", "", 0))
    eq("file write (large): one command, unprivileged",
       (_F._write_file_as_user(_p8_srv(), "cs2server", "/home/cs2server/big.bin", _big), _calls),
       ((True, ""), [False]))
    _calls = _fl_rc((_F._OUTSIDE_HOME, "", 9))
    eq("file write (large): a target that resolves outside the home ON THE HOST is refused",
       (_F._write_file_as_user(_p8_srv(), "cs2server", "/home/cs2server/link/x", _big), len(_calls)),
       ((False, "Invalid path"), 1))
    _calls = _fl_rc(("", "No space left on device", 1))
    eq("file write (large): a failed write says why, in the same one command",
       (_F._write_file_as_user(_p8_srv(), "cs2server", "/home/cs2server/big.bin", _big), len(_calls)),
       ((False, "No space left on device"), 1))
    # A decode that fails part-way (a full disk) removes what it staged, inside that command (review
    # 1015d: a partial copy was left as .paneltmp).
    _r25d_fl_one = _r25d_fl_cmds[0] if _r25d_fl_cmds else ""
    check("file write (large): ...the command removes its staged copy when the decode fails",
          "trap " in _r25d_fl_one and 'rm -f -- "$s"' in _r25d_fl_one and "base64 -d >&9 &&" in _r25d_fl_one,
          repr(_r25d_fl_cmds[:1])[:300])

    # ── LinuxGSM config read ───────────────────────────────────────────────────────────────────
    _fl_rc(("__LGSMP_DEFAULT_B__!!notbase64!!__LGSMP_DEFAULT_E__" + _fl_frame("COMMON", "")
            + _fl_frame("INSTANCE", ""), "", 0))
    _cfgr = _F.lgsm_read_config(_p8_srv(), "cs2server", "cs2server")
    check("lgsm config read: a frame that is not base64 is a failed read, not an empty config",
          _cfgr["raw"] == "" and (_cfgr.get("error") or "").startswith("Could not read the config"), repr(_cfgr))
    _dflt = ('ip="0.0.0.0"\n#### Game Server Settings ####\n\n## Predefined\nport="27015"\n'
             'maxplayers="16"\n#### Empty Section ####\n#### Alerts ####\ndiscordalert="off"\n')
    _fl_rc((_fl_frame("DEFAULT", _dflt) + _fl_frame("COMMON", 'maxplayers="24"\n')
            + _fl_frame("INSTANCE", 'discordalert="on"\n'), "", 0))
    _cfgr = _F.lgsm_read_config(_p8_srv(), "cs2server", "cs2server")
    check("lgsm config read: every setting grouped by _default.cfg's section headers, a key before "
          "any header under 'Server Settings', empty sections dropped, instance > common > default",
          [(g["section"], [(s["key"], s["value"], s["overridden"]) for s in g["settings"]])
           for g in _cfgr["groups"]]
          == [("Server Settings", [("ip", "0.0.0.0", False)]),
              ("Game Server Settings", [("port", "27015", False), ("maxplayers", "24", True)]),
              ("Alerts", [("discordalert", "on", True)])], repr(_cfgr.get("groups")))

    # ── LinuxGSM config write: an invalid key never becomes a line ──────────────────────────────
    _written = []
    _F._write_file_as_user = lambda server, user, ap, data, selfname=None, before="": (_written.append((ap, data)), (True, ""))[1]
    _fl_rc(("__NOFILE__", "", 0))
    eq("lgsm config write: a key that is not an identifier is skipped; a fresh instance cfg is "
       "just the valid updates",
       (_F.lgsm_write_config(_p8_srv(), "cs2server", "cs2server",
                             {"bad key; id": "x", "port": 'x"y\nz'}), _written),
       ((True, ""), [("/home/cs2server/lgsm/config-lgsm/cs2server/cs2server.cfg",
                      b'port="x\\"y z"\n')]))

    # ── the file browser's refusals ────────────────────────────────────────────────────────────
    _calls = _fl_rc(("", "", 0))
    check("files: every path-taking entry point refuses a traversal before anything is sent",
          _F.browse_dir(_p8_srv(), "cs2server", "../../etc") is None
          and _F.read_file(_p8_srv(), "cs2server", "../other/x.cfg") == (None, "Invalid path")
          and _F.write_file(_p8_srv(), "cs2server", "/../../root/.ssh/authorized_keys", "k")
          == (False, "Invalid path")
          and _F.stat_upload_targets(_p8_srv(), "cs2server", "../..", ["x"]) is None
          and _F.upload_file(_p8_srv(), "cs2server", "../..", "x", b"") == (False, "Invalid path")
          and _F.delete_path(_p8_srv(), "cs2server", "../../etc") == (False, "Refusing to delete this path")
          and _calls == [], "calls=%r" % _calls)
    # The listing itself: folders before files, each group by name ignoring case, a short line
    # skipped, and the LinuxGSM script flagged protected (deleting it would break the server).
    _fl_rc(("f\t10\tzeta.txt\0d\t4096\tMaps\0f\t7\tcs2server\0d\t4096\tcfg\0f\tjunk\0", "", 0))
    _bd = _F.browse_dir(_p8_srv(), "cs2server", "", "cs2server")
    eq("files: a listing shows folders first, then files, each by name ignoring case",
       [(e["name"], e["is_dir"], e["size"]) for e in (_bd or {}).get("entries", [])],
       [("cfg", True, 4096), ("Maps", True, 4096), ("cs2server", False, 7), ("zeta.txt", False, 10)])
    check("files: ...and the instance script in the home is flagged protected",
          [e["name"] for e in (_bd or {}).get("entries", []) if e["protected"]] == ["cs2server"],
          repr(_bd))
    del _written[:]
    eq("files: a write under the home goes through the user write, content encoded",
       (_F.write_file(_p8_srv(), "cs2server", "serverfiles/cfg/server.cfg", "sv_cheats 0\n"), _written),
       ((True, ""), [("/home/cs2server/serverfiles/cfg/server.cfg", b"sv_cheats 0\n")]))
    _fl_rc(("f\t120\t1700000000.75\tserver.cfg\0d\t4096\tnot-a-time\tmaps\0f\t1\0", "", 0))
    eq("upload check: existing names with size and mtime; a bad mtime is 0, a short line ignored, "
       "a repeated or path-qualified name counted once",
       _F.stat_upload_targets(_p8_srv(), "cs2server", "serverfiles",
                              ["server.cfg", "maps", "absent.txt", "../server.cfg", "server.cfg\x00"]),
       [{"is_dir": False, "size": 120, "mtime": 1700000000, "name": "server.cfg"},
        {"is_dir": True, "size": 4096, "mtime": 0, "name": "maps"}])
    for _fn in ("", ".", "..", "/"):
        eq("upload: filename %r refused" % _fn, _F.upload_file(_p8_srv(), "cs2server", "", _fn, b"x"),
           (False, "Invalid filename"))
    del _written[:]
    _fl_rc((_F._OUTSIDE_HOME, "", 9))
    eq("upload (no overwrite): a target the host resolves outside the home is refused, unwritten",
       (_F.upload_file(_p8_srv(), "cs2server", "", "x.cfg", b"1", overwrite=False), _written),
       ((False, "Invalid path"), []))
    _fl_rc(("", "SSH command timed out", -1))
    check("upload (no overwrite): an existence check that did not run uploads NOTHING",
          _F.upload_file(_p8_srv(), "cs2server", "", "x.cfg", b"1", overwrite=False)[0] is False
          and _written == [])
    _fl_rc(("__YES__", "", 0))
    eq("upload (no overwrite): an existing target is the EXISTS sentinel",
       _F.upload_file(_p8_srv(), "cs2server", "", "x.cfg", b"1", overwrite=False),
       (False, _F.UPLOAD_EXISTS))
    _fl_rc(("", "", 0))
    eq("upload (no overwrite): an absent target is written",
       (_F.upload_file(_p8_srv(), "cs2server", "cfg", "x.cfg", b"1", overwrite=False), _written),
       ((True, ""), [("/home/cs2server/cfg/x.cfg", b"1")]))
    _calls = _fl_rc(("", "", 0))
    eq("delete: the home directory itself is refused unsent",
       (_F.delete_path(_p8_srv(), "cs2server", "/"), _calls), ((False, "Refusing to delete this path"), []))
    _fl_rc(("", "rm: cannot remove 'x': Permission denied", 1))
    eq("delete: a failed rm says why", _F.delete_path(_p8_srv(), "cs2server", "serverfiles/x.log"),
       (False, "rm: cannot remove 'x': Permission denied"))
    _F._write_file_as_user = _fl_saved["_write_file_as_user"]

    # ── stream_path ────────────────────────────────────────────────────────────────────────────
    # Local, helper present, the helper refusing the path: the stream ENDS, it does not raise
    # mid-response (a 200 with a truncated body).
    _sm_core.helper_present = lambda recheck=False: True
    _p8_priv.helper_argv = lambda verb, args: (_ for _ in ()).throw(_p8_priv.VerbError("refused"))
    eq("download (local): a path the helper refuses yields nothing, and does not raise",
       list(_F.stream_path(_p8_srv(is_local=True), "cs2server", "serverfiles/x.log")), [])
    _p8_priv.helper_argv = _fl_priv_saved["helper_argv"]
    _sm_core.helper_present = _fl_core_saved["helper_present"]

    # Tailscale remote: the path goes on STDIN; ssh dying before taking it just ends the stream.
    class _FlPipe:
        def __init__(self, data=b"", write_raises=False, close_raises=False):
            self.data, self.write_raises, self.close_raises = data, write_raises, close_raises
            self.written = b""

        def write(self, b):
            if self.write_raises:
                raise BrokenPipeError(32, "Broken pipe")
            self.written += b

        def read(self, n):
            b, self.data = self.data[:n], self.data[n:]
            return b

        def close(self):
            if self.close_raises:
                raise OSError("already closed")

    _popen = []

    def _fl_popen_factory(stdout, stdin):
        def _p(argv, stdout=None, stdin=None):
            _p_obj = NS(argv=list(argv), stdout=_fl_popen_factory.out, stdin=_fl_popen_factory.inp,
                        waited=[])
            # Reaped, and exited 0 like a real Popen.wait(): the stream now reads the status.
            _p_obj.wait = lambda timeout=None: _p_obj.waited.append(True) or 0
            _popen.append(_p_obj)
            return _p_obj
        _fl_popen_factory.out, _fl_popen_factory.inp = stdout, stdin
        return _p
    _F.subprocess = NS(Popen=_fl_popen_factory(_FlPipe(b"0123456789abcdef", close_raises=True),
                                               _FlPipe(write_raises=True)),
                       PIPE=_p8_subprocess.PIPE, DEVNULL=_p8_subprocess.DEVNULL)
    _sm_core._resolve_ts_host = lambda server: "vps.tail1234.ts.net"
    _n_popen = len(_popen)
    eq("download: the home directory itself is never streamed (nothing is even started)",
       (list(_F.stream_path(_p8_srv(), "cs2server", "serverfiles/..")), len(_popen) - _n_popen), ([], 0))
    _got = b"".join(_F.stream_path(_p8_srv(), "cs2server", "serverfiles/../console.log", limit=10, chunk=4))
    check("download (tailscale): ssh to the resolved tailnet host; ssh refusing the path on stdin "
          "and a stdout that will not close are both survived; the bytes are CAPPED at the "
          "measured size; the process is reaped",
          _got == b"0123456789" and _popen[-1].argv[0] == "ssh"
          and "root@vps.tail1234.ts.net" in _popen[-1].argv
          and "console.log" not in " ".join(_popen[-1].argv) and _popen[-1].waited == [True],
          "got=%r argv0=%r" % (_got, _popen[-1].argv[:1]))
    _F.subprocess = NS(Popen=_fl_popen_factory(_FlPipe(b"0123"), _FlPipe()),
                       PIPE=_p8_subprocess.PIPE, DEVNULL=_p8_subprocess.DEVNULL)
    list(_F.stream_path(_p8_srv(), "cs2server", "cfg/../server.cfg"))
    eq("download (tailscale): the CANONICAL relative path is what goes down stdin",
       _fl_popen_factory.inp.written, b"server.cfg")

    # paramiko remote: same fixed command, same path-on-stdin.
    class _FlChan:
        def __init__(self):
            self.shut = False

        def shutdown_write(self):
            self.shut = True

    class _FlIn:
        def __init__(self, raises=False):
            self.raises, self.buf, self.channel = raises, "", _FlChan()

        def write(self, s):
            if self.raises:
                raise EOFError("channel closed")
            self.buf += s

        def flush(self):
            pass

    _fl_exec = {}

    def _fl_conn(out_bytes, in_raises=False):
        def _gc(server, force_new=False, pooled=True):
            _in = _FlIn(in_raises)
            _fl_exec["in"] = _in
            # A channel that has exited 0: the stream checks the exit status at EOF and closes the
            # channel (_core.stream_channel), and passes an idle timeout to exec_command.
            _out = _FlPipe(out_bytes)
            _out.channel = NS(status_event=NS(wait=lambda _t=None: True), exit_status=0,
                              close=lambda: None)
            return NS(exec_command=lambda cmd, timeout=None: (_in, _out, None))
        return _gc
    _sm_core.get_connection = _fl_conn(b"hello world")
    _got = b"".join(_F.stream_path(_p8_srv(auth_method="key"), "cs2server", "serverfiles/a.txt", chunk=3))
    check("download (paramiko): the relative path is written to the channel and EOF sent, then "
          "every byte streamed",
          _got == b"hello world" and _fl_exec["in"].buf == "serverfiles/a.txt"
          and _fl_exec["in"].channel.shut is True, "got=%r" % _got)
    _sm_core.get_connection = _fl_conn(b"partial", in_raises=True)
    eq("download (paramiko): a channel that will not take the path still ends cleanly",
       b"".join(_F.stream_path(_p8_srv(auth_method="key"), "cs2server", "a.txt")), b"partial")
    _sm_core.get_connection = _fl_conn((_F._OUTSIDE_HOME + "\n").encode())
    eq("download (paramiko): the guard's sentinel is never served as the file's contents",
       b"".join(_F.stream_path(_p8_srv(auth_method="key"), "cs2server", "link")), b"")
finally:
    for _k, _v in _fl_saved.items():
        setattr(_F, _k, _v)
    for _k, _v in _fl_core_saved.items():
        setattr(_sm_core, _k, _v)
    _p8_priv.helper_argv = _fl_priv_saved["helper_argv"]


# ── the panel-update notice names the VERIFIED target, not the branch tip ───────────────────────
# panel_update_status reports target_sha (the newest commit whose checks passed: what an update
# would install) beside remote_sha (the tip). The ticker announces, and de-duplicates on, the
# target, falling back to the tip only when there is none. Keying it on the tip (in _update_target
# since update_check_ticker was split) left every suite green, and announced a commit an update
# would not install.
import logging as _ou11_logging  # noqa: E402
from panel.routes import os_updates as _ou11  # noqa: E402
from panel.services import notifications as _ou11_n  # noqa: E402
_ou11_sent = []
_ou11_saved = _ou11_n.notify
try:
    _ou11_n.notify = lambda kind, title, body, *a, **k: _ou11_sent.append((kind, body))
    _ou11_st = {"update_available": True, "target_sha": "aaaaaaa1111", "remote_sha": "bbbbbbb2222",
                "remote_version": "9.9", "behind": 3, "changes": ["fix: a thing"]}
    _ou11_tgt = _ou11._update_target(_ou11_st)
    _ou11._announce_panel_update(NS(logger=_ou11_logging.getLogger("ou11")), _ou11_st, _ou11_tgt)
finally:
    _ou11_n.notify = _ou11_saved
check("panel update: the notice names the verified target, not the branch tip",
      _ou11_tgt == "aaaaaaa1111" and len(_ou11_sent) == 1 and "aaaaaaa" in _ou11_sent[0][1]
      and "bbbbbbb" not in _ou11_sent[0][1], repr((_ou11_tgt, _ou11_sent)))
check("panel update: ...and falls back to the tip only when no target was worked out",
      _ou11._update_target({"remote_sha": "bbbbbbb2222"}) == "bbbbbbb2222"
      and _ou11._update_target({}) == "",
      repr((_ou11._update_target({"remote_sha": "bbbbbbb2222"}), _ou11._update_target({}))))

# ── ...and is announced ONCE per change the panel runs, not once per commit on top of it ─────────
# A docs or CI commit merged on top of an update not yet installed moves target_sha (the newest
# verified commit), and the ticker de-duplicated on target_sha: it sent "Panel update available"
# again, listing the same change. It de-duplicates on runtime_sha now, the newest commit in the
# update that changes a file the panel runs.
_ou11_sent2, _ou11_kept = [], []
_ou11_saved2 = (_ou11_n.notify, _ou11._remember_announced_update)
try:
    _ou11_n.notify = lambda kind, title, body, *a, **k: _ou11_sent2.append(body)
    _ou11._remember_announced_update = _ou11_kept.append      # never config.json from a test
    _ou11_app = NS(logger=_ou11_logging.getLogger("ou11"))
    _ou11_r = {"update_available": True, "target_sha": "r" * 40, "runtime_sha": "rrrrrrr",
               "remote_version": "9.9", "behind": 1, "changes": ["rrrrrrr fix: a thing"]}
    _ou11_last = _ou11._update_tick(_ou11_app, _ou11_r, "")
    _ou11_d = dict(_ou11_r, target_sha="d" * 40, behind=2)   # a CI-only commit lands on top
    _ou11_last2 = _ou11._update_tick(_ou11_app, _ou11_d, _ou11_last)
    _ou11_n2 = dict(_ou11_d, target_sha="e" * 40, runtime_sha="eeeeeee",
                    changes=["eeeeeee fix: another", "rrrrrrr fix: a thing"])
    _ou11_last3 = _ou11._update_tick(_ou11_app, _ou11_n2, _ou11_last2)
finally:
    _ou11_n.notify, _ou11._remember_announced_update = _ou11_saved2
check("panel update: a docs or CI commit on top of an un-installed update does not announce it "
      "again; the next change the panel runs does",
      len(_ou11_sent2) == 2 and _ou11_last == _ou11_last2 == "rrrrrrr" and _ou11_last3 == "eeeeeee"
      and _ou11_kept == ["rrrrrrr", "eeeeeee"],
      repr((len(_ou11_sent2), _ou11_last, _ou11_last2, _ou11_last3, _ou11_kept)))
check("panel update: ...and with no runtime_sha (an older status), it keys on the target as before",
      _ou11._announce_key({"target_sha": "aaaaaaa1111"}) == "aaaaaaa1111"
      and _ou11._announce_key({}) == "")

# ── the tripwire, checked last ──────────────────────────────────────────────────────────────────
for _n, _fn in _p8_real.items():
    setattr(_sm_core, _n, _fn)
for (_p8_m, _p8_a), _p8_real_mod in _p8_mods.items():
    setattr(_p8_m, _p8_a, _p8_real_mod)
for _n, _fn in _p8_so_real.items():
    setattr(SO, _n, _fn)
check("part11: no check reached a real transport (paramiko, the ssh CLI, a local subprocess, "
      "system_ops' runners)",
      not _p8_trips, "reached: %r" % (_p8_trips,))
